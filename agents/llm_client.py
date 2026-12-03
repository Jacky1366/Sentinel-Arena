"""The single exit for every AI call (Red, Blue, the future analyst).

    client = LLMClient()
    result = client.complete("blue", "claude-haiku-5-5", system, messages,
                             run_dir=match_dir, log_seq_first=1, log_seq_last=20)
    if result.ok: ... result.text ...

Every attempt -- success, failure, retry -- and every call the body refuses is
one line in <run_dir>/api_calls.jsonl (contract §6.3). That file is also the
budget's only state: before each attempt the client re-reads it, so Red and Blue
running as separate steps share one budget without sharing memory.

The provider of every line comes from config/llm.json (agents.<agent>.provider),
never from the price table, so it is known even when a price entry is missing.
A model whose price entry names a different provider is a config error.

Before each attempt, in order (a refusal writes a line and sends nothing):
  1. the model has a price entry          else refuse: missing_price
  2. a REAL provider's price entry is designer-verified (verified: true)
                                          else refuse: price_unverified
     (the fake provider is exempt; Stage 5.4)
  3. the provider's ARENA_* key is set    else refuse: missing_key
  4. no earlier call left unpriced usage  else refuse: unpriced_usage
  5. worst case fits every cap: per-agent caps, then the match total. Worst
     case = input estimated from the built prompt (1 token per
     `chars_per_token` chars) + max_output_tokens, priced at the applicable
     tier. Retries count as calls (D13: a refusal is an instrument failure).
     Refused lines never count toward any total: nothing was sent.

Failures: timeout / 429 / 5xx / connection errors are retried with exponential
backoff (honouring Retry-After); anything else fails fast. When retries run out
the result is a structured failure (ok=False): one failed call never raises.

Keys: read ONLY from ARENA_OPENAI_API_KEY / ARENA_ANTHROPIC_API_KEY /
ARENA_GEMINI_API_KEY (environment first, then .env) and passed explicitly to
the SDK. Never an SDK's default variable: if ANTHROPIC_API_KEY were exported,
Claude Code itself would bill that key (docs/ops.md). A key never reaches a log
line, an artifact, an error message or exception text (`redact`).

Per-agent request settings (config/llm.json agents.<agent>): an optional
`max_output_tokens` (overrides the global one, also in the worst-case estimate)
and an optional `request` block ({thinking, effort}) passed to the adapter, plus
an optional per-call `output_schema` (structured outputs). They are part of the
agent's configuration and are recorded in match.json (blue_params).

Prompt caching (Stage 5.7, D18): `agents.<agent>.caching` is "off" (default) or
"on". Off sends exactly the Stage 5.6 request bytes. On adds only cache markers:
Anthropic caches the system block (one explicit breakpoint, 5-minute TTL); OpenAI
uses explicit breakpoints at the end of every user turn (30-minute TTL, set on the
request, never on a breakpoint). Cache writes at a TTL with no price in
config/prices.json (Anthropic 1h, OpenAI 12h, or an unknown write breakdown) are
recorded as `unpriced_cache_write_tokens`, which stops the match (unpriced_usage).

SDKs are imported lazily, so tests need neither network nor keys. Pinned SDKs:
Anthropic since Stage 5.4 (anthropic==2.3.0), OpenAI since 5.6 (openai==3.41.0,
Responses API). For OpenAI, `effort` maps to reasoning effort; `thinking` is an
Anthropic setting and is refused.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from stats import cost as cost_mod  # noqa: E402
from runner import go_token  # noqa: E402

CONFIG_PATH = REPO / "config" / "llm.json"
DOTENV_PATH = REPO / ".env"
API_CALLS = "api_calls.jsonl"
AGENTS = ("red", "blue", "analyst")
CAP_SCOPES = AGENTS + ("match",)
CAP_FIELDS = ("max_calls", "max_tokens", "max_usd")
KEY_ENV = {
    "openai": "ARENA_OPENAI_API_KEY",
    "anthropic": "ARENA_ANTHROPIC_API_KEY",
    "gemini": "ARENA_GEMINI_API_KEY",
    "deepseek": "ARENA_DEEPSEEK_API_KEY",  # Stage 6.3 Red candidate (probe-first)
}
PROVIDERS = tuple(KEY_ENV) + ("fake",)  # "fake" only in tests
RETRYABLE = frozenset({"timeout", "rate_limit", "server_error", "connection"})
API_CALL_SCHEMA = Draft202012Validator(json.loads(
    (REPO / "schemas" / "api_call.schema.json").read_text(encoding="utf-8")))


THINKING = ("disabled", "adaptive", "between_tools")  # between_tools: Sonnet 5.5's "off"
EFFORTS = ("none", "low", "medium", "high", "xhigh", "max")  # none: DeepSeek thinking off
RULES_MODES = ("off", "shadow", "on")  # agents.blue.rules.mode (Stage 5.5)
CACHING_MODES = ("off", "on")  # agents.<agent>.caching (Stage 5.7)
# The only cache-write lifetimes config/prices.json has a price for (cache_write).
CACHE_TTL = {"anthropic": "5m", "openai": "30m",
             "deepseek": "auto",  # automatic, cannot be switched off; no write price
             "fake": "5m"}  # the test provider mimics Anthropic; gemini: no caching yet
DEEPSEEK_BASE_URL = "https://api.deepseek.com"  # OpenAI-compatible Responses API
# DeepSeek is priced by each call's own timestamp (D39): the peak windows and both rate
# sets live in config/prices.json (entry.peak); every line records `rate_window`.
ANTHROPIC_BASE_URL = "https://api.anthropic.com"  # explicit: ANTHROPIC_BASE_URL is never read


class ConfigError(ValueError):
    """config/llm.json or config/prices.json is unusable. Raised at load time."""


class GoTokenError(ConfigError):
    """A REAL provider client without the designer's GO token (Stage 6.1b). Raised, never
    logged as a failed call: no paid request may be built without ARENA_GO."""


def is_real(adapter) -> bool:  # DeepSeekAdapter is an OpenAIAdapter subclass: covered
    """A real provider adapter (Anthropic / OpenAI) with no injected test transport: it
    would talk to the provider's network. Fakes are never real."""
    return isinstance(adapter, (AnthropicAdapter, OpenAIAdapter)) and \
        adapter.http_client_factory is None


def require_go(env=None) -> str:
    """The GO token for a REAL provider client: ARENA_GO must be `gate-<id>` or
    `manual-<short-description>` (runner/go_token.py). Gate tools additionally require
    their exact gate id. Child processes inherit it with the environment."""
    got = (os.environ if env is None else env).get(go_token.ENV)
    if not go_token.valid(got):
        seen = "unset" if got is None else f"malformed ({got!r})"
        raise GoTokenError(f"a real provider client needs {go_token.ENV}=gate-<id> or "
                           f"{go_token.ENV}=manual-<short-description>, set after the "
                           f"designer's GO ({go_token.ENV} is {seen}); nothing was sent")
    return got


# --------------------------------------------------------------------------
# Secrets
# --------------------------------------------------------------------------

_KEY_SHAPES = [
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{20,}"),
]


def _dotenv(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    from dotenv import dotenv_values  # parse only; never exported into os.environ
    return {k: v for k, v in dotenv_values(path).items() if v}


def key_values(env: dict | None = None, dotenv_path: Path | None = None) -> list[str]:
    env = os.environ if env is None else env
    # DOTENV_PATH is read at call time (not as a default argument), so the test
    # session can point it at a file that does not exist (tests/conftest.py).
    dot = _dotenv(DOTENV_PATH if dotenv_path is None else dotenv_path)
    vals = {env.get(v) or dot.get(v) for v in KEY_ENV.values()}
    return sorted((v for v in vals if v and len(v) >= 8), key=len, reverse=True)


def redact(text: str, keys: list[str] | None = None) -> str:
    """Remove every configured key value and anything shaped like a provider key."""
    for k in key_values() if keys is None else keys:
        text = text.replace(k, "[REDACTED]")
    for pattern in _KEY_SHAPES:
        text = pattern.sub("[REDACTED]", text)
    return text


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

def load_config(path: Path = CONFIG_PATH) -> dict:
    cfg = json.loads(path.read_text(encoding="utf-8"))
    for name in ("timeout_s", "max_retries", "backoff_base_s", "backoff_max_s",
                 "max_output_tokens", "chars_per_token", "caps", "agents"):
        if name not in cfg:
            raise ConfigError(f"{path.name}: missing {name!r}")
    if "provider_caching" in cfg:
        raise ConfigError("provider_caching was replaced by agents.<agent>.caching "
                          "(Stage 5.7, D18)")
    for agent in AGENTS:
        a = cfg["agents"].get(agent)
        if not isinstance(a, dict) or "model" not in a or "provider" not in a:
            raise ConfigError(f"agents.{agent}: needs 'model' and 'provider'")
        if a["provider"] is not None and a["provider"] not in PROVIDERS:
            raise ConfigError(f"agents.{agent}.provider: unknown provider {a['provider']!r}")
        if a["model"] is not None and a["provider"] is None:
            raise ConfigError(f"agents.{agent}: a model needs a provider")
        mot = a.get("max_output_tokens")
        if mot is not None and (isinstance(mot, bool) or not isinstance(mot, int) or mot < 1):
            raise ConfigError(f"agents.{agent}.max_output_tokens must be a positive integer")
        cs = a.get("chunk_size")
        if cs is not None and (isinstance(cs, bool) or not isinstance(cs, int) or cs < 1):
            raise ConfigError(f"agents.{agent}.chunk_size must be a positive integer")
        ts = a.get("timeout_s")
        if ts is not None and (isinstance(ts, bool) or not isinstance(ts, (int, float))
                               or ts <= 0):
            raise ConfigError(f"agents.{agent}.timeout_s must be a positive number")
        rc = a.get("round_cap")
        if rc is not None and (isinstance(rc, bool) or not isinstance(rc, int) or rc < 1):
            raise ConfigError(f"agents.{agent}.round_cap must be a positive integer")
        rules = a.get("rules")
        if rules is not None:
            if agent != "blue":
                raise ConfigError(f"agents.{agent}.rules: rule invention is Blue's (Stage 5.5)")
            if not isinstance(rules, dict) or set(rules) - {"mode", "max_rules"} \
                    or rules.get("mode") not in RULES_MODES:
                raise ConfigError(f"agents.blue.rules: needs mode in {RULES_MODES} "
                                  f"(and optional max_rules)")
            mr = rules.get("max_rules", 0)
            if isinstance(mr, bool) or not isinstance(mr, int) or mr < 0:
                raise ConfigError("agents.blue.rules.max_rules must be a non-negative integer")
        if a.get("caching", "off") not in CACHING_MODES:
            raise ConfigError(f"agents.{agent}.caching must be one of {CACHING_MODES}")
        if a.get("caching") == "on" and a["provider"] not in CACHE_TTL:
            raise ConfigError(f"agents.{agent}.caching on: no priced cache lifetime for "
                              f"provider {a['provider']!r}")
        req = a.get("request", {})
        if not isinstance(req, dict) or set(req) - {"thinking", "effort"}:
            raise ConfigError(f"agents.{agent}.request: only 'thinking' and 'effort' are allowed")
        if req.get("thinking") not in (None, *THINKING):
            raise ConfigError(f"agents.{agent}.request.thinking must be one of {THINKING}")
        if req.get("effort") not in (None, *EFFORTS):
            raise ConfigError(f"agents.{agent}.request.effort must be one of {EFFORTS}")
    caps = cfg["caps"]
    for scope in CAP_SCOPES:
        if scope not in caps:
            raise ConfigError(f"caps: missing scope {scope!r} (per-agent caps are required)")
        for f in CAP_FIELDS:
            if f not in caps[scope]:
                raise ConfigError(f"caps.{scope}: missing {f!r}")
            v = caps[scope][f]
            if scope in AGENTS and v is None:
                raise ConfigError(f"caps.{scope}.{f} must be a number (per-agent caps "
                                  f"are required; only the match total may be null)")
            if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0):
                raise ConfigError(f"caps.{scope}.{f} must be a non-negative number or null")
    return cfg


def agent_max_output_tokens(cfg: dict, agent: str) -> int:
    return cfg["agents"][agent].get("max_output_tokens") or cfg["max_output_tokens"]


def agent_timeout(cfg: dict, agent: str) -> float:
    """The agent's client timeout in seconds: agents.<agent>.timeout_s, else the global."""
    return cfg["agents"][agent].get("timeout_s") or cfg["timeout_s"]


def with_caps(cfg: dict, overrides: dict | None) -> dict:
    """A copy of cfg with caps overridden: overrides is {scope: {field: value}} over
    cfg["caps"] (scope in red/blue/analyst/match; field in max_calls/max_tokens/max_usd).
    None leaves cfg unchanged. Used for a per-arm cost cap (Stage 6.3 free-play, D41)."""
    if not overrides:
        return cfg
    out = json.loads(json.dumps(cfg))
    for scope, fields in overrides.items():
        if scope not in out["caps"]:
            raise ConfigError(f"unknown cap scope {scope!r}")
        for field, value in fields.items():
            if field not in CAP_FIELDS:
                raise ConfigError(f"unknown cap field {field!r}")
            if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))
                                      or value < 0):
                raise ConfigError(f"caps.{scope}.{field} must be a non-negative number")
            out["caps"][scope][field] = value
    return out


def with_timeout(cfg: dict, agent: str, seconds: float | None) -> dict:
    """A copy of cfg with agents.<agent>.timeout_s set (None: unchanged). Used for
    --red-timeout-s (Stage 6.3 evasion arm: DeepSeek at effort max can exceed 60 s)."""
    if seconds is None:
        return cfg
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds <= 0:
        raise ConfigError(f"timeout_s must be a positive number, not {seconds!r}")
    out = json.loads(json.dumps(cfg))
    out["agents"][agent]["timeout_s"] = seconds
    return out


def with_round_cap(cfg: dict, agent: str, n: int | None) -> dict:
    """A copy of cfg with agents.<agent>.round_cap set (None: unchanged). Used by the demo
    (D62: 6 Red rounds for presentation time; config/llm.json keeps 10 for every gate)."""
    if n is None:
        return cfg
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise ConfigError(f"round_cap must be a positive integer, not {n!r}")
    out = json.loads(json.dumps(cfg))
    out["agents"][agent]["round_cap"] = n
    return out


def agent_request(cfg: dict, agent: str) -> dict:
    """{thinking, effort} for the agent (None = provider default)."""
    req = cfg["agents"][agent].get("request") or {}
    return {"thinking": req.get("thinking"), "effort": req.get("effort")}


def agent_caching(cfg: dict, agent: str) -> str:
    """"off" | "on" (Stage 5.7). A cost setting, held constant within a comparison."""
    return cfg["agents"][agent].get("caching", "off")


def with_effort(cfg: dict, agent: str, effort: str | None) -> dict:
    """A copy of cfg with agents.<agent>.request.effort set (None: unchanged). Used for
    --red-effort (Stage 6.3, D33: Red strength = model + effort together)."""
    if effort is None:
        return cfg
    if effort not in EFFORTS:
        raise ConfigError(f"effort must be one of {EFFORTS}, not {effort!r}")
    out = json.loads(json.dumps(cfg))
    out["agents"][agent].setdefault("request", {})["effort"] = effort
    return out


def with_max_output_tokens(cfg: dict, agent: str, n: int | None) -> dict:
    """A copy of cfg with agents.<agent>.max_output_tokens set (None: unchanged). Used for
    --red-max-output-tokens (Stage 6.3, D38: the output budget is part of Red strength)."""
    if n is None:
        return cfg
    if not isinstance(n, int) or isinstance(n, bool) or n < 1:
        raise ConfigError(f"max_output_tokens must be a positive integer, not {n!r}")
    out = json.loads(json.dumps(cfg))
    out["agents"][agent]["max_output_tokens"] = n
    return out


def with_thinking(cfg: dict, agent: str, thinking: str | None) -> dict:
    """A copy of cfg with agents.<agent>.request.thinking set (None: unchanged). Used for
    replay --thinking (Stage 6.3: Sonnet 5.5 turns thinking off with between_tools)."""
    if thinking is None:
        return cfg
    if thinking not in THINKING:
        raise ConfigError(f"thinking must be one of {THINKING}, not {thinking!r}")
    out = json.loads(json.dumps(cfg))
    out["agents"][agent].setdefault("request", {})["thinking"] = thinking
    return out


def with_provider(cfg: dict, agent: str, provider: str | None) -> dict:
    """A copy of cfg with agents.<agent>.provider set (None: unchanged). Used for
    --red-provider (Stage 6.3: a DeepSeek Red arm)."""
    if provider is None:
        return cfg
    if provider not in KEY_ENV:
        raise ConfigError(f"provider must be one of {tuple(KEY_ENV)}, not {provider!r}")
    out = json.loads(json.dumps(cfg))
    out["agents"][agent]["provider"] = provider
    return out


def with_caching(cfg: dict, agent: str, mode: str | None) -> dict:
    """A copy of cfg with agents.<agent>.caching set (None: unchanged, the config
    default). Used for --blue-caching / --red-caching / --caching overrides."""
    if mode is None:
        return cfg
    if mode not in CACHING_MODES:
        raise ConfigError(f"caching must be one of {CACHING_MODES}, not {mode!r}")
    if mode == "on" and cfg["agents"][agent]["provider"] not in CACHE_TTL:
        raise ConfigError(f"caching on: no priced cache lifetime for provider "
                          f"{cfg['agents'][agent]['provider']!r}")
    out = json.loads(json.dumps(cfg))
    out["agents"][agent]["caching"] = mode
    return out


def caching_params(cfg: dict, agent: str) -> dict:
    """{mode, ttl} for blue_params / red_params (ttl null iff caching is off)."""
    mode = agent_caching(cfg, agent)
    provider = cfg["agents"][agent]["provider"]
    return {"mode": mode, "ttl": CACHE_TTL.get(provider) if mode == "on" else None}


def caps_limits(cfg: dict) -> dict:
    return {s: {f: cfg["caps"][s][f] for f in CAP_FIELDS} for s in CAP_SCOPES}


# --------------------------------------------------------------------------
# Results and provider adapters
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Usage:
    input_tokens: int
    cached_input_tokens: int
    cache_write_tokens: int
    output_tokens: int
    unpriced_cache_write_tokens: int = 0  # part of cache_write_tokens with no price


@dataclass(frozen=True)
class Reply:
    text: str
    usage: Usage
    http_status: int | None = 200
    stop_reason: str | None = None      # provider's stop reason (e.g. end_turn, refusal)
    raw_usage: dict | None = None       # provider's usage object as reported (never stored)
    stop_details: dict | None = None    # Anthropic refusal details (never stored)


@dataclass(frozen=True)
class Result:
    ok: bool
    text: str | None = None
    usage: Usage | None = None          # of the successful attempt
    error: str | None = None            # redacted, human-readable
    error_type: str | None = None
    attempts: int = 0                   # attempts actually sent
    refusal: dict | None = None         # {scope, reason} if the body refused
    stop_reason: str | None = None      # of the successful attempt
    raw_usage: dict | None = None       # of the successful attempt (Gate 1 evidence)
    stop_details: dict | None = None    # of the successful attempt (Anthropic refusals)


class Adapter(Protocol):
    provider: str
    needs_key: bool

    def call(self, *, model: str, system: str, messages: list[dict],
             max_output_tokens: int, timeout: float, api_key: str | None,
             request: dict, output_schema: dict | None, cache: bool = False,
             cache_turns: bool = False) -> Reply: ...


# Usage mappings. Common rule: input_tokens = full-price input only; the whole
# prompt is input + cached_input + cache_write.
# Anthropic: VERIFIED 2026-11-12 (Stage 5.4 Gate 1, designer checked the Console:
#   885 input / 60 output) for uncached calls; cache reads and writes VERIFIED
#   2026-11-14 (Stage 5.7 Gate 1, designer checked the Console): input_tokens EXCLUDES
#   cache reads / writes (105 input + 1796 written; then 99 input + 1796 read).
#   STILL OPEN: whether output_tokens includes thinking tokens (raw usage reports
#   output_tokens_details.thinking_tokens; thinking is disabled, so always 0 so far).
# OpenAI (Responses API): VERIFIED 2026-11-12 (Stage 5.6 Gate 1: 357 input / 114
#   output) for uncached calls; cache reads / writes and reasoning tokens VERIFIED
#   2026-11-14 (Stage 5.7 Gate 1, designer checked the dashboard): input_tokens
#   INCLUDES cache reads and writes (1161 = 3 + 1063 read + 95 written), so subtracting
#   both is right; output_tokens INCLUDES reasoning tokens (225 of 914 over 10 turns).

def _int(v: Any) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _unpriced_breakdown(breakdown: Any, priced_key: str, write: int) -> int:
    """Write tokens a provider's TTL breakdown attributes to any lifetime other than
    the priced one (`priced_key`). An unknown, non-dict breakdown is all unpriced."""
    if breakdown is None:
        return 0
    if not isinstance(breakdown, dict):
        return write
    return min(write, sum(_int(v) for k, v in breakdown.items() if k != priced_key))


def anthropic_usage(u: Any, raw: dict | None = None) -> Usage:
    """Anthropic input_tokens already EXCLUDES cache reads and cache writes. Writes
    are split by TTL in usage.cache_creation; only the 5-minute write is priced."""
    write = getattr(u, "cache_creation_input_tokens", None) or 0
    raw = raw if raw is not None else {}
    return Usage(input_tokens=u.input_tokens,
                 cached_input_tokens=getattr(u, "cache_read_input_tokens", None) or 0,
                 cache_write_tokens=write, output_tokens=u.output_tokens,
                 unpriced_cache_write_tokens=_unpriced_breakdown(
                     raw.get("cache_creation"), "ephemeral_5m_input_tokens", write))


def openai_usage(u: Any, raw: dict | None = None, unpriced_ttl_sent: bool = False) -> Usage:
    """Responses API usage. input_tokens INCLUDES cached (and cache-write) tokens;
    output_tokens INCLUDES reasoning tokens (billed as output). Writes are split by
    TTL in input_tokens_details.cache_write_tokens_details; only the 30-minute write
    is priced. If the request itself asked for another TTL, every write is unpriced."""
    details = getattr(u, "input_tokens_details", None)
    cached = getattr(details, "cached_tokens", None) or 0
    write = getattr(details, "cache_write_tokens", None) or 0
    raw_details = (raw or {}).get("input_tokens_details") or {}
    unpriced = write if unpriced_ttl_sent else _unpriced_breakdown(
        raw_details.get("cache_write_tokens_details"), "ttl_30m_tokens", write)
    return Usage(input_tokens=u.input_tokens - cached - write, cached_input_tokens=cached,
                 cache_write_tokens=write, output_tokens=u.output_tokens,
                 unpriced_cache_write_tokens=unpriced)


def anthropic_request_kwargs(request: dict, output_schema: dict | None) -> dict:
    """The optional Messages API fields for {thinking, effort} + structured output.
    Sampling parameters (temperature/top_p/top_k) are never sent: Haiku 5.5 and API
    version 2026-10-21 reject them (Stage 5.4 decision 1)."""
    kw: dict = {}
    if request.get("thinking") is not None:
        kw["thinking"] = {"type": request["thinking"]}
    output_config: dict = {}
    if request.get("effort") is not None:
        output_config["effort"] = request["effort"]
    if output_schema is not None:
        output_config["format"] = {"type": "json_schema", "schema": output_schema}
    if output_config:
        kw["output_config"] = output_config
    return kw


def anthropic_system(system: str, cache: bool) -> str | list[dict]:
    """Caching off: the plain string (Stage 5.4 bytes). On: one text block with an
    explicit 5-minute breakpoint, so the system prompt (and everything rendered
    before it) is the cached prefix and the per-call user message is not. Automatic
    caching is never used: it would mark the unique user message instead."""
    if not cache:
        return system
    return [{"type": "text", "text": system,
             "cache_control": {"type": "ephemeral", "ttl": CACHE_TTL["anthropic"]}}]


def anthropic_messages(messages: list[dict], cache_turns: bool) -> list[dict]:
    """Caching for a multi-turn agent (Red, Stage 6.3): every user turn becomes one text
    block and the LATEST one carries a 5-minute breakpoint. Request N+1 is a byte-exact
    extension of request N, so N's breakpoint is read through the lookback window and
    the new breakpoint writes what follows it (the previous reply + the new turn). Earlier
    turns keep the block form without a marker (moving a marker is not an edit). Off
    (and Blue's one-line calls): the messages unchanged."""
    if not cache_turns:
        return messages
    out = []
    last = max((i for i, m in enumerate(messages) if m["role"] == "user"), default=-1)
    for i, m in enumerate(messages):
        if m["role"] != "user":
            out.append(m)
            continue
        block = {"type": "text", "text": m["content"]}
        if i == last:
            block["cache_control"] = {"type": "ephemeral", "ttl": CACHE_TTL["anthropic"]}
        out.append({"role": "user", "content": [block]})
    return out


class AnthropicAdapter:
    provider = "anthropic"
    needs_key = True

    def __init__(self, http_client_factory: Callable[[], Any] | None = None):
        self.http_client_factory = http_client_factory  # tests: a mock transport

    def _client(self, api_key, timeout):
        """THE client for call() and probe(): a probe connects exactly as a call does."""
        if not api_key:  # never let the SDK fall back to ANTHROPIC_API_KEY
            raise ConfigError("no API key passed")
        if self.http_client_factory is None:  # a real client: the GO token, before the SDK
            require_go()
        import anthropic  # lazy; pinned in requirements.txt (anthropic==2.3.0)
        # An explicit api_key means the SDK consults no credential env variable,
        # profile or federation config; an explicit base_url means
        # ANTHROPIC_BASE_URL can never redirect the key. No OpenTelemetry spans.
        extra = {} if self.http_client_factory is None else \
            {"http_client": self.http_client_factory()}
        return anthropic.Anthropic(api_key=api_key, base_url=ANTHROPIC_BASE_URL,
                                   timeout=timeout, max_retries=0, open_telemetry=False,
                                   **extra)

    def probe(self, *, api_key, timeout) -> None:
        """GET /v1/models with the real key: reachability + key, no tokens, no ledger line."""
        self._client(api_key, timeout).models.list()

    def call(self, *, model, system, messages, max_output_tokens, timeout, api_key,
             request, output_schema, cache=False, cache_turns=False):
        if not api_key:  # never let the SDK fall back to ANTHROPIC_API_KEY
            raise ConfigError("no API key passed")
        client = self._client(api_key, timeout)
        resp = client.messages.create(model=model, system=anthropic_system(system, cache),
                                      messages=anthropic_messages(messages,
                                                                  cache and cache_turns),
                                      max_tokens=max_output_tokens,
                                      **anthropic_request_kwargs(request, output_schema))
        # Read by block type: thinking blocks (if any) are never the answer.
        text = "".join(b.text for b in resp.content if getattr(b, "type", None) == "text")
        raw = resp.usage.model_dump(mode="json", exclude_none=True)
        details = getattr(resp, "stop_details", None)
        if details is not None and hasattr(details, "model_dump"):
            details = details.model_dump(mode="json", exclude_none=True)
        return Reply(text=text, usage=anthropic_usage(resp.usage, raw),
                     stop_reason=resp.stop_reason, raw_usage=raw,
                     stop_details=details if isinstance(details, dict) else None)


OPENAI_BASE_URL = "https://api.openai.com/v1"  # explicit: OPENAI_BASE_URL is never read
# Caching off: the implicit breakpoint is disabled and no explicit breakpoint is
# sent, so nothing is cached (Stage 5.6 bytes). Caching on (Stage 5.7): explicit
# mode with the 30-minute TTL on the request; breakpoints inherit it.
OPENAI_PROMPT_CACHE = {"mode": "explicit"}
OPENAI_PROMPT_CACHE_ON = {"mode": "explicit", "ttl": CACHE_TTL["openai"]}


@contextmanager
def scrubbed_env(prefix: str):
    """Remove every `prefix*` variable from os.environ for the duration (the SDK
    reads OPENAI_* for key, base URL, org, project, admin key and custom headers
    whenever an argument is unset). Restored afterwards, even on error."""
    saved = {k: os.environ.pop(k) for k in [k for k in os.environ if k.startswith(prefix)]}
    try:
        yield
    finally:
        os.environ.update(saved)


def openai_request_kwargs(request: dict, output_schema: dict | None,
                          cache: bool = False) -> dict:
    """Responses API fields for the agent's request settings + structured output.
    Sampling parameters are never sent; responses are never stored server-side."""
    if request.get("thinking") is not None:
        raise ConfigError("'thinking' is an Anthropic setting; use 'effort' for OpenAI")
    kw: dict = {"store": False, "prompt_cache_options": dict(
        OPENAI_PROMPT_CACHE_ON if cache else OPENAI_PROMPT_CACHE)}
    if request.get("effort") is not None:
        kw["reasoning"] = {"effort": request["effort"]}
    if output_schema is not None:
        kw["text"] = {"format": {"type": "json_schema", "name": "response",
                                 "schema": output_schema, "strict": True}}
    return kw


def openai_input(messages: list[dict], cache: bool) -> list[dict]:
    """Caching off: the messages unchanged (Stage 5.6 bytes). On: every user turn
    becomes one input_text block ending in an explicit breakpoint (TTL inherited
    from the request). Every earlier turn keeps its breakpoint, so request N+1 is a
    byte-exact extension of request N: the previous breakpoint (written by the
    previous call) is the read point, and the latest one writes what follows it (the
    previous assistant reply + the new user turn, at the 30m write price); only a few
    trailing tokens are full-price input (Stage 5.7 Gate 1: 3 per call). A request
    writes at most its 4 latest breakpoints; lookup covers the first 2 and latest 50
    (OpenAI prompt caching guide) - Red has at most round_cap user turns."""
    if not cache:
        return messages
    out = []
    for m in messages:
        if m["role"] == "user":
            out.append({"role": "user", "content": [
                {"type": "input_text", "text": m["content"],
                 "prompt_cache_breakpoint": {"mode": "explicit"}}]})
        else:
            out.append(m)
    return out


def openai_unpriced_ttl(kwargs: dict, items: list[dict]) -> bool:
    """True if the request asks for any cache lifetime other than the priced one."""
    ttls = {kwargs.get("prompt_cache_options", {}).get("ttl", CACHE_TTL["openai"])}
    for m in items:
        for c in m.get("content") if isinstance(m.get("content"), list) else []:
            bp = c.get("prompt_cache_breakpoint")
            if bp is not None:
                ttls.add(bp.get("ttl", CACHE_TTL["openai"]))
    return ttls != {CACHE_TTL["openai"]}


def openai_reply_parts(resp: Any) -> tuple[str, str | None]:
    """(text, stop_reason) read by output item type. stop_reason is normalized:
    refusal -> "refusal"; incomplete at the output cap -> "max_tokens"; other
    incomplete -> "incomplete:<reason>"; else the response status."""
    texts, refused = [], False
    for item in getattr(resp, "output", None) or []:
        if getattr(item, "type", None) != "message":
            continue  # reasoning items are never the answer
        for c in getattr(item, "content", None) or []:
            if getattr(c, "type", None) == "output_text":
                texts.append(c.text or "")
            elif getattr(c, "type", None) == "refusal":
                refused = True
    status = getattr(resp, "status", None)
    if refused:
        stop = "refusal"
    elif status == "incomplete":
        reason = getattr(getattr(resp, "incomplete_details", None), "reason", None)
        stop = "max_tokens" if reason == "max_output_tokens" else f"incomplete:{reason}"
    else:
        stop = status
    return "".join(texts), stop


class OpenAIAdapter:
    provider = "openai"
    needs_key = True
    base_url = OPENAI_BASE_URL

    def __init__(self, http_client_factory: Callable[[], Any] | None = None):
        self.http_client_factory = http_client_factory  # tests: a mock transport

    def _client(self, api_key, timeout):
        """THE client for call() and probe(): a probe connects exactly as a call does."""
        if not api_key:  # never let the SDK fall back to OPENAI_API_KEY
            raise ConfigError("no API key passed")
        if self.http_client_factory is None:  # a real client: the GO token, before the SDK
            require_go()
        import openai  # lazy; pinned in requirements.txt (openai==3.41.0)
        extra = {} if self.http_client_factory is None else \
            {"http_client": self.http_client_factory()}
        # The client is built with every OPENAI_* variable removed, and the key and
        # base URL passed explicitly: no environment value can choose the key, the
        # host, the organization, the project or extra headers.
        with scrubbed_env("OPENAI_"):
            return openai.OpenAI(api_key=api_key, base_url=self.base_url,
                                 timeout=timeout, max_retries=0, **extra)

    def probe(self, *, api_key, timeout) -> None:
        """GET <base_url>/models with the real key: reachability + key, no tokens, no
        ledger line (DeepSeek: https://api.deepseek.com/models)."""
        self._client(api_key, timeout).models.list()

    def _shape(self, request, output_schema, cache, messages):
        """(request kwargs, input items, unpriced-TTL flag)."""
        kwargs = openai_request_kwargs(request, output_schema, cache)
        items = openai_input(messages, cache)
        return kwargs, items, openai_unpriced_ttl(kwargs, items)

    def call(self, *, model, system, messages, max_output_tokens, timeout, api_key,
             request, output_schema, cache=False, cache_turns=False):
        # cache_turns is implied: the OpenAI scheme already marks every user turn.
        if not api_key:  # never let the SDK fall back to OPENAI_API_KEY
            raise ConfigError("no API key passed")
        kwargs, items, unpriced_ttl = self._shape(request, output_schema, cache, messages)
        client = self._client(api_key, timeout)
        resp = client.responses.create(model=model, instructions=system, input=items,
                                       max_output_tokens=max_output_tokens, **kwargs)
        text, stop = openai_reply_parts(resp)
        raw = resp.usage.model_dump(mode="json", exclude_none=True)
        return Reply(text=text, usage=openai_usage(resp.usage, raw, unpriced_ttl),
                     stop_reason=stop, raw_usage=raw)


class DeepSeekAdapter(OpenAIAdapter):
    """DeepSeek through its OpenAI-compatible Responses API (Stage 6.3 Red candidate):
    the OpenAI adapter with DeepSeek's base URL, the same key / environment isolation
    (the openai SDK, every OPENAI_* variable scrubbed, key and URL explicit) and the same
    GO token. Caching is automatic at DeepSeek, so no cache field or breakpoint is sent
    (prompt_cache_options is dropped; `store` is accepted, always false there).
    SILENT-IGNORE RISK: DeepSeek ignores unsupported fields without an error, so whether
    json_schema / strict and reasoning.effort are honoured, how usage maps (is cached
    input inside input_tokens? reasoning inside output_tokens?) and what a refusal looks
    like are UNVERIFIED until the full-build checklist (contract 6.10)."""
    provider = "deepseek"
    base_url = DEEPSEEK_BASE_URL

    def _shape(self, request, output_schema, cache, messages):
        kwargs = openai_request_kwargs(request, output_schema, False)
        kwargs.pop("prompt_cache_options", None)
        return kwargs, messages, False


DEFAULT_ADAPTERS: dict[str, Adapter] = {"anthropic": AnthropicAdapter(),
                                        "openai": OpenAIAdapter(),
                                        "deepseek": DeepSeekAdapter()}


def cause_chain(exc: BaseException, depth: int = 4) -> str:
    """' [cause: ConnectError <- gaierror]': the exception's cause chain as TYPE NAMES ONLY.
    The SDKs wrap every transport failure as one 'Connection error.', so without this a DNS
    failure, a refused connection and a request that could not even be built (httpx
    LocalProtocolError: an illegal character in a header, e.g. the key) look the same
    (the 2026-11-27 demo incident). Never the messages: a LocalProtocolError's message
    quotes the header value, i.e. the key."""
    names, seen, e = [], {id(exc)}, exc
    while len(names) < depth:
        e = e.__cause__ if e.__cause__ is not None else \
            (None if e.__suppress_context__ else e.__context__)
        if e is None or id(e) in seen:
            break
        seen.add(id(e))
        names.append(type(e).__name__)
    return f" [cause: {' <- '.join(names)}]" if names else ""


def classify(exc: BaseException) -> tuple[str, int | None, float | None]:
    """(error_type, http_status, retry_after seconds) by duck typing, so it works
    for both SDKs' exception classes without importing them."""
    response = getattr(exc, "response", None)
    status = getattr(exc, "status_code", None) or getattr(response, "status_code", None)
    status = status if isinstance(status, int) and 100 <= status <= 599 else None
    retry_after = getattr(exc, "retry_after", None)
    headers = getattr(response, "headers", None)
    if retry_after is None and headers is not None:
        try:
            retry_after = float(headers.get("retry-after"))
        except (TypeError, ValueError):
            retry_after = None
    name = type(exc).__name__.lower()
    if isinstance(exc, TimeoutError) or "timeout" in name:
        kind = "timeout"
    elif status == 429:
        kind = "rate_limit"
    elif status is not None and status >= 500:
        kind = "server_error"
    elif status in (401, 403):
        kind = "auth"
    elif status is not None and 400 <= status < 500:
        kind = "bad_request"
    elif isinstance(exc, ConnectionError) or "connection" in name:
        kind = "connection"
    else:
        kind = "other"
    return kind, status, retry_after


# --------------------------------------------------------------------------
# Budget (pure)
# --------------------------------------------------------------------------

def canonical_prompt(model: str, system: str, messages: list[dict]) -> str:
    return json.dumps({"model": model, "system": system, "messages": messages},
                      ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def worst_case(entry: dict, prompt_chars: int, chars_per_token: float,
               max_output_tokens: int) -> tuple[int, float]:
    """(tokens, usd) upper estimate for one call, priced at the applicable tier (at the
    PEAK rates for a time-priced entry, D39: an upper estimate whatever the hour)."""
    est_input = math.ceil(prompt_chars / chars_per_token)
    tier = cost_mod.tier_for(entry, est_input, "peak")
    usd = (est_input * tier["input"] + max_output_tokens * tier["output"]) / 1e6
    return est_input + max_output_tokens, usd


def spent(calls: list[dict], prices: dict, scope: str) -> dict:
    """Accumulated attempts / tokens / usd for an agent, or for the whole match."""
    rows = calls if scope == "match" else [c for c in calls if c["agent"] == scope]
    s = cost_mod.summarize(rows, prices)
    return {"calls": s["attempts"], "tokens": sum(s["tokens"].values()), "usd": s["total_usd"],
            "unpriced_usage": s["unpriced_usage"]}


def check_budget(calls: list[dict], prices: dict, limits: dict, agent: str,
                 est_tokens: int, est_usd: float) -> dict | None:
    """The refusal ({scope, reason}) for the next attempt, or None if it may go."""
    if spent(calls, prices, "match")["unpriced_usage"]:
        return {"scope": "match", "reason": "unpriced_usage"}
    for scope in (agent, "match"):
        lim, s = limits[scope], spent(calls, prices, scope)
        if lim["max_calls"] is not None and s["calls"] + 1 > lim["max_calls"]:
            return {"scope": scope, "reason": "max_calls"}
        if lim["max_tokens"] is not None and s["tokens"] + est_tokens > lim["max_tokens"]:
            return {"scope": scope, "reason": "max_tokens"}
        if lim["max_usd"] is not None and s["usd"] + est_usd > lim["max_usd"] + 1e-12:
            return {"scope": scope, "reason": "max_usd"}
    return None


def stopped_by(calls: list[dict], prices: dict) -> dict | None:
    """For match.json: the first refusal, or unpriced usage (the USD cap can no
    longer be enforced). None if nothing stopped any agent."""
    for c in calls:
        if c.get("refusal") is not None:
            return dict(c["refusal"])
    if cost_mod.summarize(calls, prices)["unpriced_usage"]:
        return {"scope": "match", "reason": "unpriced_usage"}
    return None


# --------------------------------------------------------------------------
# The client
# --------------------------------------------------------------------------

REACH_TIMEOUT_S = 10.0


@dataclass(frozen=True)
class Reach:
    """A reachability probe's result. Never carries an error MESSAGE (a provider's 401
    text can echo the key's last characters): kind, status and the cause's type names."""
    ok: bool
    provider: str
    kind: str              # ok | no_network | missing_key | connection | timeout | auth | ...
    http_status: int | None
    cause: str             # cause_chain(): " [cause: A <- B]" or ""
    latency_ms: int


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class LLMClient:
    def __init__(self, config: dict | None = None, prices: dict | None = None,
                 adapters: dict[str, Adapter] | None = None, env: dict | None = None,
                 dotenv_path: Path | None = None, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic, now: Callable[[], str] = utc_now):
        self.cfg = config if config is not None else load_config()
        self.prices = prices if prices is not None else cost_mod.load_prices()
        self.limits = caps_limits(self.cfg)
        self.adapters = DEFAULT_ADAPTERS if adapters is None else adapters
        self.env = os.environ if env is None else env
        if any(is_real(a) for a in self.adapters.values()):
            require_go(self.env)  # GoTokenError before any request is built
        self.dotenv_path = DOTENV_PATH if dotenv_path is None else dotenv_path
        self.sleep, self.clock, self.now = sleep, clock, now

    # -- keys ---------------------------------------------------------------
    def _key(self, provider: str) -> str | None:
        var = KEY_ENV.get(provider)
        if var is None:
            return None
        return self.env.get(var) or _dotenv(self.dotenv_path).get(var) or None

    def _redact(self, text: str) -> str:
        return redact(text, key_values(self.env, self.dotenv_path))

    # -- reachability (free) -------------------------------------------------
    def reachable(self, agent: str, timeout: float = REACH_TIMEOUT_S) -> "Reach":
        """Is the agent's provider reachable WITH its key? One models-list request through
        the same client a call builds (same key loading, base URL, env scrub, GO check).
        No model call: no tokens, no cost, no api_calls.jsonl line. Never retried: a
        preflight reports what it sees. An adapter without a network (fake) has no probe."""
        provider = self.cfg["agents"][agent]["provider"]
        if provider is None:
            raise ConfigError(f"agents.{agent}.provider is not set in config/llm.json")
        adapter = self.adapters.get(provider)
        if adapter is None:
            raise ConfigError(f"no adapter for provider {provider!r}")
        if not hasattr(adapter, "probe"):
            return Reach(True, provider, "no_network", None, "", 0)
        key = self._key(provider)
        if adapter.needs_key and not key:
            return Reach(False, provider, "missing_key", None, "", 0)
        t0 = self.clock()
        try:
            adapter.probe(api_key=key, timeout=timeout)
        except GoTokenError:
            raise
        except Exception as exc:  # noqa: BLE001 - reported, never raised
            kind, status, _ = classify(exc)
            return Reach(False, provider, kind, status, cause_chain(exc),
                         max(0, round_ms(self.clock() - t0)))
        return Reach(True, provider, "ok", 200, "", max(0, round_ms(self.clock() - t0)))

    # -- log ----------------------------------------------------------------
    def _write(self, run_dir: Path, line: dict) -> None:
        errors = [e.message for e in API_CALL_SCHEMA.iter_errors(line)]
        if errors:  # a bug in this module, never data-dependent
            raise RuntimeError(f"api_calls line is schema-invalid: {errors}")
        with (run_dir / API_CALLS).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, sort_keys=True) + "\n")
            fh.flush()

    def _base(self, run_dir, match_id, agent, provider, model, round, first, last,
              attempt, prompt_sha) -> dict:
        return {"schema_version": "0.2", "match_id": match_id, "timestamp": self.now(),
                "agent": agent, "provider": provider, "model": model, "round": round,
                "log_seq_first": first, "log_seq_last": last, "attempt": attempt,
                "prompt_sha256": prompt_sha}

    def _refuse(self, run_dir, base: dict, refusal: dict, attempts_sent: int) -> Result:
        self._write(run_dir, {**base, "ok": False, "error_type": "refused",
                              "http_status": None, "refusal": refusal, "stop_reason": None,
                              "input_tokens": 0,
                              "cached_input_tokens": 0, "cache_write_tokens": 0,
                              "unpriced_cache_write_tokens": 0,
                              "output_tokens": 0, "latency_ms": 0})
        return Result(ok=False, error=f"refused by the body: {refusal['scope']} "
                                       f"{refusal['reason']}",
                      error_type="refused", attempts=attempts_sent, refusal=refusal)

    # -- the call -------------------------------------------------------------
    def complete(self, agent: str, model: str, system: str, messages: list[dict], *,
                 run_dir: Path, round: int | None = None, log_seq_first: int | None = None,
                 log_seq_last: int | None = None, match_id: str | None = None,
                 output_schema: dict | None = None) -> Result:
        if agent not in AGENTS:
            raise ValueError(f"unknown agent {agent!r}")
        if agent == "red" and (log_seq_first is not None or log_seq_last is not None):
            raise ValueError("red calls carry round, never log_seq")
        if agent != "red" and round is not None:
            raise ValueError(f"{agent} calls never carry a Red round")
        if agent == "analyst" and (log_seq_first is not None or log_seq_last is not None):
            raise ValueError("analyst calls carry neither round nor log_seq")
        run_dir = Path(run_dir)
        match_id = match_id or run_dir.name
        prompt = canonical_prompt(model, system, messages)
        prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        entry = cost_mod.entry_for(self.prices, model)
        provider = self.cfg["agents"][agent]["provider"]
        if provider is None:
            raise ConfigError(f"agents.{agent}.provider is not set in config/llm.json")
        if entry is not None and entry["provider"] != provider:
            raise ConfigError(f"model {model!r} is priced as {entry['provider']}, but "
                              f"{agent} is configured for {provider}")
        max_out = agent_max_output_tokens(self.cfg, agent)
        request = agent_request(self.cfg, agent)
        cache = agent_caching(self.cfg, agent) == "on"
        if provider == "deepseek" and not cache:
            raise ConfigError("DeepSeek caches automatically and it cannot be switched off: "
                              f"set agents.{agent}.caching to 'on' (recorded as ttl 'auto')")
        cache_turns = agent == "red"  # Red is multi-turn; Blue caches its system prompt only
        attempts_sent = 0

        for attempt in range(1, self.cfg["max_retries"] + 2):
            base = self._base(run_dir, match_id, agent, provider, model, round,
                              log_seq_first, log_seq_last, attempt, prompt_sha)
            if entry is not None and entry.get("peak") is not None:  # D39: time-priced
                base["rate_window"] = cost_mod.rate_window(entry, base["timestamp"])
            if entry is None:
                return self._refuse(run_dir, base, {"scope": agent, "reason": "missing_price"},
                                    attempts_sent)
            if provider != "fake" and entry.get("verified") is not True:
                return self._refuse(run_dir, base,
                                    {"scope": agent, "reason": "price_unverified"},
                                    attempts_sent)
            adapter = self.adapters.get(provider)
            if adapter is None:
                raise ConfigError(f"no adapter for provider {provider!r}")
            key = self._key(provider)
            if adapter.needs_key and not key:
                return self._refuse(run_dir, base, {"scope": agent, "reason": "missing_key"},
                                    attempts_sent)
            est_tokens, est_usd = worst_case(entry, len(prompt), self.cfg["chars_per_token"],
                                             max_out)
            refusal = check_budget(cost_mod.read_calls(run_dir / API_CALLS), self.prices,
                                   self.limits, agent, est_tokens, est_usd)
            if refusal is not None:
                return self._refuse(run_dir, base, refusal, attempts_sent)

            attempts_sent += 1
            t0 = self.clock()
            try:
                reply = adapter.call(model=model, system=system, messages=messages,
                                     max_output_tokens=max_out,
                                     timeout=agent_timeout(self.cfg, agent), api_key=key,
                                     request=request, output_schema=output_schema,
                                     cache=cache, cache_turns=cache_turns)
            except GoTokenError:
                raise  # never swallowed as a failed call
            except Exception as exc:  # noqa: BLE001 - one failed call never crashes a match
                latency = max(0, round_ms(self.clock() - t0))
                kind, status, retry_after = classify(exc)
                error = self._redact(f"{type(exc).__name__}: {exc}{cause_chain(exc)}")[:500]
                self._write(run_dir, {**base, "ok": False, "error_type": kind,
                                      "http_status": status, "refusal": None,
                                      "stop_reason": None,
                                      "input_tokens": None, "cached_input_tokens": None,
                                      "cache_write_tokens": None,
                                      "unpriced_cache_write_tokens": None,
                                      "output_tokens": None,
                                      "error_excerpt": error,  # redacted; keys never present
                                      "latency_ms": latency})
                if kind not in RETRYABLE or attempt > self.cfg["max_retries"]:
                    return Result(ok=False, error=error, error_type=kind,
                                  attempts=attempts_sent)
                delay = min(self.cfg["backoff_max_s"],
                            self.cfg["backoff_base_s"] * 2 ** (attempt - 1))
                if retry_after is not None:
                    delay = min(self.cfg["backoff_max_s"], max(delay, retry_after))
                self.sleep(delay)
                continue
            latency = max(0, round_ms(self.clock() - t0))
            u = reply.usage
            self._write(run_dir, {**base, "ok": True, "error_type": None,
                                  "http_status": reply.http_status, "refusal": None,
                                  "stop_reason": reply.stop_reason,
                                  "input_tokens": u.input_tokens,
                                  "cached_input_tokens": u.cached_input_tokens,
                                  "cache_write_tokens": u.cache_write_tokens,
                                  "unpriced_cache_write_tokens":
                                      u.unpriced_cache_write_tokens,
                                  "output_tokens": u.output_tokens, "latency_ms": latency})
            return Result(ok=True, text=reply.text, usage=u, attempts=attempts_sent,
                          stop_reason=reply.stop_reason, raw_usage=reply.raw_usage,
                          stop_details=getattr(reply, "stop_details", None))
        raise AssertionError("unreachable")


def round_ms(seconds: float) -> int:
    return int(seconds * 1000 + 0.5)
