"""agents/llm_client.py: usage per attempt, retry policy, caps, refusals.
Fake provider only: no network, no SDKs, no keys, zero token cost."""

from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import pytest

from llm_fakes import (CONFIG, MESSAGES, PRICES, SYSTEM, APITimeoutError, FakeAdapter,
                       FakeError, config, lc, lines, make_client, run_dir)


def blue(client, d, **kw):
    return client.complete("blue", kw.pop("model", "fake-small"), SYSTEM, MESSAGES,
                           run_dir=d, log_seq_first=1, log_seq_last=1, **kw)


def red(client, d, model="fake-small"):
    return client.complete("red", model, SYSTEM, MESSAGES, run_dir=d, round=1)


# ---- usage recorded per attempt -------------------------------------------

def test_success_records_one_attempt_with_usage(tmp_path):
    d = run_dir(tmp_path)
    client, _ = make_client(FakeAdapter(usage=lc.Usage(1200, 300, 0, 80)))
    r = blue(client, d)
    assert r.ok and r.text and r.attempts == 1 and r.usage.output_tokens == 80
    [line] = lines(d)
    assert line["ok"] is True and line["attempt"] == 1 and line["error_type"] is None
    assert (line["input_tokens"], line["cached_input_tokens"], line["cache_write_tokens"],
            line["output_tokens"]) == (1200, 300, 0, 80)
    assert line["agent"] == "blue" and line["provider"] == "fake"
    assert line["match_id"] == d.name and line["latency_ms"] == 250
    assert (line["round"], line["log_seq_first"], line["log_seq_last"]) == (None, 1, 1)


def test_prompt_hash_stored_not_prompt_text(tmp_path):
    d = run_dir(tmp_path)
    client, _ = make_client()
    blue(client, d)
    [line] = lines(d)
    want = hashlib.sha256(lc.canonical_prompt("fake-small", SYSTEM, MESSAGES)
                          .encode()).hexdigest()
    assert line["prompt_sha256"] == want
    raw = (d / lc.API_CALLS).read_text()
    assert SYSTEM not in raw and "apple" not in raw


def test_failed_attempts_are_recorded_with_null_usage(tmp_path):
    d = run_dir(tmp_path)
    client, _ = make_client(FakeAdapter([APITimeoutError("slow"), "ok"]))
    r = blue(client, d)
    assert r.ok and r.attempts == 2
    first, second = lines(d)
    assert (first["ok"], first["error_type"], first["attempt"]) == (False, "timeout", 1)
    assert first["input_tokens"] is None and first["output_tokens"] is None
    assert (second["ok"], second["attempt"]) == (True, 2)


# ---- retry policy ---------------------------------------------------------

@pytest.mark.parametrize("exc,kind", [
    (APITimeoutError("t"), "timeout"),
    (TimeoutError("t"), "timeout"),
    (FakeError("busy", status_code=429), "rate_limit"),
    (FakeError("oops", status_code=503), "server_error"),
    (ConnectionError("reset"), "connection"),
])
def test_retryable_error_then_success(tmp_path, exc, kind):
    d = run_dir(tmp_path)
    client, sleeps = make_client(FakeAdapter([exc, "ok"]))
    r = blue(client, d)
    assert r.ok and r.attempts == 2
    assert [l["error_type"] for l in lines(d)] == [kind, None]
    assert sleeps == [1.0]


def test_backoff_is_exponential_capped_and_honours_retry_after(tmp_path):
    d = run_dir(tmp_path)
    cfg = config()
    cfg["backoff_max_s"] = 3.0
    client, sleeps = make_client(FakeAdapter([
        FakeError("x", status_code=500), FakeError("x", status_code=500),
        FakeError("x", status_code=429, retry_after=2.5), "ok"]), cfg=cfg)
    assert blue(client, d).ok
    assert sleeps == [1.0, 2.0, 3.0]  # 1, 2, then max(4, 2.5) capped at 3


@pytest.mark.parametrize("status,kind", [(400, "bad_request"), (401, "auth"),
                                         (403, "auth"), (404, "bad_request")])
def test_non_retryable_fails_fast(tmp_path, status, kind):
    d = run_dir(tmp_path)
    adapter = FakeAdapter([FakeError("no", status_code=status), "ok"])
    client, sleeps = make_client(adapter)
    r = blue(client, d)
    assert not r.ok and r.error_type == kind and r.attempts == 1
    assert len(adapter.calls) == 1 and sleeps == []
    [line] = lines(d)
    assert line["http_status"] == status


def test_unknown_exception_is_not_retried(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter([ValueError("weird")])
    client, _ = make_client(adapter)
    r = blue(client, d)
    assert not r.ok and r.error_type == "other" and len(adapter.calls) == 1


def test_retries_exhausted_is_a_structured_failure_not_a_crash(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter([APITimeoutError("t")] * 10)
    client, sleeps = make_client(adapter)
    r = blue(client, d)  # must not raise
    assert not r.ok and r.error_type == "timeout" and r.attempts == 4
    assert [l["attempt"] for l in lines(d)] == [1, 2, 3, 4]
    assert sleeps == [1.0, 2.0, 4.0]
    # the match continues: the next call goes through
    adapter.script = []
    assert blue(client, d).ok


# ---- caps -------------------------------------------------------------------

def runaway(client, d, call=blue, limit=500):
    """A buggy agent loop that never stops on its own."""
    for _ in range(limit):
        r = call(client, d)
        if r.refusal is not None:
            return r
    raise AssertionError("the body never stopped the loop")


def test_max_calls_stops_runaway_loop(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter()
    client, _ = make_client(adapter, cfg=config(blue={"max_calls": 5}))
    r = runaway(client, d)
    assert r.refusal == {"scope": "blue", "reason": "max_calls"}
    assert len(adapter.calls) == 5
    assert lines(d)[-1]["error_type"] == "refused" and lines(d)[-1]["latency_ms"] == 0


def test_max_tokens_stops_before_the_call_that_could_exceed(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter()
    client, _ = make_client(adapter, cfg=config(blue={"max_tokens": 2000}))
    r = runaway(client, d)
    assert r.refusal == {"scope": "blue", "reason": "max_tokens"}
    used = sum(l["input_tokens"] + l["output_tokens"] for l in lines(d) if l["ok"])
    assert used <= 2000 and len(adapter.calls) >= 1


def test_max_usd_stops_runaway_loop(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter()  # actual usage within the worst-case estimate
    client, _ = make_client(adapter, cfg=config(blue={"max_usd": 0.001}))
    r = runaway(client, d)
    assert r.refusal == {"scope": "blue", "reason": "max_usd"}
    from stats import cost
    assert cost.summarize(lines(d), PRICES)["total_usd"] <= 0.001  # never exceeded
    assert len(adapter.calls) >= 2


def test_estimate_too_low_overshoots_by_at_most_one_call(tmp_path):
    # Documented fallback: if a reply is far bigger than the estimate, the cap is
    # exceeded by at most that one call, and the next call is refused.
    d = run_dir(tmp_path)
    adapter = FakeAdapter(usage=lc.Usage(50000, 0, 0, 100))  # $0.0502 per call
    client, _ = make_client(adapter, cfg=config(blue={"max_usd": 0.05}))
    r = runaway(client, d)
    assert r.refusal == {"scope": "blue", "reason": "max_usd"}
    from stats import cost
    assert len(adapter.calls) == 1
    assert 0.05 < cost.summarize(lines(d), PRICES)["total_usd"] <= 0.05 + 0.0502


def test_match_total_stops_runaway_loop(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter(usage=lc.Usage(5000, 0, 0, 100))
    client, _ = make_client(adapter, cfg=config(match={"max_usd": 0.02}))
    r = runaway(client, d)
    assert r.refusal == {"scope": "match", "reason": "max_usd"}


def test_worst_case_estimate_refuses_a_single_oversized_call(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter()
    client, _ = make_client(adapter, cfg=config(blue={"max_tokens": 50}))
    r = blue(client, d)  # max_output_tokens alone (100) is over the cap
    assert r.refusal == {"scope": "blue", "reason": "max_tokens"} and adapter.calls == []


def test_retries_count_toward_max_calls(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter([APITimeoutError("t")] * 10)
    client, _ = make_client(adapter, cfg=config(blue={"max_calls": 2}))
    r = blue(client, d)
    assert r.refusal == {"scope": "blue", "reason": "max_calls"} and r.attempts == 2
    assert [l["error_type"] for l in lines(d)] == ["timeout", "timeout", "refused"]
    assert lines(d)[-1]["attempt"] == 3


def test_red_can_never_spend_blues_share(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter()
    client, _ = make_client(adapter, cfg=config(red={"max_calls": 3}, blue={"max_calls": 3}))
    assert runaway(client, d, call=red).refusal == {"scope": "red", "reason": "max_calls"}
    assert all(blue(client, d).ok for _ in range(3))
    assert blue(client, d).refusal == {"scope": "blue", "reason": "max_calls"}


def test_analyst_caps_zero_refuse_everything(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter()
    client, _ = make_client(adapter)
    r = client.complete("analyst", "fake-small", SYSTEM, MESSAGES, run_dir=d)
    assert r.refusal == {"scope": "analyst", "reason": "max_calls"} and adapter.calls == []


def test_unpriced_cache_write_stops_all_further_calls(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter([lc.Usage(10, 0, 500, 5)])
    client, _ = make_client(adapter)
    assert blue(client, d, model="fake-nowrite").ok
    r = red(client, d)
    assert r.refusal == {"scope": "match", "reason": "unpriced_usage"}
    assert len(adapter.calls) == 1
    assert lc.stopped_by(lines(d), PRICES) == {"scope": "match", "reason": "unpriced_usage"}


def test_unpriced_usage_without_a_later_call_still_reported(tmp_path):
    d = run_dir(tmp_path)
    client, _ = make_client(FakeAdapter([lc.Usage(10, 0, 500, 5)]))
    blue(client, d, model="fake-nowrite")
    assert lc.stopped_by(lines(d), PRICES) == {"scope": "match", "reason": "unpriced_usage"}


# ---- refused lines never count toward a total ------------------------------

def _refusals(client, d, n=20):
    """n refused lines for blue and red (missing_price: nothing is sent)."""
    for _ in range(n):
        assert blue(client, d, model="no-such-model").refusal is not None
        assert red(client, d, model="no-such-model").refusal is not None


def _calls_until_refused(cap, with_refusals, tmp_path):
    tmp_path.mkdir()
    d = run_dir(tmp_path)
    adapter = FakeAdapter()
    client, _ = make_client(adapter, cfg=config(**cap))
    if with_refusals:
        _refusals(client, d)
    runaway(client, d)
    return len(adapter.calls), lines(d)


@pytest.mark.parametrize("cap", [
    {"blue": {"max_calls": 3}},
    {"blue": {"max_tokens": 1500}},
    {"blue": {"max_usd": 0.001}},
    {"match": {"max_calls": 3}},
    {"match": {"max_tokens": 1500}},
    {"match": {"max_usd": 0.001}},
])
def test_refused_lines_never_make_a_cap_trigger_earlier(tmp_path, cap):
    sent_clean, _ = _calls_until_refused(cap, False, tmp_path / "clean")
    sent_after, log = _calls_until_refused(cap, True, tmp_path / "noisy")
    assert sent_clean >= 1 and sent_after == sent_clean
    assert sum(1 for l in log if l["error_type"] == "refused") == 40 + 1


def test_spent_ignores_refused_lines(tmp_path):
    d = run_dir(tmp_path)
    client, _ = make_client(cfg=config(blue={"max_calls": 0}))
    _refusals(client, d, n=5)
    blue(client, d)  # refused by max_calls
    assert len(lines(d)) == 11
    for scope in ("blue", "red", "match"):
        assert lc.spent(lines(d), PRICES, scope) == {
            "calls": 0, "tokens": 0, "usd": 0, "unpriced_usage": False}


def test_stopped_by_is_the_first_refusal(tmp_path):
    d = run_dir(tmp_path)
    client, _ = make_client(cfg=config(red={"max_calls": 0}, blue={"max_calls": 0}))
    red(client, d)
    blue(client, d)
    assert lc.stopped_by(lines(d), PRICES) == {"scope": "red", "reason": "max_calls"}
    assert lc.stopped_by([], PRICES) is None


# ---- price and key refusals -----------------------------------------------

def test_missing_price_entry_refuses_the_call(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter()
    client, _ = make_client(adapter)
    r = blue(client, d, model="no-such-model")
    assert r.refusal == {"scope": "blue", "reason": "missing_price"} and adapter.calls == []
    [line] = lines(d)
    assert line["provider"] == "fake" and line["error_type"] == "refused"


def test_provider_comes_from_config_even_without_a_price_entry(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter(provider="anthropic", needs_key=True)
    client, _ = make_client(adapter, tmp_path=tmp_path)
    assert blue(client, d, model="no-such-model").refusal["reason"] == "missing_price"
    assert lines(d)[0]["provider"] == "anthropic"


def test_price_entry_for_another_provider_is_a_config_error(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter()  # blue configured for "fake"
    client, _ = make_client(adapter)
    with pytest.raises(lc.ConfigError, match="priced as anthropic"):
        blue(client, d, model="fake-keyed")
    assert lines(d) == [] and adapter.calls == []


def test_agent_without_a_provider_is_a_config_error(tmp_path):
    d = run_dir(tmp_path)
    client, _ = make_client()
    client.cfg["agents"]["analyst"]["provider"] = None
    with pytest.raises(lc.ConfigError, match="provider is not set"):
        client.complete("analyst", "fake-small", SYSTEM, MESSAGES, run_dir=d)
    assert lines(d) == []


def test_placeholder_model_is_never_callable(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter(provider="openai", needs_key=True)
    prices = {**PRICES, "placeholders": {"Unconfirmed Model": {
        **PRICES["models"]["fake-keyed"], "provider": "openai"}}}
    client, _ = make_client(adapter, prices=prices)
    r = red(client, d, model="Unconfirmed Model")
    assert r.refusal["reason"] == "missing_price" and adapter.calls == []


def test_missing_key_refuses_and_never_uses_the_sdk_default_variable(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter(provider="anthropic", needs_key=True)
    env = {"ANTHROPIC_API_KEY": "sdk-default-var-must-be-ignored"}
    client, _ = make_client(adapter, env=env, tmp_path=tmp_path)
    r = blue(client, d, model="fake-keyed")
    assert r.refusal == {"scope": "blue", "reason": "missing_key"} and adapter.calls == []


def test_arena_key_is_passed_explicitly(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter(provider="anthropic", needs_key=True)
    client, _ = make_client(adapter, env={"ARENA_ANTHROPIC_API_KEY": "arena-test-value-1"},
                            tmp_path=tmp_path)
    assert blue(client, d, model="fake-keyed").ok
    assert adapter.calls[0]["api_key"] == "arena-test-value-1"


def test_key_read_from_dotenv_when_not_in_environment(tmp_path):
    d = run_dir(tmp_path)
    (tmp_path / "no.env").write_text("ARENA_ANTHROPIC_API_KEY=arena-dotenv-value-2\n")
    adapter = FakeAdapter(provider="anthropic", needs_key=True)
    client, _ = make_client(adapter, tmp_path=tmp_path)
    assert blue(client, d, model="fake-keyed").ok
    assert adapter.calls[0]["api_key"] == "arena-dotenv-value-2"


@pytest.mark.parametrize("adapter", [lc.AnthropicAdapter(), lc.OpenAIAdapter(),
                                     lc.DeepSeekAdapter()])
def test_real_adapters_refuse_to_call_without_an_explicit_key(adapter):
    with pytest.raises(lc.ConfigError):
        adapter.call(model="m", system="s", messages=[], max_output_tokens=1, timeout=1,
                     api_key=None, request={"thinking": None, "effort": None},
                     output_schema=None)


def test_key_env_names_are_arena_prefixed():
    assert lc.KEY_ENV == {"openai": "ARENA_OPENAI_API_KEY",
                          "anthropic": "ARENA_ANTHROPIC_API_KEY",
                          "gemini": "ARENA_GEMINI_API_KEY",
                          "deepseek": "ARENA_DEEPSEEK_API_KEY"}


# ---- usage mapping (VERIFY AT FIRST REAL CALL) -----------------------------

def test_anthropic_usage_mapping():
    u = SimpleNamespace(input_tokens=100, cache_read_input_tokens=900,
                        cache_creation_input_tokens=50, output_tokens=20)
    assert lc.anthropic_usage(u) == lc.Usage(100, 900, 50, 20)
    bare = SimpleNamespace(input_tokens=100, output_tokens=20)
    assert lc.anthropic_usage(bare) == lc.Usage(100, 0, 0, 20)


def test_openai_usage_mapping_subtracts_cached_and_written_from_prompt():
    # Responses API: input_tokens is the whole prompt; output includes reasoning.
    u = SimpleNamespace(input_tokens=1000, output_tokens=40,
                        input_tokens_details=SimpleNamespace(cached_tokens=768,
                                                             cache_write_tokens=32))
    assert lc.openai_usage(u) == lc.Usage(200, 768, 32, 40)
    assert lc.openai_usage(SimpleNamespace(input_tokens=10, output_tokens=1,
                                           input_tokens_details=None)) == lc.Usage(10, 0, 0, 1)


def test_classify_reads_status_from_response_and_retry_after_header():
    exc = Exception("x")
    exc.response = SimpleNamespace(status_code=429, headers={"retry-after": "7"})
    assert lc.classify(exc) == ("rate_limit", 429, 7.0)


# ---- config and argument rules --------------------------------------------

def test_committed_config_loads_with_designer_caps():
    cfg = lc.load_config()
    assert lc.caps_limits(cfg) == {
        "red": {"max_calls": 60, "max_tokens": 400000, "max_usd": 0.25},
        "blue": {"max_calls": 100, "max_tokens": 300000, "max_usd": 0.25},
        "analyst": {"max_calls": 12, "max_tokens": 600000, "max_usd": 1.0},  # D53: $1 (#17)
        "match": {"max_calls": None, "max_tokens": None, "max_usd": 0.50}}
    assert "provider_caching" not in cfg  # replaced by agents.<agent>.caching (5.7)
    assert {a: lc.agent_caching(cfg, a) for a in ("red", "blue")} == {"red": "off",
                                                                     "blue": "off"}
    assert {a: cfg["agents"][a]["provider"] for a in lc.AGENTS} == {
        "red": "openai", "blue": "anthropic", "analyst": "openai"}  # #17: gpt-6.1-sol


@pytest.mark.parametrize("mutate", [
    lambda c: c["caps"].pop("analyst"),
    lambda c: c["caps"]["red"].update(max_usd=None),
    lambda c: c["caps"]["blue"].pop("max_tokens"),
    lambda c: c["caps"]["match"].update(max_usd=-1),
    lambda c: c.update(provider_caching=False),  # the old global switch is gone
    lambda c: c["agents"]["blue"].update(caching=True),
    lambda c: c["agents"]["red"].update(caching="sometimes"),
    lambda c: c["agents"]["red"].update(provider="gemini", caching="on"),  # no cache price
    lambda c: c.pop("timeout_s"),
    lambda c: c["agents"]["blue"].pop("provider"),
    lambda c: c["agents"]["blue"].update(provider="bogus"),
    lambda c: c["agents"]["red"].update(model="fake-small", provider=None),
])
def test_bad_config_is_rejected(tmp_path, mutate):
    cfg = json.loads(json.dumps(CONFIG))
    mutate(cfg)
    p = tmp_path / "llm.json"
    p.write_text(json.dumps(cfg))
    with pytest.raises(lc.ConfigError):
        lc.load_config(p)


@pytest.mark.parametrize("agent,kw", [
    ("blue", {"round": 1}), ("red", {"log_seq_first": 1}),
    ("analyst", {"log_seq_last": 2}), ("judge", {}),
])
def test_position_fields_follow_the_agent(tmp_path, agent, kw):
    client, _ = make_client()
    with pytest.raises(ValueError):
        client.complete(agent, "fake-small", SYSTEM, MESSAGES, run_dir=run_dir(tmp_path), **kw)


# ---- Stage 5.4: price verification, per-agent request settings, stop_reason ----

def test_unverified_price_refuses_a_real_provider_before_the_key(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter(provider="anthropic", needs_key=True)
    client, _ = make_client(adapter, env={"ARENA_ANTHROPIC_API_KEY": "arena-test-value-3"},
                            tmp_path=tmp_path)
    r = blue(client, d, model="fake-keyed-unverified")
    assert r.refusal == {"scope": "blue", "reason": "price_unverified"}
    assert adapter.calls == [] and r.attempts == 0
    [line] = lines(d)
    assert line["refusal"]["reason"] == "price_unverified" and line["stop_reason"] is None


def test_unverified_price_is_checked_after_missing_price_and_before_missing_key(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter(provider="anthropic", needs_key=True)
    client, _ = make_client(adapter, tmp_path=tmp_path)  # no key at all
    assert blue(client, d, model="fake-keyed-unverified").refusal["reason"] == \
        "price_unverified"
    assert blue(client, d, model="no-such-model").refusal["reason"] == "missing_price"


def test_fake_provider_is_exempt_from_price_verification(tmp_path):
    d = run_dir(tmp_path)
    assert PRICES["models"]["fake-small"]["verified"] is False
    client, _ = make_client()
    assert blue(client, d).ok


def test_committed_config_blue_and_red_settings():
    cfg = lc.load_config()
    assert cfg["max_output_tokens"] == 1024  # the global default
    assert lc.agent_max_output_tokens(cfg, "blue") == 512  # Stage 5.5, all rules modes
    assert cfg["agents"]["blue"]["rules"] == {"mode": "off", "max_rules": 10}
    assert lc.agent_max_output_tokens(cfg, "red") == 2048  # Red overrides the global
    assert lc.agent_request(cfg, "blue") == {"thinking": "disabled", "effort": "low"}
    assert lc.agent_request(cfg, "red") == {"thinking": None, "effort": "low"}
    assert cfg["agents"]["blue"]["chunk_size"] == 1
    assert cfg["agents"]["red"]["model"] == "gpt-6-luna"
    assert cfg["agents"]["red"]["round_cap"] == 10


def test_per_agent_settings_reach_the_adapter_and_the_worst_case(tmp_path):
    d = run_dir(tmp_path)
    cfg = config()
    cfg["agents"]["blue"].update(max_output_tokens=7,
                                 request={"thinking": "disabled", "effort": "low"})
    adapter = FakeAdapter()
    client, _ = make_client(adapter, cfg=cfg)
    schema = {"type": "object"}
    assert blue(client, d, output_schema=schema).ok
    kw = adapter.calls[0]
    assert kw["max_output_tokens"] == 7 and kw["output_schema"] == schema
    assert kw["request"] == {"thinking": "disabled", "effort": "low"}
    red(client, d)
    assert adapter.calls[1]["max_output_tokens"] == 100  # global value
    assert adapter.calls[1]["request"] == {"thinking": None, "effort": None}
    assert adapter.calls[1]["output_schema"] is None


def test_worst_case_uses_the_agent_max_output_tokens(tmp_path):
    d = run_dir(tmp_path)
    est_in = -(-len(lc.canonical_prompt("fake-small", SYSTEM, MESSAGES)) // 3)
    cfg = config(blue={"max_tokens": est_in + 10})
    cfg["agents"]["blue"]["max_output_tokens"] = 10
    client, _ = make_client(cfg=cfg)
    assert blue(client, d).ok  # fits exactly with the per-agent 10 (global 100 would not)


@pytest.mark.parametrize("over,msg", [
    ({"max_output_tokens": 0}, "max_output_tokens"),
    ({"max_output_tokens": True}, "max_output_tokens"),
    ({"chunk_size": 0}, "chunk_size"),
    ({"request": {"temperature": 0}}, "only 'thinking' and 'effort'"),
    ({"request": {"thinking": "enabled"}}, "thinking"),
    ({"request": {"effort": "extreme"}}, "effort"),
])
def test_config_rejects_bad_agent_settings(tmp_path, over, msg):
    cfg = json.loads(lc.CONFIG_PATH.read_text())
    cfg["agents"]["blue"].update(over)
    p = tmp_path / "llm.json"
    p.write_text(json.dumps(cfg))
    with pytest.raises(lc.ConfigError, match=msg):
        lc.load_config(p)


def test_stop_reason_and_raw_usage_are_carried(tmp_path):
    d = run_dir(tmp_path)
    adapter = FakeAdapter()
    adapter.call = lambda **kw: lc.Reply(text="", usage=lc.Usage(3, 0, 0, 1),
                                         stop_reason="refusal", raw_usage={"input_tokens": 3})
    client, _ = make_client(adapter)
    r = blue(client, d)
    assert r.ok and r.stop_reason == "refusal" and r.raw_usage == {"input_tokens": 3}
    [line] = lines(d)
    assert line["ok"] is True and line["stop_reason"] == "refusal"
    assert "raw_usage" not in line  # never stored in api_calls.jsonl


def test_failed_attempt_has_null_stop_reason(tmp_path):
    d = run_dir(tmp_path)
    client, _ = make_client(FakeAdapter([APITimeoutError("slow")]))
    blue(client, d)
    assert lines(d)[0]["stop_reason"] is None


def test_openai_adapter_refuses_the_anthropic_thinking_setting():
    with pytest.raises(lc.ConfigError, match="thinking"):
        lc.OpenAIAdapter().call(model="m", system="s", messages=[], max_output_tokens=1,
                                timeout=1, api_key="k", request={"thinking": "disabled",
                                                                 "effort": None},
                                output_schema=None)


# -- DeepSeek (Stage 6.3, D39): priced by each call's own timestamp; automatic caching ----

def _ds_entry():
    return json.loads((lc.REPO / "config" / "prices.json").read_text())["models"][
        "deepseek-v4-pro"]


@pytest.mark.parametrize("ts,window", [
    ("2026-11-23T01:00:00.000Z", "peak"),      # Monday, first window opens
    ("2026-11-23T03:59:59.000Z", "peak"),
    ("2026-11-23T04:00:00.000Z", "off_peak"),  # between the windows
    ("2026-11-23T05:59:00.000Z", "off_peak"),
    ("2026-11-23T06:00:00.000Z", "peak"),      # second window
    ("2026-11-27T09:59:00.000Z", "peak"),      # Friday
    ("2026-11-23T10:00:00.000Z", "off_peak"),
    ("2026-11-23T00:59:00.000Z", "off_peak"),
    ("2026-11-28T02:00:00.000Z", "off_peak"),  # Saturday: off-peak all day
    ("2026-11-29T07:00:00.000Z", "off_peak"),  # Sunday
])
def test_deepseek_rate_window_by_timestamp(ts, window):
    assert lc.cost_mod.rate_window(_ds_entry(), ts) == window


def _deepseek_client(tmp_path, now, caching="on"):
    from llm_fakes import FakeAdapter, PRICES as P, CONFIG
    import copy
    fake = FakeAdapter(provider="deepseek", usage=lc.Usage(1_000_000, 0, 0, 1_000_000))
    cfg = copy.deepcopy(CONFIG)
    cfg["agents"]["red"]["provider"] = "deepseek"
    cfg["agents"]["red"]["caching"] = caching
    cfg["caps"]["red"].update({"max_usd": 100, "max_tokens": 10_000_000})
    cfg["caps"]["match"]["max_usd"] = 100
    prices = copy.deepcopy(P)
    prices["models"]["deepseek-v4-pro"] = _ds_entry()
    client = lc.LLMClient(config=cfg, prices=prices, adapters={"deepseek": fake}, env={},
                          dotenv_path=tmp_path / "no.env", sleep=lambda s: None,
                          now=lambda: now)
    return client, fake, prices


@pytest.mark.parametrize("now,window,usd", [
    ("2026-11-23T02:00:00.000Z", "peak", 1.32 + 3.96),       # 1M in + 1M out at peak
    ("2026-11-28T02:00:00.000Z", "off_peak", 0.66 + 1.98),   # Saturday: off-peak
])
def test_a_deepseek_call_is_sent_at_any_hour_and_priced_by_its_window(tmp_path, now,
                                                                      window, usd):
    d = tmp_path / "m001"
    d.mkdir()
    client, fake, prices = _deepseek_client(tmp_path, now)
    r = client.complete("red", "deepseek-v4-pro", "S", [{"role": "user", "content": "x"}],
                        run_dir=d, round=1)
    assert r.ok and len(fake.calls) == 1  # no guard: sent in the peak window too
    line = json.loads((d / lc.API_CALLS).read_text())
    assert line["rate_window"] == window
    assert lc.cost_mod.call_cost(line, prices)["usd"] == pytest.approx(usd)


def test_time_pricing_never_under_reports():
    from llm_fakes import PRICES as P
    import copy
    prices = copy.deepcopy(P)
    prices["models"]["deepseek-v4-pro"] = _ds_entry()
    call = {"model": "deepseek-v4-pro", "ok": True, "refusal": None, "input_tokens": 1_000_000,
            "cached_input_tokens": 0, "cache_write_tokens": 0, "output_tokens": 0}
    assert lc.cost_mod.call_cost(call, prices)["usd"] == pytest.approx(1.32)  # no time: peak
    off = {**call, "timestamp": "2026-11-28T02:00:00.000Z"}  # no rate_window: from the time
    assert lc.cost_mod.call_cost(off, prices)["usd"] == pytest.approx(0.66)
    _, usd = lc.worst_case(_ds_entry(), 3_000_000, 3, 0)  # budget estimate at peak
    assert usd == pytest.approx(1.32)
    assert "rate_window" not in json.dumps(P)  # other models carry no time pricing


def test_deepseek_needs_caching_on_because_it_cannot_be_switched_off(tmp_path):
    d = tmp_path / "m001"
    d.mkdir()
    client, fake, _ = _deepseek_client(tmp_path, "2026-11-28T02:00:00.000Z", caching="off")
    with pytest.raises(lc.ConfigError, match="automatically"):
        client.complete("red", "deepseek-v4-pro", "S", [{"role": "user", "content": "x"}],
                        run_dir=d, round=1)
    assert fake.calls == []
    assert lc.caching_params({"agents": {"red": {"provider": "deepseek", "caching": "on"}}},
                             "red") == {"mode": "on", "ttl": "auto"}


def test_with_round_cap_copies_and_validates():
    """D62: the demo's Red round count (the shared config stays 10)."""
    cfg = lc.load_config()
    out = lc.with_round_cap(cfg, "red", 6)
    assert out["agents"]["red"]["round_cap"] == 6 and cfg["agents"]["red"]["round_cap"] == 10
    assert lc.with_round_cap(cfg, "red", None) is cfg
    for bad in (0, -1, 2.5, True, "6"):
        with pytest.raises(lc.ConfigError):
            lc.with_round_cap(cfg, "red", bad)
