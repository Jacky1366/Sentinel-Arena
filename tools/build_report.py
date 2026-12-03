"""The analyst report (Stage 7 #17; D53-D57, D60). PAID + TEST-SET: every real mode needs the
designer's exact GO token for that mode.

    ARENA_GO=manual-analyst-probe  .venv/bin/python tools/build_report.py --probe
    ARENA_GO=manual-analyst-report .venv/bin/python tools/build_report.py --run [--model M]
    .venv/bin/python tools/build_report.py --render <report folder>      # zero token

--probe   builds the summary (D59 + GO), then ONE analyst call per candidate in order
          (gpt-6.1-sol, gpt-6.1-terra, gpt-5.6-sol, then the claude-sonnet-5-5 fallback),
          stopping at the first schema-valid draft. Writes data/runs/analyst/probe-<ts>/.
--run     builds the summary, runs the analyst loop (draft -> grounding check -> retry with
          the errors, max 3), renders the report and writes data/runs/analyst/report-<ts>/.
          It is committed under data/golden/analyst-report-7/ only after the designer has
          read the text (D60 c).
--render  re-renders report.html from a report folder (summary + draft + grounding + meta).

Before any folder, summary read or paid call, both modes check that every provider in the
run's model order is reachable with its key (free: the models endpoint, no tokens). If one is
not, the run stops and names the fallback: --run --models with the reachable models, or
the committed report (data/golden/analyst-report-7).

The analyst cap is $1 for the whole run folder (D53): agents.analyst and the match cap are
both set to $1 for analyst runs. Every call goes through agents/llm_client.py.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from agents import llm_client as lc  # noqa: E402
from analyst import draft as draft_mod  # noqa: E402
from analyst import grounding, render  # noqa: E402
from analyst import summary as summary_mod  # noqa: E402
from judge import JUDGE_VERSION  # noqa: E402
import run_match  # noqa: E402  (new_match_id: ledger lines need a match-id-shaped id)
from runner import go_token  # noqa: E402
from stats import cost as cost_mod  # noqa: E402
from tools import build_summary  # noqa: E402

OUT = REPO / "data" / "runs" / "analyst"
DASH_REPORT = REPO / "dashboard" / "public" / "report"  # the source of the next dashboard build
LIVE_REPORT = REPO / "dashboard" / "dist" / "report"   # what the running dashboard serves
GOLDEN = REPO / "data" / "golden" / "analyst-report-7"
PDF_NAMES = ("brief.pdf", "report.pdf")
PROBE_TOKEN, RUN_TOKEN = "manual-analyst-probe", "manual-analyst-report"
CANDIDATES = [  # designer Q1 (2026-11-24): this order, stop at the first that accepts
    {"model": "gpt-6.1-sol", "provider": "openai", "request": {"effort": "medium"}},
    {"model": "gpt-6.1-terra", "provider": "openai", "request": {"effort": "medium"}},
    {"model": "gpt-5.6-sol", "provider": "openai", "request": {"effort": "medium"}},
    {"model": "claude-sonnet-5-5", "provider": "anthropic",
     "request": {"thinking": "between_tools"}},  # Sonnet rejects "disabled" (6.3 Gate A)
]
# designer (2026-11-24): gpt-6.1-sol, falling back in order to gpt-6.1-terra, then claude-sonnet-5-5
REPORT_ORDER = ("gpt-6.1-sol", "gpt-6.1-terra", "claude-sonnet-5-5")
ANALYST_CAP = {"max_calls": 12, "max_tokens": 600000, "max_usd": 1.0}


COMMITTED_REPORT = "data/golden/analyst-report-7"


class ProviderUnreachable(RuntimeError):
    """A provider in the run's model order is not reachable: raised BEFORE any paid call."""


def _real_reach(cfg: dict):
    return lc.LLMClient(config=cfg, prices=cost_mod.load_prices()).reachable("analyst")


def preflight_reach(cands, reach=_real_reach) -> None:
    """Free: one models-endpoint request per provider in the order (same client as a call).
    Raises ProviderUnreachable naming each failure and the fallback. reach: cfg -> lc.Reach."""
    base = lc.load_config()
    by_provider: dict = {}
    for cand in cands:
        if cand["provider"] not in by_provider:
            by_provider[cand["provider"]] = reach(analyst_config(base, cand))
    bad = {p: r for p, r in by_provider.items() if not r.ok}
    if not bad:
        return
    why = "; ".join(f"{p} NOT reachable: {r.kind}"
                    + (f" HTTP {r.http_status}" if r.http_status else "") + r.cause
                    for p, r in bad.items())
    usable = [c["model"] for c in cands if c["provider"] not in bad]
    fb = (f"--run --models {','.join(usable)} (the reachable models, in order)" if usable else
          f"keep the committed report ({COMMITTED_REPORT}, the dashboard's Report tab)")
    raise ProviderUnreachable(f"{why}. Nothing was called. Fallback: {fb}")


class LedgerPreflightError(ValueError):
    """A ledger record for this run would be refused: raised BEFORE any paid call."""


def preflight_ledger(run_id: str, cands, prices: dict | None = None) -> None:
    """Validate complete api_calls.jsonl records (success and failure shapes) for every
    model this run may call, against api_call.schema.json, BEFORE any client is built.
    Root-cause fix for the 2026-11-24 incident: a paid call whose ledger line was refused
    afterwards went unrecorded. agents/llm_client.py is unchanged; this mirrors its lines."""
    prices = prices if prices is not None else cost_mod.load_prices()
    ts = lc.utc_now()
    for cand in cands:
        base = {"schema_version": "0.2", "match_id": run_id, "timestamp": ts, "agent": "analyst",
                "provider": cand["provider"], "model": cand["model"], "round": None,
                "log_seq_first": None, "log_seq_last": None, "attempt": 1,
                "prompt_sha256": draft_mod.prompt_sha256()}
        entry = cost_mod.entry_for(prices, cand["model"])
        if entry is None or entry.get("verified") is not True:
            raise LedgerPreflightError(f"{cand['model']}: no verified price entry")
        if entry.get("peak") is not None:
            base["rate_window"] = cost_mod.rate_window(entry, ts)
        ok = {**base, "ok": True, "error_type": None, "http_status": 200, "refusal": None,
              "stop_reason": "end_turn", "input_tokens": 1, "cached_input_tokens": 0,
              "cache_write_tokens": 0, "unpriced_cache_write_tokens": 0, "output_tokens": 1,
              "latency_ms": 1}
        fail = {**base, "ok": False, "error_type": "timeout", "http_status": None, "refusal": None,
                "stop_reason": None, "input_tokens": None, "cached_input_tokens": None,
                "cache_write_tokens": None, "unpriced_cache_write_tokens": None,
                "output_tokens": None, "error_excerpt": "x", "latency_ms": 1}
        for line in (ok, fail):
            errors = [e.message for e in lc.API_CALL_SCHEMA.iter_errors(line)]
            if errors:
                raise LedgerPreflightError(
                    f"REFUSED before any paid call: a ledger record for {cand['model']} would be "
                    f"invalid: {errors[:3]}")
MAX_OUTPUT = 16384
TIMEOUT_S = 300


def analyst_config(base: dict, cand: dict) -> dict:
    cfg = copy.deepcopy(base)
    a = cfg["agents"]["analyst"]
    a.update(provider=cand["provider"], model=cand["model"], request=dict(cand["request"]),
             max_output_tokens=MAX_OUTPUT, timeout_s=TIMEOUT_S, caching="off")
    cfg["caps"]["analyst"] = dict(ANALYST_CAP)
    cfg["caps"]["match"] = {**cfg["caps"]["match"], "max_usd": ANALYST_CAP["max_usd"]}
    return cfg


def now_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _write(p: Path, obj) -> None:
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build_the_summary(manifest: Path, env, run_dir: Path) -> dict:
    m = json.loads(manifest.read_text(encoding="utf-8"))
    refusal = build_summary.gate(m, env)
    if refusal:
        raise PermissionError(refusal)
    doc = summary_mod.build(m, prices=cost_mod.load_prices(), git=build_summary._git(),
                            judge_version=JUDGE_VERSION, manifest_path=manifest)
    errs = build_summary.validate(doc)
    if errs:
        raise RuntimeError(f"summary is schema-invalid: {errs[:3]}")
    _write(run_dir / "summary.json", doc)
    return doc


def _calls_for(run_dir: Path, model: str, prices: dict) -> dict:
    calls = [c for c in cost_mod.read_calls(run_dir / lc.API_CALLS) if c["model"] == model]
    s = cost_mod.summarize(calls, prices)
    return {"attempts": s["attempts"], "usd": s["total_usd"], "tokens": s["tokens"]}


def probe(env=None, manifest: Path = build_summary.MANIFEST, out: Path = OUT,
          client_factory=None, summary: dict | None = None, reach=None) -> dict:
    """One call per candidate; stop at the first schema-valid draft. client_factory (tests):
    cfg -> client. reach (tests): cfg -> lc.Reach; by default only real clients are checked
    (an injected client_factory has no network to reach)."""
    env = os.environ if env is None else env
    msg = go_token.check(PROBE_TOKEN, env)
    if msg:
        raise PermissionError(msg)
    run_id = run_match.new_match_id()  # api_call.schema.json: a match-id-shaped id
    preflight_ledger(run_id, CANDIDATES)  # before any folder, summary read or paid call
    _reach_check(CANDIDATES, client_factory, reach)
    run_dir = out / f"probe-{run_id}"
    run_dir.mkdir(parents=True, exist_ok=False)
    summary = summary if summary is not None else build_the_summary(manifest, env, run_dir)
    prices = cost_mod.load_prices()
    base = lc.load_config()
    results, chosen = [], None
    for cand in CANDIDATES:
        cfg = analyst_config(base, cand)
        client = client_factory(cfg) if client_factory else lc.LLMClient(config=cfg, prices=prices)
        o = draft_mod.run(client, cand["model"], summary, run_dir, max_attempts=1,
                          match_id=run_id)
        codes = sorted({e["code"] for e in (o.grounding or {}).get("errors", [])})
        schema_valid = o.draft is not None and o.grounding is not None and "schema" not in codes
        r = {"model": cand["model"], "provider": cand["provider"], "request": cand["request"],
             "stop": o.stop, "schema_valid": schema_valid,
             "grounding_ok": bool(o.grounding and o.grounding["ok"]),
             "grounding_error_codes": codes,
             "grounding_errors": len((o.grounding or {}).get("errors", [])),
             "log": o.log, **_calls_for(run_dir, cand["model"], prices)}
        results.append(r)
        if o.draft is not None:
            _write(run_dir / f"draft-{cand['model']}.json", o.draft)
        if o.grounding is not None:
            _write(run_dir / f"grounding-{cand['model']}.json", o.grounding)
        if schema_valid:
            chosen = cand["model"]
            break
    total = cost_mod.summarize(cost_mod.read_calls(run_dir / lc.API_CALLS), prices)["total_usd"]
    doc = {"probe_id": run_dir.name, "run_id": run_id, "go_token": PROBE_TOKEN, "chosen": chosen,
           "prompt_version": draft_mod.PROMPT_VERSION,
           "prompt_sha256": draft_mod.prompt_sha256(), "results": results,
           "total_usd": total, "summary_figures": len(summary["figures"])}
    _write(run_dir / "probe.json", doc)
    return {**doc, "run_dir": str(run_dir)}


def report(env=None, models=None, manifest: Path = build_summary.MANIFEST,
           out: Path = OUT, client_factory=None, summary: dict | None = None,
           publish: bool = False, dash: Path = DASH_REPORT, reach=None) -> dict:
    """The report run: the analyst loop (max 3 attempts per model) with the designer's
    fallback order, all inside ONE run folder (one $1 cap). Renders on the first grounded
    draft. publish=False by default: nothing in the repo changes until the designer has read
    the report (then --render <folder> --publish)."""
    env = os.environ if env is None else env
    msg = go_token.check(RUN_TOKEN, env)
    if msg:
        raise PermissionError(msg)
    models = list(models or REPORT_ORDER)
    cands = []
    for m in models:
        c = next((c for c in CANDIDATES if c["model"] == m), None)
        if c is None:
            raise ValueError(f"unknown analyst model {m!r}")
        cands.append(c)
    run_id = run_match.new_match_id()
    preflight_ledger(run_id, cands)  # before any folder, summary read or paid call
    _reach_check(cands, client_factory, reach)
    run_dir = out / f"report-{run_id}"
    run_dir.mkdir(parents=True, exist_ok=False)
    summary = summary if summary is not None else build_the_summary(manifest, env, run_dir)
    if not (run_dir / "summary.json").exists():
        _write(run_dir / "summary.json", summary)
    prices = cost_mod.load_prices()
    base = lc.load_config()
    tried, o, cand = [], None, None
    for cand in cands:
        cfg = analyst_config(base, cand)
        client = client_factory(cfg) if client_factory else lc.LLMClient(config=cfg, prices=prices)
        o = draft_mod.run(client, cand["model"], summary, run_dir, match_id=run_id)
        calls = _calls_for(run_dir, cand["model"], prices)  # ledger lines incl. client retries
        tried.append({"model": cand["model"], "stop": o.stop, "attempts": o.attempts, "log": o.log,
                      "usd": calls["usd"], "tokens": calls["tokens"], "calls": calls["attempts"]})
        if o.draft is not None:
            _write(run_dir / f"draft-{cand['model']}.json", o.draft)
        if o.ok or o.stop == "refused" and o.log and o.log[-1].get("refusal"):
            break  # accepted, or the body's cap refused: no point trying the next model
    meta = {"report_id": run_dir.name, "run_id": run_id, "model": cand["model"],
            "provider": cand["provider"], "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "prompt_version": draft_mod.PROMPT_VERSION, "prompt_sha256": draft_mod.prompt_sha256(),
            "attempts": o.attempts, "stop": o.stop, "go_token": RUN_TOKEN, "tried": tried,
            "cost_usd": cost_mod.summarize(cost_mod.read_calls(run_dir / lc.API_CALLS),
                                           prices)["total_usd"],
            "template_sha256": render.template_sha256()}
    _write(run_dir / "meta.json", meta)
    if o.ok:
        _write(run_dir / "draft.json", o.draft)
        _write(run_dir / "grounding_result.json", o.grounding)
        html = render.render(summary, o.draft, o.grounding, meta)
        brief = render.render(summary, o.draft, o.grounding, meta, brief=True)
        (run_dir / "report.html").write_text(html, encoding="utf-8")
        (run_dir / "brief.html").write_text(brief, encoding="utf-8")
        if publish:
            publish_dashboard(html, meta, dash, brief)
    elif o.grounding is not None:
        _write(run_dir / "grounding_result.json", o.grounding)
    return {**meta, "ok": o.ok, "run_dir": str(run_dir)}


def _reach_check(cands, client_factory, reach) -> None:
    if reach is None and client_factory is None:
        reach = _real_reach
    if reach is not None:
        preflight_reach(cands, reach)


def publish_dashboard(html: str, meta: dict, dash: Path = DASH_REPORT, brief: str = "",
                      pdfs: bool = True) -> None:
    """brief.html + report.html (each opened by its "print / save PDF" link) + report.js
    (window.ARENA_REPORT = {meta, brief, html}, a classic script read by the Report tab)."""
    dash.mkdir(parents=True, exist_ok=True)
    (dash / "report.html").write_text(html, encoding="utf-8")
    (dash / "brief.html").write_text(brief, encoding="utf-8")
    keep = {k: meta[k] for k in ("report_id", "model", "provider", "date", "attempts",
                                 "cost_usd", "prompt_sha256", "template_sha256")}
    if pdfs is False:  # only when absent: the golden report.js stays byte-identical
        keep["pdfs"] = False
    js = ("// GENERATED by tools/build_report.py — do not edit.\n"
          f"window.ARENA_REPORT = {json.dumps({'meta': keep, 'brief': brief, 'html': html}, ensure_ascii=False)};\n")
    (dash / "report.js").write_text(js, encoding="utf-8")


# ---- the running dashboard's Report tab (designer, 2026-11-28) ---------------------------
# The live server serves dashboard/dist/ from disk on every request; --publish writes
# dashboard/public/ (the source of the NEXT build), so a running dashboard never saw it.
# --publish-live writes dist/report/ directly; --restore-golden puts the committed report back.
# Static files only: no Python file changes, so the live server's code version is unchanged and
# it is never restarted; its run history (Battle tabs, Compare's live runs) survives a reload.
# No AI call; data/golden/ is only read.

class ReportFolderError(ValueError):
    """Not a publishable report folder, or a write into data/golden/ (nothing was written)."""


def _under_golden(p: Path) -> bool:
    g = (REPO / "data" / "golden").resolve()
    p = Path(p).resolve()
    return p == g or g in p.parents


def _report_files(folder: Path) -> tuple[str, str, dict, bool]:
    folder = Path(folder)
    missing = [n for n in ("report.html", "brief.html", "meta.json", "grounding_result.json")
               if not (folder / n).is_file()]
    if missing:
        raise ReportFolderError(f"{folder} is not a report folder: missing {', '.join(missing)}")
    if json.loads((folder / "grounding_result.json").read_text(encoding="utf-8")).get("ok") is not True:
        raise ReportFolderError(f"{folder}: the grounding check did not pass; not published")
    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    has_pdfs = all((folder / n).is_file() for n in PDF_NAMES)
    return ((folder / "report.html").read_text(encoding="utf-8"),
            (folder / "brief.html").read_text(encoding="utf-8"), meta, has_pdfs)


def _install(folder: Path, dash: Path) -> list[str]:
    """Copy a report folder's own rendered files into one dashboard report folder (no
    re-render, nothing written to the source). Returns the lines to print."""
    if _under_golden(dash):
        raise ReportFolderError(f"refusing to write into data/golden/: {dash}")
    html, brief, meta, has_pdfs = _report_files(folder)
    publish_dashboard(html, meta, dash, brief, pdfs=has_pdfs)
    lines = [f"  wrote   {_rel(dash / n)}" for n in ("report.html", "brief.html", "report.js")]
    for n in PDF_NAMES:
        if has_pdfs:
            shutil.copyfile(Path(folder) / n, dash / n)
            lines.append(f"  wrote   {_rel(dash / n)}")
        elif (dash / n).exists():
            (dash / n).unlink()  # never offer another report's PDF next to this one
            lines.append(f"  removed {_rel(dash / n)} (this report has no PDF; the links are hidden)")
    return lines


def _rel(p: Path) -> str:
    try:
        return str(Path(p).resolve().relative_to(REPO))
    except ValueError:
        return str(p)


def publish_live(folder: Path, live: Path | None = None, out=print) -> int:
    """One report folder -> the running dashboard's Report tab (dashboard/dist/report/)."""
    lines = _install(folder, live if live is not None else LIVE_REPORT)
    meta = json.loads((Path(folder) / "meta.json").read_text(encoding="utf-8"))
    out(f"published {meta['report_id']} (analyst {meta['model']}, {meta['date']}) from {_rel(folder)} "
        f"to the running dashboard's Report tab:")
    for ln in lines:
        out(ln)
    out("Reload the dashboard page to see it. Battle and Compare are unchanged; the live server "
        "was not restarted. Undo: .venv/bin/python tools/build_report.py --restore-golden")
    return 0


def restore_golden(live: Path | None = None, dash: Path | None = None, golden: Path | None = None,
                   out=print) -> int:
    """The committed report (data/golden/analyst-report-7, read only) back into the Report tab:
    dist/report/ (served now) and public/report/ (the next build), byte for byte as committed."""
    live = live if live is not None else LIVE_REPORT
    dash = dash if dash is not None else DASH_REPORT
    golden = golden if golden is not None else GOLDEN
    lines = _install(golden, live) + _install(golden, dash)
    meta = json.loads((Path(golden) / "meta.json").read_text(encoding="utf-8"))
    out(f"restored the golden report {meta['report_id']} from {_rel(golden)} (read only):")
    for ln in lines:
        out(ln)
    out("Reload the dashboard page to see it. Battle and Compare are unchanged; the live server "
        "was not restarted.")
    return 0


def rerender(folder: Path, publish: bool = False, dash: Path = DASH_REPORT,
             reason: str | None = None) -> Path:
    """Re-render report.html + brief.html from a report folder: NO AI call. When the template
    changed since the run, meta.json records it (the previous sha and why) instead of
    silently keeping a stale template hash."""
    j = lambda n: json.loads((folder / n).read_text(encoding="utf-8"))  # noqa: E731
    meta = j("meta.json")
    now_sha = render.template_sha256()
    if meta.get("template_sha256") != now_sha:
        meta.setdefault("rerenders", []).append({
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "previous_template_sha256": meta.get("template_sha256"),
            "template_sha256": now_sha, "ai_calls": 0, "reason": reason or "template change"})
        meta["template_sha256"] = now_sha
        _write(folder / "meta.json", meta)
    args = (j("summary.json"), j("draft.json"), j("grounding_result.json"), meta)
    html, brief = render.render(*args), render.render(*args, brief=True)
    (folder / "report.html").write_text(html, encoding="utf-8")
    (folder / "brief.html").write_text(brief, encoding="utf-8")
    if publish:
        publish_dashboard(html, j("meta.json"), dash, brief)
    return folder / "report.html"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="The analyst report (Stage 7 #17).")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--probe", action="store_true")
    g.add_argument("--run", action="store_true")
    g.add_argument("--render", type=Path, default=None)
    g.add_argument("--publish-live", type=Path, default=None, metavar="FOLDER",
                   help="show a report folder in the RUNNING dashboard's Report tab (no AI call)")
    g.add_argument("--restore-golden", action="store_true",
                   help="put the committed report (data/golden/analyst-report-7) back in the Report tab")
    ap.add_argument("--models", default=None,
                    help="comma-separated fallback order (default: gpt-6.1-sol,gpt-6.1-terra,claude-sonnet-5-5)")
    ap.add_argument("--publish", action="store_true", help="--render: also update the dashboard")
    ap.add_argument("--reason", default=None, help="--render: why (recorded in meta.json)")
    args = ap.parse_args(argv)
    try:
        if args.publish_live:
            return publish_live(args.publish_live)
        if args.restore_golden:
            return restore_golden()
        if args.render:
            print(f"rendered {rerender(args.render, args.publish, reason=args.reason)}")
            if args.publish:
                print(f"  wrote {_rel(DASH_REPORT)}/report.html, brief.html, report.js: the SOURCE "
                      "of the next dashboard build, not the running dashboard. To show it now: "
                      f"tools/build_report.py --publish-live {args.render}")
            return 0
        if args.probe:
            r = probe()
            for x in r["results"]:
                print(f"  {x['model']:<18} stop={x['stop']:<17} schema_valid={x['schema_valid']} "
                      f"grounding_ok={x['grounding_ok']} errors={x['grounding_errors']} "
                      f"{x['grounding_error_codes']} ${x['usd']:.6f}")
            print(f"probe {r['probe_id']}: chosen={r['chosen']} total ${r['total_usd']:.6f} -> {r['run_dir']}")
            return 0 if r["chosen"] else 1
        r = report(models=args.models.split(",") if args.models else None)
        for t in r["tried"]:
            print(f"  {t['model']:<18} stop={t['stop']:<17} drafts={t['attempts']} calls={t['calls']} ${t['usd']:.6f}")
        print(f"report {r['report_id']}: ok={r['ok']} model={r['model']} ${r['cost_usd']:.6f} -> {r['run_dir']}")
        return 0 if r["ok"] else 1
    except PermissionError as exc:
        print(str(exc))
        return 2
    except ProviderUnreachable as exc:
        print(f"STOP: {exc}")
        return 1
    except ReportFolderError as exc:
        print(f"STOP: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
