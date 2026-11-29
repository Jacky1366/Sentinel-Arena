// Dec 3 redesign (designer, 2026-11-28): the pure rules behind the new Battle and Compare.
//   Battle: "Tab N shows the latest run of matchup N in the current demo session." Recorded
//   runs only from the terminal (#src=bundle:golden-X), in their tab; no silent fill.
//   Compare: one frozen top block from the committed bundle only (live runs never change it);
//   "Browse a match" lists the audited matches and finished live matchup-3 runs.
// Synthetic events plus the committed Compare bundle (derived, dashboard/public/compare/).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  MATCHUP_ORDER, RUN_COMMANDS, initialTab, recordedFromHash, reduceRuns, reduceSession, sessionRuns,
  statusChip, summaryRowsFor, tabContent, unnamedRuns,
} from "../src/battle/model.js";
import { browseList, evidenceTitle, headline, liveRows, shownRows } from "../src/compare/compareModel.js";

const RID = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const COMPARE = new URL("../public/compare/freeplay.json", import.meta.url);
const DEMO_SH = new URL("../../scripts/demo.sh", import.meta.url);

// One run's events: two Red turns (1 caught, 2 missed + solved a challenge), one normal
// request (a false alarm). `finish` false = still running; "failed" = stopped.
function runEvents(id, start = {}, { finish = true, source = null } = {}) {
  const ev = [];
  const push = (type, data = {}) => ev.push({ type, match_id: id, ...data });
  push("match_started", { started_at: "2026-12-03T17:05:00Z", ...start });
  if (source) push("source_results", source);
  push("red_turn_start", { round: 1 });
  push("red_attack", { row: { round: 1, request_id: RID(1), label: "other", technique: "JWT forgery", method: "GET", endpoint: "/rest/user", payload: "/rest/user?x=1" } });
  push("red_turn_start", { round: 2 });
  push("red_attack", { row: { round: 2, request_id: RID(2), label: "other", technique: "file access", method: "GET", endpoint: "/ftp/a.md" } });
  push("snapshot", { row: { request_id: RID(2), traffic: "red" }, newly_solved: ["Confidential Document"] });
  push("benign_request", { row: { request_id: RID(3), benign_id: "n01" } });
  if (finish === "failed") { push("match_finished", { status: "failed" }); return ev; }
  if (!finish) return ev;
  push("proxy_frozen");
  push("round_record", { row: { round: 1, request_id: RID(1), detected: true, landed: false, newly_solved: [] } });
  push("round_record", { row: { round: 2, request_id: RID(2), detected: false, landed: false, newly_solved: ["Confidential Document"] } });
  push("benign_result", { row: { request_id: RID(3), false_positive: true } });
  push("match_finished", { status: "completed" });
  return ev;
}

const feedAll = (groups) => {
  let runs = [];
  let session = null;
  for (const ev of groups.flat()) { runs = reduceRuns(runs, ev); session = reduceSession(session, ev); }
  return sessionRuns(runs, session);
};

const SOURCE = { rounds: [{ round: 1, request_id: RID(1), detected: false, landed: false },
  { round: 2, request_id: RID(2), detected: false, landed: false }], benign: [{ request_id: RID(3), false_positive: false }] };

test("tab N shows the latest run of matchup N in the current session; else nothing", () => {
  const runs = feedAll([
    [{ type: "session", session_id: "s0" }],
    runEvents("rehearsal", { matchup: "taxonomy", session_id: "s0" }),
    [{ type: "session", session_id: "s1" }],
    runEvents("t1", { matchup: "taxonomy", session_id: "s1" }),
    runEvents("f1", { matchup: "freeplay", session_id: "s1" }),
    runEvents("t2", { matchup: "taxonomy", session_id: "s1" }, { finish: false }),
  ]);
  assert.deepEqual(runs.map((r) => r.id), ["t1", "f1", "t2"]);           // the rehearsal is gone
  assert.equal(tabContent(runs, "taxonomy", null).run.id, "t2");         // latest, even while running
  assert.equal(tabContent(runs, "freeplay", null).run.id, "f1");
  assert.deepEqual(tabContent(runs, "open", null), { kind: "none" });
  assert.equal(initialTab(runs, null), "taxonomy");                     // the latest run's matchup
  assert.equal(initialTab([], null), "taxonomy");
});

test("a recorded run comes only from the deep link, and only into its own tab", () => {
  const bundles = { "golden-freeplay": { kind: "match" }, "m5-library-gate3-match1": { kind: "match" } };
  assert.deepEqual(recordedFromHash("bundle:golden-freeplay", bundles), { name: "golden-freeplay", matchup: "freeplay" });
  assert.deepEqual(recordedFromHash("bundle:m5-library-gate3-match1", bundles), { name: "m5-library-gate3-match1", matchup: null });
  assert.equal(recordedFromHash("bundle:golden-open", bundles), null);   // not exported
  assert.equal(recordedFromHash("live", bundles), null);
  assert.equal(recordedFromHash(null, bundles), null);
  // A golden bundle that exists is NOT shown unless the terminal asked for it (no click-to-play).
  for (const m of MATCHUP_ORDER) assert.deepEqual(tabContent([], m, null), { kind: "none" });
  const rec = recordedFromHash("bundle:golden-freeplay", bundles);
  assert.deepEqual(tabContent([], "freeplay", rec), { kind: "recorded", name: "golden-freeplay" });
  assert.deepEqual(tabContent([], "taxonomy", rec), { kind: "none" });
  assert.equal(initialTab([], rec), "freeplay");
});

test("status chip: LIVE while running, FINISHED / STOPPED after; a recording is RECORDED", () => {
  const [running] = feedAll([runEvents("a", { matchup: "freeplay" }, { finish: false })]);
  const [done] = feedAll([runEvents("b", { matchup: "freeplay" })]);
  const [failed] = feedAll([runEvents("c", { matchup: "freeplay" }, { finish: "failed" })]);
  assert.equal(statusChip(running.state, "live", "open"), "LIVE");
  assert.equal(statusChip(running.state, "live", "reconnecting"), "RECONNECTING");
  assert.equal(statusChip(done.state, "live", "open"), "FINISHED");
  assert.equal(statusChip(failed.state, "live", "open"), "STOPPED");
  assert.equal(statusChip(done.state, "replay", "connecting"), "RECORDED");
});

test("All three = exactly the tabs: finished, running, stopped, not run yet; no fill from recordings", () => {
  const runs = feedAll([
    runEvents("t1", { matchup: "taxonomy" }),
    runEvents("f1", { matchup: "freeplay" }, { finish: false }),
  ]);
  const golden = { kind: "match", match_id: "g1", meta: { status: "completed" }, steps: [] };
  const rows = summaryRowsFor(runs, null, { "golden-open": golden, "golden-taxonomy": golden });
  assert.deepEqual(rows.taxonomy, { attacks: 2, caught: 1, missed: 1, succeededMissed: 0, succeeded: 0,
    rule: "mapped", falseAlarms: 1, normal: 1, recorded: false });
  assert.deepEqual(rows.freeplay, { running: true });
  assert.equal(rows.open, undefined);                                    // not run yet, golden exists
  const stopped = summaryRowsFor(feedAll([runEvents("x", { matchup: "open" }, { finish: "failed" })]), null, {});
  assert.deepEqual(stopped.open, { stopped: true });
});

test("All three shows a terminal-requested recording as recorded", () => {
  const b = JSON.parse(fs.readFileSync(new URL("../public/data/golden-freeplay.json", import.meta.url), "utf8"));
  const rows = summaryRowsFor([], { name: "golden-freeplay", matchup: "freeplay" }, { "golden-freeplay": b });
  assert.equal(rows.freeplay.recorded, true);
  assert.ok(rows.freeplay.attacks > 0);
  assert.equal(rows.taxonomy, undefined);
});

test("runs with no matchup leave the stage (Audit lists them)", () => {
  const runs = feedAll([runEvents("loose"), runEvents("t1", { matchup: "taxonomy" })]);
  assert.deepEqual(unnamedRuns(runs).map((r) => r.id), ["loose"]);
  for (const m of MATCHUP_ORDER) assert.notEqual(tabContent(runs, m, null).run?.id, "loose");
});

test("each 'not run yet' command is a real scripts/demo.sh option", () => {
  const sh = fs.readFileSync(DEMO_SH, "utf8");
  for (const m of MATCHUP_ORDER) {
    const { live, recorded } = RUN_COMMANDS[m];
    assert.match(live, /^ARENA_GO=<token> scripts\/demo\.sh( --taxonomy| --open-replay)?$/);
    for (const flag of live.split(" ").slice(2)) assert.ok(sh.includes(`${flag})`), flag);
    assert.equal(recorded, `scripts/demo.sh --replay ${m}`);
  }
  assert.ok(sh.includes("index.html#src=bundle:golden-${replay}&tab=battle"));  // the deep link
});

const bundle = JSON.parse(fs.readFileSync(COMPARE, "utf8"));
const deepFreeze = (o) => { Object.values(o).forEach((v) => v && typeof v === "object" && deepFreeze(v)); return Object.freeze(o); };

test("Compare top block: the designer's sentence, numbers from the committed bundle", () => {
  assert.equal(evidenceTitle(bundle), "Evidence as of Nov 19 · 19 audited attacks · frozen");
  assert.equal(headline(bundle), "Across 19 audited attacks, the free defender caught 14 (limited: 12), including all 7"
    + " successful ones (limited: 5); on 57 separate normal requests, it raised 6 false alarms (limited: 0).");
});

test("live runs never change the top block (scope freeze)", () => {
  const frozen = deepFreeze(structuredClone(bundle));
  const before = [evidenceTitle(frozen), headline(frozen)];
  const runs = feedAll([runEvents("r1", { kind: "replay", matchup: "open", source_match_id: "m9" }, { source: SOURCE })]);
  const list = browseList(frozen, runs);                    // would throw if it wrote the bundle
  liveRows(runs[0].state);
  assert.ok(list.some((e) => e.kind === "live"));
  assert.deepEqual([evidenceTitle(frozen), headline(frozen)], before);
  assert.equal(headline.length, 1);                         // the bundle is its only input
  assert.equal(evidenceTitle.length, 1);
});

test("Browse a match: audited matches in totals, finished live matchup-3 runs not", () => {
  const runs = feedAll([
    runEvents("r1", { kind: "replay", matchup: "open", source_match_id: "m9" }, { source: SOURCE }),
    runEvents("r2", { kind: "replay", matchup: "open", source_match_id: "m9" }, { finish: false, source: SOURCE }),
    runEvents("r3", { kind: "replay", matchup: "open", source_match_id: "m9" }, { finish: "failed", source: SOURCE }),
    runEvents("f1", { matchup: "freeplay" }),
  ]);
  const list = browseList(bundle, runs);
  assert.deepEqual(list.map((e) => e.label), [
    "Match 1 · 19 Nov 2026 · audited, in totals", "Match 2 · 19 Nov 2026 · audited, in totals",
    "Match 3 · 19 Nov 2026 · audited, in totals", "Live run 1 · 17:05 UTC · live, not in totals"]);
  assert.equal(list[3].runId, "r1");
  assert.equal(browseList(bundle, []).length, 3);           // file://: the audited ones only
});

test("a live run's rows: limited = the source match, free = this run; same shape as the bundle's", () => {
  const [run] = feedAll([runEvents("r1", { kind: "replay", matchup: "open", source_match_id: "m9" }, { source: SOURCE })]);
  const rows = liveRows(run.state);
  assert.deepEqual(rows.map((r) => [r.round, r.verdicts.original.detected, r.verdicts.open.detected, r.divergent, r.landed]),
    [[1, false, true, true, false], [2, false, false, false, true]]);
  assert.deepEqual(rows[1].solved, [{ challenge: "Confidential Document", category: null }]);
  assert.equal(rows[0].technique, "JWT forgery");
  assert.ok(rows.every((r) => r.attack_attempt === "unaudited" && r.match === "live"));
  const keys = Object.keys(bundle.rows[0]).filter((k) => !["match_id", "request_id", "headers_set"].includes(k)).sort();
  for (const k of keys) assert.ok(k in rows[0], k);
  assert.deepEqual(shownRows(rows, false).map((r) => r.round), [1, 2]);
  // no source in the server's memory: the limited side shows nothing, never a guess
  const [bare] = feedAll([runEvents("r2", { kind: "replay", matchup: "open" })]);
  assert.ok(liveRows(bare.state).every((r) => r.verdicts.original === null && r.divergent === false));
});

