# Dashboard redesign for the Dec 3 demo (plan, designer-approved 2026-11-28)

Important lane: the designer reviews before merge. Target merge: Dec 1 (Dec 2 = full checklist
rehearsal on the rebuilt `dashboard/dist`). Report page unchanged. No artifact, contract,
`liveserver/` or `scripts/demo.sh` change.

## Battle

One rule: **tab N shows the latest run of matchup N in the current demo session.**

1. Tabs 1/2/3 show that matchup's latest run in the session (`sessionRuns`): LIVE while it
   runs, then FINISHED (or STOPPED). A new run brings its tab forward, as before.
2. Removed: the separate "Live run" view (follow the newest run whatever its matchup) and
   click-to-play golden runs. A recording comes only from the terminal:
   `scripts/demo.sh --replay X` opens `file://…#src=bundle:golden-X&tab=battle` (unchanged), and
   the page shows it in tab X, labeled RECORDED. Designer decision 1: keep `file://` (works with
   the live server down; during a fallback it is a second browser tab, the live page untouched).
3. A tab with no run: "Not run yet", the live command, and the `--replay` command smaller.
   A failed run's box prints its matchup's `--replay` command.
4. "All three" = exactly what the tabs show (live / recorded / running / stopped / not run yet).
   Behaviour change: it no longer fills a missing matchup from its golden bundle.
5. The "other runs…" dropdown moves to Audit: live runs with no matchup and every exported
   recording, played as on the stage; nothing picked = Inspect. A deep link to a non-golden
   bundle opens Audit.

## Compare

1. Top: one block, "Evidence as of Nov 19 · 19 audited attacks · frozen", one sentence
   (designer wording): "Across 19 audited attacks, the free defender caught 14 (limited: 12),
   including all 7 successful ones (limited: 5); on 57 separate normal requests, it raised 6 false
   alarms (limited: 0)." Every number from the committed `freeplay.json`. Designer decision 2:
   Limitations kept as a small collapsed link under the block. Removed: the question headline,
   the two defender cards.
2. Bottom: "Browse a match": a dropdown of the 3 audited Nov 19 matches ("audited, in totals")
   and the session's finished live matchup-3 runs ("live, not in totals"). The existing per-turn
   table and row detail. Live rows are built from the run's own results already in the page
   (limited = the source match's results, free = the run's); no export. Live runs are not
   audited: no row dimmed, marked "not audited". Footnote: ★ succeeded = solved any challenge.
3. Live runs never change the top numbers (D40 scope freeze): the top block's functions take the
   bundle only; a test checks it is identical with and without live runs on a frozen bundle.

## Structure

The live runs move from Battle to the page (`useLiveRuns`), so Compare and Audit see them.
`battle/live.js` stays the only module that opens a connection.

## Files

- Edited: `dashboard/src/App.jsx`, `battle/Battle.jsx`, `battle/model.js`, `compare/Compare.jsx`,
  `compare/compareModel.js`, `dashboard/test/clarity.test.mjs`, `dashboard/README.md`,
  `docs/demo.md`, `dashboard/dist/index.html` (rebuilt).
- New: `dashboard/src/useLiveRuns.js`, `dashboard/src/Audit.jsx`,
  `dashboard/test/redesign.test.mjs`, this plan.

## Risks for Dec 3

1. Live mode regression from moving the live runs: covered by the fake-live-match node tests;
   still needs one real rehearsal.
2. Timing: merge by Dec 1, rehearse Dec 2.
3. Without `--new-session`, every run the server remembers (up to 10) counts; checklist item.
4. "All three" shows "not run yet" for a failed-and-not-replayed matchup.
5. A matchup-3 run whose source match is not in the server's memory shows the limited side as
   "not available" (Battle) / "—" (Compare), as today.
