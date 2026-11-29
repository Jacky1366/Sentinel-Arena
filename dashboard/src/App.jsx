import React, { useState } from "react";
import Audit from "./Audit.jsx";
import Battle from "./battle/Battle.jsx";
import { liveAvailable } from "./battle/live.js";
import { recordedFromHash } from "./battle/model.js";
import Compare from "./compare/Compare.jsx";
import Report from "./report/Report.jsx";
import useLiveRuns from "./useLiveRuns.js";

// Sentinel Arena dashboard (Stage 7, D49; #29 clarity pass; Dec 3 redesign): one index.html.
//   LIVE     — opened from the live server on 127.0.0.1 (python -m liveserver): events over SSE.
//   RECORDED — opened from file:// by scripts/demo.sh --replay X (#src=bundle:golden-X): the
//              recording plays in matchup X's tab, announced as recorded.
// Main views: Battle (tab N = the latest run of matchup N in the current demo session, D61),
// Compare, Report. Audit (Inspect + other runs) is reached from the small "Audit" link.

const bundles = () => (typeof window !== "undefined" && window.ARENA_BUNDLES) || {};

const fromHash = () => {
  const h = new URLSearchParams((typeof window !== "undefined" && window.location.hash.slice(1)) || "");
  return { tab: h.get("tab"), src: h.get("src") };
};

const TABS = ["battle", "compare", "report"];

export default function App() {
  const all = bundles();
  const live = liveAvailable();
  const h = fromHash();
  const [recorded] = useState(() => recordedFromHash(h.src, all));
  // A deep link to a recording that is not a matchup's opens in Audit.
  const [tab, setTab] = useState(recorded && !recorded.matchup ? "audit"
    : [...TABS, "audit", "inspect"].includes(h.tab) ? (h.tab === "inspect" ? "audit" : h.tab) : "battle");
  const { runs, conn, dispatch } = useLiveRuns(live);
  const stageRecorded = recorded?.matchup ? recorded : null;

  return (
    <div className="min-h-screen text-slate-100">
      <nav className="flex h-14 items-center justify-between border-b border-slate-800 bg-slate-950 px-5">
        <div className="flex items-center gap-1">
          <span className="mr-4 text-lg font-black tracking-widest text-slate-300">SENTINEL ARENA</span>
          {TABS.map((t) => (
            <button key={t} onClick={() => setTab(t)}
              className={`rounded-lg px-4 py-1.5 text-lg font-bold capitalize ${tab === t ? "bg-slate-200 text-slate-950" : "text-slate-400 hover:bg-slate-800"}`}>
              {t}
            </button>
          ))}
        </div>
        <button onClick={() => setTab(tab === "audit" ? "battle" : "audit")}
          className={`text-sm underline-offset-4 hover:underline ${tab === "audit" ? "text-slate-200" : "text-slate-500"}`}>
          {tab === "audit" ? "← back" : "Audit"}
        </button>
      </nav>
      {tab === "battle" && <Battle live={live} runs={runs} conn={conn} dispatch={dispatch} recorded={stageRecorded}
        bundles={all} onCompare={() => setTab("compare")} />}
      {tab === "compare" && <Compare runs={runs} />}
      {tab === "report" && <Report />}
      {tab === "audit" && <Audit runs={runs} conn={conn} dispatch={dispatch} bundles={all}
        initialBundle={recorded && !recorded.matchup ? recorded.name : null} />}
    </div>
  );
}
