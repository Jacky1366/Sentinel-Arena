import React, { useState } from "react";
import { BundlePlayer, LiveRun } from "./battle/Battle.jsx";
import { sourceBundleFor, unnamedRuns } from "./battle/model.js";
import Inspect from "./Inspect.jsx";
import { runLabel } from "./labels.js";

// Audit (off stage). The "other runs…" picker moved here from Battle (Dec 3 redesign): live
// runs that belong to no matchup, and every exported recording, played as on the stage.
// With nothing picked: Inspect, the step-by-step audit tool.
export default function Audit({ runs, conn, dispatch, bundles, initialBundle }) {
  const [sel, setSel] = useState(initialBundle ? `b:${initialBundle}` : "");
  const loose = unnamedRuns(runs);
  const names = Object.keys(bundles).sort();
  const run = sel.startsWith("l:") ? loose.find((r) => r.id === sel.slice(2)) : null;
  const name = sel.startsWith("b:") && bundles[sel.slice(2)] ? sel.slice(2) : null;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center gap-3 px-5 pt-4">
        <select className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-base text-slate-300"
          value={run || name ? sel : ""} onChange={(e) => setSel(e.target.value)}>
          <option value="">other runs… (none: Inspect)</option>
          {loose.map((r, i) => <option key={r.id} value={`l:${r.id}`}>live run {i + 1} (no matchup)</option>)}
          {names.map((n) => <option key={n} value={`b:${n}`}>{runLabel(n)}</option>)}
        </select>
        {(run || name) && (
          <button className="text-sm text-slate-400 underline-offset-4 hover:underline" onClick={() => setSel("")}>
            back to Inspect
          </button>
        )}
      </div>
      {run ? (
        <div className="p-5"><LiveRun run={run} conn={conn} dispatch={dispatch} summaryRows={null} onCompare={() => {}} /></div>
      ) : name ? (
        <div className="flex flex-col gap-4 p-5">
          <BundlePlayer key={name} name={name} bundle={bundles[name]} source={sourceBundleFor(bundles[name], bundles)}
            conn={conn} summaryRows={null} onCompare={() => {}} />
        </div>
      ) : <Inspect />}
    </div>
  );
}
