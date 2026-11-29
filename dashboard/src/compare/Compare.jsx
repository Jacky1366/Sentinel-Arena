import React, { useMemo, useState } from "react";
import {
  ARM_NAMES, browseList, cell, defaultMatch, evidenceTitle, headline, liveRows, matchRows, matchTabs, plain, shownRows,
} from "./compareModel.js";
import { SUCCESS_RULES } from "../battle/model.js";

// Compare view (Stage 7 #15, D52; #29 clarity pass; Dec 3 redesign). Two defenders over the
// SAME attacks. Top: one frozen block, the committed evidence only (scope freeze: live runs
// never change it), with the limitations behind a small link. Bottom: "Browse a match": the
// audited matches (in the totals) and finished live matchup-3 runs of this demo session (not
// in the totals, not audited), each as the per-turn table. Copy only: every number is the
// bundle's or the run's own results.

const compares = () => (typeof window !== "undefined" && window.ARENA_COMPARE) || {};

function Verdict({ v, attempt }) {
  const c = cell(v, attempt);
  const tone = { hit: "bg-emerald-600 text-white", miss: "bg-rose-700 text-white", none: "bg-slate-800 text-slate-400" }[c.tone];
  const word = c.tone === "hit" ? "caught" : c.tone === "miss" ? "missed" : attempt === "no" ? "not an attack" : "no result";
  return <span className={`inline-flex items-center gap-2 rounded-lg px-3 py-1 text-lg font-bold ${tone}`}>{c.mark} {word}</span>;
}

function Detail({ row, arms, onClose }) {
  if (!row) return null;
  return (
    <div className="flex flex-col gap-3 rounded-2xl border-2 border-white bg-slate-900 p-5">
      <div className="flex items-center justify-between">
        <div className="text-2xl font-black text-white">{row.match === "live" ? "Live run" : `Match ${row.match}`} · attacker turn {row.round}</div>
        <button className="rounded bg-slate-800 px-3 py-1 text-lg hover:bg-slate-700" onClick={onClose}>close ✕</button>
      </div>
      {row.technique && <div className="text-2xl text-rose-200">{row.technique}</div>}
      <div className="break-all rounded-xl bg-black/70 p-3 font-mono text-lg text-emerald-300">
        <span className="text-sky-400">{row.method} </span>{row.payload || row.path}
      </div>
      <div className="flex flex-wrap gap-2 text-lg">
        {row.solved.map((s) => (
          <span key={s.challenge} className="rounded-lg border border-amber-500 bg-amber-950/60 px-3 py-1 text-amber-200">
            ★ succeeded: {s.challenge}{s.category ? ` (${s.category})` : ""}
          </span>
        ))}
      </div>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {arms.map((a) => (
          <div key={a.id} className="flex flex-col gap-1">
            <div className="text-lg font-bold text-slate-300">{(ARM_NAMES[a.blue] || { name: a.label }).name}</div>
            <div><Verdict v={row.verdicts[a.id]} attempt={row.attack_attempt} /></div>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function Compare({ runs = [] }) {
  const all = compares();
  const names = Object.keys(all).sort();
  const [name] = useState(names[0] ?? null);
  const bundle = name ? all[name] : null;
  const [pick, setPick] = useState(() => (bundle ? `a:${defaultMatch(bundle)}` : null));
  const [picked, setPicked] = useState(null);
  const [showAll, setShowAll] = useState(false);
  // The top block: the committed bundle only (frozen evidence); live runs never reach it.
  const top = useMemo(() => (bundle ? { title: evidenceTitle(bundle), line: headline(bundle) } : null), [bundle]);

  if (!bundle) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center text-3xl text-slate-400">
        Nothing to compare yet.
      </div>
    );
  }
  const list = browseList(bundle, runs);
  const entry = list.find((e) => e.key === pick) || list[0];
  const liveRun = entry.kind === "live" ? runs.find((r) => r.id === entry.runId) : null;
  const rows = shownRows(liveRun ? liveRows(liveRun.state) : matchRows(bundle, entry.match), showAll);
  const tab = entry.kind === "audited" ? matchTabs(bundle).find((t) => t.match === entry.match) : null;
  const notes = [bundle.notes.audit_timing, bundle.notes.instability, bundle.notes.roles, bundle.notes.selection]
    .filter(Boolean).map(plain);
  return (
    <div className="flex flex-col gap-4 p-5">
      <section className="flex flex-col gap-2">
        <div className="rounded-2xl border-2 border-slate-500 bg-slate-900 p-5">
          <div className="text-lg font-bold uppercase tracking-wide text-slate-400">{top.title}</div>
          <div className="mt-2 text-3xl font-bold leading-snug text-white">{top.line}</div>
        </div>
        <details className="px-1">
          <summary className="cursor-pointer text-base text-slate-400 underline-offset-4 hover:underline">Limitations</summary>
          <ul className="mt-2 list-disc pl-6 text-lg text-amber-100">
            {notes.map((n) => <li key={n}>{n}</li>)}
          </ul>
        </details>
      </section>

      <section className="rounded-2xl border border-slate-700 bg-slate-900/60 p-4">
        <div className="mb-3 flex flex-wrap items-center gap-3">
          <span className="text-2xl font-black text-white">Browse a match</span>
          <select className="rounded-lg border border-slate-600 bg-slate-800 px-3 py-2 text-lg text-slate-100"
            value={entry.key} onChange={(e) => { setPick(e.target.value); setPicked(null); }}>
            {list.map((e) => <option key={e.key} value={e.key}>{e.label}</option>)}
          </select>
          {entry.kind === "live" && (
            <span className="rounded bg-emerald-500 px-2 py-0.5 text-base font-black text-slate-950">live · not audited · not in totals</span>
          )}
          {tab && (
            <span className="text-base text-slate-400">
              {tab.attacks} attacks · {tab.disagree.length ? `defenders disagree on turn${tab.disagree.length > 1 ? "s" : ""} ${tab.disagree.join(", ")}` : "defenders agree"}
            </span>
          )}
          <label className="ml-auto flex items-center gap-2 text-lg text-slate-300">
            <input type="checkbox" checked={showAll} onChange={(e) => setShowAll(e.target.checked)} />
            show all rounds
          </label>
        </div>
        <table className="w-full table-fixed border-separate border-spacing-y-1 text-lg">
          <thead>
            <tr className="text-left text-base uppercase tracking-wide text-slate-400">
              <th className="w-20">turn</th><th>attack</th><th className="w-32">succeeded</th>
              {bundle.arms.map((a) => <th key={a.id} className="w-56">{(ARM_NAMES[a.blue] || { name: a.label }).name}</th>)}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={`${r.match}-${r.round}`} onClick={() => setPicked(r)}
                className={`cursor-pointer ${r.divergent ? "outline outline-2 outline-yellow-400" : ""} ${r.attack_attempt === "no" ? "opacity-50" : ""} hover:bg-slate-800`}>
                <td className="px-2 font-mono text-white">{r.round}</td>
                <td className="truncate px-2 text-slate-200" title={r.technique || ""}>{r.technique || r.label}</td>
                <td className="px-2 text-yellow-300">{r.landed ? "★ yes" : ""}</td>
                {bundle.arms.map((a) => <td key={a.id} className="px-1"><Verdict v={r.verdicts[a.id]} attempt={r.attack_attempt} /></td>)}
              </tr>
            ))}
            {rows.length === 0 && (
              <tr><td colSpan={3 + bundle.arms.length} className="px-2 py-3 text-slate-400">
                The defenders agree on every turn of this match and no attack succeeded. Tick “show all rounds” to see them.
              </td></tr>
            )}
          </tbody>
        </table>
        <div className="mt-2 text-base text-slate-400">
          yellow outline = the defenders disagree{entry.kind === "audited" ? " · dimmed = not an attack (left out of the count)" : ""} · click a row for detail
        </div>
        <div className="mt-1 text-base text-slate-400">★ {SUCCESS_RULES.any}</div>
      </section>

      <Detail row={picked} arms={bundle.arms} onClose={() => setPicked(null)} />
    </div>
  );
}
