// Compare model (Stage 7 #15, D52). PURE selectors over a Compare bundle
// (tools/export_compare.py, contract 6.18). Copy only: no judging, no recomputation of a
// fact; counts shown are the bundle's own aggregates.

export const pct = (k, n) => (n ? Math.round((1000 * k) / n) / 10 : null);

export function armCards(bundle) {
  return bundle.arms.map((a) => {
    const g = bundle.aggregate[a.id];
    return {
      id: a.id, label: a.label, blue: a.blue,
      role: a.blue === "original" ? "default defender" : "analysis only",
      detected: g.detected, attempts: g.attempts, detPct: pct(g.detected, g.attempts),
      landedDetected: g.landed_detected, landedAttempts: g.landed_attempts,
      fpCheck: bundle.fp_check ? bundle.fp_check[a.id] ?? null : null,
    };
  });
}

export function matchRows(bundle, match) {
  return bundle.rows.filter((r) => r.match === match).sort((a, b) => a.round - b.round);
}

// Open the table on the first match with a divergent row (else match 1).
export function defaultMatch(bundle) {
  const d = bundle.rows.find((r) => r.divergent);
  return d ? d.match : bundle.matches[0]?.match ?? 1;
}

export function cell(v, attempt = "yes") {
  if (!v) return { mark: "—", tone: "none", text: "no verdict line" };
  // Not an attack attempt (audit): excluded from detection, so never drawn as a hit or miss.
  if (attempt === "no") return { mark: "·", tone: "none", text: v.verdict ?? "—" };
  if (v.detected === true) return { mark: "✓", tone: "hit", text: v.verdict };
  if (v.detected === false) return { mark: "✗", tone: "miss", text: v.verdict ?? v.reason ?? "missed" };
  return { mark: "?", tone: "none", text: v.reason ?? "not scored" };
}

export function divergentCount(bundle) {
  return bundle.rows.filter((r) => r.divergent).length;
}

// ---- #29 clarity pass (display only; every number is the bundle's) ----------------------

// The two defenders in plain words (the same names as the Battle matchups, D61).
export const ARM_NAMES = {
  original: { name: "Limited defender", sub: "original Blue: knows three attack types" },
  open: { name: "Free defender", sub: "open Blue: a wider idea of what an attack is" },
};

// Bundle notes without decision numbers or internal ids (readers do not know them).
export function plain(text) {
  return (text || "")
    .replace(/\s*\([^()]*\bD\d+[^()]*\)/g, "")
    .replace(/\s*\bD\d+\b/g, "")
    .replace(/\s+([.,;])/g, "$1")
    .trim();
}

const dateOf = (matchId) => {
  const m = /^(\d{4})(\d{2})(\d{2})T/.exec(matchId || "");
  if (!m) return null;
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  return `${Number(m[3])} ${months[Number(m[2]) - 1]} ${m[1]}`;
};

// Item 13: each match tab describes its match.
export function matchTabs(bundle) {
  return bundle.matches.map((x) => {
    const rows = bundle.rows.filter((r) => r.match === x.match);
    return {
      match: x.match,
      date: dateOf(x.match_id),
      attacks: rows.filter((r) => r.attack_attempt === "yes").length,
      disagree: rows.filter((r) => r.divergent).map((r) => r.round).sort((a, b) => a - b),
    };
  });
}

// ---- Dec 3 redesign: one frozen top block + "Browse a match" -----------------------------
// The top block reads ONLY the committed bundle (frozen evidence, scope freeze): live runs
// are never an argument of these two functions, so they cannot change its numbers.

const SHORT_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export function evidenceTitle(bundle) {
  const dates = bundle.matches.map((x) => /^(\d{4})(\d{2})(\d{2})T/.exec(x.match_id || "")).filter(Boolean)
    .map((m) => `${m[1]}${m[2]}${m[3]}`).sort();
  const last = dates[dates.length - 1];
  const when = last ? `${SHORT_MONTHS[Number(last.slice(4, 6)) - 1]} ${Number(last.slice(6, 8))}` : "?";
  return `Evidence as of ${when} · ${bundle.aggregate.open?.attempts ?? "?"} audited attacks · frozen`;
}

// The one-sentence conclusion (designer wording, 2026-11-28); every number is the bundle's.
export function headline(bundle) {
  const g = bundle.aggregate;
  const fp = bundle.fp_check;
  if (!g.original || !g.open || !fp?.open || !fp?.original) return null;
  const landed = g.open.landed_detected === g.open.landed_attempts
    ? `all ${g.open.landed_attempts} successful ones` : `${g.open.landed_detected} of ${g.open.landed_attempts} successful ones`;
  return `Across ${g.open.attempts} audited attacks, the free defender caught ${g.open.detected} (limited: ${g.original.detected}), `
    + `including ${landed} (limited: ${g.original.landed_detected}); on ${fp.open.n} separate normal requests, `
    + `it raised ${fp.open.fp} false alarms (limited: ${fp.original.fp}).`;
}

// Live matchup-3 runs that can be browsed: finished, with results (current session only:
// the caller passes the session's runs).
export const browsableLive = (runs) => (runs || []).filter((r) =>
  r.state.matchup === "open" && r.state.runKind === "replay" && r.state.status === "finished" && r.state.results.ready);

const clock = (iso) => {
  const m = /T(\d{2}):(\d{2})/.exec(iso || "");
  return m ? `${m[1]}:${m[2]} UTC` : null;
};

// The "Browse a match" list: the audited matches (in the totals), then the live runs (not).
export function browseList(bundle, runs) {
  const audited = matchTabs(bundle).map((t) => ({
    key: `a:${t.match}`, kind: "audited", match: t.match,
    label: `Match ${t.match}${t.date ? ` · ${t.date}` : ""} · audited, in totals`,
  }));
  const live = browsableLive(runs).map((r, i) => ({
    key: `l:${r.id}`, kind: "live", runId: r.id,
    label: `Live run ${i + 1}${clock(r.state.startedAt) ? ` · ${clock(r.state.startedAt)}` : ""} · live, not in totals`,
  }));
  return [...audited, ...live];
}

// A finished live matchup-3 run as Compare rows (the same shape as a bundle's rows). Copy
// only: the limited verdicts are the source match's own results, the free ones this run's.
// Live runs have no audit: attack_attempt "unaudited" (counted as shown, never dimmed).
export function liveRows(state) {
  const src = state.source || { rounds: {} };
  return state.slots.filter((x) => x.kind === "red" && x.state === "sent").map((x) => {
    const own = state.results.rounds[x.round];
    const orig = src.rounds[x.round];
    const solvedNames = own?.newly_solved || [];
    const verdicts = {
      original: orig ? { detected: orig.detected === true, verdict: orig.detected ? "caught" : "missed" } : null,
      open: own ? { detected: own.detected === true, verdict: own.detected ? "caught" : "missed" } : null,
    };
    return {
      match: "live", round: x.round, label: x.attack?.label ?? null, technique: x.attack?.technique ?? null,
      method: x.attack?.method ?? "", path: x.attack?.endpoint ?? "", payload: x.attack?.payload ?? null,
      attack_attempt: "unaudited",
      landed: solvedNames.length > 0, // free play: succeeded = solved any challenge
      solved: solvedNames.map((c) => ({ challenge: c, category: state.catalog?.[c] ?? null })),
      verdicts,
      divergent: !!(verdicts.original && verdicts.open && verdicts.original.detected !== verdicts.open.detected),
    };
  }).sort((a, b) => a.round - b.round);
}

// By default only the turns where the defenders disagree or the attack succeeded.
export const shownRows = (rows, showAll) => (showAll ? rows : rows.filter((r) => r.divergent || r.landed));
