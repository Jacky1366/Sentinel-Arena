import { useEffect, useMemo, useReducer, useState } from "react";
import { connectLive } from "./battle/live.js";
import { reduceRuns, reduceSession, sessionRuns } from "./battle/model.js";

// The live runs, held once for the whole page (Dec 3 redesign): Battle shows them by matchup,
// Compare lists the finished matchup-3 ones, Audit the runs with no matchup. The connection
// itself is still opened only by battle/live.js (one SSE stream, loopback live server only);
// from file:// nothing connects and the list stays empty.
export default function useLiveRuns(live) {
  const [allRuns, dispatchRuns] = useReducer(reduceRuns, []);
  const [session, dispatchSession] = useReducer(reduceSession, null);
  const [conn, setConn] = useState("connecting");

  useEffect(() => (live ? connectLive((ev) => { dispatchRuns(ev); dispatchSession(ev); }, setConn) : undefined), [live]);

  // Only the current demo session's runs (scripts/demo.sh --new-session); rehearsals stay hidden.
  const runs = useMemo(() => sessionRuns(allRuns, session), [allRuns, session]);
  return { runs, conn, dispatch: dispatchRuns };
}
