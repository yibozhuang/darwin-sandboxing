// SPDX-License-Identifier: MIT

/**
 * Routing plus the one piece of global state that isn't server state: whether we have a
 * token the control plane accepts.
 *
 * The authentication check is a real request rather than "is a token present" — a
 * cluster with no tokens configured is open, and a stale token in `sessionStorage` is
 * indistinguishable from a good one until the server says otherwise.
 */
import { useCallback, useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, api } from "./api/client";
import { loadError } from "./api/useWatchedList";
import { detectAuthMode, endSession, getToken, setToken, startLogin } from "./auth/session";
import { Layout } from "./components/Layout";
import { Login } from "./components/Login";
import { Mono, Spinner } from "./components/ui";
import { Overview } from "./pages/Overview";
import { Apps } from "./pages/Apps";
import { AppDetail } from "./pages/AppDetail";
import { Nodes } from "./pages/Nodes";
import { Replicas } from "./pages/Replicas";
import { NodeDetail } from "./pages/NodeDetail";
import { Networking } from "./pages/Networking";
import { Events } from "./pages/Events";
import { ResourceDetail, ResourceList } from "./pages/Resource";

export default function App() {
  // First decide *how* this control plane wants us to sign in — a paste-a-token screen,
  // or the server-side OIDC login (the BFF). One cheap request to `/auth/me` answers it,
  // and it gates everything below so the two flows never tangle.
  const mode = useQuery({
    queryKey: ["auth-mode"],
    queryFn: detectAuthMode,
    retry: false,
    // Same reasoning as the token probe: reachability is answered by asking, never by the
    // browser's guess about the internet, or an offline guess parks the whole app.
    networkMode: "always",
  });

  // BFF configured but no session yet: hand off to the issuer. A navigation, so it lives
  // in an effect, not in render.
  useEffect(() => {
    if (mode.data?.kind === "anonymous") startLogin();
  }, [mode.data]);

  if (mode.isPending) return <Connecting />;
  switch (mode.data?.kind) {
    case "anonymous":
      return <Connecting label="Redirecting you to sign in" />;
    case "session":
      // Signed in via the session cookie; every API call carries it automatically
      // (same-origin), so there is no token to probe — go straight in.
      return <AppRoutes onSignOut={() => void endSession()} />;
    default:
      // "token" (or a transport failure that fell back to it): the paste-a-token flow.
      return <TokenGate />;
  }
}

/** The paste-a-token flow: probe with the stored token, show the login on a 401. */
function TokenGate() {
  const queryClient = useQueryClient();
  // The token is mirrored into React state, not just the session module. `setToken`
  // writes to a module-level cache, which React cannot see — so without this the probe's
  // query key never changes, nothing re-renders, and pasting a VALID token leaves the
  // user staring at the login screen. The module remains the source of truth for the
  // request layer; this is what makes a change to it re-render.
  const [token, setTokenState] = useState(getToken);

  // `/api/v1/version` is the cheapest authenticated endpoint there is: it reads nothing
  // from the store, and it is guarded, so its answer is exactly "does this credential
  // work". Probing with a list would couple the login screen to a kind's permissions.
  const probe = useQuery({
    queryKey: ["auth-probe", token],
    queryFn: () => api.version(),
    retry: false,
    // Pinned here, not just on the QueryClient: this one query gates the ENTIRE app, and
    // a paused query never settles — `status` stays "pending" with both `error` and
    // `failureReason` null, so nothing about it says it will never resolve. That parked
    // the whole dashboard on "Connecting…" with no navigation to escape to. Whether a
    // control plane on localhost or a LAN is reachable is answered by asking it, never by
    // the browser's guess about the internet.
    networkMode: "always",
  });

  const signIn = useCallback(
    (next: string) => {
      setToken(next);
      setTokenState(next);
      // Every cached response was fetched with the previous credential — including the
      // empty one. Dropping the cache is what stops a viewer's data being shown to the
      // next token pasted into this tab.
      queryClient.clear();
    },
    [queryClient],
  );

  const signOut = useCallback(() => {
    setToken(null);
    setTokenState(null);
    queryClient.clear();
  }, [queryClient]);

  // `loadError`, not `probe.error`: a query that fails can sit in `pending` with `error`
  // still null — TanStack pauses a retrying fetch and reports the attempt's failure only
  // as `failureReason`. Keyed on `isPending` alone, the whole app parks on "Connecting…"
  // forever against a control plane that answered perfectly well, or one that is simply
  // down. This is the same fallback every page uses; the entry point needs it most,
  // because there is no UI behind it to show anything else.
  const probeError = loadError(probe);
  // `fetchStatus` as well as the error: if the query layer has paused this despite the
  // above, it is never going to answer, and showing the login screen is a better dead
  // end than a spinner — the reader can at least see the app and read the error.
  const stalled = probe.fetchStatus === "paused";
  if (!probeError && !stalled && probe.isPending) return <Connecting />;

  if (probeError instanceof ApiError && probeError.isUnauthorized) {
    return (
      <Login onSubmit={signIn} {...(token ? { error: "That token was refused." } : {})} />
    );
  }

  return <AppRoutes onSignOut={signOut} />;
}

/** The signed-in application: the shell plus every page. Reached either with a token or
 *  with a session cookie, so it takes only how to sign out. */
function AppRoutes({ onSignOut }: { onSignOut: () => void }) {
  return (
    <Routes>
      <Route element={<Layout onSignOut={onSignOut} />}>
        <Route index element={<Overview />} />
        <Route path="apps" element={<Apps />} />
        <Route path="apps/:namespace/:name" element={<AppDetail />} />
        <Route path="replicas" element={<Replicas />} />
        <Route path="nodes" element={<Nodes />} />
        {/* Nodes are cluster-scoped, so their path carries no namespace segment. */}
        <Route path="nodes/:name" element={<NodeDetail />} />
        <Route path="networking" element={<Networking />} />
        {/* The old path, so a bookmark or a link in someone's notes still lands. */}
        <Route path="services" element={<Navigate to="/networking" replace />} />
        <Route path="events" element={<Events />} />
        {/* Generic pages for every other kind, including ones registered at runtime. */}
        <Route path="r/:plural" element={<ResourceList />} />
        <Route path="r/:plural/:namespace/:name" element={<ResourceDetail />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}

/**
 * The pre-authentication state. It says what it is waiting for, and after a few seconds
 * admits that it is taking longer than it should — an unqualified spinner gives a reader
 * nothing to act on, and this is the one screen with no navigation to escape to.
 */
function Connecting({ label = "Connecting to the control plane" }: { label?: string }) {
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    const t = setTimeout(() => setSlow(true), 5_000);
    return () => clearTimeout(t);
  }, []);
  return (
    <div className="grid min-h-screen place-items-center p-6">
      <div className="text-center">
        <Spinner label={label} />
        {slow && (
          <p className="mt-2 max-w-sm text-sm text-muted">
            Still waiting. Check that a control plane is running and that this page is
            pointed at it — <Mono>{window.location.host}</Mono>.
          </p>
        )}
      </div>
    </div>
  );
}

function NotFound() {
  return <p className="text-sm text-muted">No such page.</p>;
}
