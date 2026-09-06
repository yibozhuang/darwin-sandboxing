// SPDX-License-Identifier: MIT

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider, onlineManager } from "@tanstack/react-query";
import App from "./App";
import "./styles.css";

/**
 * Tell the query layer it is always online.
 *
 * TanStack tracks the browser's `online`/`offline` events and, when it believes the
 * page is offline, PAUSES every query: `fetchStatus` becomes "paused", no retry runs,
 * no error is ever produced, and the dashboard sits on a loading state — and does not
 * recover when the control plane comes back, because nothing is trying any more.
 *
 * That signal describes reachability of the *internet*, which has nothing to do with
 * this app: a fleet control plane lives on localhost or a LAN, reachable from a machine
 * with no internet route at all. So the browser's guess is not evidence about our
 * server, and letting it gate requests only produces a dashboard that stops working for
 * reasons it cannot explain. Whether the control plane is reachable is answered by
 * asking it — which is what `networkMode: "always"` below then does.
 */
onlineManager.setOnline(true);

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      /**
       * Never pause a request because the BROWSER thinks it is offline.
       *
       * The default (`networkMode: "online"`) pauses a failing query and waits for an
       * online event: `status` stays `pending`, no error is ever produced, and the page
       * shows a loading state forever. That default assumes the server is on the
       * internet. A fleet control plane is on localhost or a LAN — a laptop with no
       * internet route can reach its cluster perfectly well, and one WITH internet can
       * still fail to reach a control plane that is simply not running.
       *
       * So: always attempt, and always settle. A request that fails must surface as an
       * error the operator can read, not an indefinite spinner.
       */
      networkMode: "always",
      // Cluster state is live data: what's cached is always a little stale, and the
      // watch streams are what actually keep a page current. Refetching on window
      // focus on top of that is redundant traffic against the control plane.
      staleTime: 2_000,
      refetchOnWindowFocus: false,
      /**
       * Keep polling when the tab is not focused.
       *
       * By default a `refetchInterval` only runs while the window has focus, which suits
       * a page a user visits. This one is left open on a second monitor to be glanced
       * at — and, more importantly, a dashboard that stopped refreshing while unfocused
       * would never notice the control plane coming back after an outage: it would sit
       * on the error until someone clicked the tab.
       */
      refetchIntervalInBackground: true,
      retry: (failureCount, error) => {
        // A 401 or 403 will not fix itself by asking again — it needs a different
        // token. Retrying only delays showing the user the login screen.
        const status = (error as { status?: number }).status;
        if (status === 401 || status === 403) return false;
        return failureCount < 2;
      },
    },
  },
});

const root = document.getElementById("root");
if (!root) throw new Error("no #root element");

createRoot(root).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
