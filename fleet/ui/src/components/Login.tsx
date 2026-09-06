// SPDX-License-Identifier: MIT

/**
 * The token screen. Shown when the API answers 401 — including on first load, since a
 * cluster with no tokens configured is open and never gets here at all.
 */
import { useState, type FormEvent } from "react";
import { Button, Card } from "./ui";

export function Login({ onSubmit, error }: { onSubmit: (token: string) => void; error?: string }) {
  const [token, setToken] = useState("");

  function submit(e: FormEvent) {
    e.preventDefault();
    const trimmed = token.trim();
    if (trimmed) onSubmit(trimmed);
  }

  return (
    <div className="grid min-h-screen place-items-center p-6">
      <Card className="w-full max-w-md p-6">
        <h1 className="text-lg font-semibold">
          <span className="text-accent">fleet</span>
        </h1>
        <p className="mt-1 text-sm text-muted">
          This control plane requires a token. Paste the one <code className="font-mono">fleet</code>{" "}
          uses — it is in <code className="font-mono">~/.fleet/config.toml</code>.
        </p>

        <form onSubmit={submit} className="mt-5">
          <label htmlFor="token" className="block text-xs uppercase tracking-wide text-muted">
            API token
          </label>
          <input
            id="token"
            // `password`, so it isn't shoulder-surfed or captured by a screen recording
            // during a demo. autoComplete off: a bearer token is not a website password
            // and does not belong in the browser's saved-credential store.
            type="password"
            autoComplete="off"
            spellCheck={false}
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="flt_admin_…"
            className="mt-1.5 w-full rounded-lg border border-line bg-canvas px-3 py-2 font-mono text-sm outline-none focus:border-accent"
            autoFocus
          />
          {error && (
            <p role="alert" className="mt-2 text-sm text-bad">
              {error}
            </p>
          )}
          <div className="mt-4 flex items-center gap-3">
            <Button type="submit" variant="primary">
              Connect
            </Button>
            <span className="text-xs text-muted">Kept for this tab only.</span>
          </div>
        </form>
      </Card>
    </div>
  );
}
