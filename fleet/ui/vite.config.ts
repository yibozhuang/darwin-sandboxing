// vitest/config re-exports vite's defineConfig with the `test` block typed.
import { defineConfig } from "vitest/config";
import type { ProxyOptions } from "vite";
import react from "@vitejs/plugin-react";
import tailwind from "@tailwindcss/vite";
import { fileURLToPath, URL } from "node:url";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/**
 * The control plane `npm run dev` proxies the API to, resolved the same way the CLI
 * resolves it: `$FLEET_SERVER`, then `~/.fleet/config.toml`, then localhost.
 *
 * Reading the config file matters because the CLI does not *export* anything — it loads
 * that file into its own environment at startup. So a machine where `fleet get nodes`
 * works every day still has no `FLEET_SERVER` in the shell, and a dev server that only
 * read the environment would silently point at a localhost cluster that isn't running.
 *
 * Only `server` is read. The file also holds a bearer token; that is the browser's to
 * ask for on the login screen, and it has no business in a build config.
 */
function controlPlane(): string {
  if (process.env.FLEET_SERVER) return process.env.FLEET_SERVER;
  const home =
    process.env.FLEET_HOME ?? join(process.env.HOME ?? "", ".fleet"); // matches config::home()
  try {
    const text = readFileSync(join(home, "config.toml"), "utf8");
    // A regex rather than a TOML parser: one machine-written key, and pulling in a
    // parser to read it would be the larger risk.
    const server = /^\s*server\s*=\s*"([^"]+)"/m.exec(text)?.[1];
    if (server) return server;
  } catch {
    // No config file (or unreadable) — fall through to the local default.
  }
  return "http://127.0.0.1:7070";
}

const CONTROL_PLANE = controlPlane();
// Printed because a proxy pointed at the wrong place fails invisibly — the page loads,
// every request dies, and there is nothing on screen saying where it was even trying.
console.log(`  ➜  API proxy: ${CONTROL_PLANE}  (override with FLEET_SERVER=<url>)`);

const PROXY: ProxyOptions = {
  target: CONTROL_PLANE,
  changeOrigin: true,
  // A fleet cluster's certificate is signed by its OWN CA, which node has no reason to
  // trust. Verifying here would refuse every real HTTPS cluster; the hop is the
  // developer's own machine to their own control plane.
  secure: false,
  configure(proxy) {
    // Vite's default answer to "upstream refused the connection" is a bare 500 with no
    // body, which reaches the dashboard as "Internal Server Error" — i.e. it blames the
    // control plane for being broken when the truth is that nothing is listening.
    // Answer with the status that actually means that (502) and a message naming the
    // target, in the `{error}` shape the client already parses.
    proxy.on("error", (err, _req, res) => {
      const body = JSON.stringify({
        error:
          `Cannot reach the control plane at ${CONTROL_PLANE} (${err.message}). ` +
          "Start one with `fleet server`, or point the dev proxy elsewhere with FLEET_SERVER=<url>.",
      });
      if ("writeHead" in res && !res.headersSent) {
        res.writeHead(502, { "content-type": "application/json" });
      }
      res.end(body);
    });
  },
};

// The build output is embedded in the fleet binary (see fleet-server/build.rs), so it
// must be fully self-contained and served from the apiserver's root.
export default defineConfig({
  plugins: [react(), tailwind()],
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // The page is served over a LAN control plane, not a CDN. Sourcemaps make a real
    // stack trace out of a production bug report and cost nothing at runtime.
    sourcemap: true,
    rollupOptions: {
      output: {
        // Stable, hashed asset names — the binary embeds whatever is here, and the
        // hash is what lets a browser cache across control-plane restarts.
        entryFileNames: "assets/[name]-[hash].js",
        chunkFileNames: "assets/[name]-[hash].js",
        assetFileNames: "assets/[name]-[hash][extname]",
      },
    },
  },
  server: {
    port: 5173,
    // `npm run dev` serves the page but not the API, so it proxies one through. In
    // production the binary serves both and this does not exist.
    //
    // The target is resolved by `controlPlane()` above, the same way the CLI does it, so
    // `make ui-dev` points at whichever cluster `fleet get` would talk to. Hardcoding
    // localhost meant the dev server silently pointed at nothing whenever the cluster
    // lived anywhere else.
    proxy: Object.fromEntries(
      ["/api", "/healthz", "/metrics", "/bootstrap"].map((path) => [path, PROXY]),
    ),
  },
  test: {
    globals: true,
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
});
