// SPDX-License-Identifier: MIT

// vitest/config re-exports vite's defineConfig with the `test` block typed.
import { defineConfig } from "vitest/config";
import type { ProxyOptions } from "vite";
import react from "@vitejs/plugin-react";
import tailwind from "@tailwindcss/vite";
import license from "rollup-plugin-license";
import { fileURLToPath, URL } from "node:url";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { createRequire } from "node:module";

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

function developmentServer() {
  const target = controlPlane();
  console.log(`  ➜  API proxy: ${target}  (override with FLEET_SERVER=<url>)`);
  const proxy = proxyOptions(target);
  return {
    port: 5173,
    proxy: Object.fromEntries(
      ["/api", "/healthz", "/metrics", "/bootstrap"].map((path) => [path, proxy]),
    ),
  };
}

function proxyOptions(target: string): ProxyOptions {
  return {
    target,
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
            `Cannot reach the control plane at ${target} (${err.message}). ` +
            "Start one with `fleet server`, or point the dev proxy elsewhere with FLEET_SERVER=<url>.",
        });
        if ("writeHead" in res && !res.headersSent) {
          res.writeHead(502, { "content-type": "application/json" });
        }
        res.end(body);
      });
    },
  };
}

// The build output is embedded in the fleet binary (see fleet-server/build.rs), so it
// must be fully self-contained and served from the apiserver's root.
export default defineConfig(({ command, mode }) => ({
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
      plugins: [
        license({
          sourcemap: true,
          banner: {
            commentStyle: "ignored",
            content: { file: fileURLToPath(new URL("../../LICENSE", import.meta.url)) },
          },
          thirdParty: {
            includePrivate: true,
            multipleVersions: true,
            output: {
              file: fileURLToPath(new URL("./dist/THIRD_PARTY_NOTICES.txt", import.meta.url)),
              template(dependencies) {
                const notices = dependencies.map((dependency) => {
                  if (!dependency.licenseText?.trim()) {
                    throw new Error(`Missing license text for ${dependency.name}`);
                  }
                  return `Name: ${dependency.name}\nVersion: ${dependency.version}\nLicense: ${dependency.license}\n\n${dependency.licenseText}`;
                });
                // Generated styles include Tailwind's CSS, which is not a JavaScript
                // module and therefore does not appear in Rollup's dependency list.
                const manifest = createRequire(import.meta.url).resolve("tailwindcss/package.json");
                const tailwindPackage = JSON.parse(readFileSync(manifest, "utf8"));
                if (tailwindPackage.license !== "MIT") {
                  throw new Error("Review the Tailwind CSS license before distributing it");
                }
                const tailwindLicense = readFileSync(join(dirname(manifest), "LICENSE"), "utf8");
                if (!tailwindLicense.trim()) throw new Error("Missing Tailwind CSS license text");
                notices.push(`Name: tailwindcss\nVersion: ${tailwindPackage.version}\nLicense: MIT\n\n${tailwindLicense}`);
                return notices.sort().join("\n\n" + "=".repeat(80) + "\n\n") + "\n";
              },
            },
            allow: {
              test: "MIT OR ISC OR BSD-2-Clause OR BSD-3-Clause OR Apache-2.0 OR Python-2.0",
              failOnUnlicensed: true,
              failOnViolation: true,
            },
          },
        }),
      ],
      output: {
        // Stable, hashed asset names — the binary embeds whatever is here, and the
        // hash is what lets a browser cache across control-plane restarts.
        entryFileNames: "assets/[name]-[hash].js",
        chunkFileNames: "assets/[name]-[hash].js",
        assetFileNames: "assets/[name]-[hash][extname]",
      },
    },
  },
  // Builds and tests must never read or print the operator's local cluster config.
  server: command === "serve" && mode !== "test" ? developmentServer() : {},
  test: {
    globals: true,
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
}));
