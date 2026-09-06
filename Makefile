# SPDX-License-Identifier: MIT

# darwin-sandboxing (dsbx runtime + keg CLI) — build / test / lint / coverage
# Requires: rust toolchain. `make coverage` also needs cargo-llvm-cov
# (brew install cargo-llvm-cov) + `rustup component add llvm-tools-preview`.

CARGO ?= cargo
GITLEAKS ?= gitleaks
REUSE ?= reuse
JQ ?= jq
CARGO_ABOUT ?= cargo-about

.DEFAULT_GOAL := build

.PHONY: build
build: ## Debug build (incl. the Secure Enclave helper)
	$(CARGO) build --workspace
	$(MAKE) sekeyd PROFILE=debug

.PHONY: release
release: ## Optimized build (incl. the Secure Enclave helper)
	$(CARGO) build --workspace --release
	$(MAKE) sekeyd PROFILE=release

# fleet-sekeyd is Swift, not Rust: a persistent Secure Enclave key is reachable only
# through CryptoKit. Isolating it in its own binary is what keeps `fleet` pure Rust —
# see fleet/docs/secrets.md for why no Rust-only path exists.
PROFILE ?= debug
.PHONY: sekeyd
sekeyd: ## Build the Secure Enclave helper (needs swiftc; skipped with a note if absent)
	@if command -v swiftc >/dev/null 2>&1; then \
		mkdir -p target/$(PROFILE); \
		swiftc -O -o target/$(PROFILE)/fleet-sekeyd fleet/sekeyd/sekeyd.swift && \
		echo "built target/$(PROFILE)/fleet-sekeyd"; \
	else \
		echo "swiftc not found — skipping fleet-sekeyd; Secret delivery will not work"; \
	fi

# The web dashboard is a TypeScript SPA whose bundle is compiled into the fleet binary.
# It is the ONLY part of the build that needs a node toolchain: fleet-server's build.rs
# writes a placeholder page when ui/dist is missing, so `cargo build` and `cargo test`
# work on a machine with no npm at all. Run `make ui` before `make release` to ship the
# real dashboard.
UI_DIR := fleet/ui

.PHONY: ui
ui: ## Build the web dashboard into fleet/ui/dist (needs node; run before `make release`)
	@if command -v npm >/dev/null 2>&1; then \
		cd $(UI_DIR) && npm ci --no-audit --no-fund && npm run build; \
	else \
		echo "npm not found — skipping the dashboard; the binary will serve a placeholder page"; \
	fi

.PHONY: ui-dev
ui-dev: ## Dashboard dev server on :5173; proxies /api to your cluster ($$FLEET_SERVER, else ~/.fleet/config.toml)
	@echo "The dev server serves the PAGE; the API is proxied to a real control plane."
	@echo "It prints the target below — set FLEET_SERVER=<url> to override it."
	cd $(UI_DIR) && npm run dev

.PHONY: ui-check
ui-check: ## Dashboard gate: generated types are current + tsc + eslint + vitest
	cd $(UI_DIR) && npm run gen:api && git diff --exit-code src/api/schema.d.ts \
		|| { echo "::error::src/api/schema.d.ts is stale — run 'make openapi' then 'npm run gen:api' in $(UI_DIR)"; exit 1; }
	cd $(UI_DIR) && npm run typecheck && npm run lint && npm run test

.PHONY: test
test: ## Run unit tests
	$(CARGO) test --workspace

.PHONY: verify
verify: ## Run all tests (unit + integration)
	$(CARGO) test --workspace

.PHONY: verify-root
verify-root: ## Run tests incl. the root-gated privilege-drop check (sudo)
	sudo -E $(CARGO) test --workspace

.PHONY: lint
lint: ## clippy (deny warnings) + rustfmt check
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) fmt --check

.PHONY: fmt
fmt: ## Apply rustfmt
	$(CARGO) fmt

.PHONY: openapi
openapi: ## Regenerate fleet/docs/openapi.yaml from the code (schemars)
	$(CARGO) run -q -p fleet-server --example openapi > fleet/docs/openapi.yaml
	@echo "wrote fleet/docs/openapi.yaml"

.PHONY: coverage
coverage: ## Unit-test line coverage summary
	$(CARGO) llvm-cov --workspace --summary-only

.PHONY: coverage-html
coverage-html: ## Unit-test coverage as an HTML report (target/llvm-cov/html)
	$(CARGO) llvm-cov --html
	@echo "open target/llvm-cov/html/index.html"

.PHONY: check
check: lint test ## Lint + unit tests (CI gate)

.PHONY: secrets-check
secrets-check: ## Scan tracked and new source files, excluding local state and build output
	@set -eu; scan=$$(mktemp -d); trap 'rm -rf "$$scan"' EXIT; \
		git ls-files --cached --others --exclude-standard -z > "$$scan/files"; \
		tar --null -T "$$scan/files" -cf "$$scan/source.tar"; \
		mkdir "$$scan/source"; tar -xf "$$scan/source.tar" -C "$$scan/source"; \
		$(GITLEAKS) dir "$$scan/source" --config .gitleaks.toml --redact --no-banner --ignore-gitleaks-allow

.PHONY: headers
headers: ## Add missing MIT license identifiers to new authored files (requires reuse + jq)
	@set -eu; report=$$(mktemp -d); trap 'rm -rf "$$report"' EXIT; \
		$(REUSE) lint --json > "$$report/reuse.json" || test $$? -eq 1; \
		$(JQ) -j '.non_compliant.missing_licensing_info[] | ., "\u0000"' \
			"$$report/reuse.json" > "$$report/paths"; \
		if test -s "$$report/paths"; then \
			xargs -0 $(REUSE) annotate --license MIT --skip-existing --fallback-dot-license \
				-- < "$$report/paths"; \
		fi
	$(REUSE) lint

.PHONY: oss-check
oss-check: secrets-check ## Check current-source privacy and REUSE licensing coverage
	$(REUSE) lint

.PHONY: notices
notices: ## Generate Rust dependency notices for both macOS targets (requires cargo-about)
	mkdir -p target/notices
	$(CARGO_ABOUT) generate --locked --workspace --fail about.hbs -o target/notices/RUST_THIRD_PARTY_NOTICES.txt

.PHONY: install
install: ## Install both binaries (dsbx, keg) to ~/.cargo/bin
	$(CARGO) install --path dsbx
	$(CARGO) install --path keg

.PHONY: clean
clean:
	$(CARGO) clean

.PHONY: help
help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	  | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'
