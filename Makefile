# darwin-sandboxing (dsbx runtime + keg CLI) — build / test / lint / coverage
# Requires: rust toolchain. `make coverage` also needs cargo-llvm-cov
# (brew install cargo-llvm-cov) + `rustup component add llvm-tools-preview`.

CARGO ?= cargo

.DEFAULT_GOAL := build

.PHONY: build
build: ## Debug build
	$(CARGO) build --workspace

.PHONY: release
release: ## Optimized build
	$(CARGO) build --workspace --release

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
