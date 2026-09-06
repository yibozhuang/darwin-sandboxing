<!-- SPDX-License-Identifier: MIT -->

# Contributing

Run `make check` for Rust changes and `make ui-check` for dashboard changes. Changes
to API types also require `make openapi` and `npm run gen:api` in `fleet/ui`.

## Public source and local state

Use neutral example names such as `node-a.local`, `laptop-a`, and `web:1`. Do not copy
deployment identifiers, personal checkout paths, credentials, or command output from
a running installation into code, tests, documentation, or commit messages. A public
author name and copyright attribution are appropriate; contributors who want email
privacy should configure their repository with their verified GitHub noreply address.

Local environment files, agent permission settings, keys, and runtime directories are
ignored. An ignore rule does not protect an already tracked file. Before committing,
review the staged diff and run `make oss-check`.

The privacy check uses Gitleaks' standard secret detectors plus generic patterns for
deployment names, personal paths, mailboxes, and private network domains. It scans
tracked files and untracked files not ignored by Git, including hidden source files.
It never needs to read local runtime configuration or contact a deployment. CI also
scans the commits introduced by each push or pull request. Historical cleanup is a
separate operation; do not rewrite published commits or tags as part of routine fixes.

## Licensing

The project's original code and documentation use the MIT license in `LICENSE`.
Authored files carry only an `SPDX-License-Identifier` comment declaring MIT, using
the file format's comment syntax. The generic project copyright notice lives in
`LICENSE` and `REUSE.toml`; no personal attribution is needed in new headers.

Run `make headers` after adding authored files. It uses REUSE's list of files missing
license information, so generated files covered by `REUSE.toml` are left alone.
It preserves existing notices, shebangs, and Markdown frontmatter, and creates a
`.license` sidecar for uncommentable or unrecognised formats. Running it again makes
no changes.
This is an explicit maintenance command; ordinary builds do not modify source files.

JSON and generated files are listed explicitly in `REUSE.toml`; do not modify generated
OpenAPI, API types, or lockfiles merely to add headers. New uncommentable files need an
entry there or a `.license` sidecar. `reuse lint` verifies coverage and the license text
in `LICENSES/`. Before running `make headers`, give imported third-party files their
upstream notices or explicit metadata; the command is for original project files.
Existing notices are never replaced. Incomplete upstream metadata must be corrected
manually; the final lint check reports it.

## Tools and release notices

CI uses Gitleaks 8.30.1, REUSE 6.2.0, and cargo-about 0.9.2. Install these tools before
running `make oss-check` or `make notices`; `make headers` needs REUSE and jq.
Ordinary builds do not require these tools. For
example, use `pipx install 'reuse[charset-normalizer]==6.2.0'` and
`cargo install cargo-about --locked --version 0.9.2`.
The Makefile accepts `GITLEAKS`, `REUSE`, `JQ`, and `CARGO_ABOUT` overrides for local tools.

`make notices` resolves the locked Rust workspace for both macOS release targets and
writes `target/notices/RUST_THIRD_PARTY_NOTICES.txt`. It retains build-dependency
notices because generators can contribute code. `about.toml` selects allowed license
alternatives without discarding combined obligations; unexpected licenses must be
reviewed, not silently accepted. The workspace list conservatively includes the small
example and scale-test tools even though the release archive ships only four binaries.

`make ui` generates `fleet/ui/dist/THIRD_PARTY_NOTICES.txt` from dependencies actually
included in the dashboard bundle, and embeds the project license in its JavaScript.
Tailwind's notice is included explicitly because its generated CSS is outside the
JavaScript dependency graph. A missing dependency license text fails the build.
The notice file is embedded with the dashboard and is also copied into release archives.
Production builds and tests do not read or print local cluster configuration; only the
development server resolves its proxy target from that configuration.
The release workflow requires both notice files and `LICENSE` before creating an archive.
Review notices when dependencies change; automated discovery cannot establish the
provenance of arbitrary copied source.
