# dsbx examples

Runnable, commented policies. Each header shows the exact command(s) to try.
Generate a fresh starter any time with `dsbx spec` (TOML) or `dsbx spec --oci`.

| File | Shows |
|---|---|
| [`strict-tool.toml`](strict-tool.toml) | Max isolation for a self-contained binary (`strict`: hide processes + no mach-lookup). |
| [`network-fetch.toml`](network-fetch.toml) | Network allowed, writes confined to one dir. |
| [`build-sandbox.toml`](build-sandbox.toml) | `allow_exec` for a build that spawns tools; tree-wide caps. |
| [`secrets-blocked.toml`](secrets-blocked.toml) | `deny_read` to keep an untrusted tool away from `~/.ssh` etc. |
| [`resource-capped.toml`](resource-capped.toml) | Detached service with live `stats`/`update`/`pause`. |
| [`oci-bundle/config.json`](oci-bundle/config.json) | OCI bundle — `dsbx run -b examples/oci-bundle`. |

## Quick start

```sh
make release
./target/release/dsbx run -p examples/strict-tool.toml
```

Most examples write to `/tmp/dsbx-*`; create the dir first where noted. Examples
that drop privileges (`uid`/`gid`) or `chroot` need `sudo`.

See the top-level `README.md` for the full command list and `FINDINGS.md` for the
research behind each isolation/resource feature.
