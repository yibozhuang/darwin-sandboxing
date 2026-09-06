<!-- SPDX-License-Identifier: MIT -->

# keg examples

Build any of these with `keg build -f <Dsbxfile> -t <name:tag>` (the tag names the
image in the local store), then `keg run <tag>` — or `push`/`pull` to move them
through a registry.

| File | What it builds |
|---|---|
| `Dsbxfile.qwen` | Self-contained MLX **Qwen-14B** image — standalone Python + mlx-lm built **from scratch**, GPU; weights fetched on first run (`keg run --network`), kept out of the image. |
| `Dsbxfile.deepseek` | Same, for **DeepSeek-R1-Distill-14B**. |
| `Dsbxfile.generic` | A trivial `CMD ["/bin/echo", …]` image — shows the builder isn't LLM-specific. |
| `apps/greeter/` | A shell-script app: `COPY` a script, run it confined (no env to build). |
| `apps/pytool/` | A generic **Python CLI** (cowsay) built from scratch — swap the package/CMD for any tool. |
| `keg-compose.yml` | A multi-sandbox project: `keg compose up` builds + runs several services together. |

`RUN` steps are themselves jailed under dsbx (network + exec on, writes confined to
the bundle/caches/temp). Keep build leftovers out with a `.dsbxignore` file. Deploy-
time controls (`-v`, `--memory`, `--strict`, …) are `keg run` flags.
See [../README.md](../README.md) for the full instruction set.
