# fleet roadmap

Open follow-ups. Architecture is in [design.md](design.md); the networking model in
[networking.md](networking.md).

## Open

- **Rollout — canary + max-surge.** Health-gated rolling update, `max_unavailable`, and node
  cordon/drain are done; still to add: canary (percentage/staged rollout) and max-surge
  (temporarily exceed the replica count during a roll).
- **Scheduling — cross-App affinity/anti-affinity.** The holistic cluster-wide placement
  (best-fit bin-pack + resource-balance + app-anti-affinity, load-adaptive, tuned by
  `FLEET_SCHED_PACK`/`_BALANCE`/`_SPREAD`) is done; per-App `strategy` was removed. Still to add:
  affinity/anti-affinity *between* Apps (co-locate or spread relative to another App).
- **Overlay hardening.** Opt-in WireGuard encryption + tunnel demand-peering; a cross-node
  throughput benchmark (needs two hosts); `NetworkPolicy` for UDP/egress; IPv6 in the bind
  interposer.
- **Per-node identity (mTLS client certs).** Today every agent shares one cluster **node
  token**: agents present it to the control plane, and the CP presents it to node endpoints
  when proxying `logs`/`exec`. That closed the real hole (the node endpoint used to be
  unauthenticated on `0.0.0.0`, i.e. LAN-wide RCE via `/exec`), but one shared secret means
  a compromised node could call *another* node's `/exec`, and the CP can't distinguish
  which node is calling. Fix: issue each node a CA-signed client cert at
  `fleet bootstrap agent` and authorize on its CN, so a node can only act as itself.
- **Autoscaling.** Scale an App's replicas on a metric (e.g. CPU) — not started.
- **Web UI.** A dashboard on the stable REST API (the API is designed for it: watch on every
  kind + summary/aggregate endpoints so a browser never lists 5000 nodes to draw a page).

## Decided against

- **Single-binary node runtime ("don't shell out to dsbx").** The agent spawns dsbx via
  `Command::new(dsbx)` (fork+**exec**, not a shell), and dsbx double-forks + `setsid` to reparent
  the supervisor to launchd so sandboxes outlive the agent. Doing this in-process would require
  `fork()` inside the multi-threaded Tokio agent (unsafe) or dropping detachment (sandboxes die
  with the agent). **The fork+exec is the correct, resilient design — intentional, not tech debt.**
  Don't "fix" it. (Noted in [AGENTS.md](../../AGENTS.md).)
