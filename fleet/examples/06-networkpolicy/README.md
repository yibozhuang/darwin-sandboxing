# 06 · NetworkPolicy — who can reach whom

By default any sandbox can reach any other. A `NetworkPolicy` makes an App **default-deny
inbound** except for the Apps you allow — enforced as `pf` rules between the sandboxes'
per-sandbox IPs on each node.

```sh
cd 06-networkpolicy && ./run.sh
```

Three apps (`db`, `api`, `web`) and a policy: **only `api` may reach `db`**. `run.sh`
deploys them and shows the policy; `allow_from: []` would deny *all* inbound to `db`.

## Verifying isolation (needs sudo)

Enforcement is `pf` between per-sandbox IPs, which requires root. Run the agent with sudo
so each replica gets its own `100.64.x.y`, then probe from inside each app:

```sh
fleet exec api -- nc -z -w1 <db-ip> 5432   # allowed
fleet exec web -- nc -z -w1 <db-ip> 5432   # DENIED by db-lockdown
```

Policy objects scale with **policies**, not sandboxes: a node only gets rules for the
sandboxes it hosts, and rules reference label-selected IP sets. See
[../docs/networking.md](../../docs/networking.md) (Layer 3).
