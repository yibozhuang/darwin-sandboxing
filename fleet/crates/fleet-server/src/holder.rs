//! The **holder controller**: keeps every `Secret` wrapped for enough live nodes that a
//! reader can always be served, and does it without the control plane ever being able to
//! read a secret. See `fleet/docs/secrets.md`.
//!
//! A holder is a node that carries a wrapped copy of a secret's data key. Holders exist so
//! that when a replica lands somewhere new, *some* live node can re-wrap the key for it —
//! nothing in the control plane can, by design. Losing every holder of a secret means only
//! a trustee (an operator device) can restore access, so the count is maintained here.
//!
//! Three properties this loop is built around:
//!
//! * **The control plane relays, never reads.** A re-wrap is: ask a holder for a new
//!   recipient entry, store what comes back. Both directions are opaque blobs.
//! * **Work is spread across holders.** A Secure Enclave is a single serialized
//!   coprocessor (~228 ECDH/s per machine, measured — threading does not help), so
//!   repeatedly asking the same node would make it the bottleneck for the whole cluster.
//! * **A holder is not a reader.** Being asked to re-wrap never yields the ciphertext;
//!   the node's `/rewrap` reply carries a recipient entry and nothing else.

use crate::proxy::ProxyState;
use fleet_api::envelope::{Recipient, Sealed};
use fleet_api::kinds::SecretSpec;
use fleet_api::{Object, Store};
use std::collections::BTreeMap;
use std::sync::Arc;

/// How many **live** nodes should hold each secret.
///
/// Higher than a storage replication factor would be, because a holder is nearly free: one
/// ~100-byte entry in the object and one 4.4ms re-wrap, with no data movement. Five
/// tolerates four simultaneous permanent node losses before a secret is trustee-only.
pub const DEFAULT_REPLICATION: usize = 5;

/// Read the target holder count (`$FLEET_SECRET_HOLDERS`).
pub fn replication() -> usize {
    std::env::var("FLEET_SECRET_HOLDERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_REPLICATION)
}

/// The recipient id for a node. Re-exported from `fleet_api` so the control plane, the
/// agent and the CLI all spell it the same way.
pub use fleet_api::kinds::node_id;

/// One pass. Returns the number of secrets whose holder set changed.
pub async fn reconcile_holders(st: &ProxyState, live: &crate::liveness::Liveness) -> usize {
    let want = replication();
    let Ok(secrets) = st.store.list("Secret", None).await else {
        return 0;
    };
    // Candidate holders: nodes with a heartbeat AND a published secrets key. A node that
    // has never reported a key cannot be wrapped for at all.
    let Ok(nodes) = st.store.list("Node", None).await else {
        return 0;
    };
    let candidates: Vec<(String, Vec<u8>)> = nodes
        .items
        .iter()
        .filter(|n| live.fresh(&n.metadata.name, crate::scheduler::LEASE_TIMEOUT_SECS))
        .filter_map(|n| Some((n.metadata.name.clone(), node_secrets_key(n)?)))
        .collect();
    if candidates.is_empty() {
        return 0;
    }

    let mut changed = 0;
    for sec in &secrets.items {
        if reconcile_one(st, sec, &candidates, want).await {
            changed += 1;
        }
    }
    changed
}

/// A node's published secrets public key, if it has one.
fn node_secrets_key(n: &Object) -> Option<Vec<u8>> {
    let b64 = n.status.get("secrets_key")?.as_str()?;
    fleet_api::envelope::unb64_raw(b64).filter(|k| k.len() == 65)
}

async fn reconcile_one(
    st: &ProxyState,
    sec: &Object,
    candidates: &[(String, Vec<u8>)],
    want: usize,
) -> bool {
    let Ok(mut spec) = serde_json::from_value::<SecretSpec>(sec.spec.clone()) else {
        tracing::error!(
            namespace = %sec.metadata.namespace,
            secret = %sec.metadata.name,
            "unreadable Secret — cannot maintain its holders"
        );
        return false;
    };
    if spec.data.is_empty() {
        return false;
    }
    // Holders are per-secret, so take the set from any one key: every key of a secret is
    // wrapped for the same recipients, and the loop below restores that if it drifts.
    // A holder counts only if its wrap was made for the key that node publishes TODAY.
    //
    // Identity is by name, but usability is by key: a node that re-images regenerates its
    // Enclave key and can no longer open anything wrapped to the old one, while remaining
    // the same live node with the same name. Matching on the name alone would count
    // redundancy that has silently stopped existing — and, because the target then looks
    // met, the controller would never re-wrap to repair it. Comparing the fingerprint is
    // what makes a re-imaged node self-heal.
    let current_key: std::collections::BTreeMap<&str, String> = candidates
        .iter()
        .map(|(n, k)| (n.as_str(), fleet_api::envelope::key_fingerprint(k)))
        .collect();
    let current: Vec<String> = spec
        .data
        .values()
        .next()
        .map(|s| {
            s.recipients
                .iter()
                .filter_map(|r| Some((r.id.strip_prefix("node:")?, &r.key_id)))
                .filter(|(n, kid)| current_key.get(n).is_some_and(|now| now == *kid))
                .map(|(n, _)| n.to_string())
                .collect()
        })
        .unwrap_or_default();

    // `status.holders` is the ONLY view of the holder set a client has — the spec is
    // redacted on read — and `fleet drain` decides whether taking a node would strand a
    // secret from it. So it must reflect the CURRENT, key-verified holders on every pass,
    // not only when a re-wrap happens to succeed. Written previously just once per
    // successful re-wrap, it could stay wrong indefinitely: after a restore it named the
    // old cluster's nodes, after a node re-imaged it still listed it, and where no live
    // holder existed to re-wrap from the function returned before ever touching it.
    //
    // Only written when it actually differs, so a steady cluster does no Raft writes.
    let stored: Vec<String> = sec
        .status
        .get("holders")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let live_ids: Vec<String> = current.iter().map(|n| node_id(n)).collect();
    if stored != live_ids {
        let mut obj = sec.clone();
        obj.status["holders"] = serde_json::json!(live_ids);
        if st.store.update(obj).await.is_err() {
            return false;
        }
        // Report the correction even if no re-wrap is needed: a shrinking holder set is
        // what an operator wants to see before it reaches one.
        if current.len() >= want {
            return true;
        }
    }

    if current.len() >= want {
        return false;
    }
    // Pick targets that aren't holders yet. Rotating the starting point spreads new work
    // across the cluster rather than always loading the first node in the list.
    let need = want - current.len();
    let offset = stable_offset(&sec.metadata.name, candidates.len());
    let targets: Vec<&(String, Vec<u8>)> = (0..candidates.len())
        .map(|i| &candidates[(i + offset) % candidates.len()])
        .filter(|(n, _)| !current.contains(n))
        .take(need)
        .collect();
    if targets.is_empty() {
        return false;
    }
    // Ask a DIFFERENT holder for each target where possible: the SEP is serialized, so
    // fanning the requests out keeps one node from becoming the cluster's bottleneck.
    let mut any = false;
    for (asked, (target, target_pub)) in targets.into_iter().enumerate() {
        let Some(source) = current.get(asked % current.len().max(1)) else {
            // No live holder at all: only a trustee can reseed this secret.
            tracing::warn!(
                namespace = %sec.metadata.namespace,
                secret = %sec.metadata.name,
                "no live holder — a trustee must reseed it before it can spread"
            );
            return false;
        };
        // Collect entries for EVERY key first and apply only on full success. The holder
        // set is read from a single key, so a partial re-wrap would advertise a holder
        // that can open only some of them: the node would be delivered a secret it cannot
        // fully decrypt, and the controller would count redundancy that does not exist.
        // Returning a Vec only on success makes that structural rather than a rule to
        // remember.
        let mut entries: Vec<(String, Recipient)> = Vec::with_capacity(spec.data.len());
        for (k, sealed) in &spec.data {
            match rewrap_via(st, source, sealed, &node_id(target), target_pub).await {
                Some(entry) => entries.push((k.clone(), entry)),
                None => {
                    entries.clear();
                    break;
                }
            }
        }
        if entries.len() == spec.data.len() && !entries.is_empty() {
            apply_rewraps(&mut spec, entries);
            any = true;
            tracing::info!(
                namespace = %sec.metadata.namespace,
                secret = %sec.metadata.name,
                source = %source, target = %target,
                "re-wrapped a Secret for a new holder"
            );
        }
    }
    if !any {
        return false;
    }
    let mut obj = sec.clone();
    obj.spec = match serde_json::to_value(&spec) {
        Ok(v) => v,
        Err(_) => return false,
    };
    // Recompute rather than reuse `live_ids`: the re-wraps above added holders, so the set
    // written here must include them.
    obj.status["holders"] = serde_json::json!(spec
        .data
        .values()
        .next()
        .map(|s| s.holders())
        .unwrap_or_default());
    st.store.update(obj).await.is_ok()
}

/// Commit a complete set of per-key re-wraps.
///
/// Separated from the loop that produces them so the all-or-nothing property is visible
/// (and testable) rather than depending on where a `break` lands.
fn apply_rewraps(spec: &mut SecretSpec, entries: Vec<(String, Recipient)>) {
    for (k, entry) in entries {
        if let Some(sealed) = spec.data.get_mut(&k) {
            sealed.put_recipient(entry);
        }
    }
}

/// Ask `source` to re-wrap one key for `target`. Returns the new recipient entry.
///
/// Everything crossing the control plane here is opaque: the source's own wrapped key goes
/// out, a new wrapped key comes back. No plaintext, and — critically — no ciphertext, so
/// serving this request never makes the source a reader.
async fn rewrap_via(
    st: &ProxyState,
    source: &str,
    sealed: &Sealed,
    target_id: &str,
    target_pub: &[u8],
) -> Option<Recipient> {
    let mine = sealed.recipient(&node_id(source))?.clone();
    let addr = crate::proxy::node_address_pub(st, source).await.ok()?;
    let agent = crate::proxy::agent_pub(st, &addr);
    let body = serde_json::json!({
        "mine": mine,
        "target_id": target_id,
        "target_pub": fleet_api::envelope::b64(target_pub),
    });
    let url = format!("{addr}/rewrap");
    // ureq is blocking; keep it off the async runtime's worker threads.
    let reply = tokio::task::spawn_blocking(move || {
        agent
            .post(&url)
            .send_json(body)
            .ok()?
            .into_json::<serde_json::Value>()
            .ok()
    })
    .await
    .ok()
    .flatten()?;
    serde_json::from_value(reply.get("recipient")?.clone()).ok()
}

/// A per-secret starting offset into the candidate list, so different secrets seed
/// different nodes instead of every secret piling onto the same few.
/// [`stable_offset`], for the apiserver's recipient-set endpoint — the seed set and the
/// controller's top-ups must rotate the same way, or they would fight over which nodes
/// hold a secret.
pub fn stable_offset_pub(name: &str, n: usize) -> usize {
    stable_offset(name, n)
}

fn stable_offset(name: &str, n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    let h = name
        .bytes()
        .fold(0u64, |a, b| a.wrapping_mul(31).wrapping_add(b as u64));
    (h % n as u64) as usize
}

/// Nodes that currently hold `secret`, live or not — what `fleet drain` consults before
/// taking a node away.
/// Node names with a wrap of `sec`, each paired with the key fingerprint that wrap was made
/// for. The caller compares against what the node publishes now — a name alone does not say
/// whether the wrap still opens anything (see `reconcile_one`).
pub fn holders_of(sec: &Object) -> Vec<(String, String)> {
    let Ok(spec) = serde_json::from_value::<SecretSpec>(sec.spec.clone()) else {
        return Vec::new();
    };
    spec.data
        .values()
        .next()
        .map(|s| {
            s.recipients
                .iter()
                .filter_map(|r| Some((r.id.strip_prefix("node:")?.to_string(), r.key_id.clone())))
                .collect()
        })
        .unwrap_or_default()
}

/// A node's currently-published secrets key fingerprint, if it has one.
fn published_fingerprint(store_nodes: &[Object], node: &str) -> Option<String> {
    let n = store_nodes.iter().find(|o| o.metadata.name == node)?;
    node_secrets_key(n).map(|k| fleet_api::envelope::key_fingerprint(&k))
}

/// Secrets that would drop below the floor if `node` went away, as
/// `(namespace, name, remaining live holders)`.
pub async fn at_risk_without(
    store: &Arc<dyn Store>,
    live: &crate::liveness::Liveness,
    node: &str,
) -> Vec<(String, String, usize)> {
    let Ok(secrets) = store.list("Secret", None).await else {
        return Vec::new();
    };
    // If the Node list can't be read we cannot tell a stale wrap from a good one. Treating
    // every holder as stale would make `drain` refuse EVERY node on a transient store
    // error, so an unreadable list means "don't evaluate" rather than "assume the worst".
    let Ok(nodes) = store.list("Node", None).await.map(|l| l.items) else {
        tracing::warn!("cannot read Nodes; skipping the secret-holder check for this drain");
        return Vec::new();
    };
    let mut out = Vec::new();
    for sec in &secrets.items {
        // A remaining holder must be live AND still hold a wrap for the key it publishes
        // today — a re-imaged node keeps its name but can no longer open the old wrap, and
        // counting it here would let `drain` take the last usable copy while reporting
        // that others remain.
        let remaining = holders_of(sec)
            .into_iter()
            .filter(|(h, _)| h != node)
            .filter(|(h, _)| live.fresh(h, crate::scheduler::LEASE_TIMEOUT_SECS))
            .filter(|(h, kid)| published_fingerprint(&nodes, h).is_some_and(|now| now == *kid))
            .count();
        if remaining == 0 {
            out.push((
                sec.metadata.namespace.clone(),
                sec.metadata.name.clone(),
                remaining,
            ));
        }
    }
    out
}

/// Re-wrap every Secret in the cluster for a newly enrolled trustee.
///
/// A trustee is the recovery path, so it must hold **all** of them — one holding only some
/// is a recovery path with holes, and you find out which during a recovery.
///
/// This is the **bootstrap path only**, and it re-wraps from a NODE. It is therefore
/// allowed exactly while no trustee exists: at that point there is no recovery-capable
/// party to protect, and the control plane could already obtain any secret by scheduling a
/// workload onto a node it controls. The moment one trustee exists that door closes, because
/// trustees receive every secret — a control plane that could still enroll one via a node
/// would mint itself a "trustee" and have nodes quietly re-wrap everything to it, with no
/// workload scheduled and nothing to notice.
///
/// Enrolling a SECOND trustee therefore cannot be driven from here: it needs an existing
/// trustee's Enclave to do the unwrap, which lives on an operator's device and not in the
/// cluster. That path is not implemented yet, so this function refuses rather than falling
/// back to a node — a refusal is a missing feature, whereas the fallback was a hole.
pub async fn enroll_trustee(
    st: &ProxyState,
    live: &crate::liveness::Liveness,
    name: &str,
    public_key: &[u8],
) -> anyhow::Result<usize> {
    let target_id = fleet_api::kinds::trustee_id(name);
    let existing_trustees = st.store.list("Trustee", None).await?;
    let secrets = st.store.list("Secret", None).await?;

    // What makes a node-assisted enrolment dangerous is a NODE re-wrapping EXISTING
    // secrets for a party the operator never vouched for. So the guard is about both
    // halves: refuse once a trustee exists AND there is something a node would re-wrap.
    //
    // Bootstrap is therefore "no trustee" OR "nothing to re-wrap" — never "no trustee by
    // this name". Matching on the name would make re-keying a bootstrap, and re-keying is
    // exactly how recovery access would be handed to a key of someone's choosing: same
    // name, different key, and nodes re-wrap every secret to it.
    //
    // With no secrets yet, enrolment re-wraps nothing and grants nothing, so enrolling the
    // whole set of operator devices at setup stays possible. Secrets created afterwards
    // are wrapped by the CLIENT, which is where an unfamiliar trustee is meant to be
    // caught (`verify_recipients`) — not here.
    let rewrappable = secrets
        .items
        .iter()
        .filter_map(|s| serde_json::from_value::<SecretSpec>(s.spec.clone()).ok())
        .any(|s| !s.data.is_empty());
    if !existing_trustees.items.is_empty() && rewrappable {
        anyhow::bail!(
            "refusing to enroll a trustee from a NODE while trustees already exist \
             ({} enrolled) and Secrets exist to re-wrap: a trustee receives every Secret \
             in the cluster, so enrolling one this way would let the control plane widen \
             recovery access without any operator device taking part. Enrolling another \
             trustee — or re-keying this one — has to be driven by an existing trustee's \
             Enclave.",
            existing_trustees.items.len()
        );
    }

    let mut done = 0usize;
    for sec in &secrets.items {
        let mut spec: SecretSpec = match serde_json::from_value(sec.spec.clone()) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if spec.data.is_empty() {
            continue;
        }
        // Pick a source that can actually unwrap: another trustee first, else — only while
        // bootstrapping — any live node holder.
        let holders: Vec<String> = spec
            .data
            .values()
            .next()
            .map(|s| s.holders().into_iter().map(String::from).collect())
            .unwrap_or_default();
        let source_node = holders
            .iter()
            .filter_map(|h| h.strip_prefix("node:"))
            .find(|n| live.fresh(n, crate::scheduler::LEASE_TIMEOUT_SECS));
        let Some(source) = source_node else {
            anyhow::bail!(
                "secret {}/{} has no live holder to re-wrap from; it can only be reseeded \
                 by a trustee that already holds it",
                sec.metadata.namespace,
                sec.metadata.name
            );
        };
        // All-or-nothing per secret, for the same reason the controller's top-up is.
        let mut entries: Vec<(String, Recipient)> = Vec::with_capacity(spec.data.len());
        for (k, sealed) in &spec.data {
            match rewrap_via(st, source, sealed, &target_id, public_key).await {
                Some(e) => entries.push((k.clone(), e)),
                None => {
                    entries.clear();
                    break;
                }
            }
        }
        if entries.len() != spec.data.len() || entries.is_empty() {
            anyhow::bail!(
                "re-wrapping secret {}/{} for {target_id} failed",
                sec.metadata.namespace,
                sec.metadata.name
            );
        }
        apply_rewraps(&mut spec, entries);
        let mut obj = sec.clone();
        obj.spec = serde_json::to_value(&spec)?;
        st.store.update(obj).await?;
        done += 1;
    }
    Ok(done)
}

/// Run the holder controller.
pub async fn run(st: ProxyState, live: crate::liveness::Liveness, resync: std::time::Duration) {
    let mut tick = tokio::time::interval(resync);
    tracing::info!(holders = replication(), "secret holder controller started");
    loop {
        tick.tick().await;
        let n = reconcile_holders(&st, &live).await;
        if n > 0 {
            tracing::info!(secrets = n, "adjusted Secret holders");
        }
    }
}

/// Per-secret live holder counts, for `/metrics`. A secret sitting at 1 is the state an
/// operator wants to hear about *before* the last machine dies.
pub async fn holder_counts(
    store: &Arc<dyn Store>,
    live: &crate::liveness::Liveness,
) -> BTreeMap<String, usize> {
    let Ok(secrets) = store.list("Secret", None).await else {
        return BTreeMap::new();
    };
    let nodes = store
        .list("Node", None)
        .await
        .map(|l| l.items)
        .unwrap_or_default();
    secrets
        .items
        .iter()
        .map(|s| {
            // Counts only holders that are live AND whose wrap matches the key that node
            // publishes today, so the metric reports usable redundancy rather than names.
            let n = holders_of(s)
                .into_iter()
                .filter(|(h, _)| live.fresh(h, crate::scheduler::LEASE_TIMEOUT_SECS))
                .filter(|(h, kid)| published_fingerprint(&nodes, h).is_some_and(|now| now == *kid))
                .count();
            (format!("{}/{}", s.metadata.namespace, s.metadata.name), n)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_api::envelope;
    use fleet_api::MemoryStore;

    /// A node has ONE key, and every Secret it holds is wrapped to that same key. Modelling
    /// it any other way would make a fixture where a node's wraps are stale for some
    /// secrets and current for others — impossible in reality, and a good way to write a
    /// test that passes for the wrong reason.
    struct Nodes(BTreeMap<String, Vec<u8>>);

    impl Nodes {
        fn new(names: &[&str]) -> Self {
            Nodes(
                names
                    .iter()
                    .map(|n| {
                        let k = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
                        (n.to_string(), k.public_key().to_sec1_bytes().to_vec())
                    })
                    .collect(),
            )
        }
        /// Publish them, so their wraps are recognised as current.
        async fn publish(&self, store: &Arc<dyn Store>) {
            for (name, pk) in &self.0 {
                let mut n = Object::new("Node", name);
                n.status = serde_json::json!({
                    "ready": true,
                    "secrets_key": envelope::b64(pk),
                });
                let _ = store.create(n).await;
            }
        }
        /// A Secret wrapped for `holders`, using each node's real key.
        fn secret(&self, name: &str, holders: &[&str]) -> Object {
            let (mut sealed, dek) = envelope::seal(b"v").unwrap();
            for h in holders {
                let pk = self.0.get(*h).expect("unknown node in fixture");
                sealed.put_recipient(envelope::wrap_dek(&node_id(h), pk, &dek).unwrap());
            }
            let mut o = Object::new("Secret", name);
            o.spec = serde_json::to_value(SecretSpec {
                data: [("k".to_string(), sealed)].into(),
            })
            .unwrap();
            o
        }
    }

    /// A Secret whose holders publish no Node — every wrap is therefore stale. Used where
    /// the test cares about the recipient list itself, not about currency.
    fn secret_with_holders(name: &str, holders: &[&str]) -> Object {
        Nodes::new(holders).secret(name, holders)
    }

    #[test]
    fn holders_are_read_back_from_the_wraps() {
        let s = secret_with_holders("db", &["a", "b"]);
        let mut h: Vec<String> = holders_of(&s).into_iter().map(|(n, _)| n).collect();
        h.sort();
        assert_eq!(h, vec!["a".to_string(), "b".to_string()]);
        // Each carries the fingerprint of the key it was wrapped for, so staleness is
        // detectable rather than assumed.
        assert!(holders_of(&s).iter().all(|(_, kid)| !kid.is_empty()));
    }

    /// Different secrets must not all seed the same nodes, or a few machines end up
    /// holding everything and the SEP bottleneck lands on them.
    #[test]
    fn secrets_start_from_different_offsets() {
        let offsets: std::collections::BTreeSet<usize> = ["alpha", "beta", "gamma", "delta", "eps"]
            .iter()
            .map(|n| stable_offset(n, 5))
            .collect();
        assert!(
            offsets.len() > 1,
            "all secrets picked the same starting node"
        );
        // ... and the choice is stable, so a pass doesn't reshuffle holders each tick.
        assert_eq!(stable_offset("alpha", 5), stable_offset("alpha", 5));
    }

    /// Draining the last live holder of a secret must be flagged: it would leave the
    /// secret recoverable only from a trustee.
    #[tokio::test]
    async fn draining_the_last_holder_is_flagged() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let nodes = Nodes::new(&["a", "b"]);
        nodes.publish(&store).await;
        store.create(nodes.secret("solo", &["a"])).await.unwrap();
        store
            .create(nodes.secret("pair", &["a", "b"]))
            .await
            .unwrap();

        let live = crate::liveness::Liveness::default();
        for n in ["a", "b"] {
            live.record(n, 0, Default::default(), Default::default());
        }
        let risky = at_risk_without(&store, &live, "a").await;
        let names: Vec<&str> = risky.iter().map(|(_, n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec!["solo"],
            "only the single-holder secret is at risk"
        );

        // With `b` also gone, the pair is at risk too.
        let live2 = crate::liveness::Liveness::default();
        live2.record("a", 0, Default::default(), Default::default());
        let risky2 = at_risk_without(&store, &live2, "a").await;
        assert_eq!(risky2.len(), 2, "a dead peer doesn't count as a holder");
    }

    /// Every key of a secret must be wrapped for the SAME recipients. The holder set is
    /// read from one key, so a half-applied re-wrap would advertise a holder that can open
    /// only some keys — the node then gets delivered a secret it cannot fully decrypt, and
    /// the controller counts redundancy that isn't there.
    #[test]
    fn a_partial_rewrap_is_never_committed() {
        let (mut sealed_a, dek) = envelope::seal(b"a").unwrap();
        let (mut sealed_b, dek_b) = envelope::seal(b"b").unwrap();
        let src = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let src_pub = src.public_key().to_sec1_bytes().to_vec();
        sealed_a.put_recipient(envelope::wrap_dek("node:src", &src_pub, &dek).unwrap());
        sealed_b.put_recipient(envelope::wrap_dek("node:src", &src_pub, &dek_b).unwrap());
        let mut spec = SecretSpec {
            data: [("a".to_string(), sealed_a), ("b".to_string(), sealed_b)].into(),
        };

        // A complete set applies to every key.
        let tgt = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let tgt_pub = tgt.public_key().to_sec1_bytes().to_vec();
        let full = vec![
            (
                "a".to_string(),
                envelope::wrap_dek("node:new", &tgt_pub, &dek).unwrap(),
            ),
            (
                "b".to_string(),
                envelope::wrap_dek("node:new", &tgt_pub, &dek_b).unwrap(),
            ),
        ];
        apply_rewraps(&mut spec, full);
        for (k, sealed) in &spec.data {
            assert!(
                sealed.recipient("node:new").is_some(),
                "key {k} missing the new holder after a complete re-wrap"
            );
        }

        // The holder set read from ANY key must agree — that is the invariant delivery
        // and the drain check both rely on.
        let sets: std::collections::BTreeSet<Vec<String>> = spec
            .data
            .values()
            .map(|s| {
                let mut h: Vec<String> = s.holders().iter().map(|x| x.to_string()).collect();
                h.sort();
                h
            })
            .collect();
        assert_eq!(
            sets.len(),
            1,
            "keys of one secret disagree on their holders: {sets:?}"
        );
    }

    /// `status.holders` is the ONLY view of the holder set a client has — the spec is
    /// redacted on read — and `fleet drain` decides from it whether taking a node would
    /// strand a secret. So it must be corrected on every pass, not only when a re-wrap
    /// happens to succeed: after a restore it named the old cluster's nodes, and where no
    /// live holder exists to re-wrap from the controller never reached the write at all.
    #[tokio::test]
    async fn stale_status_holders_are_corrected_even_when_no_rewrap_happens() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let nodes = Nodes::new(&["a"]);
        nodes.publish(&store).await;
        let mut sec = nodes.secret("db", &["a"]);
        // What a restored object looks like: status naming nodes from the old cluster.
        sec.status = serde_json::json!({ "holders": ["node:ghost-1", "node:ghost-2"] });
        store.create(sec).await.unwrap();

        let live = crate::liveness::Liveness::default();
        live.record("a", 0, Default::default(), Default::default());
        let st = ProxyState {
            store: store.clone(),
            node_token: None,
            client_tls: None,
            liveness: live.clone(),
        };

        // No re-wrap can happen (the only node already holds it, and there is nowhere else
        // to spread to), yet the status must still be corrected.
        reconcile_holders(&st, &live).await;
        let after = store.get("Secret", "default", "db").await.unwrap();
        let holders: Vec<String> = serde_json::from_value(after.status["holders"].clone()).unwrap();
        assert_eq!(
            holders,
            vec!["node:a".to_string()],
            "status must reflect the real, key-verified holders"
        );

        // ... and a steady cluster then writes nothing more (no Raft churn per tick).
        let rv = after.metadata.resource_version;
        for _ in 0..3 {
            reconcile_holders(&st, &live).await;
        }
        assert_eq!(
            store
                .get("Secret", "default", "db")
                .await
                .unwrap()
                .metadata
                .resource_version,
            rv,
            "a correct status must not be rewritten on every pass"
        );
    }

    /// A node that re-images regenerates its Enclave key and can no longer open anything
    /// wrapped to the old one — but it is the same node, same name, still live. Counting it
    /// as a holder would report redundancy that has silently stopped existing, and the
    /// target would look met so the controller would never re-wrap to repair it.
    ///
    /// `sekey::load_or_create` promises exactly that repair when it regenerates a key, so
    /// this is the code that has to keep the promise.
    #[tokio::test]
    async fn a_node_that_regenerated_its_key_is_no_longer_counted_as_a_holder() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        // Wrap the secret for node `a`'s ORIGINAL key.
        let old = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let old_pub = old.public_key().to_sec1_bytes().to_vec();
        let (mut sealed, dek) = envelope::seal(b"v").unwrap();
        sealed.put_recipient(envelope::wrap_dek("node:a", &old_pub, &dek).unwrap());
        let mut sec = Object::new("Secret", "db");
        sec.spec = serde_json::to_value(SecretSpec {
            data: [("k".to_string(), sealed)].into(),
        })
        .unwrap();
        store.create(sec).await.unwrap();

        let live = crate::liveness::Liveness::default();
        live.record("a", 0, Default::default(), Default::default());

        // While `a` still publishes the same key, it IS a holder.
        let same = vec![("a".to_string(), old_pub.clone())];
        let obj = store.get("Secret", "default", "db").await.unwrap();
        let spec: SecretSpec = serde_json::from_value(obj.spec).unwrap();
        let holders_now = |cands: &[(String, Vec<u8>)]| {
            let by_name: std::collections::BTreeMap<&str, String> = cands
                .iter()
                .map(|(n, k)| (n.as_str(), envelope::key_fingerprint(k)))
                .collect();
            spec.data
                .values()
                .next()
                .unwrap()
                .recipients
                .iter()
                .filter_map(|r| Some((r.id.strip_prefix("node:")?, &r.key_id)))
                .filter(|(n, kid)| by_name.get(n).is_some_and(|now| now == *kid))
                .count()
        };
        assert_eq!(holders_now(&same), 1, "same key -> still a holder");

        // `a` re-images: same name, same liveness, BRAND NEW key.
        let fresh = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let rebuilt = vec![("a".to_string(), fresh.public_key().to_sec1_bytes().to_vec())];
        assert_eq!(
            holders_now(&rebuilt),
            0,
            "a regenerated key cannot open the old wrap, so it must not count as a holder"
        );
    }

    /// With fewer nodes than R the controller must simply stop, not spin: every candidate
    /// is already a holder, so there is nothing to add and nothing to log about on every
    /// tick. Any cluster below the replication factor sits here permanently.
    #[tokio::test]
    async fn fewer_nodes_than_the_replication_factor_is_a_no_op_not_a_loop() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        // A secret genuinely held by every node that exists — the wraps must be made for
        // the nodes' REAL keys, or this would be testing the stale-holder path instead of
        // "the target is unreachable because the cluster is small".
        let nodes = Nodes::new(&["a", "b", "c"]);
        nodes.publish(&store).await;
        let mut sec = nodes.secret("db", &["a", "b", "c"]);
        // Seed status to match, so the first pass has nothing to correct either.
        sec.status = serde_json::json!({ "holders": ["node:a", "node:b", "node:c"] });
        store.create(sec).await.unwrap();
        let live = crate::liveness::Liveness::default();
        for n in ["a", "b", "c"] {
            live.record(n, 0, Default::default(), Default::default());
        }
        let st = ProxyState {
            store: store.clone(),
            node_token: None,
            client_tls: None,
            liveness: live.clone(),
        };
        // R defaults to 5; only 3 nodes exist. Repeated passes must change nothing and
        // must not touch the object (a rewrite every tick would be Raft churn for nothing).
        let before = store.get("Secret", "default", "db").await.unwrap();
        for _ in 0..3 {
            assert_eq!(
                reconcile_holders(&st, &live).await,
                0,
                "nothing to do when every node already holds it"
            );
        }
        let after = store.get("Secret", "default", "db").await.unwrap();
        assert_eq!(
            before.metadata.resource_version, after.metadata.resource_version,
            "the Secret must not be rewritten when the target is unreachable"
        );
    }

    /// The rule that keeps a compromised control plane from minting itself recovery
    /// access: once ANY trustee exists, a new one may only be enrolled from a secret that
    /// a trustee already holds — never re-wrapped by a node. Otherwise the control plane
    /// could add a "trustee" it controls and have nodes quietly re-wrap everything to it,
    /// with no workload scheduled and nothing to notice.
    ///
    /// The exception is the FIRST trustee: at that point there is no recovery-capable
    /// party to protect, and the control plane could already obtain any secret by
    /// scheduling a workload onto a node it controls.
    #[tokio::test]
    async fn enrolling_a_second_trustee_may_not_be_node_assisted() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        // A secret held only by a NODE.
        store
            .create(secret_with_holders("db", &["a"]))
            .await
            .unwrap();
        let live = crate::liveness::Liveness::default();
        live.record("a", 0, Default::default(), Default::default());
        let st = ProxyState {
            store: store.clone(),
            node_token: None,
            client_tls: None,
            liveness: live.clone(),
        };
        let pk = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng)
            .public_key()
            .to_sec1_bytes()
            .to_vec();

        // No trustee yet -> bootstrap is allowed to proceed past the node-assist check.
        // (It then fails reaching the node, which is expected in a unit test: what matters
        // is WHICH error it is.)
        let boot = enroll_trustee(&st, &live, "first-laptop", &pk).await;
        let msg = format!("{:#}", boot.unwrap_err());
        assert!(
            !msg.contains("refusing to enroll"),
            "the first trustee must be allowed to bootstrap from a node; got: {msg}"
        );

        // Now a trustee exists -> a node-assisted enrolment is refused outright.
        let mut t = Object::new("Trustee", "first-laptop");
        t.spec = serde_json::json!({ "public_key": envelope::b64(&pk) });
        store.create(t).await.unwrap();

        let second = enroll_trustee(&st, &live, "second-laptop", &pk).await;
        let msg = format!("{:#}", second.unwrap_err());
        assert!(
            msg.contains("refusing to enroll a trustee from a NODE"),
            "a second trustee must not be enrolled via a node; got: {msg}"
        );
    }

    /// The state the previous test does NOT reach: a successful first enrolment re-wraps
    /// BEFORE it writes the Trustee object, so afterwards the secret is held by a node AND
    /// a trustee. Enrolling a second trustee from there must still be refused — otherwise
    /// the guard only ever holds in a state the real flow cannot produce.
    #[tokio::test]
    async fn a_trustee_holder_does_not_license_a_node_assisted_enrolment() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let nodes = Nodes::new(&["a"]);
        nodes.publish(&store).await;

        // A secret as it looks after `first-laptop` was enrolled: node:a and
        // trustee:first-laptop both hold it.
        let tk = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let tpk = tk.public_key().to_sec1_bytes().to_vec();
        let (mut sealed, dek) = envelope::seal(b"v").unwrap();
        sealed.put_recipient(envelope::wrap_dek(&node_id("a"), &nodes.0["a"], &dek).unwrap());
        sealed.put_recipient(
            envelope::wrap_dek(&fleet_api::kinds::trustee_id("first-laptop"), &tpk, &dek).unwrap(),
        );
        let mut sec = Object::new("Secret", "db");
        sec.spec = serde_json::to_value(SecretSpec {
            data: [("k".to_string(), sealed)].into(),
        })
        .unwrap();
        store.create(sec).await.unwrap();

        let mut t = Object::new("Trustee", "first-laptop");
        t.spec = serde_json::json!({ "public_key": envelope::b64(&tpk) });
        store.create(t).await.unwrap();

        let live = crate::liveness::Liveness::default();
        live.record("a", 0, Default::default(), Default::default());
        let st = ProxyState {
            store: store.clone(),
            node_token: None,
            client_tls: None,
            liveness: live.clone(),
        };

        let pk = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng)
            .public_key()
            .to_sec1_bytes()
            .to_vec();
        let second = enroll_trustee(&st, &live, "second-laptop", &pk).await;
        let msg = format!("{:#}", second.unwrap_err());
        assert!(
            msg.contains("refusing to enroll a trustee from a NODE"),
            "a node re-wrapped for a new trustee even though one already exists; got: {msg}"
        );
    }

    /// Enrolling the whole set of operator devices at setup — before any Secret exists —
    /// must keep working: a node re-wraps nothing, so nothing is granted. Guarding on
    /// "a trustee exists" alone would make a fresh cluster accept exactly one device.
    #[tokio::test]
    async fn trustees_can_all_be_enrolled_before_any_secret_exists() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let live = crate::liveness::Liveness::default();
        let st = ProxyState {
            store: store.clone(),
            node_token: None,
            client_tls: None,
            liveness: live.clone(),
        };
        let mut t = Object::new("Trustee", "laptop-a");
        t.spec = serde_json::json!({ "public_key": "x" });
        store.create(t).await.unwrap();

        let pk = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng)
            .public_key()
            .to_sec1_bytes()
            .to_vec();
        assert_eq!(
            enroll_trustee(&st, &live, "laptop-b", &pk).await.unwrap(),
            0,
            "with no Secrets there is nothing to re-wrap, so enrolment must succeed"
        );
    }

    /// Re-enrolling an EXISTING trustee name with a DIFFERENT key is not a re-enrolment,
    /// it is granting recovery access to whoever holds that key. It must not be treated as
    /// a bootstrap just because the name matches.
    #[tokio::test]
    async fn rekeying_a_trustee_is_not_a_bootstrap() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let nodes = Nodes::new(&["a"]);
        nodes.publish(&store).await;
        store.create(nodes.secret("db", &["a"])).await.unwrap();

        let tk = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let mut t = Object::new("Trustee", "laptop-a");
        t.spec = serde_json::json!({
            "public_key": envelope::b64(&tk.public_key().to_sec1_bytes()),
        });
        store.create(t).await.unwrap();

        let live = crate::liveness::Liveness::default();
        live.record("a", 0, Default::default(), Default::default());
        let st = ProxyState {
            store: store.clone(),
            node_token: None,
            client_tls: None,
            liveness: live.clone(),
        };

        // Same NAME, attacker's key.
        let evil = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng)
            .public_key()
            .to_sec1_bytes()
            .to_vec();
        let r = enroll_trustee(&st, &live, "laptop-a", &evil).await;
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("refusing to enroll a trustee from a NODE"),
            "re-keying an existing trustee from a node was allowed; got: {msg}"
        );
    }

    #[test]
    fn replication_factor_is_configurable_but_never_zero() {
        std::env::set_var("FLEET_SECRET_HOLDERS", "0");
        assert_eq!(
            replication(),
            DEFAULT_REPLICATION,
            "zero holders is not a valid target"
        );
        std::env::set_var("FLEET_SECRET_HOLDERS", "3");
        assert_eq!(replication(), 3);
        std::env::remove_var("FLEET_SECRET_HOLDERS");
    }
}
