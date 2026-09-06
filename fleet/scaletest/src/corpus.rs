// SPDX-License-Identifier: MIT

//! A **fidelity corpus**: one object of every kind the API can create, seeded into a
//! dedicated namespace so a migration is verified against the whole data model.
//!
//! The ramp itself only ever produces two kinds — Node (agent registration) and App
//! (plus the Services the service controller derives). Everything else the cluster can
//! hold has therefore never been in a snapshot the drill checked, so "the restore came
//! back complete" has only ever been asserted about a two-kind cluster.
//!
//! Two kinds are seeded to prove they are **not** migrated: `Event` (audit churn) and
//! `JoinTicket` (a live single-use credential — restoring one would resurrect a ticket
//! that was already redeemed). The snapshot endpoint drops both by name; the corpus is
//! how that stays true rather than being taken on trust.

use anyhow::{Context, Result};
use std::time::Duration;

/// Namespace the corpus lives in — separate from `default`, where the ramp's Apps go, so
/// a migration check can reason about it without the ramp's churn underfoot.
pub const NAMESPACE: &str = "migration";

/// The custom kind the corpus registers, to prove a `ResourceDefinition` **and instances
/// of it** survive a migration. This is the case a count-based check is blindest to: the
/// kind is unknown to a client until the RD is restored, so an instance can be dropped
/// while every built-in kind still tallies.
pub const CUSTOM_KIND: &str = "Widget";
pub const CUSTOM_PLURAL: &str = "widgets";

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .build()
}

/// POST one object, treating an existing one as success so the corpus can be re-seeded.
fn create(cp: &str, plural: &str, ns: &str, body: serde_json::Value) -> Result<()> {
    let name = body["metadata"]["name"].as_str().unwrap_or("?").to_string();
    match agent()
        .post(&format!("{cp}/api/v1/{plural}/{ns}"))
        .send_json(body)
    {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(409, _)) => Ok(()),
        Err(e) => Err(anyhow::anyhow!("create {plural}/{name}: {e}")),
    }
}

/// A fabricated X9.63 uncompressed P-256 public key: 65 bytes starting `0x04`.
///
/// Admission checks the *shape* of a trustee key, not that the point is on the curve, so
/// this is accepted — and nothing here ever performs ECDH against it. The corpus is
/// asserting that the bytes survive a migration, not that they can decrypt anything;
/// real key material would need a Secure Enclave per agent, which is exactly what the
/// mock fleet cannot have.
fn fake_public_key_raw(seed: u8) -> Vec<u8> {
    let mut raw = vec![0x04u8; 65];
    for (i, b) in raw.iter_mut().enumerate().skip(1) {
        *b = seed.wrapping_add(i as u8).wrapping_mul(7);
    }
    raw
}

fn fake_public_key(seed: u8) -> String {
    fleet_api::envelope::b64(&fake_public_key_raw(seed))
}

/// A `Sealed` value with the shape admission requires: non-empty ciphertext and no
/// duplicate recipients. The bytes are opaque to the control plane by design, which is
/// what lets the corpus carry a Secret without any Enclave key in play.
fn fake_sealed(seed: u8) -> serde_json::Value {
    serde_json::json!({
        "ciphertext": fleet_api::envelope::b64(&[seed; 48]),
        "nonce": fleet_api::envelope::b64(&[seed.wrapping_add(1); 12]),
        "recipients": [{
            "id": "node:corpus-holder",
            "eph_pub": fake_public_key(seed),
            "wrapped_dek": fleet_api::envelope::b64(&[seed.wrapping_add(2); 40]),
            "key_id": fleet_api::envelope::key_fingerprint(&fake_public_key_raw(seed)),
        }]
    })
}

/// Seed one object of every kind. Returns the number of objects that should appear in a
/// snapshot (i.e. excluding the two deliberately-excluded kinds).
pub async fn seed(cp: &str) -> Result<usize> {
    // The namespace first: everything below lands inside it.
    create(
        cp,
        "namespaces",
        "default",
        serde_json::json!({ "kind": "Namespace", "metadata": { "name": NAMESPACE }, "spec": {} }),
    )
    .context("seed Namespace")?;

    // A Config and a Secret, both mounted by the App below, so the corpus carries a
    // realistic reference graph rather than isolated objects.
    create(
        cp,
        "configs",
        NAMESPACE,
        serde_json::json!({
            "kind": "Config",
            "metadata": { "name": "corpus-config", "labels": { "corpus": "true" } },
            "spec": { "data": { "greeting": "hello", "app.conf": "mode = production\n" } }
        }),
    )?;
    create(
        cp,
        "secrets",
        NAMESPACE,
        serde_json::json!({
            "kind": "Secret",
            "metadata": { "name": "corpus-secret", "labels": { "corpus": "true" } },
            "spec": { "data": { "token": fake_sealed(11), "password": fake_sealed(29) } }
        }),
    )?;

    // The App, mounting both, with a managed volume set to `retain` — the reclaim policy
    // is a spec field whose loss would silently change data lifecycle on the far side.
    //
    // **Zero replicas on purpose.** This App exists to carry a rich *spec* across a
    // migration, not to run: a mock agent has no Secure Enclave, so a replica mounting a
    // Secret can never be delivered one and would sit pending forever — inflating the
    // desired-replica count the drill's own convergence checks compare against, and
    // logging a delivery failure on every reconcile. The spec migrates and is verified
    // either way; scheduling it would only add noise the corpus is not testing.
    create(
        cp,
        "apps",
        NAMESPACE,
        serde_json::json!({
            "kind": "App",
            "metadata": {
                "name": "corpus-app",
                "labels": { "corpus": "true" },
                "annotations": { "note": "seeded by the migration drill" }
            },
            "spec": {
                "image": "mock:1",
                "replicas": 0,
                "ports": [8080],
                "networks": ["corpus-net"],
                "resources": { "cpu": 0.25, "memory": 134217728u64 },
                "volumes": [
                    { "name": "data", "source": { "managed": { "reclaim": "retain" } } },
                    { "name": "settings", "source": { "config": { "name": "corpus-config" } } },
                    { "name": "creds", "source": { "secret": { "name": "corpus-secret" } } }
                ]
            }
        }),
    )?;

    // A Network carries its allocated CIDR in **status**, not spec — so it is the kind
    // that proves a status-bearing object migrates intact. A spec-only comparison would
    // call an empty-CIDR Network a perfect match.
    create(
        cp,
        "networks",
        NAMESPACE,
        serde_json::json!({
            "kind": "Network",
            "metadata": { "name": "corpus-net" },
            "spec": {},
            "status": { "cidr": "127.30.199.0/24" }
        }),
    )?;
    create(
        cp,
        "services",
        NAMESPACE,
        serde_json::json!({
            "kind": "Service",
            "metadata": { "name": "corpus-svc" },
            "spec": { "app": "corpus-app", "ports": [8080] }
        }),
    )?;
    create(
        cp,
        "ingresses",
        NAMESPACE,
        serde_json::json!({
            "kind": "Ingress",
            "metadata": { "name": "corpus-ingress" },
            "spec": { "port": 9090, "service": "corpus-svc" }
        }),
    )?;
    create(
        cp,
        "networkpolicies",
        NAMESPACE,
        serde_json::json!({
            "kind": "NetworkPolicy",
            "metadata": { "name": "corpus-policy" },
            "spec": { "target": "corpus-app", "allow_from": ["corpus-app"] }
        }),
    )?;
    create(
        cp,
        "volumes",
        NAMESPACE,
        serde_json::json!({
            "kind": "Volume",
            "metadata": { "name": "corpus-app-data" },
            "spec": { "app": "corpus-app", "volume": "data", "reclaim": "retain", "type": "local" },
            "status": { "phase": "Bound" }
        }),
    )?;

    // Cluster-scoped: a Trustee is the recovery path for Secrets, and restore skips it
    // unless asked — the drill checks that too.
    create(
        cp,
        "trustees",
        "default",
        serde_json::json!({
            "kind": "Trustee",
            "metadata": { "name": "corpus-trustee" },
            "spec": { "public_key": fake_public_key(101), "description": "migration drill" }
        }),
    )?;

    // The custom kind, then an instance of it once the server has registered the route.
    create(
        cp,
        "resourcedefinitions",
        "default",
        serde_json::json!({
            "kind": "ResourceDefinition",
            "metadata": { "name": CUSTOM_PLURAL },
            "spec": { "kind": CUSTOM_KIND, "plural": CUSTOM_PLURAL, "namespaced": true }
        }),
    )?;
    anyhow::ensure!(
        await_kind(cp, CUSTOM_PLURAL).await,
        "the control plane never registered the {CUSTOM_PLURAL} kind, so the corpus \
         cannot carry a custom resource"
    );
    create(
        cp,
        CUSTOM_PLURAL,
        NAMESPACE,
        serde_json::json!({
            "kind": CUSTOM_KIND,
            "metadata": { "name": "corpus-widget", "labels": { "corpus": "true" } },
            "spec": { "size": "large", "replicas": 3 }
        }),
    )?;

    // Deliberately excluded from snapshots — seeded so the exclusion is asserted, not
    // assumed. An Event is created through the generic API; a JoinTicket is minted by
    // its own endpoint, so it is left to the drill's ticket check rather than forced here.
    create(
        cp,
        "events",
        NAMESPACE,
        serde_json::json!({
            "kind": "Event",
            "metadata": { "name": "corpus-event" },
            "spec": {},
            "status": { "reason": "CorpusSeeded", "message": "should not migrate" }
        }),
    )?;

    // Namespace, Config, Secret, App, Network, Service, Ingress, NetworkPolicy, Volume,
    // Trustee, ResourceDefinition, Widget — the Event is excluded by design.
    Ok(12)
}

/// Poll `/api/v1/kinds` until the server serves `plural`. A ResourceDefinition is
/// reconciled by a leader-gated controller, so the route does not exist the instant the
/// RD is accepted.
pub async fn await_kind(cp: &str, plural: &str) -> bool {
    for _ in 0..80 {
        if kinds(cp).iter().any(|k| k == plural) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// The plurals a control plane currently serves.
pub fn kinds(cp: &str) -> Vec<String> {
    let Ok(r) = agent().get(&format!("{cp}/api/v1/kinds")).call() else {
        return Vec::new();
    };
    r.into_json::<Vec<fleet_api::kinds::KindInfo>>()
        .map(|ks| ks.into_iter().map(|k| k.plural).collect())
        .unwrap_or_default()
}
