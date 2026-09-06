// SPDX-License-Identifier: MIT

//! Envelope encryption for `Secret` — see `fleet/docs/secrets.md`.
//!
//! A secret's value is encrypted **once** with a random data key (DEK). The DEK is then
//! wrapped **separately for each recipient**, so the ciphertext is shared but every
//! recipient needs its own private key to get at it. The control plane stores both halves
//! and can unwrap neither.
//!
//! ```text
//! ciphertext = AES-256-GCM(value, DEK)
//! recipients = [ { id, eph_pub, wrapped_dek }, … ]
//! ```
//!
//! **Wrapping** (this module, on the writing client) generates an ephemeral P-256 keypair
//! per recipient, does ECDH against that recipient's public key, derives a wrapping key
//! with HKDF, and AES-GCM-encrypts the DEK under it. The ephemeral public key ships
//! alongside; the ephemeral private key is dropped immediately and never stored, so a
//! wrap cannot be undone by anything but the recipient's own private key.
//!
//! **Unwrapping** is split: the ECDH half runs wherever the recipient's private key lives
//! (for a node, inside the Secure Enclave, via `fleet-sekeyd`), and [`unwrap_dek`] takes
//! the resulting shared secret from there. This module therefore never sees a recipient's
//! private key — which is what lets the same code run on a client that holds none.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Domain separation for the two distinct uses of AES-GCM here. Without this, a wrapped
/// DEK and an encrypted value are both "AES-GCM under some key", and a confusion between
/// them would be a real attack rather than a type error.
const KDF_INFO_WRAP: &[u8] = b"fleet/secret/wrap/v1";
/// AAD on every content encryption, so the content use of AES-GCM is domain-separated from
/// the DEK-wrapping use (which authenticates the recipient id instead) — a wrapped-DEK blob
/// can't be passed off as a content ciphertext, or vice versa. Note this does NOT isolate
/// one secret's content from another's: the constant is identical across secrets. That
/// isolation comes from each secret's own random DEK — A's ciphertext won't open under B's
/// key regardless of AAD. See [`seal`].
const AAD_CONTENT: &[u8] = b"fleet/secret/content/v1";

/// One recipient's wrapped copy of the DEK.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Recipient {
    /// Who this wrap is for: `node:<name>` or `trustee:<name>`. Opaque to the crypto;
    /// it is how the agent finds its own entry.
    pub id: String,
    /// The ephemeral P-256 public key for this wrap, X9.63 uncompressed, base64.
    /// **Per-recipient, never reused** — see [`wrap_dek`].
    pub eph_pub: String,
    /// The DEK, AES-GCM-encrypted under the key derived from ECDH, base64.
    pub wrapped_dek: String,
    /// Fingerprint of the recipient's PUBLIC key this wrap was made for
    /// ([`key_fingerprint`]).
    ///
    /// A holder is identified by name, but whether its wrap still works depends on its
    /// KEY. A node that re-images regenerates its Enclave key and can no longer open
    /// anything wrapped to the old one — yet it is still the same node, still live, still
    /// listed as a holder. Without this the controller counts redundancy that has silently
    /// stopped existing, and never re-wraps to repair it.
    ///
    /// Defaults to empty for an entry written before this existed; an unknown fingerprint
    /// is treated as stale, which errs toward re-wrapping rather than toward believing a
    /// wrap that may be dead.
    #[serde(default)]
    pub key_id: String,
}

/// A short, public fingerprint of a recipient's public key — enough to tell "this wrap was
/// made for the key that recipient publishes today" from "this wrap is stale".
pub fn key_fingerprint(public_key: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(public_key);
    b64(&h.finalize()[..16])
}

/// A sealed secret: the shared ciphertext plus a wrap per recipient.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    /// AES-256-GCM ciphertext of the value, base64.
    pub ciphertext: String,
    /// The content nonce, base64. Random per seal; never reused with the same DEK.
    pub nonce: String,
    /// Who can unwrap. Order is not significant.
    #[serde(default)]
    pub recipients: Vec<Recipient>,
}

#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    #[error("{0} is not valid base64")]
    Base64(&'static str),
    #[error("{what} has the wrong length: expected {expected}, got {got}")]
    Length {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    #[error("not a valid P-256 public key")]
    BadPublicKey,
    #[error("decryption failed (wrong key, or the data was tampered with)")]
    Decrypt,
    #[error("no wrapped key for recipient {0:?}")]
    NoRecipient(String),
}

type Result<T> = std::result::Result<T, EnvelopeError>;

/// Encrypt `value` under a fresh DEK. Returns the sealed content **with no recipients** —
/// call [`wrap_dek`] per recipient and push the results.
///
/// The DEK is returned so the caller can wrap it, and it is the caller's job to drop it.
/// It is deliberately not retained anywhere: nothing in the cluster stores a DEK.
pub fn seal(value: &[u8]) -> Result<(Sealed, [u8; 32])> {
    let mut dek = [0u8; 32];
    let mut nonce = [0u8; 12];
    fill_random(&mut dek);
    fill_random(&mut nonce);
    let cipher = Aes256Gcm::new_from_slice(&dek).expect("32-byte key");
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: value,
                aad: AAD_CONTENT,
            },
        )
        .map_err(|_| EnvelopeError::Decrypt)?;
    Ok((
        Sealed {
            ciphertext: b64(&ct),
            nonce: b64(&nonce),
            recipients: Vec::new(),
        },
        dek,
    ))
}

/// Decrypt a sealed value with an unwrapped DEK.
pub fn open(sealed: &Sealed, dek: &[u8; 32]) -> Result<Vec<u8>> {
    let ct = unb64(&sealed.ciphertext, "ciphertext")?;
    let nonce = unb64(&sealed.nonce, "nonce")?;
    if nonce.len() != 12 {
        return Err(EnvelopeError::Length {
            what: "nonce",
            expected: 12,
            got: nonce.len(),
        });
    }
    let cipher = Aes256Gcm::new_from_slice(dek).expect("32-byte key");
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: AAD_CONTENT,
            },
        )
        .map_err(|_| EnvelopeError::Decrypt)
}

/// Wrap `dek` for one recipient, given that recipient's P-256 public key (X9.63
/// uncompressed, 65 bytes).
///
/// A **fresh ephemeral keypair per recipient**, not one per secret. Reusing an ephemeral
/// across recipients would derive every wrapping key from the same ephemeral private
/// scalar, so compromising one recipient's key would expose the DEK to anyone who could
/// also observe another's wrap. The cost is one keygen per recipient; the property is
/// that wraps are independent.
pub fn wrap_dek(recipient_id: &str, recipient_pub: &[u8], dek: &[u8; 32]) -> Result<Recipient> {
    use p256::ecdh::EphemeralSecret;
    use p256::PublicKey;

    let peer =
        PublicKey::from_sec1_bytes(recipient_pub).map_err(|_| EnvelopeError::BadPublicKey)?;
    let eph = EphemeralSecret::random(&mut rand_core::OsRng);
    let eph_pub = eph.public_key().to_sec1_bytes().to_vec();
    let shared = eph.diffie_hellman(&peer);
    let kek = derive_kek(shared.raw_secret_bytes().as_slice(), &eph_pub, recipient_id);

    // A zero nonce is safe here and only here: the KEK is derived from a **fresh**
    // ephemeral scalar for this one wrap, so this (key, nonce) pair is used exactly once
    // in the lifetime of the system. Reusing the ephemeral would break that, which is why
    // it is generated per recipient above.
    let cipher = Aes256Gcm::new_from_slice(&kek).expect("32-byte key");
    let mut kek = kek;
    kek.zeroize();
    let wrapped = cipher
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: dek.as_slice(),
                aad: recipient_id.as_bytes(),
            },
        )
        .map_err(|_| EnvelopeError::Decrypt)?;
    Ok(Recipient {
        id: recipient_id.to_string(),
        eph_pub: b64(&eph_pub),
        wrapped_dek: b64(&wrapped),
        key_id: key_fingerprint(recipient_pub),
    })
}

/// Recover the DEK from a recipient entry, given the ECDH shared secret computed
/// **elsewhere** — for a node, inside the Secure Enclave. This module never holds a
/// recipient's private key.
pub fn unwrap_dek(entry: &Recipient, shared_secret: &[u8]) -> Result<[u8; 32]> {
    let eph_pub = unb64(&entry.eph_pub, "eph_pub")?;
    let wrapped = unb64(&entry.wrapped_dek, "wrapped_dek")?;
    let mut kek = derive_kek(shared_secret, &eph_pub, &entry.id);
    let cipher = Aes256Gcm::new_from_slice(&kek).expect("32-byte key");
    kek.zeroize();
    let dek = cipher
        .decrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: &wrapped,
                aad: entry.id.as_bytes(),
            },
        )
        .map_err(|_| EnvelopeError::Decrypt)?;
    dek.try_into().map_err(|v: Vec<u8>| EnvelopeError::Length {
        what: "unwrapped DEK",
        expected: 32,
        got: v.len(),
    })
}

/// The ephemeral public key and the recipient id are bound into the KDF, so a wrap is
/// tied to *this* exchange and *this* recipient. Moving a `wrapped_dek` to another
/// recipient's entry then yields a different KEK and fails to decrypt, rather than
/// quietly working.
fn derive_kek(shared_secret: &[u8], eph_pub: &[u8], recipient_id: &str) -> [u8; 32] {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(eph_pub), shared_secret);
    let mut info = KDF_INFO_WRAP.to_vec();
    info.push(0);
    info.extend_from_slice(recipient_id.as_bytes());
    let mut kek = [0u8; 32];
    hk.expand(&info, &mut kek)
        .expect("32 bytes is a valid length");
    kek
}

impl Sealed {
    /// This secret's entry for `id`, if it has one.
    pub fn recipient(&self, id: &str) -> Option<&Recipient> {
        self.recipients.iter().find(|r| r.id == id)
    }
    /// Recipient ids currently able to unwrap — the holder set.
    /// **Deduplicated.** `put_recipient` keeps the list a set, but a `Sealed` can also
    /// arrive as hand-written JSON, and the holder controller and `fleet drain` both count
    /// what this returns — a repeated id would report redundancy that does not exist.
    pub fn holders(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.recipients.iter().map(|r| r.id.as_str()).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
    /// Whether any recipient id appears more than once — which would make "which wrap is
    /// current?" ambiguous. Checked at admission so a crafted object is refused rather
    /// than quietly resolving to whichever entry happens to be first.
    pub fn has_duplicate_recipients(&self) -> bool {
        let mut ids: Vec<&str> = self.recipients.iter().map(|r| r.id.as_str()).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        ids.len() != before
    }
    /// Add or replace the wrap for a recipient. Replacing rather than appending keeps the
    /// list a set: two entries for one id would make "which wrap is current?" ambiguous.
    pub fn put_recipient(&mut self, r: Recipient) {
        match self.recipients.iter_mut().find(|x| x.id == r.id) {
            Some(slot) => *slot = r,
            None => self.recipients.push(r),
        }
    }
    /// Drop a recipient's wrap — how a node stops being a holder.
    pub fn remove_recipient(&mut self, id: &str) -> bool {
        let before = self.recipients.len();
        self.recipients.retain(|r| r.id != id);
        self.recipients.len() != before
    }
}

fn fill_random(buf: &mut [u8]) {
    use rand_core::RngCore;
    rand_core::OsRng.fill_bytes(buf);
}

// ---- base64 ----

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn unb64_raw(s: &str) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for ch in s.bytes() {
        if ch == b'=' || ch == b'\n' || ch == b'\r' {
            continue;
        }
        let v = B64.iter().position(|&c| c == ch)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn unb64(s: &str, what: &'static str) -> Result<Vec<u8>> {
    unb64_raw(s).ok_or(EnvelopeError::Base64(what))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdh::EphemeralSecret;

    /// A stand-in for a recipient's key. In production the private half is a node's or a
    /// trustee's Secure Enclave key and only the ECDH result crosses into this module.
    struct TestRecipient {
        secret: EphemeralSecret,
        public: Vec<u8>,
    }
    impl TestRecipient {
        fn new() -> Self {
            let secret = EphemeralSecret::random(&mut rand_core::OsRng);
            let public = secret.public_key().to_sec1_bytes().to_vec();
            Self { secret, public }
        }
        /// What `fleet-sekeyd` does for a node.
        fn ecdh(&self, eph_pub_b64: &str) -> Vec<u8> {
            let eph = p256::PublicKey::from_sec1_bytes(&unb64_raw(eph_pub_b64).unwrap()).unwrap();
            self.secret
                .diffie_hellman(&eph)
                .raw_secret_bytes()
                .as_slice()
                .to_vec()
        }
    }

    #[test]
    fn a_recipient_can_open_what_was_sealed_for_it() {
        let r = TestRecipient::new();
        let (mut sealed, dek) = seal(b"hunter2").unwrap();
        sealed.put_recipient(wrap_dek("node:a", &r.public, &dek).unwrap());

        let entry = sealed.recipient("node:a").unwrap();
        let got = unwrap_dek(entry, &r.ecdh(&entry.eph_pub)).unwrap();
        assert_eq!(got, dek);
        assert_eq!(open(&sealed, &got).unwrap(), b"hunter2");
    }

    #[test]
    fn a_different_recipient_cannot_open_it() {
        let (a, b) = (TestRecipient::new(), TestRecipient::new());
        let (mut sealed, dek) = seal(b"hunter2").unwrap();
        sealed.put_recipient(wrap_dek("node:a", &a.public, &dek).unwrap());
        let entry = sealed.recipient("node:a").unwrap();
        // B does the exchange with the same ephemeral key — a different shared secret.
        assert!(unwrap_dek(entry, &b.ecdh(&entry.eph_pub)).is_err());
    }

    /// The recipient id is bound into the KDF, so lifting a wrap into someone else's
    /// entry must fail rather than quietly work.
    #[test]
    fn a_wrap_cannot_be_moved_to_another_recipient() {
        let a = TestRecipient::new();
        let (_, dek) = seal(b"x").unwrap();
        let mut wrap = wrap_dek("node:a", &a.public, &dek).unwrap();
        let shared = a.ecdh(&wrap.eph_pub);
        assert!(unwrap_dek(&wrap, &shared).is_ok());

        wrap.id = "node:attacker".into();
        assert!(
            unwrap_dek(&wrap, &shared).is_err(),
            "a wrap relabelled for another recipient must not unwrap"
        );
    }

    /// **The migration-onto-new-hardware recovery**, at the layer that has to make it work.
    ///
    /// A Secret migrates to a new cluster as ciphertext plus wraps addressed to the OLD
    /// cluster's machines. None of those Enclave keys exist on the new nodes, so no node can
    /// open it and no node can re-wrap it for another — the holder controller has nothing to
    /// ask. A trustee is the only way out, because its wrap opens with a key on an operator
    /// device rather than on a machine that is gone.
    ///
    /// This is what `fleet trustee reseed` performs, and the property it depends on: the
    /// trustee's wrap alone is sufficient to re-establish a node holder from scratch.
    #[test]
    fn a_trustee_can_reseed_a_secret_onto_nodes_that_never_held_it() {
        let old_node = TestRecipient::new();
        let trustee = TestRecipient::new();
        let new_node = TestRecipient::new();

        // Sealed in the source cluster, wrapped for a node there and for the trustee.
        let (mut sealed, dek) = seal(b"connection-string").unwrap();
        sealed.put_recipient(wrap_dek("node:old-a", &old_node.public, &dek).unwrap());
        sealed.put_recipient(wrap_dek("trustee:laptop-a", &trustee.public, &dek).unwrap());

        // It arrives on new hardware. The new node holds no wrap at all — this is the
        // deadlock, and it must be a real one or the test proves nothing.
        assert!(
            sealed.recipient("node:new-b").is_none(),
            "the new node must start with no wrap, or there is no recovery to perform"
        );

        // Reseed: the trustee unwraps with its own entry and wraps for the new node. The
        // old node's key is never used — it is gone.
        let mine = sealed.recipient("trustee:laptop-a").unwrap();
        let recovered = unwrap_dek(mine, &trustee.ecdh(&mine.eph_pub)).unwrap();
        sealed.put_recipient(wrap_dek("node:new-b", &new_node.public, &recovered).unwrap());

        // The new node can now open the value, with no help from the source cluster.
        let entry = sealed.recipient("node:new-b").unwrap();
        let node_dek = unwrap_dek(entry, &new_node.ecdh(&entry.eph_pub)).unwrap();
        assert_eq!(open(&sealed, &node_dek).unwrap(), b"connection-string");

        // And the old holder is still listed but irrelevant: recovery did not depend on it.
        assert!(sealed.holders().contains(&"node:old-a"));
    }

    /// Without a trustee wrap there is no recovery — the ciphertext is intact and
    /// permanently unreadable. This is the case `fleet trustee reseed` reports rather than
    /// papering over, and the reason enrolling a trustee has to happen BEFORE a migration.
    #[test]
    fn a_secret_with_no_surviving_holder_cannot_be_reseeded() {
        let old_node = TestRecipient::new();
        let stranger = TestRecipient::new();
        let (mut sealed, dek) = seal(b"unrecoverable").unwrap();
        sealed.put_recipient(wrap_dek("node:old-a", &old_node.public, &dek).unwrap());

        // A device that was never a recipient cannot open the only wrap there is.
        let entry = sealed.recipient("node:old-a").unwrap();
        assert!(unwrap_dek(entry, &stranger.ecdh(&entry.eph_pub)).is_err());
        assert!(sealed.recipient("trustee:laptop-a").is_none());
    }

    /// Content is bound to its own AAD, so a ciphertext cannot be presented under a
    /// different envelope. Tampering must be detected, not silently decrypted.
    #[test]
    fn tampering_is_detected() {
        let r = TestRecipient::new();
        let (mut sealed, dek) = seal(b"value").unwrap();
        sealed.put_recipient(wrap_dek("node:a", &r.public, &dek).unwrap());

        let mut bad = sealed.clone();
        let mut ct = unb64_raw(&bad.ciphertext).unwrap();
        ct[0] ^= 0x01;
        bad.ciphertext = b64(&ct);
        assert!(open(&bad, &dek).is_err(), "a flipped bit must fail the tag");

        let mut bad2 = sealed.clone();
        bad2.nonce = b64(&[0u8; 12]);
        assert!(open(&bad2, &dek).is_err(), "a swapped nonce must fail");
    }

    /// Each wrap gets its own ephemeral scalar. If they were shared, one recipient's
    /// compromise would weaken the others.
    #[test]
    fn every_recipient_gets_a_distinct_ephemeral_key() {
        let (_, dek) = seal(b"x").unwrap();
        let rs: Vec<_> = (0..5).map(|_| TestRecipient::new()).collect();
        let wraps: Vec<_> = rs
            .iter()
            .enumerate()
            .map(|(i, r)| wrap_dek(&format!("node:{i}"), &r.public, &dek).unwrap())
            .collect();
        let mut seen: Vec<&str> = wraps.iter().map(|w| w.eph_pub.as_str()).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), wraps.len(), "ephemeral keys must not repeat");
        // ... and every recipient still opens its own.
        for (i, (r, w)) in rs.iter().zip(&wraps).enumerate() {
            assert_eq!(
                unwrap_dek(w, &r.ecdh(&w.eph_pub)).unwrap(),
                dek,
                "recipient {i}"
            );
        }
    }

    /// Two seals of the same value must not produce the same ciphertext — otherwise the
    /// store would leak which secrets share a value.
    #[test]
    fn sealing_twice_gives_different_ciphertext() {
        let (a, _) = seal(b"same value").unwrap();
        let (b, _) = seal(b"same value").unwrap();
        assert_ne!(a.ciphertext, b.ciphertext);
        assert_ne!(a.nonce, b.nonce);
    }

    /// `put_recipient` keeps the list a set, but a `Sealed` can also arrive as JSON. The
    /// holder controller and `fleet drain` count what `holders()` returns, so a repeated
    /// id must not inflate it — and admission has a matching check that refuses the object
    /// outright.
    #[test]
    fn a_repeated_recipient_id_neither_inflates_holders_nor_passes_unnoticed() {
        let (mut sealed, dek) = seal(b"v").unwrap();
        let a = TestRecipient::new();
        let b = TestRecipient::new();
        sealed.recipients = vec![
            wrap_dek("node:a", &a.public, &dek).unwrap(),
            wrap_dek("node:a", &b.public, &dek).unwrap(), // same id, different key
            wrap_dek("node:c", &b.public, &dek).unwrap(),
        ];
        assert_eq!(
            sealed.holders(),
            vec!["node:a", "node:c"],
            "a repeated id must count once"
        );
        assert!(
            sealed.has_duplicate_recipients(),
            "the duplicate must still be detectable, so admission can refuse it"
        );

        let clean = {
            let mut s = seal(b"v").unwrap().0;
            s.put_recipient(wrap_dek("node:a", &a.public, &dek).unwrap());
            s
        };
        assert!(!clean.has_duplicate_recipients());
    }

    #[test]
    fn recipients_behave_as_a_set() {
        let r = TestRecipient::new();
        let (mut sealed, dek) = seal(b"x").unwrap();
        sealed.put_recipient(wrap_dek("node:a", &r.public, &dek).unwrap());
        sealed.put_recipient(wrap_dek("node:a", &r.public, &dek).unwrap());
        assert_eq!(
            sealed.recipients.len(),
            1,
            "re-wrapping replaces, never duplicates"
        );
        assert!(sealed.remove_recipient("node:a"));
        assert!(!sealed.remove_recipient("node:a"));
        assert!(sealed.recipient("node:a").is_none());
    }

    #[test]
    fn malformed_input_errors_rather_than_panicking() {
        let r = TestRecipient::new();
        let (_, dek) = seal(b"x").unwrap();
        assert!(matches!(
            wrap_dek("node:a", b"not a key", &dek),
            Err(EnvelopeError::BadPublicKey)
        ));
        let mut w = wrap_dek("node:a", &r.public, &dek).unwrap();
        w.eph_pub = "!!!not base64!!!".into();
        assert!(matches!(
            unwrap_dek(&w, &[0u8; 32]),
            Err(EnvelopeError::Base64(_))
        ));
    }
}
