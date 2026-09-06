// SPDX-License-Identifier: MIT

//! The node's **secrets key**: a P-256 keypair used to unwrap the data keys of `Secret`s
//! this node is entitled to (see `fleet/docs/secrets.md`).
//!
//! Deliberately **separate from the node's TLS identity** (`/var/lib/fleet/node.key`). That
//! certificate auto-renews every 90 days; if the secrets key rode along, every renewal
//! would silently invalidate every wrapped key in the cluster.
//!
//! The key is Secure-Enclave backed, which on macOS means CryptoKit, which means Swift —
//! so the actual crypto lives in the `fleet-sekeyd` helper and this module talks to it as
//! a **long-lived co-process** over a pipe. Spawning per operation would double the cost
//! (4.5ms → 9ms measured), so the process is started once and reused.
//!
//! [`SecretsKey`] is a trait so the backend is swappable: the Enclave needs specific
//! hardware and a Swift toolchain, and a software key is the fallback where either is
//! missing.

use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

/// A node's (or trustee's) secrets key. Only two operations exist, because that is all
/// the envelope scheme needs: publish a public half, and complete an ECDH.
pub trait SecretsKey: Send + Sync {
    /// This key's public half, X9.63 uncompressed (65 bytes) — what recipients wrap to.
    fn public_key(&self) -> Result<Vec<u8>>;
    /// Raw ECDH against `peer_pub`. The caller runs the result through HKDF; the KDF and
    /// its context belong with the wrapping protocol, not with the key store.
    fn ecdh(&self, peer_pub: &[u8]) -> Result<Vec<u8>>;
}

/// Where the node's key blob lives: under the fleet root, with the PKI and the tokens.
///
/// **Co-located with the backup set on purpose, because this blob is not backup-sensitive.**
/// It is an opaque `dataRepresentation` handle, not a key: the private half never leaves
/// this Mac's SEP, so the blob is inert on any other machine. A leaked backup containing it
/// decrypts nothing — the attacker would need the physical machine. Restoring one onto
/// different hardware yields a blob that will not load, which [`EnclaveKey::load_or_create`]
/// treats as "mint a fresh key and republish", and the re-wrap flow refills it.
///
/// What does the protecting is the location, not the separation: `/var/lib` is outside the
/// `/etc` carve-out a sandbox profile has to grant for name resolution and TLS, so this is
/// out of reach of sandboxed workloads. The file is 0600 inside a 0700 root.
pub fn default_key_path() -> PathBuf {
    PathBuf::from("/var/lib/fleet/node.secrets.key")
}

/// The helper binary, resolved next to the running executable first so a test or a
/// non-installed build uses the one it just built rather than whatever is on `$PATH`.
fn locate_sekeyd() -> PathBuf {
    if let Ok(p) = std::env::var("FLEET_SEKEYD") {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [dir.join("fleet-sekeyd"), dir.join("../fleet-sekeyd")] {
                if cand.is_file() {
                    return cand;
                }
            }
        }
    }
    PathBuf::from("fleet-sekeyd")
}

/// Whether the helper binary is present — used by tests in other modules to skip rather
/// than fail on a machine without a Swift toolchain.
#[doc(hidden)]
pub fn tests_helper_present() -> Option<PathBuf> {
    let p = locate_sekeyd();
    p.is_file().then_some(p)
}

/// A Secure-Enclave key, operated through a persistent `fleet-sekeyd` co-process.
pub struct EnclaveKey {
    blob: String,
    public: Vec<u8>,
    proc: Mutex<Option<Helper>>,
    bin: PathBuf,
}

struct Helper {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Helper {
    fn spawn(bin: &Path) -> Result<Self> {
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("spawning {}", bin.display()))?;
        let stdin = child.stdin.take().expect("piped");
        let stdout = BufReader::new(child.stdout.take().expect("piped"));
        Ok(Helper {
            child,
            stdin,
            stdout,
        })
    }

    /// One request, one reply line. Key material goes over the PIPE, never argv, so it
    /// cannot show up in `ps`.
    fn request(&mut self, line: &str) -> std::result::Result<String, HelperError> {
        let mut io = || -> std::io::Result<String> {
            self.stdin.write_all(line.as_bytes())?;
            self.stdin.write_all(b"\n")?;
            self.stdin.flush()?;
            let mut reply = String::new();
            if self.stdout.read_line(&mut reply)? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "fleet-sekeyd closed its output (did it crash?)",
                ));
            }
            Ok(reply)
        };
        let reply = io().map_err(|e| HelperError::Transport(e.into()))?;
        let reply = reply.trim_end();
        match reply.strip_prefix("OK ") {
            Some(rest) => Ok(rest.to_string()),
            None => Err(HelperError::Rejected(reply.to_string())),
        }
    }
}

/// Why a helper request failed — the distinction decides whether the helper gets restarted.
///
/// A `Rejected` is the helper working correctly and refusing the input (an off-curve peer
/// point, a blob that is not a key). Treating that as a crash would kill and respawn a
/// healthy process on every bad request, turning a rejected input into process churn — and
/// then retry the request the helper already answered.
#[derive(Debug)]
enum HelperError {
    Transport(anyhow::Error),
    Rejected(String),
}

impl From<HelperError> for anyhow::Error {
    fn from(e: HelperError) -> Self {
        match e {
            HelperError::Transport(e) => e,
            HelperError::Rejected(msg) => anyhow::anyhow!("fleet-sekeyd: {msg}"),
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl EnclaveKey {
    /// Load the node's key, generating and persisting one on first run.
    ///
    /// A blob that no longer works — the Mac was re-imaged, the file was truncated — is
    /// NOT fatal: mint a fresh key and carry on. The node then holds nothing it can
    /// unwrap, which the re-wrap flow repairs; refusing to start would be a worse
    /// failure, since the node could not even report its new public half.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        let bin = locate_sekeyd();
        if let Ok(blob) = std::fs::read_to_string(path) {
            let blob = blob.trim().to_string();
            match Self::with_blob(bin.clone(), blob) {
                Ok(k) => return Ok(k),
                Err(e) => tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "stored secrets key is unusable; generating a new one \
                     (this node's existing wrapped keys become junk and will be re-wrapped)"
                ),
            }
        }
        let mut helper = Helper::spawn(&bin)?;
        let out = helper
            .request("gen")
            .map_err(anyhow::Error::from)
            .context("generating a Secure Enclave key")?;
        let (blob, _pub) = out
            .split_once(' ')
            .context("fleet-sekeyd gen: malformed reply")?;
        drop(helper);
        let key = Self::with_blob(bin, blob.to_string())?;
        write_0600(path, &key.blob)?;
        tracing::info!(path = %path.display(), "generated this node's Secure Enclave secrets key");
        Ok(key)
    }

    fn with_blob(bin: PathBuf, blob: String) -> Result<Self> {
        let mut helper = Helper::spawn(&bin)?;
        // Asking for the public half doubles as the probe: a blob that will not load is
        // not a key, and finding that out here beats finding it out on first delivery.
        let public = base64_decode(&helper.request(&format!("pub {blob}"))?)
            .context("fleet-sekeyd returned a non-base64 public key")?;
        if public.len() != 65 || public[0] != 0x04 {
            bail!(
                "fleet-sekeyd returned a malformed public key ({} bytes)",
                public.len()
            );
        }
        Ok(EnclaveKey {
            blob,
            public,
            proc: Mutex::new(Some(helper)),
            bin,
        })
    }

    /// The running helper's pid, so a test can tell "still the same process" from
    /// "silently respawned". `None` when no helper is currently up.
    #[doc(hidden)]
    pub fn helper_pid(&self) -> Option<u32> {
        self.proc.lock().unwrap().as_ref().map(|h| h.child.id())
    }

    fn call(&self, line: &str) -> Result<String> {
        let mut guard = self.proc.lock().unwrap();
        // Restart once on a broken pipe: a helper that died (OOM, a stray kill) must not
        // take the agent's secret delivery down until the next agent restart. Only
        // TRANSPORT failures restart it — a rejection is the helper answering, and
        // respawning on those would let a bad input churn processes and retry a request
        // that was already refused for a reason that will not change.
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(Helper::spawn(&self.bin)?);
            }
            match guard.as_mut().unwrap().request(line) {
                Ok(v) => return Ok(v),
                Err(HelperError::Rejected(msg)) => bail!("fleet-sekeyd: {msg}"),
                Err(e) if attempt == 0 => {
                    let e = anyhow::Error::from(e);
                    tracing::warn!(error = %e, "fleet-sekeyd request failed; restarting the helper");
                    *guard = None;
                }
                Err(e) => return Err(e.into()),
            }
        }
        unreachable!("loop returns on both branches")
    }
}

impl SecretsKey for EnclaveKey {
    fn public_key(&self) -> Result<Vec<u8>> {
        Ok(self.public.clone())
    }
    fn ecdh(&self, peer_pub: &[u8]) -> Result<Vec<u8>> {
        // Check the shape BEFORE handing it to the helper. A P-256 public key is exactly
        // 65 bytes (X9.63 uncompressed, leading 0x04); anything else cannot be one. This
        // is not just tidiness: `peer_pub` reaches here from a `/rewrap` request and from
        // a delivered envelope, so without a bound a caller could push an arbitrarily
        // large blob through base64 and down the pipe, making the helper allocate a line
        // proportional to whatever was sent.
        if peer_pub.len() != 65 || peer_pub[0] != 0x04 {
            bail!(
                "peer key is not an uncompressed P-256 point ({} bytes)",
                peer_pub.len()
            );
        }
        let out = self.call(&format!("ecdh {} {}", self.blob, base64(peer_pub)))?;
        let shared =
            base64_decode(&out).context("fleet-sekeyd returned a non-base64 shared secret")?;
        if shared.len() != 32 {
            bail!(
                "fleet-sekeyd returned a {}-byte shared secret",
                shared.len()
            );
        }
        Ok(shared)
    }
}

fn write_0600(path: &Path, body: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
        // 0700 on the directory too, matching how `fleet join` provisions this root. The
        // agent can get here FIRST — a node run without the bootstrap — and this root also
        // holds the cluster CA, its private key, and the tokens. `create_dir_all` uses the
        // umask default, so without this that material would sit in a world-listable
        // directory: the files stay 0600, but their names and sizes would not.
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
    }
    std::fs::write(path, body)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

// Base64 lives in `fleet_api::envelope` — the same encoding the wire format uses. Two
// hand-rolled copies of one primitive is exactly how a subtle divergence gets in.
use fleet_api::envelope::{b64 as base64, unb64_raw as base64_decode};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_including_padding_edges() {
        for n in 0..=64usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 % 251) as u8).collect();
            let enc = base64(&data);
            assert_eq!(
                base64_decode(&enc).as_deref(),
                Some(data.as_slice()),
                "round trip failed at len {n} ({enc})"
            );
        }
        // Known vectors, so a symmetric bug in both directions can't hide.
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64_decode("Zm9vYmE=").unwrap(), b"fooba");
        assert!(base64_decode("not base64!").is_none());
    }

    /// Skip on a machine where the helper hasn't been built, rather than failing a suite
    /// for a missing Swift toolchain.
    fn helper() -> Option<PathBuf> {
        let p = locate_sekeyd();
        if !p.is_file() {
            // Say so out loud: a silently-skipped suite reads as a passing suite, and
            // these are the tests that guard key identity.
            eprintln!(
                "SKIPPING Secure Enclave tests: no fleet-sekeyd at {} (run `make sekeyd`)",
                p.display()
            );
            return None;
        }
        Some(p)
    }

    /// The property the whole design rests on: a key persisted as a blob, reloaded in a
    /// FRESH process, must be the SAME key. `SecKeyCreateWithData` fails this silently
    /// (it returns success with a different key), which is exactly why the Enclave goes
    /// through CryptoKit — so assert identity, not merely that the calls succeed.
    #[test]
    fn a_persisted_key_reloads_as_the_same_key() {
        let Some(bin) = helper() else { return };
        let dir = std::env::temp_dir().join(format!("fleet-sekey-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let path = dir.join("node.secrets.key");

        let k1 = EnclaveKey::load_or_create(&path).unwrap();
        let pub1 = k1.public_key().unwrap();
        assert_eq!(pub1.len(), 65, "X9.63 uncompressed P-256");
        assert_eq!(pub1[0], 0x04);

        // A peer to agree with, and the shared secret before the reload.
        let peer = {
            let mut h = Helper::spawn(&bin).unwrap();
            let out = h.request("gen").unwrap();
            base64_decode(out.split_once(' ').unwrap().1).unwrap()
        };
        let ss1 = k1.ecdh(&peer).unwrap();
        assert_eq!(ss1.len(), 32);
        drop(k1);

        // Reload from disk in a brand-new helper process — what a restarted agent does.
        let k2 = EnclaveKey::load_or_create(&path).unwrap();
        assert_eq!(
            k2.public_key().unwrap(),
            pub1,
            "reload produced a DIFFERENT key"
        );
        assert_eq!(
            k2.ecdh(&peer).unwrap(),
            ss1,
            "reload produced a different shared secret"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A REFUSED request must leave the helper running. The helper rejects an off-curve
    /// point (CryptoKit validates it) with an ERR — that is the process working, not
    /// dying. Restarting on it would respawn a healthy process for every bad input and
    /// retry a request whose answer cannot change, so assert on the pid rather than on
    /// "the next call happened to work" — a respawn would satisfy that too.
    #[test]
    fn a_refused_request_does_not_restart_the_helper() {
        let Some(_) = helper() else { return };
        let dir = std::env::temp_dir().join(format!("fleet-sekeyerr-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let k = EnclaveKey::load_or_create(&dir.join("a.key")).unwrap();
        let before = k.helper_pid();

        // 65 bytes, leading 0x04 — so it clears the shape check in `ecdh` and actually
        // reaches the helper — but not a point on P-256.
        let mut bogus = vec![0u8; 65];
        bogus[0] = 0x04;
        assert!(
            k.ecdh(&bogus).is_err(),
            "an off-curve point must not produce a shared secret"
        );
        assert_eq!(
            k.helper_pid(),
            before,
            "the helper was restarted for a request it merely refused"
        );

        // And it is still usable afterwards.
        let peer = EnclaveKey::load_or_create(&dir.join("b.key")).unwrap();
        assert_eq!(k.ecdh(&peer.public_key().unwrap()).unwrap().len(), 32);
        assert_eq!(k.helper_pid(), before, "the helper was restarted");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Two nodes must agree on the same secret from opposite sides — the property the
    /// wrap/unwrap of a data key depends on.
    #[test]
    fn two_keys_agree_on_the_same_shared_secret() {
        let Some(_) = helper() else { return };
        let dir = std::env::temp_dir().join(format!("fleet-sekey2-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let a = EnclaveKey::load_or_create(&dir.join("a.key")).unwrap();
        let b = EnclaveKey::load_or_create(&dir.join("b.key")).unwrap();
        assert_ne!(
            a.public_key().unwrap(),
            b.public_key().unwrap(),
            "distinct keys"
        );
        assert_eq!(
            a.ecdh(&b.public_key().unwrap()).unwrap(),
            b.ecdh(&a.public_key().unwrap()).unwrap(),
            "ECDH must be symmetric or nothing can be unwrapped"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A helper that dies mid-life must not take secret delivery down until the agent
    /// restarts — the agent respawns it and carries on.
    #[test]
    fn a_crashed_helper_is_respawned() {
        let Some(_) = helper() else { return };
        let dir = std::env::temp_dir().join(format!("fleet-sekey3-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let k = EnclaveKey::load_or_create(&dir.join("k.key")).unwrap();
        let peer = k.public_key().unwrap();
        let before = k.ecdh(&peer).unwrap();

        // Kill the co-process out from under it.
        {
            let mut g = k.proc.lock().unwrap();
            if let Some(h) = g.as_mut() {
                let _ = h.child.kill();
                let _ = h.child.wait();
            }
        }
        assert_eq!(
            k.ecdh(&peer).unwrap(),
            before,
            "must respawn and still agree"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Errors must surface as errors, never as a plausible-looking value.
    #[test]
    fn a_malformed_peer_key_is_an_error_not_a_wrong_answer() {
        let Some(_) = helper() else { return };
        let dir = std::env::temp_dir().join(format!("fleet-sekey4-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let k = EnclaveKey::load_or_create(&dir.join("k.key")).unwrap();
        assert!(
            k.ecdh(&[0u8; 65]).is_err(),
            "a non-curve point must be refused"
        );
        assert!(
            k.ecdh(b"short").is_err(),
            "a truncated peer key must be refused"
        );
        // A peer key is bounded BEFORE it reaches the helper: `peer_pub` arrives from a
        // /rewrap request and from delivered envelopes, so an unbounded one would let a
        // caller size the pipe line. Rejected on shape, without spawning any work.
        let huge = vec![0x04u8; 4 << 20];
        let t = std::time::Instant::now();
        assert!(
            k.ecdh(&huge).is_err(),
            "an oversized peer key must be refused"
        );
        assert!(
            t.elapsed() < std::time::Duration::from_millis(100),
            "an oversized key should be rejected on shape, not processed"
        );
        // ... and the key still works afterwards.
        assert!(k.ecdh(&k.public_key().unwrap()).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// THE integration that the whole Secret design rests on: a DEK wrapped in Rust
    /// (ephemeral P-256 via the `p256` crate) must be unwrappable using the shared secret
    /// the **real Secure Enclave** computes. Two independent ECDH implementations have to
    /// agree byte for byte, or every secret in the cluster is undecryptable.
    #[test]
    fn a_dek_wrapped_in_rust_unwraps_with_the_enclaves_ecdh() {
        let Some(_) = helper() else { return };
        use fleet_api::envelope;
        let dir = std::env::temp_dir().join(format!("fleet-sekey-env-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let node = EnclaveKey::load_or_create(&dir.join("node.key")).unwrap();

        // Client side: seal a value and wrap the DEK for this node's PUBLIC key.
        let (mut sealed, dek) = envelope::seal(b"s3cret-value").unwrap();
        sealed.put_recipient(
            envelope::wrap_dek("node:a", &node.public_key().unwrap(), &dek).unwrap(),
        );

        // Node side: ECDH in the Enclave, then unwrap and decrypt.
        let entry = sealed.recipient("node:a").unwrap();
        let eph_pub = envelope::unb64_raw(&entry.eph_pub).unwrap();
        let shared = node.ecdh(&eph_pub).unwrap();
        let recovered = envelope::unwrap_dek(entry, &shared)
            .expect("the Enclave's ECDH must match the p256 crate's");
        assert_eq!(recovered, dek, "shared secrets diverged");
        assert_eq!(
            envelope::open(&sealed, &recovered).unwrap(),
            b"s3cret-value"
        );

        // A different node must NOT be able to unwrap it.
        let other = EnclaveKey::load_or_create(&dir.join("other.key")).unwrap();
        let wrong = other.ecdh(&eph_pub).unwrap();
        assert!(
            envelope::unwrap_dek(entry, &wrong).is_err(),
            "a node the secret was not wrapped for must not unwrap it"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The key blob must stay out of `/etc`. A sandbox profile has to grant part of `/etc`
    /// for a dynamically linked process to resolve names and verify TLS, so anything kept
    /// there is within reach of a sandboxed workload — and this file is what opens every
    /// secret delivered to this node.
    ///
    /// Asserting "not under `/etc/fleet`" would be vacuous: nothing lives there any more,
    /// so it would hold no matter where the key went, including somewhere worse. The
    /// property is the whole of `/etc`, and that it sits under the fleet root that
    /// `fleet join` provisions 0700.
    #[test]
    fn the_key_is_stored_outside_the_sandbox_reachable_tree() {
        let p = default_key_path();
        assert!(
            !p.starts_with("/etc"),
            "a sandboxed workload can reach parts of /etc; the secrets key must not be \
             there: {}",
            p.display()
        );
        assert!(
            p.starts_with("/var/lib/fleet"),
            "the key belongs under the fleet root, which is created 0700: {}",
            p.display()
        );
    }
}
