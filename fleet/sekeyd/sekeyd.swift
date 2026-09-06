// SPDX-License-Identifier: MIT

// fleet-sekeyd — Secure Enclave key operations for the fleet agent.
//
// WHY THIS EXISTS AS A SEPARATE, NON-RUST BINARY
//
// A persistent Secure Enclave key is reachable only through CryptoKit, which is Swift:
//   * Security.framework cannot export an SE private key ("export not implemented"), so
//     there is nothing to persist;
//   * storing one in the keychain instead returns errSecMissingEntitlement (-34018), and
//     the entitlement that would fix it is restricted — an ad-hoc-signed binary carrying
//     it is SIGKILLed by the kernel;
//   * CryptoKit itself reaches the SEP through PRIVATE CryptoTokenKit SPI, so
//     reimplementing it in Rust would put a security boundary on undocumented API.
// Isolating it here keeps `fleet` pure Rust, on the same fork+exec pattern the agent
// already uses for `dsbx`. See fleet/docs/secrets.md.
//
// PROTOCOL — newline-delimited, base64, over stdin/stdout. The caller keeps ONE process
// alive and pipelines requests: spawning per operation doubles the cost (4.5ms -> 9ms).
//
//   gen                            -> OK <keyBlobB64> <publicKeyB64>
//   pub  <keyBlobB64>              -> OK <publicKeyB64>
//   ecdh <keyBlobB64> <peerPubB64> -> OK <sharedSecretB64>
//   anything else / any failure  -> ERR <message>
//
// Key material travels on the PIPE and never in argv, so it cannot appear in `ps`, and no
// reply ever echoes it back. Every reply is exactly one line — enforced at the write, not
// assumed — so a desynchronised caller fails loudly rather than reading someone else's
// answer. An ERR means the request was refused, NOT that the process is unhealthy; the
// caller keeps using it.

import CryptoKit
import Foundation

/// A shared secret is raw ECDH output; the caller runs it through HKDF. Sending it out
/// unhashed is deliberate — the KDF and its context string belong with the protocol that
/// wraps keys, not with the key store.
func ecdh(_ keyBlob: String, _ peerPub: String) throws -> String {
    guard let blob = Data(base64Encoded: keyBlob) else { throw Err("key blob is not base64") }
    guard let peer = Data(base64Encoded: peerPub) else { throw Err("peer key is not base64") }
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
    let pub = try P256.KeyAgreement.PublicKey(x963Representation: peer)
    let shared = try key.sharedSecretFromKeyAgreement(with: pub)
    return shared.withUnsafeBytes { Data($0).base64EncodedString() }
}

/// Generate a fresh Enclave key. The returned blob is an opaque, machine-bound handle —
/// the private key never leaves the SEP and the blob is useless on any other Mac.
func gen() throws -> String {
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey()
    return key.dataRepresentation.base64EncodedString() + " "
        + key.publicKey.x963Representation.base64EncodedString()
}

/// Recover the public half of a stored blob. Doubles as the caller's liveness probe: a
/// blob that will not load is not a key, and finding that out at startup beats finding it
/// out on first delivery.
func pubOf(_ keyBlob: String) throws -> String {
    guard let blob = Data(base64Encoded: keyBlob) else { throw Err("key blob is not base64") }
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
    return key.publicKey.x963Representation.base64EncodedString()
}

struct Err: Error, CustomStringConvertible {
    let description: String
    init(_ d: String) { description = d }
}

// A single line may not contain a newline by construction, so one reply per request holds.
func handle(_ line: String) -> String {
    let parts = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
    do {
        switch parts.first {
        case "gen":
            return "OK " + (try gen())
        case "pub":
            guard parts.count == 2 else { return "ERR pub needs <keyBlob>" }
            return "OK " + (try pubOf(parts[1]))
        case "ecdh":
            guard parts.count == 3 else { return "ERR ecdh needs <keyBlob> <peerPub>" }
            return "OK " + (try ecdh(parts[1], parts[2]))
        case .none:
            return "ERR empty request"
        case .some:
            // The verb is NOT echoed. The only way an unknown one arrives is a
            // desynchronised caller, and the token sitting in verb position then is
            // whatever it sent — which for this protocol is usually a key blob. The
            // caller knows what it wrote; it does not need it read back.
            return "ERR unknown verb"
        }
    } catch {
        // Never echo key material back in an error.
        return "ERR \(error)"
    }
}

// Guard against SecureEnclave-less hardware up front, so a caller sees one clear failure
// at startup rather than an error on every operation.
guard SecureEnclave.isAvailable else {
    FileHandle.standardError.write("fleet-sekeyd: no Secure Enclave on this machine\n".data(using: .utf8)!)
    exit(2)
}

setvbuf(stdout, nil, _IOLBF, 0)
while let line = readLine(strippingNewline: true) {
    // Newlines are stripped rather than assumed absent. Base64 and our own messages have
    // none, but an error description comes from CryptoKit and a multi-line one would put
    // a second line on the pipe — which the caller reads as the reply to its NEXT
    // request. Making "one reply, one line" true by construction is cheaper than
    // reasoning about every string that could reach here.
    let reply = handle(line).replacingOccurrences(of: "\n", with: " ")
        .replacingOccurrences(of: "\r", with: " ")
    print(reply)
    fflush(stdout)
}
