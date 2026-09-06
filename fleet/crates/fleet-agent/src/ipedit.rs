// SPDX-License-Identifier: MIT

//! Rewrite an address of an IPv4 packet in place.
//!
//! Used on the overlay's egress path to stamp a sandbox's own address onto traffic that left
//! the workload without it (see [`crate::flowattr`] for why that happens and how the owner is
//! identified).
//!
//! The checksums are patched **incrementally** rather than recomputed. Not for speed — for
//! correctness: recomputing a transport checksum means summing the whole payload, and the
//! payload here is whatever the workload sent. If any of it were malformed or truncated on
//! the way in, a recompute would quietly produce a *valid* checksum over corrupt data and
//! forward it as sound. An incremental patch adjusts only for the bytes actually changed, so
//! a packet that arrived with a bad checksum still has a bad one when it leaves, and the
//! endpoint that should reject it still does.
//!
//! Method is RFC 1624 eqn. 3: `HC' = ~(~HC + ~m + m')`.

use std::net::Ipv4Addr;

/// Ones-complement sum of a byte slice, big-endian 16-bit words.
fn ones_sum(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < bytes.len() {
        sum += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
        i += 2;
    }
    if i < bytes.len() {
        sum += (bytes[i] as u32) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Patch a checksum that covered `old` so it covers `new` instead.
fn patch(checksum: u16, old: &[u8], new: &[u8]) -> u16 {
    let sum = (!checksum) as u32 + (!fold(ones_sum(old))) as u32 + fold(ones_sum(new)) as u32;
    !fold(sum)
}

/// Where the IPv4 header ends, or `None` if this isn't a well-formed IPv4 packet whose header
/// fits in `pkt`.
fn ihl(pkt: &[u8]) -> Option<usize> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let n = ((pkt[0] & 0x0f) as usize) * 4;
    if n < 20 || n > pkt.len() {
        return None;
    }
    Some(n)
}

/// The protocol and source port of an IPv4 packet, if it carries TCP or UDP.
///
/// A packet that is fragmented anywhere but the first fragment has no transport header to
/// read, so it yields `None` — the caller cannot identify such a flow and must not guess.
pub fn proto_and_source_port(pkt: &[u8]) -> Option<(u8, u16)> {
    let hlen = ihl(pkt)?;
    // Bits 0-12 of the fragment field are the offset; non-zero means this is a continuation.
    let frag_offset = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
    if frag_offset != 0 {
        return None;
    }
    let proto = pkt[9];
    if proto != crate::flowattr::IPPROTO_TCP && proto != crate::flowattr::IPPROTO_UDP {
        return None;
    }
    if pkt.len() < hlen + 4 {
        return None;
    }
    Some((proto, u16::from_be_bytes([pkt[hlen], pkt[hlen + 1]])))
}

/// The source address of an IPv4 packet.
pub fn source(pkt: &[u8]) -> Option<Ipv4Addr> {
    ihl(pkt)?;
    Some(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]))
}

/// The destination address of an IPv4 packet.
pub fn dest(pkt: &[u8]) -> Option<Ipv4Addr> {
    ihl(pkt)?;
    Some(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]))
}

/// What a packet says about being part of a fragmented datagram.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fragment {
    /// The datagram's identification field — what ties its fragments together, along with the
    /// addresses and protocol.
    pub id: u16,
    /// Offset within the original datagram, in 8-byte units. Zero for the first fragment, and
    /// for a datagram that was never fragmented.
    pub offset: u16,
    /// More-fragments flag: another piece follows.
    pub more: bool,
}

impl Fragment {
    /// Is this a piece of a larger datagram, rather than a whole one?
    pub fn is_part(&self) -> bool {
        self.offset != 0 || self.more
    }

    /// A continuation — a piece with no transport header, and therefore no ports to identify
    /// the flow with.
    pub fn is_continuation(&self) -> bool {
        self.offset != 0
    }
}

/// Read the fragmentation fields.
pub fn fragment(pkt: &[u8]) -> Option<Fragment> {
    ihl(pkt)?;
    let flags_and_offset = u16::from_be_bytes([pkt[6], pkt[7]]);
    Some(Fragment {
        id: u16::from_be_bytes([pkt[4], pkt[5]]),
        offset: flags_and_offset & 0x1fff,
        more: flags_and_offset & 0x2000 != 0,
    })
}

/// The protocol byte.
pub fn protocol(pkt: &[u8]) -> Option<u8> {
    ihl(pkt)?;
    Some(pkt[9])
}

/// The whole flow, as pf's state table also describes it.
///
/// `None` for anything without a transport header to read — a later fragment, or a protocol
/// this does not handle.
pub fn flow(pkt: &[u8]) -> Option<crate::pfstate::Flow> {
    let hlen = ihl(pkt)?;
    let (proto, sport) = proto_and_source_port(pkt)?;
    if pkt.len() < hlen + 4 {
        return None;
    }
    Some(crate::pfstate::Flow {
        proto,
        src: source(pkt)?,
        sport,
        dst: dest(pkt)?,
        dport: u16::from_be_bytes([pkt[hlen + 2], pkt[hlen + 3]]),
    })
}

/// Replace the source address, fixing every checksum that covered it.
///
/// Returns `false` if the packet isn't one this can safely edit, leaving it untouched.
///
/// A UDP checksum of zero means "not computed", which is legal over IPv4 and must stay zero:
/// patching it would turn an unchecked datagram into one claiming a checksum it never had.
/// The all-ones case is the other direction — a genuine UDP checksum that computes to zero is
/// transmitted as `0xffff`, so it is patched like any other.
pub fn set_source(pkt: &mut [u8], new: Ipv4Addr) -> bool {
    set_address(pkt, new, 12)
}

/// Restore the destination on replies to a source-translated flow.
pub fn set_dest(pkt: &mut [u8], new: Ipv4Addr) -> bool {
    set_address(pkt, new, 16)
}

fn set_address(pkt: &mut [u8], new: Ipv4Addr, offset: usize) -> bool {
    let Some(hlen) = ihl(pkt) else {
        return false;
    };
    let old: [u8; 4] = pkt[offset..offset + 4].try_into().unwrap();
    let new_bytes = new.octets();
    if old == new_bytes {
        return true;
    }

    let hc = u16::from_be_bytes([pkt[10], pkt[11]]);
    let patched = patch(hc, &old, &new_bytes);
    pkt[10..12].copy_from_slice(&patched.to_be_bytes());

    // The transport checksum covers a pseudo-header containing the source address, so it
    // moves too — but only on an unfragmented packet, where the header is actually present.
    let frag_offset = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
    if frag_offset == 0 {
        let proto = pkt[9];
        let off = match proto {
            crate::flowattr::IPPROTO_TCP => Some(hlen + 16),
            crate::flowattr::IPPROTO_UDP => Some(hlen + 6),
            _ => None,
        };
        if let Some(off) = off {
            if off + 2 <= pkt.len() {
                let cur = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
                let skip = proto == crate::flowattr::IPPROTO_UDP && cur == 0;
                if !skip {
                    let p = patch(cur, &old, &new_bytes);
                    let p = if proto == crate::flowattr::IPPROTO_UDP && p == 0 {
                        0xffff
                    } else {
                        p
                    };
                    pkt[off..off + 2].copy_from_slice(&p.to_be_bytes());
                }
            }
        }
    }

    pkt[offset..offset + 4].copy_from_slice(&new_bytes);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a UDP packet with correct IP and UDP checksums.
    fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, body: &[u8]) -> Vec<u8> {
        let udp_len = 8 + body.len();
        let mut p = vec![0u8; 20 + udp_len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
        p[8] = 64;
        p[9] = crate::flowattr::IPPROTO_UDP;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let hc = !fold(ones_sum(&p[..20]));
        p[10..12].copy_from_slice(&hc.to_be_bytes());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        p[28..].copy_from_slice(body);
        let ck = udp_checksum(&p);
        p[26..28].copy_from_slice(&ck.to_be_bytes());
        p
    }

    /// Full UDP checksum from scratch — the independent reference the incremental patch is
    /// checked against. If both used the same method a shared mistake would pass.
    fn udp_checksum(p: &[u8]) -> u16 {
        let udp = &p[20..];
        let mut sum = ones_sum(&p[12..20]); // pseudo-header: src + dst
        sum += crate::flowattr::IPPROTO_UDP as u32;
        sum += udp.len() as u32;
        let mut body = udp.to_vec();
        body[6] = 0;
        body[7] = 0;
        sum += ones_sum(&body);
        let c = !fold(sum);
        if c == 0 {
            0xffff
        } else {
            c
        }
    }

    fn ip_checksum_ok(p: &[u8]) -> bool {
        fold(ones_sum(&p[..20])) == 0xffff
    }

    #[test]
    fn reverse_translation_preserves_header_and_transport_checksums() {
        let mut p = udp_packet(
            "100.64.9.4".parse().unwrap(),
            "100.64.5.7".parse().unwrap(),
            8080,
            42000,
            b"reply",
        );
        assert!(set_dest(&mut p, "100.64.5.1".parse().unwrap()));
        assert!(ip_checksum_ok(&p));
        assert_eq!(u16::from_be_bytes([p[26], p[27]]), udp_checksum(&p));
    }

    #[test]
    fn rewriting_source_keeps_both_checksums_valid() {
        let mut p = udp_packet(
            "100.64.5.1".parse().unwrap(),
            "100.64.9.4".parse().unwrap(),
            41000,
            8080,
            b"payload here",
        );
        assert!(ip_checksum_ok(&p));
        let before = u16::from_be_bytes([p[26], p[27]]);
        assert_eq!(before, udp_checksum(&p), "fixture built a bad checksum");

        let new: Ipv4Addr = "100.64.5.7".parse().unwrap();
        assert!(set_source(&mut p, new));

        assert_eq!(source(&p), Some(new));
        assert!(ip_checksum_ok(&p), "IP checksum wrong after rewrite");
        assert_eq!(
            u16::from_be_bytes([p[26], p[27]]),
            udp_checksum(&p),
            "UDP checksum does not match a from-scratch recompute"
        );
    }

    /// Every host octet, because the patch arithmetic carries differently depending on which
    /// bytes changed — a version that only handled one address pair would pass a single case.
    #[test]
    fn patch_agrees_with_recompute_for_every_octet() {
        for host in 2u8..=254 {
            let mut p = udp_packet(
                "100.64.5.1".parse().unwrap(),
                "100.64.9.4".parse().unwrap(),
                41000,
                8080,
                b"x",
            );
            let new = Ipv4Addr::new(100, 64, 5, host);
            assert!(set_source(&mut p, new));
            assert!(ip_checksum_ok(&p), "IP checksum wrong for host {host}");
            assert_eq!(
                u16::from_be_bytes([p[26], p[27]]),
                udp_checksum(&p),
                "UDP checksum wrong for host {host}"
            );
        }
    }

    #[test]
    fn a_udp_datagram_with_no_checksum_keeps_none() {
        let mut p = udp_packet(
            "100.64.5.1".parse().unwrap(),
            "100.64.9.4".parse().unwrap(),
            41000,
            8080,
            b"z",
        );
        p[26] = 0;
        p[27] = 0;
        assert!(set_source(&mut p, "100.64.5.9".parse().unwrap()));
        assert_eq!(
            &p[26..28],
            &[0, 0],
            "an unchecked datagram must not acquire a checksum"
        );
    }

    #[test]
    fn reads_protocol_and_source_port() {
        let p = udp_packet(
            "100.64.5.1".parse().unwrap(),
            "100.64.9.4".parse().unwrap(),
            41000,
            8080,
            b"q",
        );
        assert_eq!(
            proto_and_source_port(&p),
            Some((crate::flowattr::IPPROTO_UDP, 41000))
        );
    }

    /// A non-first fragment carries no transport header. Reading one would interpret payload
    /// bytes as a port and attribute the flow to whatever that happened to name.
    #[test]
    fn a_later_fragment_yields_no_port() {
        let mut p = udp_packet(
            "100.64.5.1".parse().unwrap(),
            "100.64.9.4".parse().unwrap(),
            41000,
            8080,
            b"q",
        );
        p[6] = 0;
        p[7] = 0x10; // fragment offset != 0
        assert_eq!(proto_and_source_port(&p), None);
    }

    /// The fields that decide whether a packet can be identified on its own, and which
    /// datagram it belongs to if not.
    #[test]
    fn reads_the_fragmentation_fields() {
        let mut p = udp_packet(
            "100.64.5.1".parse().unwrap(),
            "100.64.9.4".parse().unwrap(),
            41000,
            8080,
            b"q",
        );
        p[4..6].copy_from_slice(&0xbeefu16.to_be_bytes());

        // Unfragmented: not a part of anything, and identifiable by itself.
        let f = fragment(&p).unwrap();
        assert_eq!((f.id, f.offset, f.more), (0xbeef, 0, false));
        assert!(!f.is_part() && !f.is_continuation());

        // First fragment: a part, but still carries the transport header.
        p[6] = 0x20; // more-fragments
        p[7] = 0;
        let f = fragment(&p).unwrap();
        assert!(f.is_part() && !f.is_continuation());
        assert!(proto_and_source_port(&p).is_some());

        // A later piece: no transport header, so nothing identifies it but the datagram.
        p[6] = 0x20;
        p[7] = 0xac;
        let f = fragment(&p).unwrap();
        assert!(f.is_continuation());
        assert_eq!(f.offset, 0xac);
        assert_eq!(proto_and_source_port(&p), None);

        assert_eq!(protocol(&p), Some(crate::flowattr::IPPROTO_UDP));
        assert_eq!(
            dest(&p).map(|a| a.to_string()).as_deref(),
            Some("100.64.9.4")
        );
    }

    #[test]
    fn rejects_things_that_are_not_ipv4() {
        let mut too_short = [0u8; 12];
        assert!(!set_source(&mut too_short, "10.0.0.1".parse().unwrap()));
        assert_eq!(source(&too_short), None);
        let mut v6ish = [0x60u8; 40];
        assert!(!set_source(&mut v6ish, "10.0.0.1".parse().unwrap()));
    }
}
