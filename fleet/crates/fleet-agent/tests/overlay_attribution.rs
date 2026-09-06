// SPDX-License-Identifier: MIT

//! Root-gated end-to-end test: does an anonymous packet really leave the node carrying the
//! address of the sandbox that sent it?
//!
//! The unit tests cover the decision rule and the checksum arithmetic separately. Neither
//! shows that the pieces line up on a live tunnel — that the kernel picks the gateway address
//! for a workload which never chose one, that the flow is still resolvable by the time the
//! agent reads the packet, and that what arrives at the peer is a well-formed datagram with
//! the sender's own address on it. That is what this covers.
//!
//! A sandbox is stood in for by a forked child that drops to a uid in the sandbox range — the
//! one property that matters here, since the address is derived from the uid.
//!
//! Needs root (utun create + ifconfig + route + setuid). #[ignore] by default; run with:
//!   sudo -E cargo test -p fleet-agent --test overlay_attribution -- --ignored
//!
//! They serialize among themselves, so no `--test-threads=1` is needed.

use fleet_agent::overlay::Overlay;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

const GATEWAY: &str = "100.64.240.1";
const SANDBOX_UID: u32 = 21007; // -> 100.64.240.7
const EXPECTED_SRC: &str = "100.64.240.7";
const PEER_NET: &str = "100.64.241.0/24";
const PEER_HOST: &str = "100.64.241.9";

fn is_root() -> bool {
    unsafe { libc::getuid() == 0 }
}

mod common;

fn can_run() -> bool {
    if !is_root() {
        eprintln!("skipping: not root");
        return false;
    }
    true
}

/// Send a UDP datagram as `uid`, from a forked child.
///
/// Forked rather than threaded because the uid has to change and that is per-process. The
/// child sends and then holds the socket open for a moment: closing it immediately would
/// destroy the very thing the attribution has to look up, which is a real case but a
/// different one (covered below).
fn send_as(uid: u32, dst: &str, port: u16, hold: Duration) {
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            if libc::setgid(uid) != 0 || libc::setuid(uid) != 0 {
                libc::_exit(91);
            }
            let sock = match UdpSocket::bind("0.0.0.0:0") {
                Ok(s) => s,
                Err(_) => libc::_exit(92),
            };
            if sock.send_to(b"attribution-probe", (dst, port)).is_err() {
                libc::_exit(93);
            }
            std::thread::sleep(hold);
            libc::_exit(0);
        }
        let mut status = 0;
        libc::waitpid(pid, &mut status, 0);
    }
}

/// The same, with a payload chosen to exceed the tunnel MTU so the kernel fragments it.
fn send_big_as(uid: u32, dst: &str, port: u16, bytes: usize, hold: Duration) {
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            if libc::setgid(uid) != 0 || libc::setuid(uid) != 0 {
                libc::_exit(91);
            }
            let sock = match UdpSocket::bind("0.0.0.0:0") {
                Ok(s) => s,
                Err(_) => libc::_exit(92),
            };
            let body = vec![b'x'; bytes];
            if sock.send_to(&body, (dst, port)).is_err() {
                libc::_exit(93);
            }
            std::thread::sleep(hold);
            libc::_exit(0);
        }
        let mut status = 0;
        libc::waitpid(pid, &mut status, 0);
    }
}

/// Stand up the overlay with one peer, whose endpoint is a UDP socket this test holds — so
/// what the far side of the tunnel receives can be inspected directly.
fn with_overlay(f: impl FnOnce(&UdpSocket, &Arc<Overlay>)) {
    // Held for the whole test: the utun and the route are machine-wide, and these tests share
    // them with sibling test *binaries* that cargo runs concurrently.
    let _serial = common::lock_overlay();
    // Checked here rather than up front, and under the lock, so it describes the machine at
    // the moment this test needs it — after any previous test has given the route back.
    if common::overlay_route_taken() {
        eprintln!(
            "skipping: something already owns the overlay route (a running agent?). \
             A second overlay cannot coexist with it — stop it and re-run."
        );
        return;
    }
    let peer = UdpSocket::bind("127.0.0.1:0").expect("peer endpoint");
    peer.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    let peer_addr = peer.local_addr().unwrap();

    let overlay = Arc::new(Overlay::new(GATEWAY, 0).expect("overlay"));
    let _route = common::OverlayRoute(overlay.utun_name().to_string());
    let mut dir = BTreeMap::new();
    dir.insert(PEER_NET.to_string(), peer_addr);
    overlay.set_directory(dir);
    overlay.clone().run();
    // Load the production rules, including the quick anti-spoof block. A lone pass rule
    // would conceal the very ordering problem this test needs to detect.
    struct PolicyGuard(fleet_agent::netpolicy::NetPolicy);
    impl Drop for PolicyGuard {
        fn drop(&mut self) {
            self.0.teardown();
        }
    }
    let mut policy = PolicyGuard(fleet_agent::netpolicy::NetPolicy::new());
    policy
        .0
        .apply(
            &[],
            &BTreeMap::from([("sender".into(), vec![EXPECTED_SRC.into()])]),
            &BTreeMap::new(),
            &[fleet_agent::netpolicy::Identity {
                uid: SANDBOX_UID,
                ip: EXPECTED_SRC.into(),
            }],
            "100.64.0.0/10",
            overlay.port(),
            &BTreeMap::new(),
        )
        .unwrap();
    // pf reports state age in whole seconds; let the rule-generation ambiguity window pass.
    std::thread::sleep(Duration::from_millis(1200));
    f(&peer, &overlay);
}

fn source_of(pkt: &[u8]) -> Option<Ipv4Addr> {
    (pkt.len() >= 20).then(|| Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]))
}

/// Verify the IPv4 header checksum by summing the header — it must come out all-ones. The
/// rewrite patches this, and a peer's kernel would silently discard the packet if it were
/// wrong, so it is checked here rather than assumed.
fn ip_checksum_ok(pkt: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < 20 {
        sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
        i += 2;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16 == 0xffff
}

#[test]
#[ignore = "needs root; run: sudo -E cargo test -p fleet-agent --test overlay_attribution -- --ignored"]
fn an_uninjected_sandbox_leaves_under_its_own_address() {
    if !can_run() {
        return;
    }
    with_overlay(|peer, _overlay| {
        // No pinned source, no injected library — exactly what a workload that cannot be
        // injected into looks like on the wire.
        send_as(SANDBOX_UID, PEER_HOST, 4242, Duration::from_millis(700));

        let mut buf = [0u8; 2048];
        let (n, _) = peer.recv_from(&mut buf).expect(
            "nothing reached the peer: the packet was dropped or never routed to the tunnel",
        );
        let pkt = &buf[..n];
        assert_eq!(
            source_of(pkt).map(|a| a.to_string()).as_deref(),
            Some(EXPECTED_SRC),
            "packet left under {:?}, not the sending sandbox's address",
            source_of(pkt)
        );
        assert!(
            ip_checksum_ok(pkt),
            "the rewritten header checksum is wrong, so a peer would discard this"
        );
    });
}

/// A socket that outlives one sweep stays attributable after it closes, because the sweep saw
/// it while it was open.
///
/// This is the middle of three answers, and the cheapest of the two that survive a closed
/// socket: the live lookup is tried first, this covers anything the sweep had time to see,
/// and pf's state table (exercised by `a_send_and_exit_datagram_is_still_attributed`) covers
/// what neither could.
#[test]
#[ignore = "needs root; run: sudo -E cargo test -p fleet-agent --test overlay_attribution -- --ignored"]
fn a_live_socket_and_its_queued_datagram_remain_attributable() {
    if !can_run() {
        return;
    }
    with_overlay(|peer, _overlay| {
        peer.set_read_timeout(Some(Duration::from_millis(900)))
            .unwrap();

        // Held well past one sweep, then closed before the next send. The socket is gone when
        // the second datagram's identity is resolved, so this exercises the remembered path
        // rather than the live one.
        let mut survived = 0;
        const ROUNDS: usize = 5;
        for _ in 0..ROUNDS {
            send_as(
                SANDBOX_UID,
                PEER_HOST,
                4244,
                fleet_agent::flowattr::SWEEP_INTERVAL * 3,
            );
            let mut buf = [0u8; 2048];
            if let Ok((n, _)) = peer.recv_from(&mut buf) {
                if source_of(&buf[..n]).map(|a| a.to_string()).as_deref() == Some(EXPECTED_SRC) {
                    survived += 1;
                }
            }
        }
        assert_eq!(
            survived, ROUNDS,
            "a socket the sweep had time to see should stay attributable once it closes"
        );
    });
}

/// A datagram too big for the tunnel is fragmented, and **only the first fragment carries
/// ports**. Every fragment still has to leave under the same source, or the receiver has
/// pieces from two different senders and reassembles nothing.
///
/// The tunnel MTU is 1400, so anything larger splits — not an exotic case for UDP.
#[test]
#[ignore = "needs root; run: sudo -E cargo test -p fleet-agent --test overlay_attribution -- --ignored"]
fn every_fragment_of_one_datagram_leaves_under_the_same_source() {
    if !can_run() {
        return;
    }
    with_overlay(|peer, _overlay| {
        peer.set_read_timeout(Some(Duration::from_millis(900)))
            .unwrap();
        send_big_as(
            SANDBOX_UID,
            PEER_HOST,
            4247,
            3000,
            Duration::from_millis(700),
        );

        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok((n, _)) = peer.recv_from(&mut buf) {
            let frag_off = u16::from_be_bytes([buf[6], buf[7]]) & 0x1fff;
            let more = buf[6] & 0x20 != 0;
            seen.push((
                source_of(&buf[..n])
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
                frag_off,
                more,
            ));
        }
        eprintln!("fragments that reached the peer: {seen:?}");
        assert!(
            seen.len() > 1,
            "only {} packet(s) arrived. If that one is the FIRST fragment (offset 0, more=true) \
             then the rest were dropped as unattributable — only the first fragment carries \
             ports — and the datagram can never be reassembled",
            seen.len()
        );
        let sources: std::collections::BTreeSet<&str> =
            seen.iter().map(|(s, _, _)| s.as_str()).collect();
        assert_eq!(
            sources,
            [EXPECTED_SRC].into_iter().collect(),
            "fragments left under mixed sources {sources:?} — the receiver cannot reassemble \
             a datagram whose pieces claim different senders"
        );
    });
}

/// **The case no socket lookup can answer: a workload that sends one datagram and exits.**
///
/// Its socket is destroyed before the packet is even read off the tunnel, and no polling
/// interval is short enough to have caught it — measured at 0 out of 30 before pf's state
/// table was brought in. pf records which rule created a flow's state, that rule is per
/// sandbox, and the state outlives the socket, so the identity survives where the socket did
/// not.
#[test]
#[ignore = "needs root; run: sudo -E cargo test -p fleet-agent --test overlay_attribution -- --ignored"]
fn a_send_and_exit_datagram_is_still_attributed() {
    if !can_run() {
        return;
    }
    // pf is loaded INSIDE the overlay lock, not around it: the ruleset is machine-wide, and a
    // sibling test running concurrently would otherwise inherit an identity rule it never
    // asked for — which is exactly how this first went wrong, by making a test whose premise
    // is "nothing is attributable" quietly attributable.
    with_overlay(|peer, _overlay| {
        {
            peer.set_read_timeout(Some(Duration::from_millis(900)))
                .unwrap();
            let mut attributed = 0;
            const ROUNDS: usize = 10;
            for _ in 0..ROUNDS {
                // Zero hold: the child sends and exits, closing the socket at once.
                send_as(SANDBOX_UID, PEER_HOST, 4248, Duration::from_millis(0));
                let mut buf = [0u8; 2048];
                if let Ok((n, _)) = peer.recv_from(&mut buf) {
                    if source_of(&buf[..n]).map(|a| a.to_string()).as_deref() == Some(EXPECTED_SRC)
                    {
                        attributed += 1;
                    }
                }
            }
            eprintln!("send-and-exit, with pf identity loaded: {attributed}/{ROUNDS} attributed");
            assert_eq!(
                attributed, ROUNDS,
                "a datagram whose socket is already gone must still leave under its sandbox's \
                 address — that is the whole point of consulting pf's state table"
            );
        }
    });
}

/// The other half of the contract: a packet whose sender cannot be identified must not be
/// forwarded anonymously.
///
/// A send-and-exit datagram is that case — the socket is destroyed before anything can look
/// at it, and it was too short-lived for the sweep to have seen. Note this is *not* the same
/// as "sent by something that isn't a sandbox": the agent's own traffic is owned by root and
/// is deliberately let through under the node's address, since it impersonates nothing.
#[test]
#[ignore = "needs root; run: sudo -E cargo test -p fleet-agent --test overlay_attribution -- --ignored"]
fn traffic_with_no_identifiable_sender_does_not_leave() {
    if !can_run() {
        return;
    }
    with_overlay(|peer, overlay| {
        peer.set_read_timeout(Some(Duration::from_millis(800)))
            .unwrap();
        let before = overlay.unattributed_drops();
        send_as(SANDBOX_UID, PEER_HOST, 4243, Duration::from_millis(0));

        let mut buf = [0u8; 2048];
        let got = peer.recv_from(&mut buf);
        assert!(
            got.is_err(),
            "a packet with no identifiable sender reached the peer: {:?}",
            got.map(|(n, _)| source_of(&buf[..n]))
        );
        assert!(
            overlay.unattributed_drops() > before,
            "it was not forwarded, but nothing was counted as dropped either — so this \
             proves nothing about why"
        );
    });
}

/// The agent speaks for the node, and must keep being able to.
///
/// An Ingress whose backend is on another node is proxied from the agent's own process, as
/// root, across this tunnel. It carries the gateway address because that is what it is — the
/// node — and it has to arrive.
#[test]
#[ignore = "needs root; run: sudo -E cargo test -p fleet-agent --test overlay_attribution -- --ignored"]
fn the_agents_own_traffic_still_crosses_the_tunnel() {
    if !can_run() {
        return;
    }
    with_overlay(|peer, _overlay| {
        // Held open, so it is attributable — to root, which is not a sandbox.
        let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
        sock.send_to(b"agent-traffic", (PEER_HOST, 4246)).unwrap();

        let mut buf = [0u8; 2048];
        let (n, _) = peer
            .recv_from(&mut buf)
            .expect("the agent's own cross-node traffic was dropped");
        assert_eq!(
            source_of(&buf[..n]).map(|a| a.to_string()).as_deref(),
            Some(GATEWAY),
            "the node's own traffic must keep the node's address"
        );
    });
}

#[test]
#[ignore = "needs root; loads production pf rules and loopback aliases"]
fn private_listeners_reject_other_local_addresses_and_ipv6() {
    use std::net::TcpListener;
    use std::process::Command;
    if !can_run() {
        return;
    }
    with_overlay(|_, overlay| {
        struct Aliases;
        impl Drop for Aliases {
            fn drop(&mut self) {
                for ip in [EXPECTED_SRC, "100.64.240.8"] {
                    let _ = Command::new("ifconfig")
                        .args(["lo0", "inet", ip, "-alias"])
                        .output();
                }
            }
        }
        let _aliases = Aliases;
        for ip in [EXPECTED_SRC, "100.64.240.8"] {
            assert!(Command::new("ifconfig")
                .args(["lo0", "inet", ip, "alias"])
                .status()
                .unwrap()
                .success());
        }
        let tcp = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let _v6 = TcpListener::bind(("::1", port)).unwrap();
        let udp = UdpSocket::bind(("0.0.0.0", port)).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        let mut policy = fleet_agent::NetPolicy::new();
        policy
            .apply(
                &[],
                &BTreeMap::new(),
                &BTreeMap::new(),
                &[],
                "100.64.0.0/10",
                overlay.port(),
                &BTreeMap::from([(
                    "sender-0".into(),
                    (
                        EXPECTED_SRC.into(),
                        fleet_agent::listenport::Assignment {
                            moved: BTreeMap::from([(8080, port)]),
                        },
                    ),
                )]),
            )
            .unwrap();
        let connect = |ip: &str| {
            std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::new(ip.parse().unwrap(), port),
                Duration::from_millis(250),
            )
        };
        assert!(connect(EXPECTED_SRC).is_ok());
        for ip in ["127.0.0.1", "100.64.240.8", "::1"] {
            assert!(connect(ip).is_err(), "private listener exposed via {ip}");
        }
        let sender = UdpSocket::bind("0.0.0.0:0").unwrap();
        sender.send_to(b"own", (EXPECTED_SRC, port)).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(udp.recv_from(&mut buf).unwrap().0, 3);
        for ip in ["127.0.0.1", "100.64.240.8"] {
            sender.send_to(b"wrong", (ip, port)).unwrap();
            assert!(
                udp.recv_from(&mut buf).is_err(),
                "UDP private listener exposed via {ip}"
            );
        }
        // The enclosing guard restores pf, including on assertion failure.
    });
}

#[test]
#[ignore = "needs root; exercises a TCP handshake through production pf and the tunnel"]
fn an_uninjected_tcp_connection_receives_its_reply() {
    if !can_run() {
        return;
    }
    with_overlay(|peer, overlay| {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe {
                if libc::setgid(SANDBOX_UID) != 0 || libc::setuid(SANDBOX_UID) != 0 {
                    libc::_exit(91);
                }
                let result = std::net::TcpStream::connect_timeout(
                    &format!("{PEER_HOST}:4249").parse().unwrap(),
                    Duration::from_secs(5),
                );
                libc::_exit(if result.is_ok() { 0 } else { 92 });
            }
        }
        let mut buf = [0u8; 2048];
        let (n, _) = peer.recv_from(&mut buf).unwrap();
        assert!(n >= 40);
        assert_eq!(source_of(&buf[..n]), Some(EXPECTED_SRC.parse().unwrap()));
        let h = usize::from(buf[0] & 15) * 4;
        let sport = u16::from_be_bytes([buf[h], buf[h + 1]]);
        let seq = u32::from_be_bytes(buf[h + 4..h + 8].try_into().unwrap());
        let mut reply = vec![0u8; 40];
        reply[0] = 0x45;
        reply[2..4].copy_from_slice(&40u16.to_be_bytes());
        reply[8] = 64;
        reply[9] = 6;
        reply[12..16].copy_from_slice(&PEER_HOST.parse::<Ipv4Addr>().unwrap().octets());
        reply[16..20].copy_from_slice(&EXPECTED_SRC.parse::<Ipv4Addr>().unwrap().octets());
        reply[20..22].copy_from_slice(&4249u16.to_be_bytes());
        reply[22..24].copy_from_slice(&sport.to_be_bytes());
        reply[24..28].copy_from_slice(&100u32.to_be_bytes());
        reply[28..32].copy_from_slice(&seq.wrapping_add(1).to_be_bytes());
        reply[32] = 0x50;
        reply[33] = 0x12;
        reply[34..36].copy_from_slice(&65535u16.to_be_bytes());
        fn checksum(bytes: &[u8]) -> u16 {
            let mut sum: u32 = bytes
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32)
                .sum();
            while sum >> 16 != 0 {
                sum = (sum & 65535) + (sum >> 16);
            }
            !(sum as u16)
        }
        let ip_ck = checksum(&reply[..20]);
        reply[10..12].copy_from_slice(&ip_ck.to_be_bytes());
        let mut pseudo = reply[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        pseudo.extend_from_slice(&reply[20..]);
        let tcp_ck = checksum(&pseudo);
        reply[36..38].copy_from_slice(&tcp_ck.to_be_bytes());
        peer.send_to(&reply, ("127.0.0.1", overlay.port())).unwrap();
        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status));
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "translated SYN-ACK did not reach the original socket"
        );
    });
}
