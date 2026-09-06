// SPDX-License-Identifier: MIT

//! Recovering a sandbox's identity from pf's state table, after its socket is gone.
//!
//! # Why this exists
//!
//! [`crate::flowattr`] asks the kernel which process owns a socket. That only works while the
//! socket is open, and for a datagram it often is not: a workload that sends one packet and
//! exits leaves nothing to look up. Measured, **none** of 30 such datagrams were still
//! attributable by the time the packet came off the tunnel, and no amount of polling fixes
//! it — a poll cannot observe something shorter than its own interval.
//!
//! pf remembers what the socket table has already forgotten. It carries no uid (checked), but
//! every state entry records **the rule that created it**, and pf *can* match `user` on the
//! way out. So one pass rule per sandbox turns a rule index into an identity, and state
//! outlives the socket by design:
//!
//! ```text
//! rule:   @2 pass out inet from any to <overlay> user = 21003 keep state label "fleetid-21003"
//! state:  ALL udp 100.64.0.3:56590 -> 100.64.0.9:19411
//!            age 00:00:00, expires in 00:01:00, 1:1 pkts, rule 2
//! ```
//!
//! The pass sits **after** the anti-spoof block and is not `quick`, so it cannot re-open what
//! that block refuses, and any later `quick` rule still wins — pf takes the last match unless
//! one is marked quick. It grants nothing; it exists to leave a record.
//!
//! # Cost
//!
//! Both readings shell out to `pfctl`, so they are cached and only consulted on the path that
//! has already failed to find a live socket. The parsing is pure and unit-tested against real
//! output, because the output is the part that drifts.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::RwLock;
use std::time::{Duration, Instant};

/// How long a reading of pf's tables is reused once it has answered.
/// Only states created strictly after the last successful load can be mapped to the
/// current rule indices. Holding this lock also prevents a reload during a table read.
pub(crate) static RULE_EPOCH: RwLock<Option<Instant>> = RwLock::new(None);

const TTL: Duration = Duration::from_millis(200);

// A miss always re-reads, with no minimum gap. A snapshot cannot contain a flow created after
// it was taken, so trusting one for a miss makes every new flow invisible until it expires —
// measured as exactly half of a run of send-and-exit datagrams, because consecutive sends
// alternated either side of the snapshot.
//
// Re-reading per new flow is affordable because the caller only reaches here after failing to
// find a live socket, and records the miss upstream if this fails too — so a flow costs at
// most one reading, and that reading also covers every other flow pf has recorded by then.

/// A flow, as both pf and an IP header describe it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Flow {
    pub proto: u8,
    pub src: Ipv4Addr,
    pub sport: u16,
    pub dst: Ipv4Addr,
    pub dport: u16,
}

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

fn proto_num(name: &str) -> Option<u8> {
    match name {
        "tcp" => Some(PROTO_TCP),
        "udp" => Some(PROTO_UDP),
        _ => None,
    }
}

/// `1.2.3.4:567` -> the pair.
fn addr_port(s: &str) -> Option<(Ipv4Addr, u16)> {
    let (a, p) = s.rsplit_once(':')?;
    Some((a.parse().ok()?, p.parse().ok()?))
}

/// Parse `pfctl -vvss` into flow -> the index of the rule that created the state.
///
/// The `rule N` field is **not** always on the line after the header: a TCP state prints a
/// sequence-number line in between. So each header opens a record that stays open until the
/// next one, and the rule is taken from whichever line inside it carries it.
///
/// Entries whose header contains a translated address (printed with the original in
/// parentheses) are skipped rather than guessed at. Nothing on this path is translated, and
/// mistaking which of the two addresses is the real one would attribute a flow to the wrong
/// sandbox — worse than not attributing it.
pub fn parse_states(out: &str) -> HashMap<Flow, u32> {
    parse_states_since(out, None)
}

fn parse_states_since(out: &str, since: Option<Duration>) -> HashMap<Flow, u32> {
    let mut m = HashMap::new();
    let mut open: Option<Flow> = None;
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        // A header: <interface> <proto> <src> -> <dst> <state>
        if f.len() >= 5 && f[3] == "->" {
            open = None;
            if line.contains('(') {
                continue;
            }
            if let (Some(proto), Some((src, sport)), Some((dst, dport))) =
                (proto_num(f[1]), addr_port(f[2]), addr_port(f[4]))
            {
                open = Some(Flow {
                    proto,
                    src,
                    sport,
                    dst,
                    dport,
                });
            }
            continue;
        }
        if let Some(flow) = open {
            if let Some(rule) = line
                .split(',')
                .find_map(|p| p.trim().strip_prefix("rule "))
                .and_then(|r| r.trim().parse::<u32>().ok())
            {
                let age = line
                    .trim()
                    .strip_prefix("age ")
                    .and_then(|s| s.split(',').next())
                    .and_then(|s| {
                        let parts: Vec<u64> = s
                            .split(':')
                            .map(str::parse)
                            .collect::<Result<_, _>>()
                            .ok()?;
                        (parts.len() == 3).then(|| {
                            Duration::from_secs(
                                parts[0]
                                    .saturating_mul(3600)
                                    .saturating_add(parts[1].saturating_mul(60))
                                    .saturating_add(parts[2]),
                            )
                        })
                    });
                // pf prints whole seconds, so include a full second of uncertainty. Older
                // states retain indices from retired rules and must never acquire a new UID.
                if since.is_none_or(|elapsed| {
                    age.is_some_and(|age| age.saturating_add(Duration::from_secs(1)) < elapsed)
                }) {
                    m.insert(flow, rule);
                }
                open = None;
            }
        }
    }
    m
}

/// The label a sandbox's identity rule carries.
pub fn identity_label(uid: u32) -> String {
    format!("fleetid-{uid}")
}

/// Parse `pfctl -vvsr` into rule index -> the uid whose identity rule it is.
///
/// Only our own labelled rules are taken; every other rule in the ruleset is ignored, so a
/// state created by something else resolves to nothing rather than to a wrong sandbox.
pub fn parse_rule_uids(out: &str) -> BTreeMap<u32, u32> {
    let mut m = BTreeMap::new();
    for line in out.lines() {
        let Some(rest) = line.trim_start().strip_prefix('@') else {
            continue;
        };
        let Some((idx, _)) = rest.split_once(' ') else {
            continue;
        };
        let Ok(idx) = idx.parse::<u32>() else {
            continue;
        };
        // `label "fleetid-21003"`
        let Some(after) = line.split("label \"fleetid-").nth(1) else {
            continue;
        };
        let Some((uid, _)) = after.split_once('"') else {
            continue;
        };
        if let Ok(uid) = uid.parse::<u32>() {
            m.insert(idx, uid);
        }
    }
    m
}

/// One reading of pf's two tables, and when it was taken: which rule created each flow's
/// state, and which sandbox each rule belongs to.
type Tables = (HashMap<Flow, u32>, BTreeMap<u32, u32>, Instant);

/// Looks a flow up in pf's state table, cached.
#[derive(Default)]
pub struct PfState {
    cached: RwLock<Option<Tables>>,
}

impl PfState {
    pub fn new() -> Self {
        Self::default()
    }

    /// The uid behind a flow, if pf still remembers creating state for it.
    ///
    /// A remembered snapshot answers a hit outright. A **miss** is not trusted — the flow may
    /// simply be newer than the snapshot — so the tables are re-read and the question asked
    /// once more, no more often than [`MIN_REFRESH`].
    pub fn owner_uid(&self, flow: Flow) -> Option<u32> {
        if let Some(uid) = self.lookup(flow) {
            return Some(uid);
        }
        self.refresh();
        self.lookup(flow)
    }

    /// The cached answer, if there is a snapshot and it has not expired.
    fn lookup(&self, flow: Flow) -> Option<u32> {
        let epoch = RULE_EPOCH.read().unwrap();
        let c = self.cached.read().unwrap();
        let (states, rules, at) = c.as_ref()?;
        if epoch.is_none_or(|epoch| *at < epoch) || Instant::now().duration_since(*at) >= TTL {
            return None;
        }
        states.get(&flow).and_then(|r| rules.get(r)).copied()
    }

    fn refresh(&self) {
        let epoch = RULE_EPOCH.read().unwrap();
        let Some(installed) = *epoch else {
            return;
        };
        // Take elapsed time BEFORE reading states: new entries cannot appear older than
        // the current rules just because invoking pfctl itself took time.
        let elapsed = installed.elapsed();
        let (Some(s), Some(r)) = (run(&["-vvss"]), run(&["-vvsr"])) else {
            return;
        };
        *self.cached.write().unwrap() = Some((
            parse_states_since(&s, Some(elapsed)),
            parse_rule_uids(&r),
            Instant::now(),
        ));
    }
}

fn run(args: &[&str]) -> Option<String> {
    let out = Command::new("pfctl").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real output, captured from a node. The formats are what drifts, so the fixtures are
    /// verbatim rather than idealised — note the sequence-number line a TCP state prints
    /// between its header and the line carrying `rule`.
    const STATES: &str = "\
ALL udp 100.64.0.3:56590 -> 100.64.0.9:19411       SINGLE:NO_TRAFFIC
   age 00:00:00, expires in 00:01:00, 1:1 pkts, 29:56 bytes, rule 2, flowhash 0xb13b9f91
   id: c5da03000f400b00 creatorid: 82736d6f
ALL tcp 100.64.0.3:54979 -> 100.64.0.9:19511       FIN_WAIT_2:FIN_WAIT_2
   [3854789068 + 408320] wscale 6  [1076981676 + 408320] wscale 6
   age 00:00:00, expires in 00:01:30, 4:4 pkts, 220:220 bytes, rule 2, flowhash 0x95b37fae
";

    const RULES: &str = "\
@1 block drop out quick inet from ! 100.64.0.3 to 100.64.0.0/10 user = 21003 label \"fleet-antispoof-21003\"
@2 pass out inet from any to 100.64.0.0/10 user = 21003 flags S/SA keep state label \"fleetid-21003\"
@3 pass out inet from any to 100.64.0.0/10 user = 21004 flags S/SA keep state label \"fleetid-21004\"
";

    fn flow(proto: u8, sport: u16, dport: u16) -> Flow {
        Flow {
            proto,
            src: "100.64.0.3".parse().unwrap(),
            sport,
            dst: "100.64.0.9".parse().unwrap(),
            dport,
        }
    }

    #[test]
    fn old_states_cannot_be_reinterpreted_using_new_rule_indices() {
        let text = STATES.replace("age 00:00:00", "age 00:00:20");
        assert!(parse_states_since(&text, Some(Duration::from_secs(10))).is_empty());
        assert!(parse_states_since(STATES, Some(Duration::from_millis(900))).is_empty());
        assert_eq!(
            parse_states_since(STATES, Some(Duration::from_secs(2))).len(),
            2
        );
    }

    #[test]
    fn reads_both_protocols_from_real_output() {
        let s = parse_states(STATES);
        assert_eq!(s.get(&flow(PROTO_UDP, 56590, 19411)), Some(&2));
        assert_eq!(
            s.get(&flow(PROTO_TCP, 54979, 19511)),
            Some(&2),
            "a TCP state prints a sequence line before the one carrying `rule`, and the \
             record has to stay open across it"
        );
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn maps_rule_indices_to_the_sandbox_they_belong_to() {
        let r = parse_rule_uids(RULES);
        assert_eq!(r.get(&2), Some(&21003));
        assert_eq!(r.get(&3), Some(&21004));
        assert_eq!(
            r.get(&1),
            None,
            "the anti-spoof rule is not an identity rule and must not be read as one"
        );
    }

    /// The whole point: a flow resolves to the sandbox behind it.
    #[test]
    fn a_flow_resolves_to_its_sandbox() {
        let s = parse_states(STATES);
        let r = parse_rule_uids(RULES);
        let uid = s.get(&flow(PROTO_UDP, 56590, 19411)).and_then(|i| r.get(i));
        assert_eq!(uid, Some(&21003));
    }

    /// A state pf created for something that is not a sandbox must resolve to nothing, not to
    /// whichever sandbox happens to sit at that index.
    #[test]
    fn a_state_from_an_unlabelled_rule_is_not_attributed() {
        let states = parse_states(
            "ALL udp 10.0.0.1:1234 -> 10.0.0.2:53       SINGLE:NO_TRAFFIC\n   \
             age 00:00:00, expires in 00:00:30, 1:0 pkts, 60:0 bytes, rule 7\n",
        );
        let r = parse_rule_uids(RULES);
        let f = Flow {
            proto: PROTO_UDP,
            src: "10.0.0.1".parse().unwrap(),
            sport: 1234,
            dst: "10.0.0.2".parse().unwrap(),
            dport: 53,
        };
        assert_eq!(states.get(&f), Some(&7));
        assert_eq!(r.get(&7), None);
    }

    /// A translated state prints two addresses and there is no safe way to tell from the text
    /// alone which is the one meant here. Skipped rather than guessed — a wrong guess would
    /// hand a flow to the wrong sandbox.
    #[test]
    fn a_translated_state_is_skipped_rather_than_guessed() {
        let s = parse_states(
            "ALL tcp 192.168.1.5:443 (10.0.0.2:8443) -> 10.0.0.9:5555       ESTABLISHED\n   \
             age 00:00:01, expires in 00:01:00, 2:2 pkts, 100:100 bytes, rule 4\n",
        );
        assert!(s.is_empty(), "got {s:?}");
    }

    #[test]
    fn junk_is_ignored_rather_than_panicking() {
        assert!(parse_states("").is_empty());
        assert!(parse_states("garbage\n-> ->\nALL tcp x -> y\n").is_empty());
        assert!(parse_rule_uids("").is_empty());
        assert!(parse_rule_uids("@notanumber pass label \"fleetid-1\"\n").is_empty());
        assert!(parse_rule_uids("@1 pass label \"fleetid-notauid\"\n").is_empty());
    }

    #[test]
    fn the_label_is_stable_and_per_sandbox() {
        assert_eq!(identity_label(21003), "fleetid-21003");
        assert_ne!(identity_label(21003), identity_label(21004));
    }
}
