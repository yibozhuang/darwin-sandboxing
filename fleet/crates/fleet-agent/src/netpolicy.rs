//! NetworkPolicy enforcement (networking Layer 3). Because every sandbox has a real
//! overlay IP, "who may reach whom" is real pf policy between IPs (not the old uid hack).
//! Both directions and both protocols:
//!
//!   * **inbound** (`allow_from`) — the target is default-deny for new TCP connections and
//!     new UDP flows; only the listed Apps' sandbox IPs may open one.
//!   * **egress** (`allow_to`) — the target may only open connections to the listed Apps,
//!     and only *within the cluster*: the deny is scoped to the overlay range, so a policy
//!     about which Apps may talk never silently severs image pulls or an external database.
//!
//! Apps with no policy stay open. Established traffic is never matched — pf checks its
//! state table before the ruleset, and every `pass` here creates state.
//!
//! Every rule matches on an **address**, so all of it rests on a sandbox being unable to
//! use an address that isn't its own — to send from, or to receive on. That is
//! [`identity_rules`]: two pf rules per sandbox, keyed on the **uid it runs as**, which is
//! the one thing about a sandbox a workload cannot change. Without them the rules below
//! are decoration, because a process that sources from a neighbour's address inherits its
//! permissions, and one that binds a neighbour's address collects its traffic.
//!
//! Two other things narrow the same gap without enforcing it: the bind interposer asks a
//! sandbox to use its own IP, and the overlay drops a datagram whose source doesn't belong
//! to the peer it arrived from (`crate::overlay`). Both are worth having — the first is
//! what lets unmodified apps behave, the second covers the cross-node case — but only the
//! uid rules survive a workload that is trying to get around them.
//!
//! An `Ingress` publishes a port of an App to the outside world, and the policy treats that
//! as the grant it is: those ports stay open, everything else stays behind the deny.
//! Otherwise an App would be unreachable through its own Ingress — a gateway proxies from
//! the agent's process, so its connections carry the node's address and match no allow-list.
//!
//! `compile` (policies + app→IPs + exposed ports → pf rules) is pure and unit-tested;
//! `apply`/`teardown` load pf and need root. App→IP mappings come from each App's
//! `status.addresses` (every replica's overlay IP, injected from the heartbeats).

use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::process::Command;

/// An address is only allowed into the ruleset if it is a bare IP. These values reach a
/// root-loaded pf config via `format!`; anything else (a hostname, an empty string, or —
/// the real hazard — a value carrying a newline, which would inject arbitrary pf rules) is
/// dropped rather than interpolated. App→IP mappings come from reported sandbox addresses,
/// so a malformed or hostile one can't turn into a firewall rule.
fn is_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

/// A local sandbox's enforced network identity: the uid it runs as, and the one address it
/// is entitled to put on a packet.
///
/// The uid is what makes it enforceable. Everything else about a sandbox — its dylib, its
/// environment, which libc entry point it called — is under the workload's control, but the
/// uid it runs as is not, and pf can match on it. That turns "please use your own address"
/// into a rule the kernel applies.
pub struct Identity {
    pub uid: u32,
    pub ip: String,
}

/// Bind each address to the uid that owns it: a sandbox may only **send from** its own.
///
/// ```text
/// block drop out quick inet from ! <ip> to <overlay> user <uid>
/// ```
///
/// Every `NetworkPolicy` rule matches on a source address, so without this a workload that
/// simply sourced from a neighbour's IP would inherit that neighbour's permissions and the
/// policy layer would be decoration. Keyed on the uid because that is the one thing about a
/// sandbox a workload cannot change: not by swapping the injected dylib, clearing its
/// environment, re-execing, or going straight to the kernel with a raw syscall.
///
/// Scoped to the overlay — traffic leaving the cluster is sourced from the node's own
/// address by the route, and demanding a sandbox address there would break egress outright.
///
/// Emitted FIRST, and `quick`, so a forged packet is dropped before any `pass` further down
/// could admit it — including the pass rules a policy grants to the address being forged,
/// which is precisely the traffic an attacker would be imitating.
///
/// # The receiving direction is deliberately NOT here
///
/// The mirror rule — `block drop in ... to <ip> user != <uid>`, to stop a sandbox that
/// bound a neighbour's address from collecting its traffic — **cannot be used**. Measured
/// on a real node: it drops the legitimate owner's traffic too. An inbound TCP SYN arrives
/// before any connection exists, so pf has no socket whose owner it can resolve; the `!=`
/// then matches, and the SYN is dropped. It tests fine on UDP, where the socket already
/// exists, which is exactly what makes it a trap worth naming here.
///
/// What a sandbox may *listen on* is enforced elsewhere, by taking the bind away from it
/// rather than by pf: dsbx pre-binds the declared ports and the Seatbelt profile denies the
/// process every IP bind (`Isolation::listen_ports`). See docs/networking.md.
///
/// # The second rule: keep sandboxes off the overlay's own socket
///
/// The overlay is plain UDP on a socket bound to `0.0.0.0`, and it authenticates a datagram
/// only by *where it came from* — the source must sit in the sending node's `/24`
/// (`overlay::accept_ingress`). That is the right check for a hostile node, and no defence at
/// all against a local one: a sandbox can send UDP to its own node's overlay port and inject
/// a packet claiming to be from a **co-located** sandbox, which satisfies the check exactly.
/// The forged address then walks through whatever `pass` rule the policy grants it, because
/// a forwarded packet has no local socket for pf to attribute.
///
/// The anti-spoof rule above does not stop this: it is scoped to overlay destinations, and
/// the overlay port lives on a node's *physical* address. So block it directly. No workload
/// has business talking to the overlay socket — the agent is the only legitimate speaker, and
/// it runs as root, which no sandbox uid matches.
pub fn identity_rules(identities: &[Identity], overlay_cidr: &str, overlay_port: u16) -> String {
    let mut s = String::new();
    for id in identities {
        if !is_ip(&id.ip) {
            continue;
        }
        s.push_str(&format!(
            "block drop out quick inet from ! {} to {overlay_cidr} user {}\n",
            id.ip, id.uid
        ));
        // Every uid, not a range: `user <uid>` is the form measured to be honoured on the
        // send side, and a `>=` comparison — while it parses — is the same shape as the
        // `user !=` rule that turned out to be broken inbound. One rule per sandbox costs
        // nothing next to the one already emitted above.
        if overlay_port != 0 {
            s.push_str(&format!(
                "block drop out quick proto udp to any port {overlay_port} user {}\n",
                id.uid
            ));
        }
    }
    s
}

/// One policy to compile: the App it protects plus its two allow-lists, already reduced
/// from the object (see [`fleet_api::kinds::NetworkPolicySpec`]).
pub struct Policy {
    pub target: String,
    /// Who may reach the target. `None` = inbound unrestricted.
    pub allow_from: Option<Vec<String>>,
    /// Who the target may reach inside the cluster. `None` = egress unrestricted.
    pub allow_to: Option<Vec<String>>,
}

/// Compile policies into a pf ruleset. `app_ips` maps an App to its sandboxes' overlay IPs.
/// Pure. Non-IP addresses are skipped (see [`is_ip`]) so nothing but a validated IP is ever
/// interpolated into a pf rule.
///
/// Both directions cover TCP **and** UDP, and they are emitted as separate rules because
/// pf's `flags` keyword is TCP-only: TCP is matched on the SYN (`flags S/SA`) so only *new*
/// connections are denied, while UDP has no such handshake to key on and relies on pf's
/// state table — a datagram belonging to an existing state never reaches the ruleset at all.
pub fn compile(
    policies: &[Policy],
    app_ips: &BTreeMap<String, Vec<String>>,
    exposed: &BTreeMap<String, Vec<u16>>,
) -> String {
    /// A target's merged allow-lists: (who may reach it, who it may reach). `None` on a
    /// side means no policy restricts that direction.
    type Lists<'a> = (Option<Vec<&'a str>>, Option<Vec<&'a str>>);

    let ips_of = |app: &str| -> Vec<String> {
        app_ips
            .get(app)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|a| is_ip(a))
            .collect()
    };
    let ips_of_all =
        |apps: &[&str]| -> Vec<String> { apps.iter().flat_map(|a| ips_of(a)).collect() };
    // MERGE BY TARGET FIRST. Rules are emitted `quick`, so the first match wins — two
    // policies naming the same App would otherwise mean the first one's default-deny
    // shadowed the second one's passes, and the second policy would silently do nothing.
    // Allow-lists are additive, the way an operator writing two policies expects: each one
    // grants, and the deny covers whatever no policy granted.
    let mut merged: BTreeMap<&str, Lists> = BTreeMap::new();
    for p in policies {
        let e = merged.entry(p.target.as_str()).or_insert((None, None));
        if let Some(from) = &p.allow_from {
            e.0.get_or_insert_with(Vec::new)
                .extend(from.iter().map(String::as_str));
        }
        if let Some(to) = &p.allow_to {
            e.1.get_or_insert_with(Vec::new)
                .extend(to.iter().map(String::as_str));
        }
    }

    let mut s = String::new();
    for (target, (allow_from, allow_to)) in &merged {
        let targets = ips_of(target);

        if let Some(from) = allow_from {
            let allowed = ips_of_all(from);
            for t in &targets {
                for src in &allowed {
                    s.push_str(&format!(
                        "pass in quick inet proto tcp from {src} to {t} flags S/SA\n"
                    ));
                    s.push_str(&format!("pass in quick inet proto udp from {src} to {t}\n"));
                }
                // An `Ingress` publishes a port of this App to the outside world. That is
                // itself a grant, so the policy honours it rather than silently making the
                // App unreachable through its own Ingress — which is what happened while
                // the deny below was the only rule: a gateway proxies from the *agent's*
                // process, so its connections carry the node's address and match no
                // allow-list.
                //
                // The grant is the PORT, not the gateway. Trying to name the gateway means
                // pinning down which source address it uses — different for a local
                // sandbox and a peer's, and different again without the overlay — whereas
                // the port is exactly what the Ingress declared. It also costs nothing in
                // reach: that port is already open to anyone who can reach any node's
                // ingress listener, so admitting an in-cluster peer to it grants strictly
                // less than an outside client already has. Every other port of the App
                // stays behind the deny.
                for port in exposed.get(*target).into_iter().flatten() {
                    s.push_str(&format!(
                        "pass in quick inet proto tcp from any to {t} port {port} flags S/SA\n"
                    ));
                    s.push_str(&format!(
                        "pass in quick inet proto udp from any to {t} port {port}\n"
                    ));
                }
                // Default-deny NEW inbound to the target (quick = first match wins, so the
                // passes above take precedence). Established traffic isn't matched.
                s.push_str(&format!(
                    "block drop in quick inet proto tcp from any to {t} flags S/SA\n"
                ));
                s.push_str(&format!(
                    "block drop in quick inet proto udp from any to {t}\n"
                ));
            }
        }

        if let Some(to) = allow_to {
            let allowed = ips_of_all(to);
            for t in &targets {
                // The target's own REPLIES are outbound packets, and the block below would
                // catch them unless they match existing state. Inbound that passes by
                // default policy creates none, so an egress-only policy opens the target
                // inbound *with state* — same "unrestricted" meaning as having no rule,
                // but now stateful. Skipped when another policy locks this target's
                // inbound: those pass rules already create the state.
                if allow_from.is_none() {
                    s.push_str(&format!("pass in quick inet from any to {t}\n"));
                }
                for dst in &allowed {
                    s.push_str(&format!("pass out quick inet from {t} to {dst}\n"));
                }
                // Deny the rest of the CLUSTER only. Egress to anything outside the overlay
                // range is deliberately untouched — a policy about which Apps may talk must
                // not silently cut off image pulls or an external database.
                let cidr = fleet_server::subnet::OVERLAY_CIDR;
                s.push_str(&format!(
                    "block drop out quick inet proto tcp from {t} to {cidr} flags S/SA\n"
                ));
                s.push_str(&format!(
                    "block drop out quick inet proto udp from {t} to {cidr}\n"
                ));
            }
        }
    }
    s
}

/// Loads pf policy on the node, tracking state so it can be torn down. Root; a no-op
/// unprivileged (so dev still runs, just without enforcement).
#[derive(Default)]
pub struct NetPolicy {
    hooked: bool,
    was_enabled: bool,
    last: String,
}

impl NetPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Recompile + reload pf policy, but only when the ruleset changed.
    pub fn apply(
        &mut self,
        policies: &[Policy],
        app_ips: &BTreeMap<String, Vec<String>>,
        exposed: &BTreeMap<String, Vec<u16>>,
        identities: &[Identity],
        overlay_cidr: &str,
        overlay_port: u16,
    ) {
        if !keg::network::is_root() {
            return;
        }
        // Identity first: it is what every rule below depends on being true, and it
        // applies whether or not any NetworkPolicy exists.
        let rules = format!(
            "{}{}",
            identity_rules(identities, overlay_cidr, overlay_port),
            compile(policies, app_ips, exposed)
        );
        if rules == self.last {
            return;
        }
        if !self.hooked {
            self.was_enabled = pf_enabled();
            self.hooked = true;
            if !self.was_enabled {
                let _ = run(&["pfctl", "-e"]);
            }
        }
        let base = std::fs::read_to_string("/etc/pf.conf").unwrap_or_default();
        let combined = format!("{base}\n# fleet network policy\n{rules}");
        // Feed the ruleset to `pfctl -f -` on stdin rather than staging it in a shared temp
        // file: a fixed, predictable path under a world-writable dir (`/tmp/...`) that root
        // then loads is a symlink/TOCTOU foothold — a local user could pre-plant the path or
        // swap its contents between the write and pfctl reading it, loading arbitrary rules
        // as root. Nothing touches the filesystem this way.
        let _ = load_ruleset(&combined);
        self.last = rules;
    }

    /// Restore pf on shutdown (root).
    pub fn teardown(&mut self) {
        if self.hooked && keg::network::is_root() {
            let _ = run(&["pfctl", "-f", "/etc/pf.conf"]);
            if !self.was_enabled {
                let _ = run(&["pfctl", "-d"]);
            }
        }
    }
}

fn pf_enabled() -> bool {
    Command::new("pfctl")
        .args(["-s", "info"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("Status: Enabled"))
        .unwrap_or(false)
}

fn run(args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    Command::new(args[0])
        .args(&args[1..])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
}

/// Load a pf ruleset by piping it to `pfctl -f -` on stdin — no temp file on disk, so there
/// is no shared-path symlink/TOCTOU window for the root-loaded config.
pub(crate) fn load_ruleset(ruleset: &str) -> std::io::Result<std::process::ExitStatus> {
    use std::process::Stdio;
    let mut child = Command::new("pfctl")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ruleset.as_bytes())?;
        // Drop stdin to send EOF so pfctl stops reading and proceeds.
    }
    child.wait()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app_ips() -> BTreeMap<String, Vec<String>> {
        [
            ("db".to_string(), vec!["100.64.0.5".to_string()]),
            ("api".to_string(), vec!["100.64.1.3".to_string()]),
            ("web".to_string(), vec!["100.64.2.1".to_string()]),
            ("cache".to_string(), vec!["100.64.3.7".to_string()]),
        ]
        .into()
    }
    /// No Ingress publishes anything — the shape most of these tests want.
    fn no_ingress() -> BTreeMap<String, Vec<u16>> {
        BTreeMap::new()
    }
    fn inbound(target: &str, from: &[&str]) -> Policy {
        Policy {
            target: target.into(),
            allow_from: Some(from.iter().map(|s| s.to_string()).collect()),
            allow_to: None,
        }
    }
    fn egress(target: &str, to: &[&str]) -> Policy {
        Policy {
            target: target.into(),
            allow_from: None,
            allow_to: Some(to.iter().map(|s| s.to_string()).collect()),
        }
    }

    #[test]
    fn compiles_allow_list_and_default_deny() {
        // only `api` may reach `db`
        let rules = compile(&[inbound("db", &["api"])], &app_ips(), &no_ingress());

        // api -> db allowed, on both protocols
        assert!(
            rules.contains("pass in quick inet proto tcp from 100.64.1.3 to 100.64.0.5 flags S/SA")
        );
        assert!(rules.contains("pass in quick inet proto udp from 100.64.1.3 to 100.64.0.5"));
        // db default-deny, on both protocols
        assert!(
            rules.contains("block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA")
        );
        assert!(rules.contains("block drop in quick inet proto udp from any to 100.64.0.5"));
        // web is NOT granted a pass to db -> it's denied by the block
        assert!(!rules.contains("from 100.64.2.1 to 100.64.0.5"));
        // db has no policy targeting web/api, so they aren't blocked
        assert!(!rules.contains("to 100.64.1.3"));
        assert!(!rules.contains("to 100.64.2.1"));
    }

    /// UDP is not an afterthought: a "default-deny" App that is still reachable over UDP
    /// is not default-deny at all, and that was true of every policy before this.
    #[test]
    fn a_denied_app_is_denied_on_udp_too() {
        let rules = compile(&[inbound("db", &[])], &app_ips(), &no_ingress());
        assert!(rules.contains("block drop in quick inet proto udp from any to 100.64.0.5"));
        assert!(
            rules.contains("block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA")
        );
        assert!(
            !rules.contains("pass in quick inet proto"),
            "nothing allowed"
        );
    }

    /// Egress restricts who the target may CALL, inside the cluster only.
    #[test]
    fn egress_allows_the_named_apps_and_denies_the_rest_of_the_cluster() {
        let rules = compile(&[egress("web", &["api"])], &app_ips(), &no_ingress());
        assert!(rules.contains("pass out quick inet from 100.64.2.1 to 100.64.1.3"));
        assert!(rules.contains(
            "block drop out quick inet proto tcp from 100.64.2.1 to 100.64.0.0/10 flags S/SA"
        ));
        assert!(
            rules.contains("block drop out quick inet proto udp from 100.64.2.1 to 100.64.0.0/10")
        );
        // `db` and `cache` were not named, so there is no pass for them — the block catches them.
        assert!(!rules.contains("to 100.64.0.5"));
        assert!(!rules.contains("to 100.64.3.7"));
    }

    /// The deny is scoped to the overlay. An egress policy must not cut a workload off from
    /// the registry it pulls from or a database outside the cluster — that is a `dsbx`
    /// question, not an orchestration one.
    #[test]
    fn egress_never_blocks_traffic_leaving_the_cluster() {
        let rules = compile(&[egress("web", &["api"])], &app_ips(), &no_ingress());
        for line in rules.lines().filter(|l| l.starts_with("block drop out")) {
            assert!(
                line.ends_with("100.64.0.0/10") || line.ends_with("100.64.0.0/10 flags S/SA"),
                "an egress block must be scoped to the overlay range: {line}"
            );
        }
    }

    /// An egress-only policy leaves the target reachable — but statefully, so its own
    /// replies are not caught by its egress block. Getting this wrong makes an App that
    /// merely restricts who it calls stop answering anyone, which is a baffling failure.
    #[test]
    fn an_egress_only_policy_keeps_the_target_answerable() {
        let rules = compile(&[egress("web", &["api"])], &app_ips(), &no_ingress());
        assert!(
            rules.contains("pass in quick inet from any to 100.64.2.1"),
            "inbound stays open, and stateful so replies match state: {rules}"
        );

        // …but never at the expense of another policy that locked the same App down.
        let both = compile(
            &[egress("web", &["api"]), inbound("web", &["api"])],
            &app_ips(),
            &no_ingress(),
        );
        assert!(
            !both.contains("pass in quick inet from any to 100.64.2.1"),
            "an egress policy must not re-open an App another policy denies: {both}"
        );
    }

    /// Both directions on one object, which is the shape most real policies want.
    #[test]
    fn a_policy_can_restrict_both_directions_at_once() {
        let p = Policy {
            target: "web".into(),
            allow_from: Some(vec!["api".into()]),
            allow_to: Some(vec!["cache".into()]),
        };
        let rules = compile(&[p], &app_ips(), &no_ingress());
        assert!(rules.contains("pass in quick inet proto tcp from 100.64.1.3 to 100.64.2.1"));
        assert!(rules.contains("pass out quick inet from 100.64.2.1 to 100.64.3.7"));
        assert!(rules.contains("block drop in quick inet proto udp from any to 100.64.2.1"));
        assert!(
            rules.contains("block drop out quick inet proto udp from 100.64.2.1 to 100.64.0.0/10")
        );
    }

    /// Two policies naming the same App must COMPOSE, not shadow each other.
    ///
    /// Rules are emitted `quick` — first match wins — so without merging, the first
    /// policy's default-deny sits above the second policy's passes and the second policy
    /// silently does nothing. That is the worst shape of firewall bug: the object exists,
    /// `fleet get` shows it, and it enforces the opposite of what it says.
    #[test]
    fn two_policies_on_one_app_are_additive() {
        let rules = compile(
            &[inbound("db", &["api"]), inbound("db", &["web"])],
            &app_ips(),
            &no_ingress(),
        );
        assert!(
            rules.contains("pass in quick inet proto tcp from 100.64.1.3 to 100.64.0.5 flags S/SA"),
            "api keeps its grant: {rules}"
        );
        assert!(
            rules.contains("pass in quick inet proto tcp from 100.64.2.1 to 100.64.0.5 flags S/SA"),
            "and web's grant is not shadowed by the first policy's deny: {rules}"
        );
        // One deny for the target, not one per policy, and it comes after both passes.
        let deny = "block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA";
        assert_eq!(rules.matches(deny).count(), 1);
        assert!(rules.find(deny).unwrap() > rules.find("from 100.64.2.1 to 100.64.0.5").unwrap());
    }

    /// The same for the two directions arriving on separate objects.
    #[test]
    fn inbound_and_egress_policies_for_one_app_combine() {
        let rules = compile(
            &[inbound("web", &["api"]), egress("web", &["db"])],
            &app_ips(),
            &no_ingress(),
        );
        assert!(rules.contains("pass in quick inet proto tcp from 100.64.1.3 to 100.64.2.1"));
        assert!(rules.contains("pass out quick inet from 100.64.2.1 to 100.64.0.5"));
        assert!(
            !rules.contains("pass in quick inet from any to 100.64.2.1"),
            "inbound is restricted here, so the egress side must not re-open it: {rules}"
        );
    }

    /// An `Ingress` publishes a port to the world, so a policy must not make the App
    /// unreachable through it. Without this, adding a `NetworkPolicy` to an
    /// Ingress-exposed App took it off the internet with no error anywhere — the gateway
    /// proxies from the agent, so its connections carry the node's address and match no
    /// allow-list.
    #[test]
    fn an_ingress_published_port_stays_reachable_through_a_policy() {
        let exposed: BTreeMap<String, Vec<u16>> = [("db".to_string(), vec![5432])].into();
        let rules = compile(&[inbound("db", &["api"])], &app_ips(), &exposed);

        // The published port is open to anyone…
        assert!(rules
            .contains("pass in quick inet proto tcp from any to 100.64.0.5 port 5432 flags S/SA"));
        assert!(rules.contains("pass in quick inet proto udp from any to 100.64.0.5 port 5432"));
        // …and it is granted BEFORE the deny, or `quick` would never reach it.
        let grant = rules.find("port 5432").unwrap();
        let deny = rules.find("block drop in quick inet proto tcp").unwrap();
        assert!(
            grant < deny,
            "the Ingress grant must precede the deny:\n{rules}"
        );
        // The policy still applies to everything else about the App.
        assert!(
            rules.contains("block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA")
        );
    }

    /// The grant is scoped to the published port — the rest of the App stays protected, so
    /// exposing one port is not exposing the workload.
    #[test]
    fn only_the_published_port_is_granted() {
        let exposed: BTreeMap<String, Vec<u16>> = [("db".to_string(), vec![5432])].into();
        let rules = compile(&[inbound("db", &["api"])], &app_ips(), &exposed);
        assert_eq!(
            rules.matches("port 5432").count(),
            2, // tcp + udp
            "one grant per protocol, for the published port only"
        );
        assert!(!rules.contains("port 9999"));

        // And an App with no Ingress gets no such grant at all.
        let plain = compile(&[inbound("db", &["api"])], &app_ips(), &no_ingress());
        assert!(!plain.contains("from any to 100.64.0.5 port"));
    }

    fn ids() -> Vec<Identity> {
        vec![
            Identity {
                uid: 21002,
                ip: "100.64.0.2".into(),
            },
            Identity {
                uid: 21003,
                ip: "100.64.0.3".into(),
            },
        ]
    }

    /// The rule that turns a sandbox's address from a request into a fact.
    ///
    /// Everything else in this file matches on a source address, so all of it rests on a
    /// sandbox being unable to use an address that isn't its own. The bind interposer only
    /// *asks*; pf keyed on the uid is what enforces, because a workload can change its
    /// dylib, its environment and which libc call it makes, but not the uid it runs as.
    #[test]
    fn a_sandbox_may_only_send_from_its_own_address() {
        let rules = identity_rules(&ids(), "100.64.0.0/10", 51820);
        assert!(rules
            .contains("block drop out quick inet from ! 100.64.0.2 to 100.64.0.0/10 user 21002"));
        assert!(rules
            .contains("block drop out quick inet from ! 100.64.0.3 to 100.64.0.0/10 user 21003"));
    }

    /// The receiving direction must NOT be enforced this way, and this pins that.
    ///
    /// `block drop in ... to <ip> user != <uid>` looks like the obvious mirror, and it
    /// passes on UDP — but on a real node it drops the legitimate owner's TCP too. A SYN
    /// arrives before any connection exists, so pf has no socket whose owner it can
    /// resolve, the `!=` matches, and every inbound connection to every sandbox is
    /// refused. Emitting one would take a whole cluster's services offline.
    #[test]
    fn no_inbound_rule_is_emitted_for_identity() {
        let rules = identity_rules(&ids(), "100.64.0.0/10", 51820);
        assert!(
            !rules.contains(" in "),
            "identity is enforced on the sending side only: {rules}"
        );
        assert_eq!(
            rules.lines().count(),
            4,
            "two rules per sandbox — anti-spoof and the overlay-port block — both outbound"
        );
        assert!(
            rules.lines().all(|l| l.contains(" out ")),
            "every identity rule is outbound: {rules}"
        );
    }

    /// The SEND rule is scoped to the overlay: traffic leaving the cluster is sourced from
    /// the node's own address by the route, so demanding a sandbox address there would
    /// break egress. (The receive rule needs no scope — the address is the scope.)
    #[test]
    fn the_send_rule_never_touches_traffic_leaving_the_cluster() {
        for line in identity_rules(&ids(), "100.64.0.0/10", 51820)
            .lines()
            // The anti-spoof rules specifically. The overlay-port block is also outbound and
            // deliberately NOT overlay-scoped — that port lives on the node's physical
            // address, which is the whole reason it needs its own rule.
            .filter(|l| l.contains("from ! "))
        {
            assert!(
                line.ends_with("to 100.64.0.0/10 user 21002")
                    || line.ends_with("to 100.64.0.0/10 user 21003"),
                "every outbound identity rule must be scoped to the overlay: {line}"
            );
        }
    }

    /// The identity rules must come FIRST. They are `quick`, and a policy's own `pass`
    /// rules name the very addresses an attacker would forge or bind — so ordered the
    /// other way, the forged packet would be admitted by the grant it was imitating.
    #[test]
    fn identity_rules_precede_every_policy_rule() {
        let mut all = identity_rules(&ids(), "100.64.0.0/10", 51820);
        all.push_str(&compile(
            &[egress("web", &["api"])],
            &app_ips(),
            &no_ingress(),
        ));
        let last_identity = all.rfind("user != ").or(all.rfind("from ! ")).unwrap();
        let first_pass = all.find("pass ").unwrap();
        assert!(
            last_identity < first_pass,
            "identity enforcement must precede the passes it protects:\n{all}"
        );
    }

    /// **No sandbox may talk to the overlay's own UDP socket.**
    ///
    /// The overlay authenticates a datagram only by the `/24` of the peer it arrived from,
    /// which a *co-located* sandbox satisfies trivially: it can inject a packet sourced from
    /// a neighbour's address, and a forwarded packet has no local socket for pf to attribute,
    /// so the forged source is then admitted by whatever `pass` rule names it. The anti-spoof
    /// rule does not cover this — it is scoped to overlay destinations and the overlay port
    /// sits on the node's physical address. Only the agent (root) has any business here.
    #[test]
    fn a_sandbox_cannot_reach_the_overlay_socket() {
        let rules = identity_rules(&ids(), "100.64.0.0/10", 51820);
        for uid in [21002, 21003] {
            assert!(
                rules.contains(&format!(
                    "block drop out quick proto udp to any port 51820 user {uid}\n"
                )),
                "uid {uid} can still reach the overlay port:\n{rules}"
            );
        }
    }

    /// Before the overlay has published its endpoint there is no port to block, and guessing
    /// one would emit a rule against an unrelated service. The port is ephemeral, so 0 means
    /// "not known yet" — and nothing can be reached through an overlay that isn't up.
    #[test]
    fn no_overlay_rule_before_the_port_is_known() {
        let rules = identity_rules(&ids(), "100.64.0.0/10", 0);
        assert!(!rules.contains("proto udp"), "{rules}");
        // The anti-spoof rules still stand — they never depended on the overlay being up.
        assert!(rules.contains("from ! "), "{rules}");
    }

    /// A malformed address never reaches the ruleset — same rule as everywhere else here,
    /// and it matters more: these are emitted for every sandbox on the node.
    #[test]
    fn identity_rules_skip_a_bad_address() {
        let bad = vec![Identity {
            uid: 21002,
            ip: "not-an-ip\nblock drop in all".into(),
        }];
        assert_eq!(identity_rules(&bad, "100.64.0.0/10", 51820), "");
    }

    /// **The ruleset must actually parse.** String assertions prove we wrote the words we
    /// meant; only pf can say whether it would load. A syntax error here fails silently in
    /// production — `pfctl -f` rejects the file and the node keeps its previous rules, so a
    /// policy change appears to apply and enforces nothing.
    #[test]
    fn the_generated_ruleset_is_valid_pf() {
        let policies = vec![
            inbound("db", &["api"]),
            egress("web", &["api", "cache"]),
            Policy {
                target: "cache".into(),
                allow_from: Some(vec!["web".into()]),
                allow_to: Some(vec![]),
            },
        ];
        // Include an Ingress grant, so the port-matching rules are parsed too.
        let exposed: BTreeMap<String, Vec<u16>> = [("db".to_string(), vec![5432, 5433])].into();
        let rules = format!(
            "{}{}",
            identity_rules(&ids(), "100.64.0.0/10", 51820),
            compile(&policies, &app_ips(), &exposed)
        );
        // Exactly what `apply` loads: the system ruleset, then ours.
        let base = std::fs::read_to_string("/etc/pf.conf").unwrap_or_default();
        let combined = format!("{base}\n# fleet network policy\n{rules}");

        let mut child = match Command::new("pfctl")
            .args(["-n", "-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return, // no pfctl (not macOS): nothing to check
        };
        child
            .stdin
            .take()
            .unwrap()
            .write_all(combined.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "pf rejected the generated ruleset:\n{}\n--- rules ---\n{rules}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn non_ip_addresses_never_reach_the_ruleset() {
        // A hostile/malformed Service endpoint address must not be interpolated into a rule.
        // The dangerous case is a newline that would inject arbitrary pf statements into the
        // root-loaded config; a plain hostname or empty string is dropped for the same reason.
        let app_ips: BTreeMap<String, Vec<String>> = [
            (
                "db".to_string(),
                vec![
                    "100.64.0.5".to_string(),
                    "any\nblock drop in all".to_string(), // injection attempt
                    "evil.example.com".to_string(),       // not an IP
                    String::new(),                        // empty
                ],
            ),
            ("api".to_string(), vec!["10.0.0.9\npass in all".to_string()]),
        ]
        .into();
        let rules = compile(&[inbound("db", &["api"])], &app_ips, &no_ingress());

        // Only the one valid IP target produces rules.
        assert!(
            rules.contains("block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA")
        );
        // No injected statement survived, and no non-IP token appears anywhere.
        assert!(!rules.contains("block drop in all"));
        assert!(!rules.contains("pass in all"));
        assert!(!rules.contains("evil.example.com"));
        // The malicious source IP-with-newline was dropped, so `db` has no pass rule at all.
        assert!(!rules.contains("pass in quick"));
        // Every emitted line is a well-formed single pf statement (no smuggled newlines).
        for line in rules.lines() {
            assert!(
                line.starts_with("pass ") || line.starts_with("block drop "),
                "unexpected line in ruleset: {line:?}"
            );
        }
    }
}
