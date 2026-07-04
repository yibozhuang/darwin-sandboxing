//! NetworkPolicy enforcement (networking Layer 3). Because every sandbox now has a
//! real overlay IP, "who may reach whom" is real pf policy between IPs (not the old
//! uid hack). A target App named by a policy becomes default-deny for *new* inbound
//! TCP connections; only the `allow_from` Apps' sandbox IPs may open one (established
//! traffic + the target's own outbound are unaffected). Apps with no policy stay open.
//!
//! `compile` (policy + app→IPs → pf rules) is pure and unit-tested; `apply`/`teardown`
//! load pf and need root. App→IP mappings come from Service endpoints (overlay IPs),
//! so this covers service-to-service policy — the common case.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;

/// Compile policies into a pf ruleset. `policies` is (target-app, allowed-source-apps);
/// `app_ips` maps an App to its sandboxes' overlay IPs. Pure.
pub fn compile(
    policies: &[(String, Vec<String>)],
    app_ips: &BTreeMap<String, Vec<String>>,
) -> String {
    let mut s = String::new();
    for (target, allow) in policies {
        let targets = app_ips.get(target).cloned().unwrap_or_default();
        let allowed: Vec<String> = allow
            .iter()
            .flat_map(|a| app_ips.get(a).cloned().unwrap_or_default())
            .collect();
        for t in &targets {
            for src in &allowed {
                s.push_str(&format!(
                    "pass in quick inet proto tcp from {src} to {t} flags S/SA\n"
                ));
            }
            // Default-deny new inbound TCP to the target (quick = first match wins, so
            // the passes above take precedence). Established traffic isn't matched.
            s.push_str(&format!(
                "block drop in quick inet proto tcp from any to {t} flags S/SA\n"
            ));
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
        policies: &[(String, Vec<String>)],
        app_ips: &BTreeMap<String, Vec<String>>,
    ) {
        if !keg::network::is_root() {
            return;
        }
        let rules = compile(policies, app_ips);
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
        let f = std::env::temp_dir().join("fleet-netpolicy.pf");
        if std::fs::File::create(&f)
            .and_then(|mut fh| fh.write_all(combined.as_bytes()))
            .is_ok()
        {
            let _ = run(&["pfctl", "-f", &f.to_string_lossy()]);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_allow_list_and_default_deny() {
        let app_ips: BTreeMap<String, Vec<String>> = [
            ("db".to_string(), vec!["100.64.0.5".to_string()]),
            ("api".to_string(), vec!["100.64.1.3".to_string()]),
            ("web".to_string(), vec!["100.64.2.1".to_string()]),
        ]
        .into();
        // only `api` may reach `db`
        let policies = vec![("db".to_string(), vec!["api".to_string()])];
        let rules = compile(&policies, &app_ips);

        // api -> db allowed
        assert!(
            rules.contains("pass in quick inet proto tcp from 100.64.1.3 to 100.64.0.5 flags S/SA")
        );
        // db default-deny
        assert!(
            rules.contains("block drop in quick inet proto tcp from any to 100.64.0.5 flags S/SA")
        );
        // web is NOT granted a pass to db -> it's denied by the block
        assert!(!rules.contains("from 100.64.2.1 to 100.64.0.5"));
        // db has no policy targeting web/api, so they aren't blocked
        assert!(!rules.contains("to 100.64.1.3"));
        assert!(!rules.contains("to 100.64.2.1"));
    }
}
