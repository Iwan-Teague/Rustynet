#![forbid(unsafe_code)]

//! Policy-routing bypass for a relay service that runs on a full-tunnel node
//! (work order WO-12, "P3").
//!
//! A node in full-tunnel mode has the rule `10000: from all lookup 51820`,
//! and table 51820 ends in a default route on the tunnel. A relay service on
//! the same host answers its clients from its own UDP socket, bound to the
//! relay's address; those answers go to addresses nobody signed (whoever sent
//! the hello), so no destination route can cover them, and rule 10000 sends
//! them into the tunnel. The client never gets its answer (measured in lab
//! runs katana-xnet-1472 and 1473, and reproduced in a private network
//! namespace: `ip route get <client> from <relay ip> ipproto udp sport 4500`
//! answers `dev <tunnel> table 51820`).
//!
//! The bypass is two policy rules, ahead of rule 10000, that send exactly the
//! relay service's own traffic to the main table:
//!
//! ```text
//! 9990: from <relay bind ip> ipproto udp sport <control port> lookup main
//! 9990: from <relay bind ip> ipproto udp sport <first>-<last>  lookup main
//! ```
//!
//! Exact on purpose: one host address (never a prefix, never `from all`), UDP
//! only, the relay's control port and its allocated-port range only. A rule
//! with a source address matches only a socket BOUND to that address, so the
//! relay must be bound to one unicast address for the bypass to mean
//! anything; a wildcard bind is refused when the setting is parsed.
//!
//! This module is the pure core: the setting, its validation, the exact argv
//! of the rules, the token validators the privileged helper uses for its two
//! allowlist arms, and a strict check of an `ip rule show` listing. It runs
//! nothing. The rules are installed, cleared and checked by the Linux system
//! layer of `phase10`, in one place for every backend and every exit mode:
//! with rule 10000 absent they change nothing (the main table is consulted
//! anyway), so they do not have to follow the backends' own rule sites.

use std::net::Ipv4Addr;

/// Priority of both bypass rules: directly ahead of the full-tunnel rule
/// (10000), and reserved for them. The self-check treats EVERY rule at this
/// priority as its business.
pub const RELAY_BYPASS_RULE_PRIORITY: u32 = 9990;

/// The priority as the helper sees it on the command line.
pub const RELAY_BYPASS_RULE_PRIORITY_TOKEN: &str = "9990";

/// The relay service on this host, as far as routing needs to know it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayBypassSpec {
    bind_ip: Ipv4Addr,
    control_port: u16,
    range_first: u16,
    range_last: u16,
}

impl RelayBypassSpec {
    /// Validate a relay description. `wg_listen_port` is this daemon's own
    /// WireGuard port (0 when unknown): the bypass must never cover it.
    pub fn new(
        bind_ip: Ipv4Addr,
        control_port: u16,
        range_first: u16,
        range_last: u16,
        wg_listen_port: u16,
    ) -> Result<Self, String> {
        if !is_bypass_source_address(bind_ip) {
            return Err(format!(
                "relay bypass needs the relay bound to one unicast address, got {bind_ip} (a wildcard, loopback, link-local, multicast or broadcast bind cannot be matched by an exact rule)"
            ));
        }
        if control_port == 0 || range_first == 0 {
            return Err("relay bypass ports must not be 0".to_owned());
        }
        if range_first > range_last {
            return Err(format!(
                "relay bypass port range is reversed: {range_first}-{range_last}"
            ));
        }
        let in_range = |port: u16| (range_first..=range_last).contains(&port);
        if in_range(control_port) {
            return Err(format!(
                "relay bypass port range {range_first}-{range_last} must not contain the control port {control_port}"
            ));
        }
        if wg_listen_port != 0 && (wg_listen_port == control_port || in_range(wg_listen_port)) {
            return Err(format!(
                "relay bypass ports must not cover this node's own WireGuard port {wg_listen_port}"
            ));
        }
        Ok(Self {
            bind_ip,
            control_port,
            range_first,
            range_last,
        })
    }

    /// Parse the daemon setting: `<ipv4>:<control port>,<first>-<last>`, for
    /// example `198.51.100.7:4500,40000-49999`. Canonical decimal only.
    pub fn parse(text: &str, wg_listen_port: u16) -> Result<Self, String> {
        let shape = || {
            format!(
                "relay bypass setting must be <ipv4>:<control port>,<first>-<last>, got {text:?}"
            )
        };
        let (endpoint, range) = text.split_once(',').ok_or_else(shape)?;
        let (ip, control) = endpoint.split_once(':').ok_or_else(shape)?;
        let (first, last) = range.split_once('-').ok_or_else(shape)?;
        let bind_ip: Ipv4Addr = ip.parse().map_err(|_| shape())?;
        if bind_ip.to_string() != ip {
            return Err(shape());
        }
        let control_port = parse_canonical_port(control).ok_or_else(shape)?;
        let range_first = parse_canonical_port(first).ok_or_else(shape)?;
        let range_last = parse_canonical_port(last).ok_or_else(shape)?;
        Self::new(
            bind_ip,
            control_port,
            range_first,
            range_last,
            wg_listen_port,
        )
    }

    pub fn bind_ip(&self) -> Ipv4Addr {
        self.bind_ip
    }

    fn port_tokens(&self) -> [String; 2] {
        [
            self.control_port.to_string(),
            format!("{}-{}", self.range_first, self.range_last),
        ]
    }

    /// The two `ip` argvs that install the rules (control port, then range).
    pub fn add_rule_argvs(&self) -> [Vec<String>; 2] {
        self.port_tokens().map(|ports| {
            [
                "rule",
                "add",
                "priority",
                RELAY_BYPASS_RULE_PRIORITY_TOKEN,
                "from",
                self.bind_ip.to_string().as_str(),
                "ipproto",
                "udp",
                "sport",
                ports.as_str(),
                "lookup",
                "main",
            ]
            .iter()
            .map(|token| (*token).to_owned())
            .collect()
        })
    }

    /// The two rules as `ip rule show` prints them, without the priority
    /// prefix: `from <ip> ipproto udp sport <ports> lookup main`.
    pub fn expected_rule_bodies(&self) -> [String; 2] {
        self.port_tokens().map(|ports| {
            format!(
                "from {} ipproto udp sport {ports} lookup main",
                self.bind_ip
            )
        })
    }
}

/// The `ip` argv that deletes ONE rule at the bypass priority that looks up
/// the main table, whatever its selectors are (measured: the kernel matches
/// only the attributes given). Run in a bounded loop it clears the rules of
/// any earlier configuration, including what a crashed daemon left behind.
/// It cannot touch rule 10000 (other priority, other table) or the system's
/// own `32766: from all lookup main` (other priority).
pub fn clear_rule_argv() -> [&'static str; 6] {
    [
        "rule",
        "del",
        "priority",
        RELAY_BYPASS_RULE_PRIORITY_TOKEN,
        "table",
        "main",
    ]
}

/// How many deletions one clear pass attempts. Two rules are ever installed;
/// the margin covers duplicates left by an interrupted earlier pass.
pub const RELAY_BYPASS_CLEAR_ATTEMPTS: usize = 8;

/// True for an address a bypass rule may name as its source.
pub fn is_bypass_source_address(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local())
}

/// Helper allowlist: the `from` token of the add arm. One canonical IPv4
/// host address that may be a bypass source; no prefix, no `all`.
pub fn is_valid_rule_source_token(token: &str) -> bool {
    token
        .parse::<Ipv4Addr>()
        .is_ok_and(|ip| ip.to_string() == token && is_bypass_source_address(ip))
}

/// Helper allowlist: the `sport` token of the add arm. One canonical port, or
/// `<first>-<last>` with first <= last; never 0. Shape only: there is no bound
/// on the width and no port is excluded, because the helper cannot know the
/// relay's control port or the node's WireGuard port (see the arm in
/// `privileged_helper.rs`).
pub fn is_valid_rule_ports_token(token: &str) -> bool {
    match token.split_once('-') {
        None => parse_canonical_port(token).is_some(),
        Some((first, last)) => {
            matches!(
                (parse_canonical_port(first), parse_canonical_port(last)),
                (Some(first), Some(last)) if first <= last
            )
        }
    }
}

/// The relay unit's environment file (`scripts/systemd/rustynet-relay.service`,
/// `EnvironmentFile=-/etc/default/rustynet-relay`): where an operator or an
/// install step says which address the relay binds. A test pins this path and
/// the two defaults below against the unit template.
pub const RELAY_ENV_FILE: &str = "/etc/default/rustynet-relay";
/// The unit's default `RUSTYNET_RELAY_BIND` (loopback: no off-host traffic).
pub const RELAY_UNIT_DEFAULT_BIND: &str = "127.0.0.1:4500";
/// The unit's default `RUSTYNET_RELAY_PORT_RANGE`.
pub const RELAY_UNIT_DEFAULT_PORT_RANGE: &str = "40000-49999";

/// What the relay's own configuration says about a bypass on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayEnvDeclaration {
    /// The relay is bound to one unicast IPv4 address: this is the setting
    /// (`<ip>:<control port>,<first>-<last>`), still to be validated by
    /// [`RelayBypassSpec::parse`].
    Bypass(String),
    /// No bypass, and why (a loopback relay needs none; a wildcard or IPv6
    /// bind cannot be matched by the exact rules).
    NoBypass(String),
}

/// Read the relay unit's environment file text (`KEY=VALUE` lines, `#`
/// comments, the last assignment of a key wins, optional double quotes) and
/// say whether this host's relay needs the bypass. So that nobody has to
/// state the relay's address twice: the daemon derives its declaration from
/// the relay's own configuration.
pub fn declaration_from_relay_env(text: &str) -> RelayEnvDeclaration {
    let mut bind = RELAY_UNIT_DEFAULT_BIND.to_owned();
    let mut range = RELAY_UNIT_DEFAULT_PORT_RANGE.to_owned();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(value);
        match key.trim() {
            "RUSTYNET_RELAY_BIND" => bind = value.to_owned(),
            "RUSTYNET_RELAY_PORT_RANGE" => range = value.to_owned(),
            _ => {}
        }
    }
    let Ok(addr) = bind.parse::<std::net::SocketAddr>() else {
        return RelayEnvDeclaration::NoBypass(format!(
            "the relay bind {bind:?} is not an address and port"
        ));
    };
    match addr.ip() {
        std::net::IpAddr::V4(ip) if ip.is_loopback() => RelayEnvDeclaration::NoBypass(
            "the relay is bound to loopback and has no off-host traffic".to_owned(),
        ),
        std::net::IpAddr::V4(ip) if is_bypass_source_address(ip) => {
            RelayEnvDeclaration::Bypass(format!("{ip}:{},{range}", addr.port()))
        }
        other => RelayEnvDeclaration::NoBypass(format!(
            "the relay is bound to {other}, which an exact rule cannot match; on a full-tunnel node its answers follow the tunnel. Bind the relay to one IPv4 address of this host to use it there"
        )),
    }
}

fn parse_canonical_port(token: &str) -> Option<u16> {
    let port: u16 = token.parse().ok()?;
    (port != 0 && port.to_string() == token).then_some(port)
}

/// Strict check of an `ip rule show` listing against the configured bypass.
///
/// Every line at [`RELAY_BYPASS_RULE_PRIORITY`] is judged. With a spec: there
/// must be exactly the two expected rules, each once, and nothing else at
/// that priority. Without a spec: no rule at that priority at all. A wider
/// rule (`from all`, a prefix, another protocol, another table), a missing
/// rule, a duplicate and a leftover of another configuration are all errors.
pub fn check_rule_listing(listing: &str, expected: Option<&RelayBypassSpec>) -> Result<(), String> {
    let prefix = format!("{RELAY_BYPASS_RULE_PRIORITY}:");
    let mut found: Vec<String> = listing
        .lines()
        .filter_map(|line| line.trim().strip_prefix(prefix.as_str()))
        .map(|body| body.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    found.sort();
    let mut wanted: Vec<String> = expected
        .map(|spec| spec.expected_rule_bodies().to_vec())
        .unwrap_or_default();
    wanted.sort();
    if found == wanted {
        return Ok(());
    }
    Err(format!(
        "policy rules at priority {RELAY_BYPASS_RULE_PRIORITY} are not exactly the relay bypass: expected [{}], found [{}]",
        wanted.join(" | "),
        found.join(" | ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> RelayBypassSpec {
        RelayBypassSpec::parse("198.18.10.4:4500,40000-49999", 51820).expect("valid setting")
    }

    /// The exact text measured from `ip rule show` (iproute2 6.1, kernel 6.8)
    /// after adding the two rules next to a full-tunnel rule.
    const MEASURED_LISTING: &str = "0:\tfrom all lookup local\n\
9990:\tfrom 198.18.10.4 ipproto udp sport 4500 lookup main\n\
9990:\tfrom 198.18.10.4 ipproto udp sport 40000-49999 lookup main\n\
10000:\tfrom all lookup 51820\n\
32766:\tfrom all lookup main\n\
32767:\tfrom all lookup default\n";

    #[test]
    fn the_setting_renders_the_two_exact_rules_and_nothing_wider() {
        let spec = spec();
        let [control, range] = spec.add_rule_argvs();
        assert_eq!(
            control.join(" "),
            "rule add priority 9990 from 198.18.10.4 ipproto udp sport 4500 lookup main"
        );
        assert_eq!(
            range.join(" "),
            "rule add priority 9990 from 198.18.10.4 ipproto udp sport 40000-49999 lookup main"
        );
        assert_eq!(
            clear_rule_argv().join(" "),
            "rule del priority 9990 table main"
        );
        assert_eq!(spec.bind_ip(), Ipv4Addr::new(198, 18, 10, 4));
    }

    /// MUTANT: accept a wildcard bind, or let the range swallow the control
    /// port or the WireGuard port, and this test fails.
    #[test]
    fn a_setting_that_cannot_be_an_exact_bypass_is_refused() {
        for bad in [
            "0.0.0.0:4500,40000-49999",
            "127.0.0.1:4500,40000-49999",
            "169.254.1.1:4500,40000-49999",
            "224.0.0.1:4500,40000-49999",
            "255.255.255.255:4500,40000-49999",
            "198.18.10.4/16:4500,40000-49999",
            "198.18.010.4:4500,40000-49999",
            "[2001:db8::1]:4500,40000-49999",
            "198.18.10.4:0,40000-49999",
            "198.18.10.4:4500,0-100",
            "198.18.10.4:4500,49999-40000",
            "198.18.10.4:4500,4000-5000",
            "198.18.10.4:4500,51000-52000",
            "198.18.10.4:51820,40000-49999",
            "198.18.10.4:04500,40000-49999",
            "198.18.10.4:4500,40000-49999,1",
            "198.18.10.4:4500",
            "198.18.10.4,40000-49999",
            "",
        ] {
            assert!(
                RelayBypassSpec::parse(bad, 51820).is_err(),
                "{bad:?} must be refused"
            );
        }
        // The real pass path, and a one-port range.
        RelayBypassSpec::parse("203.0.113.9:4500,40000-49999", 51820).expect("public relay");
        RelayBypassSpec::parse("192.168.1.20:4500,50000-50000", 51820).expect("one-port range");
        // An unknown WireGuard port (0) excludes nothing.
        RelayBypassSpec::parse("198.18.10.4:4500,51000-52000", 0).expect("no wg port to protect");
    }

    /// `parse` refuses a zero port before `new` runs, so production never
    /// reaches the guard in `new`; a direct call does (P3 review, mutant
    /// M07). MUTANT: drop either half of the guard and this fails.
    #[test]
    fn the_constructor_refuses_a_zero_port_when_called_directly() {
        let ip = Ipv4Addr::new(198, 18, 10, 4);
        for (control, first, last) in [(0, 40000, 49999), (4500, 0, 100), (4500, 0, 0)] {
            let err = RelayBypassSpec::new(ip, control, first, last, 0)
                .expect_err("a zero port is refused");
            assert!(err.contains("must not be 0"), "{err}");
        }
    }

    #[test]
    fn the_helper_tokens_admit_only_one_host_address_and_canonical_ports() {
        for good in ["198.18.10.4", "203.0.113.9", "10.0.0.1"] {
            assert!(is_valid_rule_source_token(good), "{good}");
        }
        for bad in [
            "all",
            "0.0.0.0",
            "0.0.0.0/0",
            "198.18.10.4/32",
            "198.18.0.0/16",
            "127.0.0.1",
            "::1",
            "2001:db8::1",
            "198.18.10.04",
            "",
            "198.18.10.4 ",
        ] {
            assert!(!is_valid_rule_source_token(bad), "{bad:?}");
        }
        for good in ["4500", "40000-49999", "1-65535", "7-7"] {
            assert!(is_valid_rule_ports_token(good), "{good}");
        }
        for bad in [
            "0",
            "0-5",
            "5-0",
            "9-8",
            "65536",
            "04500",
            "4500-",
            "-4500",
            "1-2-3",
            "a",
            "",
            "4500,4501",
        ] {
            assert!(!is_valid_rule_ports_token(bad), "{bad:?}");
        }
    }

    /// The relay's own configuration decides: a unicast IPv4 bind is a
    /// bypass declaration (with the unit's default range unless the file
    /// overrides it), loopback needs none, a wildcard or IPv6 bind cannot have
    /// one. MUTANT: treat a wildcard bind as a declaration and this fails.
    #[test]
    fn the_relay_env_file_yields_a_declaration_only_for_one_unicast_ipv4_bind() {
        use RelayEnvDeclaration::{Bypass, NoBypass};
        assert_eq!(
            declaration_from_relay_env(
                "RUSTYNET_RELAY_ID=relay-eu-1\nRUSTYNET_RELAY_BIND=198.18.10.4:4500\n"
            ),
            Bypass("198.18.10.4:4500,40000-49999".to_owned())
        );
        assert_eq!(
            declaration_from_relay_env(
                "# moved\nRUSTYNET_RELAY_BIND=203.0.113.9:4500\nRUSTYNET_RELAY_PORT_RANGE=\"50000-50999\"\n\
                 RUSTYNET_RELAY_BIND = 203.0.113.10:4600\n"
            ),
            Bypass("203.0.113.10:4600,50000-50999".to_owned()),
            "the last assignment wins, quotes are stripped"
        );
        for (text, why) in [
            ("", "loopback"),
            ("RUSTYNET_RELAY_ID=relay-local\n", "loopback"),
            ("RUSTYNET_RELAY_BIND=127.0.0.1:4500\n", "loopback"),
            (
                "RUSTYNET_RELAY_BIND=0.0.0.0:4500\n",
                "exact rule cannot match",
            ),
            ("RUSTYNET_RELAY_BIND=[::]:4500\n", "exact rule cannot match"),
            (
                "RUSTYNET_RELAY_BIND=[2001:db8::7]:4500\n",
                "exact rule cannot match",
            ),
            (
                "RUSTYNET_RELAY_BIND=169.254.1.1:4500\n",
                "exact rule cannot match",
            ),
            (
                "RUSTYNET_RELAY_BIND=relay.example:4500\n",
                "not an address and port",
            ),
        ] {
            match declaration_from_relay_env(text) {
                NoBypass(reason) => assert!(reason.contains(why), "{text:?}: {reason}"),
                Bypass(setting) => panic!("{text:?} must not declare a bypass: {setting}"),
            }
        }
        // A derived declaration still goes through the setting's validation.
        let Bypass(setting) = declaration_from_relay_env(
            "RUSTYNET_RELAY_BIND=198.18.10.4:4500\nRUSTYNET_RELAY_PORT_RANGE=4000-5000\n",
        ) else {
            panic!("a unicast bind is a declaration");
        };
        assert!(RelayBypassSpec::parse(&setting, 51820).is_err());

        // The constants are the unit template's own values.
        let unit = include_str!("../../../scripts/systemd/rustynet-relay.service");
        assert!(unit.contains(&format!("EnvironmentFile=-{RELAY_ENV_FILE}\n")));
        assert!(unit.contains(&format!(
            "Environment=RUSTYNET_RELAY_BIND={RELAY_UNIT_DEFAULT_BIND}\n"
        )));
        assert!(unit.contains(&format!(
            "Environment=RUSTYNET_RELAY_PORT_RANGE={RELAY_UNIT_DEFAULT_PORT_RANGE}\n"
        )));
    }

    /// MUTANT: compare only "contains the expected rules" and the wide and
    /// the duplicated listings pass.
    #[test]
    fn the_listing_check_accepts_exactly_the_two_rules() {
        let spec = spec();
        check_rule_listing(MEASURED_LISTING, Some(&spec)).expect("the measured listing verifies");
        // Not configured: the same listing is a leftover and an error; a
        // listing with no rule at the priority is fine.
        let err = check_rule_listing(MEASURED_LISTING, None).expect_err("leftover rules");
        assert!(err.contains("found [from 198.18.10.4"), "{err}");
        let without: String = MEASURED_LISTING
            .lines()
            .filter(|line| !line.starts_with("9990:"))
            .map(|line| format!("{line}\n"))
            .collect();
        check_rule_listing(&without, None).expect("no rule at the priority");
        check_rule_listing(&without, Some(&spec)).expect_err("both rules missing");

        let one_missing = MEASURED_LISTING.replace(
            "9990:\tfrom 198.18.10.4 ipproto udp sport 4500 lookup main\n",
            "",
        );
        check_rule_listing(&one_missing, Some(&spec)).expect_err("control rule missing");

        for (label, extra) in [
            ("from all", "9990:\tfrom all lookup main\n"),
            (
                "a prefix",
                "9990:\tfrom 198.18.0.0/16 ipproto udp sport 4500 lookup main\n",
            ),
            (
                "tcp",
                "9990:\tfrom 198.18.10.4 ipproto tcp sport 4500 lookup main\n",
            ),
            (
                "no port",
                "9990:\tfrom 198.18.10.4 ipproto udp lookup main\n",
            ),
            (
                "another address",
                "9990:\tfrom 198.18.10.5 ipproto udp sport 4500 lookup main\n",
            ),
            (
                "another table",
                "9990:\tfrom 198.18.10.4 ipproto udp sport 4500 lookup 51820\n",
            ),
            (
                "a duplicate",
                "9990:\tfrom 198.18.10.4 ipproto udp sport 4500 lookup main\n",
            ),
            (
                "a wider range",
                "9990:\tfrom 198.18.10.4 ipproto udp sport 1-65535 lookup main\n",
            ),
        ] {
            let listing = format!("{MEASURED_LISTING}{extra}");
            let err = check_rule_listing(&listing, Some(&spec))
                .expect_err("an extra rule at the priority is an error");
            assert!(
                err.contains("not exactly the relay bypass"),
                "{label}: {err}"
            );
        }
        // Rules at other priorities are not this check's business.
        let other = format!("{MEASURED_LISTING}9989:\tfrom all lookup main\n");
        check_rule_listing(&other, Some(&spec)).expect("another priority is ignored here");
    }
}
