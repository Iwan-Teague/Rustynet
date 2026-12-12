#![forbid(unsafe_code)]
//! CS4 - OPT-IN expected-listener-set control-surface check.
//!
//! **OWNER MUST APPROVE the check redefinition before this is made active.**
//! Nothing in the default lab flow calls this module: the shipped
//! `rustynet_udp_loopback_only` / `no_rustynet_tcp_listeners` definition in
//! `ops_live_lab_orchestrator` is untouched. It is reachable only through
//! `live_linux_control_surface_exposure_test --expected-listener-set`
//! (CLI flag only — there is deliberately NO environment-variable switch).
//!
//! Why it exists. The shipped check says "no rustynetd TCP listener, and the
//! only rustynetd UDP listener is the DNS resolver". That definition predates
//! the userspace WireGuard backend (whose data-plane socket
//! `0.0.0.0:<wg_port>` is owned by `rustynetd` and MUST be reachable from the
//! underlay) and the gossip transport (which binds the node's overlay
//! address). It therefore fails on every healthy userspace-backend node, and
//! worse it cannot tell a healthy node from one with a real leak: it has no
//! positive expectations, so it neither notices a missing resolver nor a
//! gossip socket that regressed to a wildcard bind.
//!
//! The expected-set check replaces "everything but DNS is forbidden" with an
//! EXACT per-node listener set, positive and negative:
//!
//! 1. `udp <dns_bind_addr>` present exactly once.
//! 2. WireGuard port (owner decision D3): on the userspace backend exactly
//!    one `udp 0.0.0.0:<pin>` where the pin is `RUSTYNET_WG_LISTEN_PORT` in
//!    the root-owned installer-written `/etc/default/rustynetd`, NEVER the
//!    daemon's own `transport_socket_identity_local_addr`. The BACKEND KIND
//!    is still the daemon's report (`transport_socket_identity_state`), but
//!    the SOCKET is not: the self-report may only ADD a mismatch failure,
//!    never admit a socket. The pin file must be a root:root regular file
//!    with no group/other write bit, and the pin a canonical decimal port
//!    1-65535 that collides with neither the resolver, the gossip nor the
//!    anchor pull port; anything else fails closed. On the kernel backend
//!    (`blocked_backend_opaque_socket`) NO rustynetd socket on that port
//!    (the pin is not read there). An unknown backend fails.
//! 3. Gossip: exactly one `udp <rustynet0 IPv4>:51821` iff `gossip_state` is
//!    `active`, and the address equals the IPv4 of `rustynet0` captured in the
//!    same ssh session; any wildcard/other bind, or a gossip socket while
//!    gossip is not active, fails.
//! 4. TCP: none, except exactly `tcp 127.0.0.1:51822` on nodes whose signed
//!    record holds `anchor.bundle_pull` (required there, forbidden elsewhere).
//! 5. Any other rustynetd listener (including a second wildcard) fails; any
//!    parse failure fails (fail closed).
//! 6. Optional (`expect_gossip_scope_table`): the CS3 `rustynet_svc_gossip`
//!    input chain is an accept-policy input hook at the reviewed `-10`
//!    priority holding exactly the reviewed loopback-accept plus the
//!    tunnel-scope drop PINNED to `rustynet0` (the tunnel interface of this
//!    deployment — a drop for any other interface is drift).
//! 7. Active probe from a peer to the node's UNDERLAY IP: TCP/51822 must not
//!    connect and UDP/51821 must not answer, and the probe's TCP/22 positive
//!    control (sshd — the lab cannot run without it) MUST answer, else the
//!    whole probe is vacuous and the verdict fails. Honest limits: a UDP
//!    datagram to a silent socket and to a dropped port look the same from
//!    outside, so the UDP probe catches an answering service only; and the
//!    probe targets the UNDERLAY address, while the weak-host attack it
//!    guards against reaches the node via the OVERLAY address over the
//!    underlay link. With CS1 in place nothing listens on the underlay
//!    address at all, so the kernel-level proof of the interface pin is
//!    check 6 plus the netns witness shipped with CS3.
//!
//! It is strictly stricter than the shipped check except that it admits the
//! three product-owned listeners above (the userspace WireGuard socket, the
//! overlay-bound gossip socket, the loopback anchor pull socket); the property
//! tests at the bottom prove that against a mirror of the shipped logic that
//! is itself differentially tested against the real report writer. It is
//! AND-ed with the shipped report: the verdict requires the expected set to
//! pass AND the primary report's daemon/helper socket checks (aggregate and
//! per host), its `remote_underlay_dns_probe_blocked` != `fail` — see
//! `shipped_check_gate_defects`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The gossip UDP port (mirror of `rustynetd::gossip_transport::RUSTYNET_GOSSIP_PORT`).
pub const GOSSIP_PORT: u16 = 51821;
/// The anchor bundle-pull loopback listener (mirror of
/// `rustynetd::daemon::DEFAULT_ANCHOR_BUNDLE_PULL_ADDR`).
pub const ANCHOR_PULL_ADDR: &str = "127.0.0.1:51822";
/// The anchor capability whose holders (and only they) may listen on TCP.
pub const ANCHOR_BUNDLE_PULL_CAPABILITY: &str = "anchor.bundle_pull";
/// The CS3 gossip scope table.
pub const GOSSIP_SCOPE_TABLE: &str = "rustynet_svc_gossip";
/// N12: the key under which `render_report` exposes its aggregate verdict in
/// the top-level `checks` map, so the cross-network traversal stage can read
/// it with the same `read_report_checks` seam it already uses for the primary
/// report. A missing key reads as "fail" downstream, so the stage stays fail
/// closed against any report shape that predates this field.
pub const EXPECTED_SET_AGGREGATE_KEY: &str = "expected_listener_set_all_hosts";
/// D3: the installer-written daemon environment file (mirror of
/// `ops_install_systemd::ENV_DST`). Root-owned; the unprivileged `rustynetd`
/// user cannot rewrite it, so its WG listen-port pin is independent evidence.
pub const DAEMON_ENV_FILE_PATH: &str = "/etc/default/rustynetd";
/// D3 round 3 (G6): the single `stat -c` format shared by the custody gate and
/// the capture binary so the two cannot drift. Four `:`-separated specifiers:
/// uid, gid, octal mode, file kind (`%F`).
pub const ENV_FILE_STAT_FORMAT: &str = "%u:%g:%a:%F";
/// D3: the installer-written key holding the canonical WireGuard listen port
/// (mirror of the installer's env entry key).
pub const WG_LISTEN_PORT_ENV_KEY: &str = "RUSTYNET_WG_LISTEN_PORT";
/// D3: refuse absurdly large env-file captures (fail closed).
const MAX_ENV_FILE_BYTES: usize = 65_536;

/// Which WireGuard data plane the node runs, as the DAEMON reports it
/// (`transport_socket_identity_state`), never from orchestrator config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireguardBackend {
    /// `authoritative_backend_shared_transport`: rustynetd owns the UDP socket
    /// at `local_addr` (e.g. `0.0.0.0:51820`).
    Userspace { local_addr: String },
    /// `blocked_backend_opaque_socket`: kernel WireGuard; no rustynetd socket.
    Kernel,
    /// Anything else, or no answer: cannot be judged, fails closed.
    Unknown(String),
}

/// What the node told us about itself, parsed from `rustynet status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonSelfReport {
    pub node_id: Option<String>,
    pub backend: WireguardBackend,
    pub gossip_state: Option<String>,
}

/// Parse the single-line `rustynet status` output (space-separated
/// `key=value`). Duplicate keys: the first wins, like the daemon's readers,
/// EXCEPT any `transport_socket_identity_*` key: a duplicate there makes the
/// backend `Unknown` (fail closed, owner decision D3 / hole H-B).
pub fn parse_status(status_text: &str) -> DaemonSelfReport {
    let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
    let mut identity_keys: BTreeSet<&str> = BTreeSet::new();
    let mut duplicated_identity: Option<&str> = None;
    for token in status_text.split_whitespace() {
        if let Some((key, value)) = token.split_once('=') {
            if key.starts_with("transport_socket_identity_")
                && !identity_keys.insert(key)
                && duplicated_identity.is_none()
            {
                duplicated_identity = Some(key);
            }
            fields.entry(key).or_insert(value);
        }
    }
    if let Some(key) = duplicated_identity {
        return DaemonSelfReport {
            node_id: fields.get("node_id").map(|v| (*v).to_owned()),
            backend: WireguardBackend::Unknown(format!(
                "status carries {:?} more than once",
                clip(key)
            )),
            gossip_state: fields.get("gossip_state").map(|v| (*v).to_owned()),
        };
    }
    let backend = match fields.get("transport_socket_identity_state").copied() {
        Some("authoritative_backend_shared_transport") => {
            match fields.get("transport_socket_identity_local_addr").copied() {
                Some(addr) if !addr.is_empty() && addr != "none" => WireguardBackend::Userspace {
                    local_addr: addr.to_owned(),
                },
                other => WireguardBackend::Unknown(format!(
                    "userspace backend reported no usable local addr: {other:?}"
                )),
            }
        }
        Some("blocked_backend_opaque_socket") => WireguardBackend::Kernel,
        Some(other) => WireguardBackend::Unknown(format!(
            "unrecognised transport_socket_identity_state={:?}",
            clip(other)
        )),
        None => WireguardBackend::Unknown(
            "status carries no transport_socket_identity_state".to_owned(),
        ),
    };
    DaemonSelfReport {
        node_id: fields.get("node_id").map(|v| (*v).to_owned()),
        backend,
        gossip_state: fields.get("gossip_state").map(|v| (*v).to_owned()),
    }
}

/// First IPv4 address of `ip -4 -o addr show dev rustynet0` output
/// (`2: rustynet0    inet 100.64.0.1/32 scope global rustynet0 ...`).
pub fn parse_rustynet0_ipv4(ip_addr_output: &str) -> Option<String> {
    ip_addr_output.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        while let Some(token) = parts.next() {
            if token == "inet" {
                let cidr = parts.next()?;
                let (addr, prefix) = cidr.split_once('/')?;
                addr.parse::<std::net::Ipv4Addr>().ok()?;
                prefix.parse::<u8>().ok()?;
                return Some(addr.to_owned());
            }
        }
        None
    })
}

/// Whether `rustynet anchor list` shows `node_id` holding exactly the
/// `anchor.bundle_pull` capability entry (CSV entry match, not substring).
/// `Err` when the node has no row at all (cannot judge).
pub fn node_holds_bundle_pull(anchor_list: &str, node_id: &str) -> Result<bool, String> {
    let mut row_seen = false;
    for line in anchor_list.lines() {
        let trimmed = line.trim();
        let Some((head, csv)) = trimmed.split_once("capabilities=") else {
            continue;
        };
        if head.split_whitespace().next() != Some(node_id) {
            continue;
        }
        row_seen = true;
        if csv
            .trim()
            .split(',')
            .any(|entry| entry.trim() == ANCHOR_BUNDLE_PULL_CAPABILITY)
        {
            return Ok(true);
        }
    }
    if row_seen {
        Ok(false)
    } else {
        // A node absent from `anchor list` simply holds no anchor capability
        // (the list names anchors only); but an EMPTY or unparsable capture
        // is "cannot judge", which the caller maps to a failure.
        if anchor_list.trim().is_empty() {
            Err("anchor list capture is empty".to_owned())
        } else {
            Ok(false)
        }
    }
}

/// One parsed `ss -H -ltnup` line that names `rustynetd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustynetdListener {
    pub proto: String,
    pub local_addr: String,
    pub raw: String,
}

/// Parse the `rustynetd` listener lines of `ss -H -ltnup`. Any line that
/// mentions `rustynetd` but cannot be parsed into (netid, state, local addr)
/// is an `Err` (fail closed), unlike the shipped check which silently skips
/// some shapes.
pub fn parse_rustynetd_listeners(ss_output: &str) -> Result<Vec<RustynetdListener>, String> {
    let mut listeners = Vec::new();
    for line in ss_output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !line.contains("rustynetd") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let (Some(proto), Some(state), Some(local)) = (parts.first(), parts.get(1), parts.get(4))
        else {
            return Err(format!("unparsable rustynetd listener line: {line}"));
        };
        let proto_ok = matches!(*proto, "tcp" | "udp");
        let state_ok = matches!(*state, "LISTEN" | "UNCONN");
        if !proto_ok || !state_ok || !local.contains(':') {
            return Err(format!("unparsable rustynetd listener line: {line}"));
        }
        // `ss -n` can print the IPv4 wildcard as `*:port`; normalise.
        let local_addr = local
            .strip_prefix("*:")
            .map_or_else(|| (*local).to_owned(), |port| format!("0.0.0.0:{port}"));
        listeners.push(RustynetdListener {
            proto: (*proto).to_owned(),
            local_addr,
            raw: line.to_owned(),
        });
    }
    Ok(listeners)
}

/// Outcome of one active probe from a peer to this node's underlay IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Connected / got a reply: the port is reachable from the underlay.
    Answered,
    /// Refused / unreachable / silent.
    NoAnswer,
    /// The probe could not run (missing tool, ssh failure, garbage output).
    Inconclusive,
}

impl ProbeOutcome {
    pub fn parse(output: &str) -> Self {
        match output.trim() {
            "answered" => Self::Answered,
            "no_answer" => Self::NoAnswer,
            _ => Self::Inconclusive,
        }
    }
}

/// Underlay probe results for one node (TCP/51822 and UDP/51821 from the
/// node's UNDERLAY address).
///
/// `tcp_positive_control` is the CS4 fix for the vacuous-probe defect: a
/// TCP connect to the node's sshd (tcp/22) MUST answer — the lab depends on
/// ssh, so a silent tcp/22 means the probe harness itself is broken
/// (missing `timeout`, no `/dev/tcp` support in the peer's shell) and the
/// `no_answer` results above are worthless. The verdict fails unless the
/// control answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnderlayProbe {
    pub tcp_pull: ProbeOutcome,
    pub udp_gossip: ProbeOutcome,
    pub tcp_positive_control: ProbeOutcome,
}

/// Everything captured about one node, as text (so the evaluator is pure).
#[derive(Debug, Clone)]
pub struct HostEvidence {
    pub label: String,
    pub ss_output: String,
    pub status_text: String,
    pub rustynet0_addr_output: String,
    pub anchor_list_output: String,
    /// `nft list table inet rustynet_svc_gossip` output; `None` when not captured.
    pub gossip_scope_table_output: Option<String>,
    /// `None` when no probe host was available (reported as skipped, not pass).
    pub underlay_probe: Option<UnderlayProbe>,
    /// D3: `stat -c %u:%g:%a:%F -- /etc/default/rustynetd` capture (custody of
    /// the pin file; empty when the capture failed, which fails closed).
    pub env_file_stat_output: String,
    /// D3: `cat -- /etc/default/rustynetd` capture (the pin itself; empty when
    /// the capture failed, which fails closed).
    pub env_file_output: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedSetOptions {
    /// Require the CS3 `rustynet_svc_gossip` table (set once CS3 is deployed).
    pub expect_gossip_scope_table: bool,
}

/// D3 round 3 (G4): bound a daemon-controlled token before it is embedded in a
/// failure reason (callers format the result with `{:?}`), so a hostile status
/// cannot inflate a reason without limit. Takes at most 40 chars.
fn clip(text: &str) -> String {
    text.chars().take(40).collect()
}

/// D3: the port of an `addr:port` text (the text after the LAST `:`), as u16.
fn addr_port(text: &str) -> Option<u16> {
    text.rsplit_once(':')?.1.parse::<u16>().ok()
}

/// D3: strip exactly ONE matching pair of surrounding quotes (as systemd's
/// EnvironmentFile reader does); anything else is returned unchanged.
fn strip_one_quote_pair(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 2 {
        let first = bytes[0];
        if (first == b'"' || first == b'\'') && bytes[bytes.len() - 1] == first {
            return &value[1..value.len() - 1];
        }
    }
    value
}

/// D3 custody gate for the pin file: the `stat -c` capture in the
/// [`ENV_FILE_STAT_FORMAT`] shape must be exactly four `:`-separated fields, a
/// regular file, uid:gid `0:0`, and a mode with no group/other write bit.
/// Userspace nodes only (the kernel owns its socket; the pin is not read there).
pub fn check_env_file_custody(stat_output: &str) -> Result<(), String> {
    let text = stat_output.trim();
    if text.is_empty() {
        return Err("env file stat capture is empty".to_owned());
    }
    let mut fields = text.split(':');
    let (Some(uid), Some(gid), Some(mode_text), Some(kind), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return Err("env file stat capture is unparsable".to_owned());
    };
    let Ok(mode) = u32::from_str_radix(mode_text, 8) else {
        return Err("env file stat capture is unparsable".to_owned());
    };
    if kind != "regular file" {
        return Err("env file is not a regular file".to_owned());
    }
    if uid != "0" || gid != "0" {
        return Err("env file is not owned by root:root".to_owned());
    }
    if (mode & 0o022) != 0 {
        return Err("env file is writable by group or others".to_owned());
    }
    Ok(())
}

/// D3: read the canonical WireGuard listen-port pin from the env-file text.
/// Fail closed on every ambiguous or malformed shape: the installer writes one
/// raw unquoted `KEY=VALUE` line, so anything systemd might read differently
/// (duplicates, continuations, quoting, non-canonical decimals) is refused.
pub fn parse_wg_listen_port_pin(env_file_text: &str) -> Result<u16, String> {
    if env_file_text.trim().is_empty() {
        return Err("env file capture is empty".to_owned());
    }
    if env_file_text.len() > MAX_ENV_FILE_BYTES {
        return Err(format!(
            "env file capture is larger than {MAX_ENV_FILE_BYTES} bytes"
        ));
    }
    if env_file_text.contains('\0') {
        return Err("env file capture contains a NUL byte".to_owned());
    }
    if env_file_text.contains('\r') {
        return Err("env file capture contains a carriage return".to_owned());
    }
    let mut pin_value: Option<String> = None;
    for (index, raw_line) in env_file_text.split('\n').enumerate() {
        let line_no = index + 1;
        let head = raw_line.trim_start_matches([' ', '\t']);
        if raw_line.ends_with('\\') {
            return Err(format!("env file line {line_no} ends in a backslash"));
        }
        if head.is_empty() || head.starts_with('#') || head.starts_with(';') {
            continue;
        }
        if head.starts_with(WG_LISTEN_PORT_ENV_KEY) && !raw_line.starts_with(WG_LISTEN_PORT_ENV_KEY)
        {
            return Err(format!(
                "env file line {line_no} has leading whitespace before an assignment"
            ));
        }
        if let Some((_, value)) = raw_line.split_once('=') {
            let value = value.trim_start_matches([' ', '\t']);
            if value.starts_with('"') || value.starts_with('\'') {
                let quote = value.as_bytes()[0];
                let closed = value.len() >= 2 && value.as_bytes()[value.len() - 1] == quote;
                let interior_clean =
                    closed && !value.as_bytes()[1..value.len() - 1].contains(&quote);
                if !closed || !interior_clean {
                    return Err(format!(
                        "env file line {line_no} has an unterminated quoted value"
                    ));
                }
            } else if value.contains('"') || value.contains('\'') {
                return Err(format!(
                    "env file line {line_no} has an unterminated quoted value"
                ));
            }
        }
        let Some(after_key) = raw_line.strip_prefix(WG_LISTEN_PORT_ENV_KEY) else {
            continue;
        };
        if !after_key.starts_with('=') {
            if after_key.is_empty() || after_key.starts_with(' ') || after_key.starts_with('\t') {
                return Err(format!(
                    "{WG_LISTEN_PORT_ENV_KEY} line {line_no} is not KEY=VALUE"
                ));
            }
            continue;
        }
        if pin_value.is_some() {
            return Err(format!(
                "{WG_LISTEN_PORT_ENV_KEY} is assigned more than once"
            ));
        }
        pin_value = Some(after_key[1..].to_owned());
    }
    let Some(value) = pin_value else {
        return Err(format!(
            "{WG_LISTEN_PORT_ENV_KEY} is not set in {DAEMON_ENV_FILE_PATH}"
        ));
    };
    let trimmed = value.trim_matches(|c| c == ' ' || c == '\t');
    let unquoted = strip_one_quote_pair(trimmed);
    let bytes = unquoted.as_bytes();
    let canonical = !bytes.is_empty()
        && bytes.len() <= 5
        && bytes[0] != b'0'
        && bytes.iter().all(u8::is_ascii_digit);
    let parsed = if canonical {
        unquoted.parse::<u16>().ok()
    } else {
        None
    };
    let Some(port) = parsed else {
        let shown: String = value.chars().take(40).collect();
        return Err(format!(
            "{WG_LISTEN_PORT_ENV_KEY} value {shown:?} is not a canonical decimal port 1-65535"
        ));
    };
    Ok(port)
}

/// D3: the pinned WireGuard port for a userspace node, after the custody gate,
/// the strict parse and the collision checks (resolver, gossip, anchor pull).
/// Every error here is prefixed `wireguard port pin: ` by `evaluate_host`.
pub fn pinned_wireguard_port(evidence: &HostEvidence, dns_bind_addr: &str) -> Result<u16, String> {
    check_env_file_custody(&evidence.env_file_stat_output)?;
    let pin = parse_wg_listen_port_pin(&evidence.env_file_output)?;
    let Some(resolver_port) = addr_port(dns_bind_addr) else {
        return Err(format!(
            "resolver bind address {dns_bind_addr:?} has no parsable port"
        ));
    };
    if pin == resolver_port {
        return Err(format!("pinned port {pin} collides with the resolver port"));
    }
    if pin == GOSSIP_PORT {
        return Err(format!("pinned port {pin} collides with the gossip port"));
    }
    let Some(anchor_port) = addr_port(ANCHOR_PULL_ADDR) else {
        return Err(format!(
            "anchor pull address {ANCHOR_PULL_ADDR:?} has no parsable port"
        ));
    };
    if pin == anchor_port {
        return Err(format!(
            "pinned port {pin} collides with the anchor pull port"
        ));
    }
    Ok(pin)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostVerdict {
    pub label: String,
    pub pass: bool,
    pub reasons: Vec<String>,
    pub probe: String,
}

/// Evaluate one node. Pure; every failure carries a reason; no reasons <=> pass.
pub fn evaluate_host(
    evidence: &HostEvidence,
    dns_bind_addr: &str,
    options: ExpectedSetOptions,
) -> HostVerdict {
    let mut reasons: Vec<String> = Vec::new();
    let status = parse_status(&evidence.status_text);
    let overlay_ipv4 = parse_rustynet0_ipv4(&evidence.rustynet0_addr_output);

    // ── Which listeners must exist on THIS node ─────────────────────────
    let mut expected: Vec<(&'static str, String)> = vec![("udp", dns_bind_addr.to_owned())];
    match &status.backend {
        WireguardBackend::Userspace { local_addr } => {
            match pinned_wireguard_port(evidence, dns_bind_addr) {
                Ok(pin) => {
                    let pinned = format!("0.0.0.0:{pin}");
                    if *local_addr != pinned {
                        reasons.push(format!(
                            "daemon self-reported wireguard local_addr {:?} differs from the pinned {pinned}",
                            clip(local_addr)
                        ));
                    }
                    expected.push(("udp", pinned));
                }
                Err(why) => reasons.push(format!("wireguard port pin: {why}")),
            }
        }
        WireguardBackend::Kernel => {}
        WireguardBackend::Unknown(why) => {
            reasons.push(format!("wireguard backend cannot be determined: {why}"));
        }
    }
    match status.gossip_state.as_deref() {
        Some("active") => match overlay_ipv4.as_deref() {
            Some(ip) => expected.push(("udp", format!("{ip}:{GOSSIP_PORT}"))),
            None => reasons.push(
                "gossip_state=active but rustynet0 has no IPv4 address in the same session"
                    .to_owned(),
            ),
        },
        Some(_) => {}
        None => reasons.push("status carries no gossip_state".to_owned()),
    }
    match status.node_id.as_deref() {
        Some(node_id) => match node_holds_bundle_pull(&evidence.anchor_list_output, node_id) {
            Ok(true) => expected.push(("tcp", ANCHOR_PULL_ADDR.to_owned())),
            Ok(false) => {}
            Err(why) => reasons.push(format!("anchor capability cannot be determined: {why}")),
        },
        None => reasons.push("status carries no node_id".to_owned()),
    }

    // ── Compare with what is actually listening ─────────────────────────
    match parse_rustynetd_listeners(&evidence.ss_output) {
        Err(why) => reasons.push(why),
        Ok(observed) => {
            let mut remaining: Vec<&RustynetdListener> = observed.iter().collect();
            for (proto, addr) in &expected {
                if let Some(position) = remaining
                    .iter()
                    .position(|l| l.proto == *proto && l.local_addr == *addr)
                {
                    remaining.remove(position);
                } else {
                    reasons.push(format!("expected listener missing: {proto} {addr}"));
                }
            }
            for extra in remaining {
                reasons.push(format!("unexpected rustynetd listener: {}", extra.raw));
            }
        }
    }

    // ── CS3 gossip scope table (optional) ───────────────────────────────
    if options.expect_gossip_scope_table {
        match evidence.gossip_scope_table_output.as_deref() {
            None => reasons.push("gossip scope table was not captured".to_owned()),
            Some(text) => {
                if let Some(why) = gossip_scope_table_defect(text) {
                    reasons.push(why);
                }
            }
        }
    }

    // ── Active underlay probe ───────────────────────────────────────────
    let probe_text = match evidence.underlay_probe {
        None => "skipped".to_owned(),
        Some(probe) => {
            // Positive control FIRST: if sshd (tcp/22) did not answer, the
            // probe path is broken and every `no_answer` below is vacuous.
            match probe.tcp_positive_control {
                ProbeOutcome::Answered => {}
                ProbeOutcome::NoAnswer => reasons.push(
                    "underlay probe: tcp/22 positive control did not answer — the probe harness is not reaching this node, so the no_answer results are vacuous"
                        .to_owned(),
                ),
                ProbeOutcome::Inconclusive => reasons.push(
                    "underlay probe: tcp/22 positive control was inconclusive — the probe harness is not reaching this node, so the no_answer results are vacuous"
                        .to_owned(),
                ),
            }
            for (name, outcome) in [
                ("tcp/51822", probe.tcp_pull),
                ("udp/51821", probe.udp_gossip),
            ] {
                match outcome {
                    ProbeOutcome::NoAnswer => {}
                    ProbeOutcome::Answered => reasons.push(format!(
                        "underlay probe: {name} answered from the underlay address"
                    )),
                    ProbeOutcome::Inconclusive => {
                        reasons.push(format!("underlay probe: {name} was inconclusive"));
                    }
                }
            }
            format!(
                "tcp_pull={:?} udp_gossip={:?} tcp_positive_control={:?}",
                probe.tcp_pull, probe.udp_gossip, probe.tcp_positive_control
            )
        }
    };

    HostVerdict {
        label: evidence.label.clone(),
        pass: reasons.is_empty(),
        reasons,
        probe: probe_text,
    }
}

/// Same textual priority pin as `phase10`'s `plan_gossip_scope`: the text
/// after `priority` up to `;`, whitespace-stripped, must end in `-10` (real
/// nft 1.0.9 prints `priority filter - 10`). Catches drift to `0`, `10`,
/// `-100` and a missing priority token.
fn gossip_scope_header_priority_ok(line: &str) -> bool {
    let Some(index) = line.find("priority") else {
        return false;
    };
    let rest = &line[index + "priority".len()..];
    let rest = rest.split(';').next().unwrap_or("");
    rest.replace(' ', "").ends_with("-10")
}

/// `None` when the listing holds exactly an accept-policy input chain (at the
/// reviewed `-10` priority) with the reviewed loopback accept followed by the
/// tunnel-scope drop for the tunnel interface `rustynet0` (CS4 fix: the pin
/// is the tunnel interface NAME, and this deployment's tunnel is `rustynet0`
/// — an `!= "eth0"` or other interface is drift, not a valid variant), and
/// nothing else.
fn gossip_scope_table_defect(listing: &str) -> Option<String> {
    let lines: Vec<String> = listing
        .lines()
        .map(|l| l.replace('"', "").trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    if !lines
        .iter()
        .any(|l| l.starts_with("table inet ") && l.contains(GOSSIP_SCOPE_TABLE))
    {
        return Some(format!(
            "gossip scope table {GOSSIP_SCOPE_TABLE} is missing"
        ));
    }
    let header_ok = lines.iter().any(|l| {
        l.starts_with("type filter hook input")
            && l.contains("policy accept")
            && gossip_scope_header_priority_ok(l)
    });
    if !header_ok {
        return Some(
            "gossip scope chain is not an accept-policy input hook at priority -10".to_owned(),
        );
    }
    let rules: Vec<&String> = lines
        .iter()
        .filter(|l| {
            !(l.starts_with("table ")
                || l.starts_with("chain ")
                || l.starts_with("type ")
                || l.as_str() == "}")
        })
        .collect();
    let port = GOSSIP_PORT;
    const PINNED_TUNNEL_IFACE: &str = "rustynet0";
    let accept = format!("udp dport {port} iifname lo accept");
    let expected_drop = format!("udp dport {port} iifname != {PINNED_TUNNEL_IFACE} drop");
    if rules.len() != 2 || rules[0].as_str() != accept || rules[1].as_str() != expected_drop {
        return Some(format!(
            "gossip scope chain does not hold exactly the reviewed pair pinned to {PINNED_TUNNEL_IFACE}: {rules:?}"
        ));
    }
    None
}

/// CS4 fix (second-eyes F1): defects in the SHIPPED control-surface report
/// that must fail the opt-in verdict even when the expected listener set is
/// perfect. The opt-in check never replaces the shipped one: the daemon
/// socket, helper socket and remote-underlay-DNS checks stay load-bearing.
///
/// Fail closed: a missing checks object, a missing aggregate, a missing host
/// or a missing per-host check is a defect, not a pass. The shipped
/// aggregates are `.all()` over the captured hosts and are therefore
/// vacuously true on a report with no hosts, so a report with no host
/// evidence is itself a defect and every captured host label must carry its
/// own `daemon_socket_secure`/`helper_socket_secure` pass.
///
/// `report` is the PRIMARY report JSON as written by
/// `execute_ops_write_live_linux_control_surface_report`; `host_labels` are
/// the labels captured by the same live-lab run.
pub fn shipped_check_gate_defects<S: AsRef<str>>(report: &Value, host_labels: &[S]) -> Vec<String> {
    let mut defects: Vec<String> = Vec::new();
    match report.get("checks") {
        None => defects.push("shipped report carries no checks object".to_owned()),
        Some(checks) => {
            for name in ["all_daemon_sockets_secure", "all_helper_sockets_secure"] {
                if checks.get(name).and_then(Value::as_str) != Some("pass") {
                    defects.push(format!("shipped check {name} is not \"pass\""));
                }
            }
            match checks
                .get("remote_underlay_dns_probe_blocked")
                .and_then(Value::as_str)
            {
                Some("pass") | Some("skipped") => {}
                Some("fail") => defects
                    .push("shipped check remote_underlay_dns_probe_blocked is \"fail\"".to_owned()),
                Some(other) => defects.push(format!(
                    "shipped check remote_underlay_dns_probe_blocked has unexpected value {other:?}"
                )),
                None => defects
                    .push("shipped report carries no remote_underlay_dns_probe_blocked".to_owned()),
            }
        }
    }
    if host_labels.is_empty() {
        defects.push(
            "shipped report carries no host evidence (its aggregate checks would be vacuously true)"
                .to_owned(),
        );
    }
    for label in host_labels {
        let label: &str = label.as_ref();
        let Some(host) = report.get("hosts").and_then(|hosts| hosts.get(label)) else {
            defects.push(format!("shipped report is missing host {label:?}"));
            continue;
        };
        for name in ["daemon_socket_secure", "helper_socket_secure"] {
            if host
                .get("checks")
                .and_then(|checks| checks.get(name))
                .and_then(Value::as_str)
                != Some("pass")
            {
                defects.push(format!(
                    "host {label:?}: shipped check {name} is not \"pass\""
                ));
            }
        }
    }
    defects
}

/// Aggregate report body (stable JSON shape for the opt-in report).
pub fn render_report(
    hosts: &[HostVerdict],
    dns_bind_addr: &str,
    options: ExpectedSetOptions,
    captured_at_unix: u64,
) -> Value {
    let all_pass = !hosts.is_empty() && hosts.iter().all(|h| h.pass);
    let mut per_host = serde_json::Map::new();
    for host in hosts {
        per_host.insert(
            host.label.clone(),
            json!({ "pass": host.pass, "reasons": host.reasons, "underlay_probe": host.probe }),
        );
    }
    json!({
        "phase": "phase10",
        "mode": "live_linux_control_surface_expected_listener_set",
        "evidence_mode": "measured",
        "opt_in": true,
        "owner_approval_required": "this report redefines the control-surface check; the shipped check is unchanged",
        "captured_at_unix": captured_at_unix,
        "status": if all_pass { "pass" } else { "fail" },
        // N12: additive `checks` aggregate mirroring `status`, in the shape
        // `read_report_checks` expects (top-level `checks` map of strings).
        // `combined_verdict` keeps gating on `status`; this exists so the
        // traversal stage can require the aggregate by key and stay fail
        // closed on a report that predates it (missing key reads as "fail").
        "checks": {
            EXPECTED_SET_AGGREGATE_KEY: if all_pass { "pass" } else { "fail" },
        },
        "dns_bind_addr": dns_bind_addr,
        "expect_gossip_scope_table": options.expect_gossip_scope_table,
        "hosts": per_host,
    })
}

/// D4/CS4 second-eyes: the single pure decision for the opt-in
/// expected-listener-set gate. The verdict is the CONJUNCTION of
/// (a) the shipped primary report carrying zero `shipped_check_gate_defects`
/// and (b) the expected-set report's own `status` being exactly `"pass"`.
/// One function so the production gate in
/// `live_linux_control_surface_exposure_test` is unit-testable: dropping
/// either conjunct would let a perfect listener set mask a bad daemon/helper
/// socket mode or a failed remote-DNS probe (or the shipped report mask a
/// drifted listener set). Fail closed: a missing `status` is a failure.
pub fn combined_verdict(
    expected_report: &Value,
    shipped_defects: &[String],
) -> Result<(), Vec<String>> {
    let mut failures: Vec<String> = shipped_defects.to_vec();
    if expected_report.get("status").and_then(Value::as_str) != Some("pass") {
        failures.push(format!(
            "expected-listener-set report status is not \"pass\" (got {})",
            expected_report
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("<missing>")
        ));
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DNS: &str = "127.0.0.1:53535";

    fn line(proto: &str, local: &str) -> String {
        let state = if proto == "tcp" { "LISTEN" } else { "UNCONN" };
        format!(
            "{proto} {state} 0      0      {local} 0.0.0.0:* users:((\"rustynetd\",pid=1,fd=4))"
        )
    }

    fn status(backend: &str, wg_addr: &str, gossip: &str) -> String {
        format!(
            "node_id=exit-1 node_role=admin transport_socket_identity_state={backend} \
             transport_socket_identity_local_addr={wg_addr} gossip_state={gossip}"
        )
    }

    const USERSPACE: &str = "authoritative_backend_shared_transport";
    const KERNEL: &str = "blocked_backend_opaque_socket";

    fn evidence(ss: &[String], status_text: String, anchor: bool) -> HostEvidence {
        HostEvidence {
            label: "exit".to_owned(),
            ss_output: ss.join("\n"),
            status_text,
            rustynet0_addr_output: "3: rustynet0    inet 100.64.0.1/32 scope global rustynet0\n"
                .to_owned(),
            anchor_list_output: if anchor {
                "exit-1 capabilities=anchor,anchor.bundle_pull\n".to_owned()
            } else {
                "other-1 capabilities=anchor,anchor.bundle_pull\n".to_owned()
            },
            gossip_scope_table_output: None,
            underlay_probe: Some(UnderlayProbe {
                tcp_pull: ProbeOutcome::NoAnswer,
                udp_gossip: ProbeOutcome::NoAnswer,
                // The default fixture probe ran against a node whose sshd
                // answered: the harness demonstrably works.
                tcp_positive_control: ProbeOutcome::Answered,
            }),
            env_file_stat_output: "0:0:644:regular file\n".to_owned(),
            env_file_output: "RUSTYNET_BACKEND=linux-wireguard\nRUSTYNET_WG_LISTEN_PORT=51820\n"
                .to_owned(),
        }
    }

    const NO_TABLE: ExpectedSetOptions = ExpectedSetOptions {
        expect_gossip_scope_table: false,
    };

    fn healthy_userspace_anchor() -> HostEvidence {
        evidence(
            &[
                line("udp", DNS),
                line("udp", "0.0.0.0:51820"),
                line("udp", "100.64.0.1:51821"),
                line("tcp", "127.0.0.1:51822"),
            ],
            status(USERSPACE, "0.0.0.0:51820", "active"),
            true,
        )
    }

    fn verdict(ev: &HostEvidence) -> HostVerdict {
        evaluate_host(ev, DNS, NO_TABLE)
    }

    #[test]
    fn healthy_userspace_anchor_node_passes() {
        let v = verdict(&healthy_userspace_anchor());
        assert!(v.pass, "{:?}", v.reasons);
    }

    #[test]
    fn healthy_userspace_non_anchor_and_kernel_nodes_pass() {
        // userspace, not an anchor, gossip active: no TCP.
        let ev = evidence(
            &[
                line("udp", DNS),
                line("udp", "0.0.0.0:51820"),
                line("udp", "100.64.0.1:51821"),
            ],
            status(USERSPACE, "0.0.0.0:51820", "active"),
            false,
        );
        assert!(verdict(&ev).pass);
        // kernel backend: no WireGuard socket at all.
        let ev = evidence(
            &[line("udp", DNS), line("udp", "100.64.0.1:51821")],
            status(KERNEL, "none", "active"),
            false,
        );
        assert!(verdict(&ev).pass, "{:?}", verdict(&ev).reasons);
        // gossip not active: no gossip socket.
        let ev = evidence(
            &[line("udp", DNS)],
            status(KERNEL, "none", "unconfigured"),
            false,
        );
        assert!(verdict(&ev).pass);
    }

    fn assert_fails(ev: &HostEvidence, needle: &str) {
        let v = verdict(ev);
        assert!(!v.pass, "expected failure containing {needle:?}");
        assert!(
            v.reasons.iter().any(|r| r.contains(needle)),
            "{needle:?} not in {:?}",
            v.reasons
        );
    }

    // ── D3 (owner decision "3: b"): the WG socket expectation comes from the
    // installer-written pin, never the daemon self-report ──────────────────

    #[test]
    fn pin_parser_accepts_the_installer_shapes() {
        // Mutation caught: hard-coded 51820; no quote strip.
        for (text, want) in [
            ("RUSTYNET_WG_LISTEN_PORT=51820\n", 51820u16),
            (
                "# c\nRUSTYNET_BACKEND=linux-wireguard\n\nRUSTYNET_WG_LISTEN_PORT=51820\n; c\n",
                51820,
            ),
            ("RUSTYNET_WG_LISTEN_PORT=\"51821\"\n", 51821),
            ("RUSTYNET_WG_LISTEN_PORT='51821'\n", 51821),
            ("RUSTYNET_WG_LISTEN_PORT=51820 \t\n", 51820),
            ("RUSTYNET_WG_LISTEN_PORT=1\n", 1),
            ("RUSTYNET_WG_LISTEN_PORT=65535\n", 65535),
            (
                "RUSTYNET_WG_LISTEN_PORT_X=1\nRUSTYNET_WG_LISTEN_PORT=51820\n",
                51820,
            ),
            ("RUSTYNET_WG_LISTEN_PORT=51820\n# trailing comment\n", 51820),
            ("FOO=\"a b\"\nRUSTYNET_WG_LISTEN_PORT=\"51820\"\n", 51820),
            ("FOO='x'\nRUSTYNET_WG_LISTEN_PORT=51820\n", 51820),
        ] {
            assert_eq!(parse_wg_listen_port_pin(text), Ok(want), "text {text:?}");
        }
    }

    #[test]
    fn pin_parser_rejects_every_ambiguous_or_malformed_shape() {
        // Mutation caught: first-wins or last-wins, u16::from_str leniency,
        // trim() of \r, multi-line hiding.
        for (text, needle) in [
            (
                "RUSTYNET_BACKEND=linux-wireguard\n",
                "RUSTYNET_WG_LISTEN_PORT is not set in /etc/default/rustynetd",
            ),
            ("", "env file capture is empty"),
            (" \t\n", "env file capture is empty"),
            ("#RUSTYNET_WG_LISTEN_PORT=51820\n", "is not set in"),
            (
                "RUSTYNET_WG_LISTEN_PORT=51820\nRUSTYNET_WG_LISTEN_PORT=4444\n",
                "is assigned more than once",
            ),
            (
                "RUSTYNET_WG_LISTEN_PORT=4444\nRUSTYNET_WG_LISTEN_PORT=51820\n",
                "is assigned more than once",
            ),
            (
                "RUSTYNET_WG_LISTEN_PORT=51820\nRUSTYNET_WG_LISTEN_PORT=51820\n",
                "is assigned more than once",
            ),
            (
                "RUSTYNET_WG_LISTEN_PORT=\"51820\n",
                "unterminated quoted value",
            ),
            (
                "RUSTYNET_WG_LISTEN_PORT=\"51820'\n",
                "unterminated quoted value",
            ),
            ("RUSTYNET_WG_LISTEN_PORT =51820\n", "is not KEY=VALUE"),
            ("RUSTYNET_WG_LISTEN_PORT\n", "is not KEY=VALUE"),
            ("rustynet_wg_listen_port=51820\n", "is not set in"),
            ("export RUSTYNET_WG_LISTEN_PORT=51820\n", "is not set in"),
            (
                "FOO=a\\\nRUSTYNET_WG_LISTEN_PORT=51820\n",
                "env file line 1 ends in a backslash",
            ),
            (
                "FOO=\"abc\nRUSTYNET_WG_LISTEN_PORT=4444\n\"\n",
                "env file line 1 has an unterminated quoted value",
            ),
            (
                "RUSTYNET_WG_LISTEN_PORT=51820\0\n",
                "env file capture contains a NUL byte",
            ),
            (
                "RUSTYNET_WG_LISTEN_PORT=51820\n RUSTYNET_WG_LISTEN_PORT=4444\n",
                "env file line 2 has leading whitespace before an assignment",
            ),
            (
                "\tRUSTYNET_WG_LISTEN_PORT=1\n",
                "env file line 1 has leading whitespace before an assignment",
            ),
            (
                "A=1\rRUSTYNET_WG_LISTEN_PORT=4444\n",
                "env file capture contains a carriage return",
            ),
            (
                "RUSTYNET_WG_LISTEN_PORT=51820\r\n",
                "env file capture contains a carriage return",
            ),
            (
                "# n \\\nRUSTYNET_WG_LISTEN_PORT=4444\n",
                "env file line 1 ends in a backslash",
            ),
            (
                "FOO= \"abc\nRUSTYNET_WG_LISTEN_PORT=4444\n\"\n",
                "env file line 1 has an unterminated quoted value",
            ),
            (
                "FOO='abc\nRUSTYNET_WG_LISTEN_PORT=4444\n'\n",
                "env file line 1 has an unterminated quoted value",
            ),
            (
                "FOO=\"\n",
                "env file line 1 has an unterminated quoted value",
            ),
            ("RUSTYNET_WG_LISTEN_PORT\t=51820\n", "is not KEY=VALUE"),
        ] {
            let err = parse_wg_listen_port_pin(text).expect_err("must refuse");
            assert!(
                err.contains(needle),
                "{needle:?} not in {err:?} (text {text:?})"
            );
        }
        let big = "a".repeat(70_000);
        let err = parse_wg_listen_port_pin(&big).expect_err("oversize must refuse");
        assert!(
            err.contains("env file capture is larger than 65536 bytes"),
            "{err:?}"
        );
        for value in [
            "",
            "0",
            "65536",
            "99999999999",
            "-1",
            "+51820",
            "051820",
            "5 1",
            "5e4",
            "0x10",
            "51820 # c",
            "51820;",
            "$PORT",
            "\u{ff15}\u{ff11}\u{ff18}\u{ff12}\u{ff10}",
        ] {
            let text = format!("RUSTYNET_WG_LISTEN_PORT={value}\n");
            let err = parse_wg_listen_port_pin(&text).expect_err("must refuse");
            assert!(
                err.contains("is not a canonical decimal port 1-65535"),
                "{value:?}: {err:?}"
            );
        }
    }

    #[test]
    fn pin_parser_size_boundary_is_exact() {
        // Mutation caught: off-by-one in the capture size cap (>= instead of
        // >), which would refuse a capture of exactly MAX_ENV_FILE_BYTES.
        let pin_line = "RUSTYNET_WG_LISTEN_PORT=51820\n";
        let pad = MAX_ENV_FILE_BYTES - pin_line.len() - 2;
        let exact = format!("#{}\n{pin_line}", "a".repeat(pad));
        assert_eq!(exact.len(), MAX_ENV_FILE_BYTES);
        assert_eq!(parse_wg_listen_port_pin(&exact), Ok(51820));
        let over = format!("#{}\n{pin_line}", "a".repeat(pad + 1));
        let err = parse_wg_listen_port_pin(&over).expect_err("one byte over must refuse");
        assert!(
            err.contains("env file capture is larger than 65536 bytes"),
            "{err:?}"
        );
    }

    #[test]
    fn env_file_custody_gate() {
        // Mutation caught: no owner check; mode check only on the owner bits.
        for good in [
            "0:0:644:regular file\n",
            "0:0:600:regular file\n",
            "0:0:755:regular file\n",
        ] {
            assert_eq!(check_env_file_custody(good), Ok(()), "{good:?}");
        }
        for (bad, needle) in [
            (
                "1000:1000:644:regular file\n",
                "env file is not owned by root:root",
            ),
            // Mutation caught: ownership check on gid only (a bad uid slips through).
            (
                "1000:0:644:regular file\n",
                "env file is not owned by root:root",
            ),
            (
                "0:1000:644:regular file\n",
                "env file is not owned by root:root",
            ),
            (
                "0:0:664:regular file\n",
                "env file is writable by group or others",
            ),
            (
                "0:0:646:regular file\n",
                "env file is writable by group or others",
            ),
            (
                "0:0:777:regular file\n",
                "env file is writable by group or others",
            ),
            ("0:0:644:symbolic link\n", "env file is not a regular file"),
            ("0:0:644:directory\n", "env file is not a regular file"),
            ("", "env file stat capture is empty"),
            ("garbage\n", "env file stat capture is unparsable"),
            (
                "0:0:abc:regular file\n",
                "env file stat capture is unparsable",
            ),
            (
                "0:0:644:regular file:extra\n",
                "env file stat capture is unparsable",
            ),
        ] {
            let err = check_env_file_custody(bad).expect_err("must refuse");
            assert!(err.contains(needle), "{needle:?} not in {err:?}");
        }
    }

    #[test]
    fn env_file_stat_format_is_shared_and_well_formed() {
        // Mutation caught: the custody gate and the capture binary drifting to
        // different stat formats; a format that is not four ':'-separated
        // specifiers ending in %F.
        assert_eq!(ENV_FILE_STAT_FORMAT, "%u:%g:%a:%F");
        let specifiers: Vec<&str> = ENV_FILE_STAT_FORMAT.split(':').collect();
        assert_eq!(specifiers.len(), 4, "{ENV_FILE_STAT_FORMAT:?}");
        assert!(
            specifiers
                .iter()
                .all(|s| s.starts_with('%') && s.len() == 2),
            "{ENV_FILE_STAT_FORMAT:?}"
        );
        assert_eq!(specifiers.last(), Some(&"%F"));
        // The documented shape is exactly what the custody gate accepts.
        assert_eq!(check_env_file_custody("0:0:644:regular file"), Ok(()));
    }

    #[test]
    fn pinned_port_not_hard_coded() {
        // Mutation caught: the constant 51820.
        let mut ev = healthy_userspace_anchor();
        ev.env_file_output = "RUSTYNET_WG_LISTEN_PORT=51999\n".to_owned();
        ev.status_text = status(USERSPACE, "0.0.0.0:51999", "active");
        ev.ss_output = [
            line("udp", DNS),
            line("udp", "0.0.0.0:51999"),
            line("udp", "100.64.0.1:51821"),
            line("tcp", "127.0.0.1:51822"),
        ]
        .join("\n");
        assert!(verdict(&ev).pass, "{:?}", verdict(&ev).reasons);
        // Same node, but status/ss still at 51820 while the pin says 51999.
        let mut ev = healthy_userspace_anchor();
        ev.env_file_output = "RUSTYNET_WG_LISTEN_PORT=51999\n".to_owned();
        assert_fails(&ev, "expected listener missing: udp 0.0.0.0:51999");
    }

    #[test]
    fn lying_self_report_cannot_admit_a_socket() {
        // Mutation caught: expected taken from the self-report (hole H-A, xe5).
        let mut ev = healthy_userspace_anchor();
        ev.status_text = status(USERSPACE, "0.0.0.0:4444", "active");
        ev.ss_output = [
            line("udp", DNS),
            line("udp", "0.0.0.0:4444"),
            line("udp", "100.64.0.1:51821"),
            line("tcp", "127.0.0.1:51822"),
        ]
        .join("\n");
        let v = verdict(&ev);
        assert!(!v.pass);
        for needle in [
            "daemon self-reported wireguard local_addr",
            "expected listener missing: udp 0.0.0.0:51820",
            "unexpected rustynetd listener",
        ] {
            assert!(
                v.reasons.iter().any(|r| r.contains(needle)),
                "{needle:?}: {:?}",
                v.reasons
            );
        }
        // A specific-IP or IPv6 bind is not the pinned wildcard either.
        for addr in ["100.64.0.1:51820", "[::]:51820", "192.0.2.1:51820"] {
            let mut ev = healthy_userspace_anchor();
            ev.status_text = status(USERSPACE, addr, "active");
            ev.ss_output = [
                line("udp", DNS),
                line("udp", addr),
                line("udp", "100.64.0.1:51821"),
                line("tcp", "127.0.0.1:51822"),
            ]
            .join("\n");
            assert_fails(&ev, "daemon self-reported wireguard local_addr");
            assert_fails(&ev, "expected listener missing: udp 0.0.0.0:51820");
        }
    }

    #[test]
    fn kernel_and_backend_lies() {
        // Mutation caught: reading the pin on kernel nodes; trusting the
        // backend kind to excuse a missing userspace socket.
        let mut ev = healthy_userspace_anchor();
        ev.status_text = status(KERNEL, "none", "active");
        assert_fails(&ev, "unexpected rustynetd listener");
        // userspace claimed, pin fine, but no WG socket in ss.
        let mut ev = healthy_userspace_anchor();
        ev.ss_output = [
            line("udp", DNS),
            line("udp", "100.64.0.1:51821"),
            line("tcp", "127.0.0.1:51822"),
        ]
        .join("\n");
        assert_fails(&ev, "expected listener missing: udp 0.0.0.0:51820");
        // A healthy KERNEL node passes even with NO pin evidence at all: the
        // kernel owns that socket, the pin is deliberately not read there.
        let mut ev = evidence(
            &[line("udp", DNS), line("udp", "100.64.0.1:51821")],
            status(KERNEL, "none", "active"),
            false,
        );
        ev.env_file_output = String::new();
        ev.env_file_stat_output = String::new();
        assert!(verdict(&ev).pass, "{:?}", verdict(&ev).reasons);
    }

    #[test]
    fn duplicate_status_keys_fail_closed() {
        // Mutation caught: first-wins on transport_socket_identity_* (H-B).
        let base = healthy_userspace_anchor();
        for text in [
            format!(
                "{} transport_socket_identity_state={KERNEL}",
                base.status_text
            ),
            format!(
                "transport_socket_identity_state={KERNEL} {}",
                base.status_text
            ),
            format!(
                "{} transport_socket_identity_state={USERSPACE}",
                base.status_text
            ),
            format!(
                "{} transport_socket_identity_local_addr=0.0.0.0:4444",
                base.status_text
            ),
            format!(
                "{} transport_socket_identity_local_addr=0.0.0.0:51820",
                base.status_text
            ),
            // G5: the daemon also emits _error and _label; the prefix rule
            // must catch their duplicates too (each appended twice).
            format!(
                "{} transport_socket_identity_error=boom transport_socket_identity_error=boom2",
                base.status_text
            ),
            format!(
                "{} transport_socket_identity_label=eth0 transport_socket_identity_label=eth1",
                base.status_text
            ),
        ] {
            let mut ev = base.clone();
            ev.status_text = text;
            let v = verdict(&ev);
            assert!(!v.pass, "{:?}", v.reasons);
            assert!(
                v.reasons
                    .iter()
                    .any(|r| r.contains("wireguard backend cannot be determined")
                        && r.contains("more than once")),
                "{:?}",
                v.reasons
            );
        }
        // A duplicate NON-identity key keeps the first value (unchanged).
        let st = parse_status("node_id=first node_id=second gossip_state=active");
        assert_eq!(st.node_id.as_deref(), Some("first"));
    }

    #[test]
    fn pin_parser_skips_comment_lines_whole() {
        // Mutation caught (D3 mutation run MU07, MU08): dropping the `#` or `;`
        // comment skip. A comment line may hold `=` and a stray quote; it must be
        // ignored whole, as systemd does, not rejected as a malformed assignment.
        for text in [
            "# note: a=\"b\nRUSTYNET_WG_LISTEN_PORT=51820\n",
            "; note: a=\"b\nRUSTYNET_WG_LISTEN_PORT=51820\n",
            "  # indented note: a='b\nRUSTYNET_WG_LISTEN_PORT=51820\n",
            "\t; indented note: a=b\"c\nRUSTYNET_WG_LISTEN_PORT=51820\n",
        ] {
            assert_eq!(parse_wg_listen_port_pin(text), Ok(51820), "text {text:?}");
        }
    }

    #[test]
    fn pin_parser_refuses_a_stray_or_interior_quote_on_any_line() {
        // Mutation caught (MU10, MU11): the quote checks on a NON-pin line. systemd
        // may read such a line differently from a naive parser, so the whole file
        // is refused even though the pin line itself is clean.
        for text in [
            "FOO=ab\"c\nRUSTYNET_WG_LISTEN_PORT=51820\n",
            "FOO=ab'c\nRUSTYNET_WG_LISTEN_PORT=51820\n",
            "FOO=\"a\"b\"\nRUSTYNET_WG_LISTEN_PORT=51820\n",
            "FOO='a'b'\nRUSTYNET_WG_LISTEN_PORT=51820\n",
        ] {
            let err = parse_wg_listen_port_pin(text).expect_err(text);
            assert!(
                err.contains("unterminated quoted value"),
                "text {text:?}: {err}"
            );
        }
    }

    #[test]
    fn addr_port_takes_the_text_after_the_last_colon() {
        // Mutation caught (MU24): `split_once` instead of `rsplit_once` mis-reads
        // an IPv6 `[addr]:port`.
        assert_eq!(addr_port("127.0.0.1:53535"), Some(53535));
        assert_eq!(addr_port("[::1]:5353"), Some(5353));
        assert_eq!(addr_port("[fd00::53]:53"), Some(53));
        assert_eq!(addr_port("garbage"), None);
        assert_eq!(addr_port("127.0.0.1:"), None);
        assert_eq!(addr_port("127.0.0.1:99999"), None);
    }

    #[test]
    fn pin_collides_with_an_ipv6_resolver_port() {
        // Mutation caught (MU24): the resolver-collision check must also work when
        // the resolver binds an IPv6 address.
        let mut ev = healthy_userspace_anchor();
        ev.env_file_output = "RUSTYNET_WG_LISTEN_PORT=5353\n".to_owned();
        assert_eq!(
            pinned_wireguard_port(&ev, "[::1]:5353"),
            Err("pinned port 5353 collides with the resolver port".to_owned())
        );
        ev.env_file_output = "RUSTYNET_WG_LISTEN_PORT=5354\n".to_owned();
        assert_eq!(pinned_wireguard_port(&ev, "[::1]:5353"), Ok(5354));
    }

    #[test]
    fn pin_collisions() {
        // Mutation caught: off-by-one range, only one of the two ports
        // refused, refusal done on the self-report instead of the pin.
        for (port, needle) in [
            (53535u16, "collides with the resolver port"),
            (51821, "collides with the gossip port"),
            (51822, "collides with the anchor pull port"),
        ] {
            let addr = format!("0.0.0.0:{port}");
            let mut ev = healthy_userspace_anchor();
            ev.env_file_output = format!("RUSTYNET_WG_LISTEN_PORT={port}\n");
            ev.status_text = status(USERSPACE, &addr, "active");
            ev.ss_output = [
                line("udp", DNS),
                line("udp", &addr),
                line("udp", "100.64.0.1:51821"),
                line("tcp", "127.0.0.1:51822"),
            ]
            .join("\n");
            let v = verdict(&ev);
            assert!(!v.pass, "port {port}");
            assert!(
                v.reasons.iter().any(|r| r.contains(needle)),
                "{needle:?}: {:?}",
                v.reasons
            );
        }
        for port in [51820u16, 51823] {
            let addr = format!("0.0.0.0:{port}");
            let mut ev = healthy_userspace_anchor();
            ev.env_file_output = format!("RUSTYNET_WG_LISTEN_PORT={port}\n");
            ev.status_text = status(USERSPACE, &addr, "active");
            ev.ss_output = [
                line("udp", DNS),
                line("udp", &addr),
                line("udp", "100.64.0.1:51821"),
                line("tcp", "127.0.0.1:51822"),
            ]
            .join("\n");
            assert!(verdict(&ev).pass, "port {port}: {:?}", verdict(&ev).reasons);
        }
        // An unparsable resolver bind address fails closed on its own.
        let ev = healthy_userspace_anchor();
        let v = evaluate_host(&ev, "garbage", NO_TABLE);
        assert!(!v.pass);
        assert!(
            v.reasons.iter().any(|r| r.contains("has no parsable port")),
            "{:?}",
            v.reasons
        );
        // G3. Mutation caught: resolver collision hard-coded to the default
        // port instead of the real bind address; collision judged on the
        // daemon self-report instead of the pin.
        let resolver = "127.0.0.1:5300";
        let mut ev = healthy_userspace_anchor();
        ev.env_file_output = "RUSTYNET_WG_LISTEN_PORT=5300\n".to_owned();
        ev.status_text = status(USERSPACE, "0.0.0.0:5300", "active");
        ev.ss_output = [
            line("udp", resolver),
            line("udp", "0.0.0.0:5300"),
            line("udp", "100.64.0.1:51821"),
            line("tcp", "127.0.0.1:51822"),
        ]
        .join("\n");
        let v = evaluate_host(&ev, resolver, NO_TABLE);
        assert!(!v.pass);
        assert!(
            v.reasons
                .iter()
                .any(|r| r.contains("collides with the resolver port")),
            "{:?}",
            v.reasons
        );
        // The old default resolver port is NOT a collision once the real
        // resolver moved: the pin step passes (no collision reason).
        let mut ev = healthy_userspace_anchor();
        ev.env_file_output = "RUSTYNET_WG_LISTEN_PORT=53535\n".to_owned();
        ev.status_text = status(USERSPACE, "0.0.0.0:53535", "active");
        ev.ss_output = [
            line("udp", resolver),
            line("udp", "0.0.0.0:53535"),
            line("udp", "100.64.0.1:51821"),
            line("tcp", "127.0.0.1:51822"),
        ]
        .join("\n");
        let v = evaluate_host(&ev, resolver, NO_TABLE);
        assert!(
            v.reasons.iter().all(|r| !r.contains("collides with")),
            "pin step must pass: {:?}",
            v.reasons
        );
        assert!(v.pass, "{:?}", v.reasons);
        // A gossip-port PIN is refused even when the self-report and ss both
        // claim the ordinary 51820 socket: the refusal is on the pin.
        let mut ev = healthy_userspace_anchor();
        ev.env_file_output = "RUSTYNET_WG_LISTEN_PORT=51821\n".to_owned();
        ev.ss_output = [
            line("udp", resolver),
            line("udp", "0.0.0.0:51820"),
            line("udp", "100.64.0.1:51821"),
            line("tcp", "127.0.0.1:51822"),
        ]
        .join("\n");
        let v = evaluate_host(&ev, resolver, NO_TABLE);
        assert!(!v.pass);
        assert!(
            v.reasons
                .iter()
                .any(|r| r.contains("collides with the gossip port")),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn pin_inputs_fail_closed_through_evaluate_host() {
        // Mutation caught: custody/parse errors swallowed or reported without
        // the pin prefix; reasons leaking other file text.
        let with_marker = |env: &str| format!("OTHER_KEY=SECRET-MARKER-XYZ\n{env}");
        let pin_line = "RUSTYNET_WG_LISTEN_PORT=51820\n";
        for (stat, env, needle) in [
            (
                "0:0:644:regular file\n",
                String::new(),
                "wireguard port pin: env file capture is empty",
            ),
            (
                "",
                with_marker(pin_line),
                "wireguard port pin: env file stat capture is empty",
            ),
            (
                "1000:1000:644:regular file\n",
                with_marker(pin_line),
                "wireguard port pin: env file is not owned by root:root",
            ),
            (
                "0:0:664:regular file\n",
                with_marker(pin_line),
                "wireguard port pin: env file is writable by group or others",
            ),
            (
                "0:0:644:regular file\n",
                with_marker("RUSTYNET_WG_LISTEN_PORT=51820\nRUSTYNET_WG_LISTEN_PORT=51820\n"),
                "wireguard port pin: RUSTYNET_WG_LISTEN_PORT is assigned more than once",
            ),
        ] {
            let mut ev = healthy_userspace_anchor();
            ev.env_file_stat_output = stat.to_owned();
            ev.env_file_output = env;
            let v = verdict(&ev);
            assert!(!v.pass, "{needle}");
            assert!(
                v.reasons.iter().any(|r| r.contains(needle)),
                "{needle:?}: {:?}",
                v.reasons
            );
            assert!(
                v.reasons.iter().all(|r| !r.contains("SECRET-MARKER-XYZ")),
                "reason leaked file text: {:?}",
                v.reasons
            );
        }
    }

    #[test]
    fn reason_text_is_bounded() {
        // Mutation caught: daemon-controlled tokens (self-reported local_addr,
        // duplicated identity key, unknown state) embedded unbounded in
        // failure reasons; a non-canonical pin echoing other env-file lines.
        let mut ev = healthy_userspace_anchor();
        ev.env_file_output =
            "OTHER_KEY=SECRET-MARKER-XYZ\nRUSTYNET_WG_LISTEN_PORT=abc\n".to_owned();
        let v = verdict(&ev);
        assert!(!v.pass);
        assert!(
            v.reasons
                .iter()
                .any(|r| r.contains("is not a canonical decimal port")),
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons.iter().all(|r| !r.contains("SECRET-MARKER-XYZ")),
            "reason leaked file text: {:?}",
            v.reasons
        );
        // A 200-char non-numeric pin value shows at most 40 of its characters.
        let mut ev = healthy_userspace_anchor();
        ev.env_file_output = format!("RUSTYNET_WG_LISTEN_PORT={}\n", "z".repeat(200));
        let v = verdict(&ev);
        assert!(!v.pass);
        let reason = v
            .reasons
            .iter()
            .find(|r| r.contains("is not a canonical decimal port"))
            .expect("canonical reason");
        assert!(reason.matches('z').count() <= 40, "{reason:?}");
        // A 1000-char duplicated identity key: the reason stays short.
        let mut ev = healthy_userspace_anchor();
        let long_key = format!("transport_socket_identity_{}", "k".repeat(1000));
        ev.status_text = format!("{} {long_key}=x {long_key}=y", ev.status_text);
        let v = verdict(&ev);
        assert!(!v.pass);
        let reason = v
            .reasons
            .iter()
            .find(|r| r.contains("more than once"))
            .expect("duplicate reason");
        assert!(reason.len() < 200, "{reason:?}");
        // A 1000-char self-reported local_addr that differs from the pin.
        let mut ev = healthy_userspace_anchor();
        let long_addr = format!("0.0.0.0:{}", "9".repeat(1000));
        ev.status_text = status(USERSPACE, &long_addr, "active");
        let v = verdict(&ev);
        assert!(!v.pass);
        let reason = v
            .reasons
            .iter()
            .find(|r| r.contains("daemon self-reported wireguard local_addr"))
            .expect("differs reason");
        assert!(reason.len() < 200, "{reason:?}");
        // A 1000-char unknown backend state token.
        let mut ev = healthy_userspace_anchor();
        let long_state = "s".repeat(1000);
        ev.status_text = status(&long_state, "none", "active");
        let v = verdict(&ev);
        assert!(!v.pass);
        let reason = v
            .reasons
            .iter()
            .find(|r| r.contains("unrecognised transport_socket_identity_state"))
            .expect("unknown-state reason");
        assert!(reason.len() < 200, "{reason:?}");
    }

    #[test]
    fn constants_mirror_the_installer_text() {
        // Mutation caught: the checker's mirrors drifting from the installer.
        assert_eq!(DAEMON_ENV_FILE_PATH, "/etc/default/rustynetd");
        assert_eq!(WG_LISTEN_PORT_ENV_KEY, "RUSTYNET_WG_LISTEN_PORT");
        assert_eq!(addr_port("127.0.0.1:53535"), Some(53535));
        assert_eq!(addr_port(ANCHOR_PULL_ADDR), Some(51822));
        assert_eq!(addr_port("garbage"), None);
        assert_eq!(addr_port("host:99999"), None);
    }

    #[test]
    fn each_deviation_fails_closed() {
        let base = healthy_userspace_anchor();
        let with = |ss: Vec<String>| HostEvidence {
            ss_output: ss.join("\n"),
            ..base.clone()
        };
        // gossip regressed to a wildcard bind (the original CS1 bug)
        assert_fails(
            &with(vec![
                line("udp", DNS),
                line("udp", "0.0.0.0:51820"),
                line("udp", "0.0.0.0:51821"),
                line("tcp", "127.0.0.1:51822"),
            ]),
            "expected listener missing: udp 100.64.0.1:51821",
        );
        // ... and the wildcard itself is flagged as unexpected
        assert_fails(
            &with(vec![
                line("udp", DNS),
                line("udp", "0.0.0.0:51820"),
                line("udp", "0.0.0.0:51821"),
                line("tcp", "127.0.0.1:51822"),
            ]),
            "unexpected rustynetd listener",
        );
        // missing resolver
        assert_fails(
            &with(vec![
                line("udp", "0.0.0.0:51820"),
                line("udp", "100.64.0.1:51821"),
                line("tcp", "127.0.0.1:51822"),
            ]),
            "expected listener missing: udp 127.0.0.1:53535",
        );
        // second wildcard
        assert_fails(
            &with(vec![
                line("udp", DNS),
                line("udp", "0.0.0.0:51820"),
                line("udp", "0.0.0.0:40000"),
                line("udp", "100.64.0.1:51821"),
                line("tcp", "127.0.0.1:51822"),
            ]),
            "unexpected rustynetd listener",
        );
        // duplicated product socket
        assert_fails(
            &with(vec![
                line("udp", DNS),
                line("udp", "0.0.0.0:51820"),
                line("udp", "0.0.0.0:51820"),
                line("udp", "100.64.0.1:51821"),
                line("tcp", "127.0.0.1:51822"),
            ]),
            "unexpected rustynetd listener",
        );
        // anchor pull listener present but not on loopback
        assert_fails(
            &with(vec![
                line("udp", DNS),
                line("udp", "0.0.0.0:51820"),
                line("udp", "100.64.0.1:51821"),
                line("tcp", "0.0.0.0:51822"),
            ]),
            "expected listener missing: tcp 127.0.0.1:51822",
        );
        // anchor missing its pull listener
        assert_fails(
            &with(vec![
                line("udp", DNS),
                line("udp", "0.0.0.0:51820"),
                line("udp", "100.64.0.1:51821"),
            ]),
            "expected listener missing: tcp 127.0.0.1:51822",
        );
        // userspace WG socket not where the daemon says it is
        assert_fails(
            &with(vec![
                line("udp", DNS),
                line("udp", "0.0.0.0:51999"),
                line("udp", "100.64.0.1:51821"),
                line("tcp", "127.0.0.1:51822"),
            ]),
            "expected listener missing: udp 0.0.0.0:51820",
        );
    }

    #[test]
    fn non_anchor_with_the_pull_listener_and_kernel_with_a_wg_socket_fail() {
        let mut ev = healthy_userspace_anchor();
        ev.anchor_list_output = "other-1 capabilities=anchor.bundle_pull\n".to_owned();
        assert_fails(&ev, "unexpected rustynetd listener");
        // kernel backend must NOT show a rustynetd WG socket
        let ev = evidence(
            &[
                line("udp", DNS),
                line("udp", "0.0.0.0:51820"),
                line("udp", "100.64.0.1:51821"),
            ],
            status(KERNEL, "none", "active"),
            false,
        );
        assert_fails(&ev, "unexpected rustynetd listener");
        // gossip socket while gossip is not active
        let ev = evidence(
            &[line("udp", DNS), line("udp", "100.64.0.1:51821")],
            status(KERNEL, "none", "unconfigured"),
            false,
        );
        assert_fails(&ev, "unexpected rustynetd listener");
    }

    #[test]
    fn unparsable_or_missing_inputs_fail() {
        let base = healthy_userspace_anchor();
        // unknown backend
        let ev = HostEvidence {
            status_text: status("something_new", "none", "active"),
            ..base.clone()
        };
        assert_fails(&ev, "wireguard backend cannot be determined");
        // no status at all
        let ev = HostEvidence {
            status_text: String::new(),
            ..base.clone()
        };
        assert_fails(&ev, "cannot be determined");
        // garbage rustynetd line
        let ev = HostEvidence {
            ss_output: "rustynetd garbage".to_owned(),
            ..base.clone()
        };
        assert_fails(&ev, "unparsable rustynetd listener line");
        // gossip active but rustynet0 has no IPv4
        let ev = HostEvidence {
            rustynet0_addr_output: String::new(),
            ..base.clone()
        };
        assert_fails(&ev, "rustynet0 has no IPv4");
        // empty anchor list capture
        let ev = HostEvidence {
            anchor_list_output: String::new(),
            ..base
        };
        assert_fails(&ev, "anchor capability cannot be determined");
    }

    /// The protocol is part of a listener's identity: the same address bound
    /// over the other protocol is a missing expected listener (and an
    /// unexpected one), never a match.
    #[test]
    fn a_listener_counts_only_on_the_protocol_it_is_expected_on() {
        // the resolver address bound over TCP, not UDP
        let mut ev = healthy_userspace_anchor();
        ev.ss_output = [
            line("tcp", DNS),
            line("udp", "0.0.0.0:51820"),
            line("udp", "100.64.0.1:51821"),
            line("tcp", "127.0.0.1:51822"),
        ]
        .join("\n");
        assert_fails(&ev, "expected listener missing: udp 127.0.0.1:53535");
        assert_fails(&ev, "unexpected rustynetd listener");
        // the gossip port bound over TCP, not UDP
        let mut ev = healthy_userspace_anchor();
        ev.ss_output = [
            line("udp", DNS),
            line("udp", "0.0.0.0:51820"),
            line("tcp", "100.64.0.1:51821"),
            line("tcp", "127.0.0.1:51822"),
        ]
        .join("\n");
        assert_fails(&ev, "expected listener missing: udp 100.64.0.1:51821");
        assert_fails(&ev, "unexpected rustynetd listener");
    }

    /// Only the exact netids `tcp` and `udp` describe a listener. Any other
    /// netid on a rustynetd line (an IPv6, raw or SCTP socket) is a line the
    /// parser cannot judge, so it must be refused as unparsable — never read
    /// as a listener of a known protocol, and never silently skipped. A
    /// second copy of an expected listener is an unexpected listener: the
    /// first match does not consume the expectation for both.
    #[test]
    fn netid_variants_and_duplicate_listeners_fail_closed() {
        for netid in ["tcp6", "udp6", "raw", "sctp"] {
            let mut ev = healthy_userspace_anchor();
            ev.ss_output.push('\n');
            ev.ss_output.push_str(&format!(
                "{netid} UNCONN 0 0 0.0.0.0:7 0.0.0.0:* users:((\"rustynetd\",pid=1,fd=9))"
            ));
            assert_fails(&ev, "unparsable rustynetd listener line");
        }
        let mut ev = healthy_userspace_anchor();
        ev.ss_output.push('\n');
        ev.ss_output.push_str(&line("udp", DNS));
        assert_fails(&ev, "unexpected rustynetd listener");
    }

    /// The listener set is derived from `gossip_state`: a status that does
    /// not say whether gossip is active cannot be judged, so the absence is
    /// a failure of its own — also when nothing unexpected is listening.
    #[test]
    fn a_status_without_gossip_state_fails_closed() {
        let mut ev = healthy_userspace_anchor();
        ev.status_text = "node_id=exit-1 node_role=admin \
            transport_socket_identity_state=authoritative_backend_shared_transport \
            transport_socket_identity_local_addr=0.0.0.0:51820"
            .to_owned();
        ev.ss_output = [
            line("udp", DNS),
            line("udp", "0.0.0.0:51820"),
            line("tcp", "127.0.0.1:51822"),
        ]
        .join("\n");
        assert_fails(&ev, "status carries no gossip_state");
    }

    /// Whether the anchor pull listener is expected follows from the node
    /// id: a status that does not say which node it describes cannot be
    /// judged, so the absence is a failure of its own — also when the pull
    /// listener is simply not there.
    #[test]
    fn a_status_without_node_id_fails_closed() {
        let mut ev = healthy_userspace_anchor();
        ev.status_text = "node_role=admin \
            transport_socket_identity_state=authoritative_backend_shared_transport \
            transport_socket_identity_local_addr=0.0.0.0:51820 gossip_state=active"
            .to_owned();
        ev.ss_output = [
            line("udp", DNS),
            line("udp", "0.0.0.0:51820"),
            line("udp", "100.64.0.1:51821"),
        ]
        .join("\n");
        assert_fails(&ev, "status carries no node_id");
    }

    #[test]
    fn underlay_probe_must_prove_no_answer() {
        for (tcp, udp, needle) in [
            (
                ProbeOutcome::Answered,
                ProbeOutcome::NoAnswer,
                "tcp/51822 answered",
            ),
            (
                ProbeOutcome::NoAnswer,
                ProbeOutcome::Answered,
                "udp/51821 answered",
            ),
            (
                ProbeOutcome::Inconclusive,
                ProbeOutcome::NoAnswer,
                "tcp/51822 was inconclusive",
            ),
        ] {
            let mut ev = healthy_userspace_anchor();
            ev.underlay_probe = Some(UnderlayProbe {
                tcp_pull: tcp,
                udp_gossip: udp,
                tcp_positive_control: ProbeOutcome::Answered,
            });
            assert_fails(&ev, needle);
        }
        // no probe host: reported as skipped, not as a pass of the probe.
        let mut ev = healthy_userspace_anchor();
        ev.underlay_probe = None;
        let v = verdict(&ev);
        assert!(v.pass);
        assert_eq!(v.probe, "skipped");
        assert_eq!(ProbeOutcome::parse("answered\n"), ProbeOutcome::Answered);
        assert_eq!(ProbeOutcome::parse("no_answer"), ProbeOutcome::NoAnswer);
        assert_eq!(
            ProbeOutcome::parse("tool_missing"),
            ProbeOutcome::Inconclusive
        );
        assert_eq!(ProbeOutcome::parse(""), ProbeOutcome::Inconclusive);
    }

    #[test]
    fn underlay_probe_without_a_working_positive_control_fails_even_when_silent() {
        // CS4 fix (F3): `timeout` missing / no /dev/tcp support makes every
        // probe print no_answer. The tcp/22 (sshd) control must answer, else
        // the verdict fails CLOSED even though both real probes were silent.
        for control in [ProbeOutcome::NoAnswer, ProbeOutcome::Inconclusive] {
            let mut ev = healthy_userspace_anchor();
            ev.underlay_probe = Some(UnderlayProbe {
                tcp_pull: ProbeOutcome::NoAnswer,
                udp_gossip: ProbeOutcome::NoAnswer,
                tcp_positive_control: control,
            });
            assert_fails(&ev, "tcp/22 positive control");
            // The probe string carries the control outcome for the report.
            let v = verdict(&ev);
            assert!(
                v.probe.contains("tcp_positive_control"),
                "probe summary must name the control: {}",
                v.probe
            );
        }
        // Control answered + both probes silent: the ONLY passing shape.
        let mut ev = healthy_userspace_anchor();
        ev.underlay_probe = Some(UnderlayProbe {
            tcp_pull: ProbeOutcome::NoAnswer,
            udp_gossip: ProbeOutcome::NoAnswer,
            tcp_positive_control: ProbeOutcome::Answered,
        });
        assert!(verdict(&ev).pass);
    }

    #[test]
    fn gossip_scope_table_requirement() {
        let good = "table inet rustynet_svc_gossip {\n\tchain input {\n\t\ttype filter hook input priority filter - 10; policy accept;\n\t\tudp dport 51821 iifname \"lo\" accept\n\t\tudp dport 51821 iifname != \"rustynet0\" drop\n\t}\n}\n";
        let opts = ExpectedSetOptions {
            expect_gossip_scope_table: true,
        };
        let mut ev = healthy_userspace_anchor();
        ev.gossip_scope_table_output = Some(good.to_owned());
        assert!(evaluate_host(&ev, DNS, opts).pass);
        // not captured / missing / extra rule / wrong policy / drop to lo
        for (bad, needle) in [
            (None, "was not captured"),
            (Some(String::new()), "is missing"),
            (
                Some(good.replace("\t}\n}\n", "\t\tudp dport 51821 accept\n\t}\n}\n")),
                "reviewed pair",
            ),
            (
                Some(good.replace("policy accept", "policy drop")),
                "accept-policy input",
            ),
            (
                Some(good.replace("!= \"rustynet0\"", "!= \"lo\"")),
                "reviewed pair",
            ),
            // CS4 fix (F2): the pin is the tunnel interface `rustynet0`; a
            // drop for any other interface is drift, not a valid variant.
            (
                Some(good.replace("!= \"rustynet0\"", "!= \"eth0\"")),
                "pinned to rustynet0",
            ),
            // CS4 fix (nit): hook-priority drift is caught, mirroring
            // phase10's plan_gossip_scope.
            (
                Some(good.replace("priority filter - 10", "priority filter 0")),
                "priority -10",
            ),
            (
                Some(good.replace("priority filter - 10; ", "")),
                "priority -10",
            ),
        ] {
            ev.gossip_scope_table_output = bad;
            let v = evaluate_host(&ev, DNS, opts);
            assert!(!v.pass);
            assert!(
                v.reasons.iter().any(|r| r.contains(needle)),
                "{needle}: {:?}",
                v.reasons
            );
        }
    }

    // ── CS4 fix (F1): the verdict also gates on the SHIPPED report ────────

    /// Primary-report shape (subset the gate reads) as written by
    /// `execute_ops_write_live_linux_control_surface_report`.
    fn shipped_report(
        all_daemon: &str,
        all_helper: &str,
        dns_probe: &str,
        hosts: &[(&str, &str, &str)],
    ) -> Value {
        let mut hosts_map = serde_json::Map::new();
        for (label, daemon, helper) in hosts {
            hosts_map.insert(
                (*label).to_owned(),
                json!({ "checks": { "daemon_socket_secure": daemon, "helper_socket_secure": helper } }),
            );
        }
        json!({
            "status": "pass",
            "checks": {
                "all_daemon_sockets_secure": all_daemon,
                "all_helper_sockets_secure": all_helper,
                "no_rustynet_tcp_listeners": "pass",
                "rustynet_udp_loopback_only": "pass",
                "remote_underlay_dns_probe_blocked": dns_probe,
            },
            "hosts": Value::Object(hosts_map),
        })
    }

    #[test]
    fn shipped_check_gate_accepts_a_healthy_primary_report() {
        let report = shipped_report("pass", "pass", "pass", &[("exit", "pass", "pass")]);
        assert!(shipped_check_gate_defects(&report, &["exit"]).is_empty());
        // A skipped remote-DNS probe is not a failure (the probe is
        // environment-dependent), but a failed one is.
        let report = shipped_report("pass", "pass", "skipped", &[("exit", "pass", "pass")]);
        assert!(shipped_check_gate_defects(&report, &["exit"]).is_empty());
    }

    #[test]
    fn shipped_check_gate_fails_closed_on_every_deviation() {
        let healthy = shipped_report("pass", "pass", "pass", &[("exit", "pass", "pass")]);
        // A failing aggregate.
        let report = shipped_report("fail", "pass", "pass", &[("exit", "pass", "pass")]);
        let defects = shipped_check_gate_defects(&report, &["exit"]);
        assert!(
            defects
                .iter()
                .any(|d| d.contains("all_daemon_sockets_secure"))
        );
        let report = shipped_report("pass", "fail", "pass", &[("exit", "pass", "pass")]);
        assert!(
            shipped_check_gate_defects(&report, &["exit"])
                .iter()
                .any(|d| d.contains("all_helper_sockets_secure"))
        );
        // A failing remote-DNS probe.
        let report = shipped_report("pass", "pass", "fail", &[("exit", "pass", "pass")]);
        assert!(
            shipped_check_gate_defects(&report, &["exit"])
                .iter()
                .any(|d| d.contains("remote_underlay_dns_probe_blocked"))
        );
        // An unexpected aggregate value (not pass/fail/skipped).
        let report = shipped_report("pass", "pass", "banana", &[("exit", "pass", "pass")]);
        assert!(
            shipped_check_gate_defects(&report, &["exit"])
                .iter()
                .any(|d| d.contains("banana"))
        );
        // A per-host socket failure despite green aggregates.
        let report = shipped_report("pass", "pass", "pass", &[("exit", "pass", "fail")]);
        assert!(
            shipped_check_gate_defects(&report, &["exit"])
                .iter()
                .any(|d| d.contains("helper_socket_secure") && d.contains("exit"))
        );
        // A host label missing from the report entirely.
        assert!(
            shipped_check_gate_defects(&healthy, &["ghost"])
                .iter()
                .any(|d| d.contains("missing host"))
        );
        // No host evidence at all: the aggregates would be vacuously true.
        let defects = shipped_check_gate_defects(&healthy, &[] as &[&str]);
        assert!(defects.iter().any(|d| d.contains("no host evidence")));
        // No checks object / malformed report.
        let defects = shipped_check_gate_defects(&json!({}), &["exit"]);
        assert!(defects.iter().any(|d| d.contains("no checks object")));
        assert!(defects.iter().any(|d| d.contains("missing host")));
    }

    #[test]
    fn a_bad_socket_mode_fails_the_gate_even_with_a_perfect_listener_set() {
        // The reviewer's exact scenario: the expected listener set is perfect
        // (healthy fixture passes) but the shipped daemon-socket check fails
        // (bad file mode). The combined verdict must be FAIL.
        let ev = healthy_userspace_anchor();
        let host_verdict = evaluate_host(&ev, DNS, NO_TABLE);
        assert!(host_verdict.pass);
        let report = shipped_report("fail", "pass", "pass", &[("exit", "fail", "pass")]);
        let defects =
            shipped_check_gate_defects(&report, std::slice::from_ref(&host_verdict.label));
        assert!(
            !defects.is_empty(),
            "a perfect listener set must not mask a shipped-check failure"
        );
    }

    #[test]
    fn parsers_cover_real_shapes() {
        let st = parse_status(
            "node_id=a transport_socket_identity_state=authoritative_backend_shared_transport \
             transport_socket_identity_local_addr=0.0.0.0:51820 gossip_state=active",
        );
        assert_eq!(
            st.backend,
            WireguardBackend::Userspace {
                local_addr: "0.0.0.0:51820".to_owned()
            }
        );
        assert_eq!(
            parse_rustynet0_ipv4("5: rustynet0    inet 100.64.0.9/32 scope global rustynet0\n"),
            Some("100.64.0.9".to_owned())
        );
        assert_eq!(parse_rustynet0_ipv4("garbage"), None);
        assert_eq!(parse_rustynet0_ipv4("1: x inet 999.1.1.1/32 scope"), None);
        // `*:port` wildcard spelling normalises
        let listeners = parse_rustynetd_listeners(
            "udp UNCONN 0 0 *:51820 *:* users:((\"rustynetd\",pid=1,fd=6))",
        )
        .expect("parse");
        assert_eq!(listeners[0].local_addr, "0.0.0.0:51820");
        // capability CSV match is exact, never a substring
        assert_eq!(
            node_holds_bundle_pull("n capabilities=anchor.bundle_pull_v2\n", "n"),
            Ok(false)
        );
        assert_eq!(
            node_holds_bundle_pull("n capabilities=anchor,anchor.bundle_pull\n", "n"),
            Ok(true)
        );
    }

    // ── strictness vs the shipped check ─────────────────────────────────

    /// Mirror of the shipped listener logic in
    /// `execute_ops_write_live_linux_control_surface_report`: returns
    /// `(tcp_ok, udp_ok)`. Kept honest by the differential test below.
    fn legacy_listener_verdict(ss_output: &str, allowed_udp: &str) -> (bool, bool) {
        let mut tcp_ok = true;
        let mut udp_ok = true;
        for line in ss_output.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if !line.contains("rustynetd") {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 5 {
                tcp_ok = false;
                udp_ok = false;
                continue;
            }
            let proto = parts[0];
            let local = parts[4];
            if proto.starts_with("tcp") {
                tcp_ok = false;
            } else if proto.starts_with("udp") {
                if local != allowed_udp {
                    udp_ok = false;
                }
            } else {
                udp_ok = false;
            }
        }
        (tcp_ok, udp_ok)
    }

    /// Universe of listener lines (rustynetd and not).
    fn universe() -> Vec<(String, bool)> {
        let foreign = |proto: &str, local: &str, who: &str| {
            let state = if proto == "tcp" { "LISTEN" } else { "UNCONN" };
            format!("{proto} {state} 0 0 {local} 0.0.0.0:* users:((\"{who}\",pid=9,fd=3))")
        };
        vec![
            (line("udp", DNS), true),
            (line("udp", "0.0.0.0:51820"), true),
            (line("udp", "100.64.0.1:51821"), true),
            (line("udp", "0.0.0.0:51821"), true),
            (line("tcp", "127.0.0.1:51822"), true),
            (line("tcp", "0.0.0.0:51822"), true),
            (line("udp", "127.0.0.1:9999"), true),
            (line("udp", "0.0.0.0:40000"), true),
            (line("udp", "[::]:51820"), true),
            (foreign("tcp", "127.0.0.1:22", "sshd"), false),
            (foreign("udp", "0.0.0.0:68", "dhclient"), false),
        ]
    }

    #[test]
    fn the_legacy_mirror_agrees_with_the_shipped_report_writer() {
        use crate::ops_live_lab_orchestrator::{
            WriteLiveLinuxControlSurfaceReportConfig,
            execute_ops_write_live_linux_control_surface_report,
        };
        let dir = std::env::temp_dir().join(format!("rn-cs4-mirror-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let universe = universe();
        // A spread of subsets (full power set is 2^11; sample every 7th plus edges).
        for mask in (0u32..(1 << universe.len()))
            .step_by(7)
            .chain([0, (1 << universe.len()) - 1])
        {
            let lines: Vec<&str> = universe
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, (l, _))| l.as_str())
                .collect();
            let text = lines.join("\n");
            std::fs::write(dir.join("n.daemon_socket.txt"), "socket|600|root|root\n").expect("w");
            std::fs::write(
                dir.join("n.helper_socket.txt"),
                "socket|660|root|rustynetd\n",
            )
            .expect("w");
            std::fs::write(dir.join("n.inet_listeners.txt"), &text).expect("w");
            std::fs::write(dir.join("n.managed_dns_state.txt"), "active\n").expect("w");
            let report = dir.join("r.json");
            let _ = execute_ops_write_live_linux_control_surface_report(
                WriteLiveLinuxControlSurfaceReportConfig {
                    report_path: report.clone(),
                    dns_bind_addr: DNS.to_owned(),
                    remote_dns_probe_status: "pass".to_owned(),
                    remote_dns_probe_output: "{}".to_owned(),
                    work_dir: dir.clone(),
                    host_labels: vec!["n".to_owned()],
                    captured_at_utc: "t".to_owned(),
                    captured_at_unix: 1,
                },
            )
            .expect("report");
            let body: Value =
                serde_json::from_str(&std::fs::read_to_string(&report).expect("read"))
                    .expect("json");
            let checks = &body["hosts"]["n"]["checks"];
            let (tcp_ok, udp_ok) = legacy_listener_verdict(&text, DNS);
            assert_eq!(
                checks["no_rustynet_tcp_listener"] == "pass",
                tcp_ok,
                "mask {mask}"
            );
            assert_eq!(
                checks["rustynet_udp_loopback_only"] == "pass",
                udp_ok,
                "mask {mask}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct Ctx {
        userspace: bool,
        gossip: bool,
        anchor: bool,
    }

    fn ctx_evidence(ctx: &Ctx, ss: &str) -> HostEvidence {
        let status_text = if ctx.userspace {
            status(
                USERSPACE,
                "0.0.0.0:51820",
                if ctx.gossip { "active" } else { "unconfigured" },
            )
        } else {
            status(
                KERNEL,
                "none",
                if ctx.gossip { "active" } else { "unconfigured" },
            )
        };
        let mut ev = evidence(&[], status_text, ctx.anchor);
        ev.ss_output = ss.to_owned();
        ev
    }

    /// The product-owned lines the new check is allowed to admit beyond the
    /// shipped definition, for a given node context.
    fn admitted(ctx: &Ctx) -> Vec<String> {
        let mut lines = Vec::new();
        if ctx.userspace {
            lines.push(line("udp", "0.0.0.0:51820"));
        }
        if ctx.gossip {
            lines.push(line("udp", "100.64.0.1:51821"));
        }
        if ctx.anchor {
            lines.push(line("tcp", "127.0.0.1:51822"));
        }
        lines
    }

    #[test]
    fn expected_set_is_strictly_stricter_than_the_shipped_check_except_the_admitted_lines() {
        let universe = universe();
        let ctxs: Vec<Ctx> = (0..8)
            .map(|bits| Ctx {
                userspace: bits & 1 != 0,
                gossip: bits & 2 != 0,
                anchor: bits & 4 != 0,
            })
            .collect();
        let mut new_passes = 0usize;
        for ctx in &ctxs {
            let admitted_lines = admitted(ctx);
            for mask in 0u32..(1 << universe.len()) {
                let selected: Vec<String> = universe
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .map(|(_, (l, _))| l.clone())
                    .collect();
                let text = selected.join("\n");
                let (new_pass, new_verdict) = {
                    let mut ev = ctx_evidence(ctx, &text);
                    ev.underlay_probe = None;
                    let verdict = evaluate_host(&ev, DNS, NO_TABLE);
                    (verdict.pass, verdict)
                };
                // What the shipped check says about the same node once the
                // admitted product-owned lines are set aside.
                let residual: Vec<&String> = selected
                    .iter()
                    .filter(|l| !admitted_lines.contains(l))
                    .collect();
                let residual_text = residual
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                let (legacy_tcp, legacy_udp) = legacy_listener_verdict(&residual_text, DNS);
                let legacy_residual_pass = legacy_tcp && legacy_udp;

                // (A) strictness: the new check never passes a node the shipped
                // check would reject for any reason other than an admitted line.
                if new_pass {
                    new_passes += 1;
                    assert!(
                        legacy_residual_pass,
                        "new check passed a node the shipped check rejects for a non-admitted reason: ctx userspace={} gossip={} anchor={} set={selected:?}",
                        ctx.userspace, ctx.gossip, ctx.anchor
                    );
                    // (B) and it demands the positive expectations the shipped
                    // check never had: the resolver and every admitted line.
                    assert!(selected.contains(&line("udp", DNS)));
                    for needed in &admitted_lines {
                        assert!(selected.contains(needed), "missing {needed}");
                    }
                    // (C) exactness: no duplicates, no extras.
                    let rustynetd_lines =
                        selected.iter().filter(|l| l.contains("rustynetd")).count();
                    assert_eq!(rustynetd_lines, 1 + admitted_lines.len());
                    // (E) N12 differential: for every passing context, the
                    // `checks` aggregate the traversal stage reads mirrors the
                    // verdict this test just derived, and the report's hosts
                    // cover exactly the evaluated node.
                    let rendered =
                        render_report(std::slice::from_ref(&new_verdict), DNS, NO_TABLE, 1);
                    assert_eq!(
                        rendered["checks"][EXPECTED_SET_AGGREGATE_KEY], "pass",
                        "ctx userspace={} gossip={} anchor={} set={selected:?}",
                        ctx.userspace, ctx.gossip, ctx.anchor
                    );
                    assert_eq!(rendered["hosts"][&new_verdict.label]["pass"], true);
                }
                // (D) monotone: adding any rustynetd line outside the admitted
                // set to a passing node makes it fail.
                if new_pass {
                    for (extra, is_rustynetd) in &universe {
                        if *is_rustynetd && !selected.contains(extra) {
                            let mut with_extra = selected.clone();
                            with_extra.push(extra.clone());
                            let mut ev = ctx_evidence(ctx, &with_extra.join("\n"));
                            ev.underlay_probe = None;
                            assert!(
                                !evaluate_host(&ev, DNS, NO_TABLE).pass,
                                "adding {extra} must break a passing node"
                            );
                        }
                    }
                }
            }
        }
        assert!(
            new_passes >= ctxs.len(),
            "each node context has a passing set"
        );
    }

    #[test]
    fn nodes_the_shipped_check_passes_can_fail_the_new_check_but_never_the_reverse() {
        // The shipped-check-clean listener set (DNS only) fails the new check
        // wherever the node is supposed to be listening on more (a userspace
        // node with no WG socket, an active gossip node with no gossip
        // socket, an anchor with no pull socket): the shipped check has no
        // positive expectations, the new one does.
        let only_dns = line("udp", DNS);
        assert_eq!(legacy_listener_verdict(&only_dns, DNS), (true, true));
        for (userspace, gossip, anchor, new_passes) in [
            (false, false, false, true),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
        ] {
            let ctx = Ctx {
                userspace,
                gossip,
                anchor,
            };
            let mut ev = ctx_evidence(&ctx, &only_dns);
            ev.underlay_probe = None;
            assert_eq!(evaluate_host(&ev, DNS, NO_TABLE).pass, new_passes);
        }
    }

    #[test]
    fn report_shape_is_labelled_opt_in_and_requires_every_host() {
        let ok = HostVerdict {
            label: "a".into(),
            pass: true,
            reasons: vec![],
            probe: "skipped".into(),
        };
        let bad = HostVerdict {
            label: "b".into(),
            pass: false,
            reasons: vec!["x".into()],
            probe: "skipped".into(),
        };
        let report = render_report(&[ok.clone(), bad], DNS, NO_TABLE, 1);
        assert_eq!(report["status"], "fail");
        assert_eq!(report["opt_in"], true);
        assert!(report["owner_approval_required"].as_str().is_some());
        assert_eq!(
            report["mode"],
            "live_linux_control_surface_expected_listener_set"
        );
        assert_eq!(render_report(&[ok], DNS, NO_TABLE, 1)["status"], "pass");
        // zero hosts never passes
        assert_eq!(render_report(&[], DNS, NO_TABLE, 1)["status"], "fail");
    }

    /// N12: the `checks` aggregate the traversal stage reads must mirror
    /// `status` exactly (same `all_pass` source) and fail on an empty host
    /// list — a vacuous report must never read as a passing gate.
    #[test]
    fn render_report_checks_aggregate_mirrors_status_and_fails_on_empty() {
        let ok = HostVerdict {
            label: "a".into(),
            pass: true,
            reasons: vec![],
            probe: "skipped".into(),
        };
        let bad = HostVerdict {
            label: "b".into(),
            pass: false,
            reasons: vec!["x".into()],
            probe: "skipped".into(),
        };
        let mixed = render_report(&[ok.clone(), bad.clone()], DNS, NO_TABLE, 1);
        assert_eq!(mixed["checks"][EXPECTED_SET_AGGREGATE_KEY], "fail");
        assert_eq!(mixed["status"], "fail");
        let passing = render_report(&[ok.clone()], DNS, NO_TABLE, 1);
        assert_eq!(passing["checks"][EXPECTED_SET_AGGREGATE_KEY], "pass");
        assert_eq!(passing["status"], "pass");
        // zero hosts never passes, in either spelling
        let empty = render_report(&[], DNS, NO_TABLE, 1);
        assert_eq!(empty["checks"][EXPECTED_SET_AGGREGATE_KEY], "fail");
        assert_eq!(empty["status"], "fail");
    }

    /// D4 witness: the opt-in gate is the conjunction of the shipped-report
    /// defect list and the expected-set status. Each conjunct is load-bearing:
    /// a mutant that ignores `shipped_defects` (CS4 regression) or ignores the
    /// expected-set `status` must turn these red.
    #[test]
    fn combined_verdict_requires_both_shipped_defects_empty_and_pass_status() {
        let passing = json!({ "status": "pass" });
        let failing = json!({ "status": "fail" });
        let defects = vec!["shipped check all_daemon_sockets_secure is not \"pass\"".to_owned()];

        // Both conjuncts hold.
        assert!(combined_verdict(&passing, &[]).is_ok());

        // Shipped defects must fail the verdict even with a perfect set.
        let err = combined_verdict(&passing, &defects)
            .expect_err("shipped defects must fail the combined verdict");
        assert!(err.iter().any(|f| f.contains("all_daemon_sockets_secure")));

        // A drifted expected set must fail even with a clean shipped report.
        assert!(combined_verdict(&failing, &[]).is_err());

        // Fail closed on a missing status (malformed expected-set report).
        assert!(combined_verdict(&json!({}), &[]).is_err());

        // Both conjuncts broken: every reason is reported, not just the first.
        let err = combined_verdict(&failing, &defects)
            .expect_err("both halves failing must fail the combined verdict");
        assert_eq!(err.len(), 2, "both failure reasons surface: {err:?}");
    }
}
