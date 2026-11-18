//! Parsers for the guest tool outputs the vxlan NAT enforcement witness is
//! built from (`ops_cross_network_nat_witness` judges the witness). They
//! decide nothing: each returns the raw observation or an error, and an
//! output that does not have the exact expected shape is an error, never a
//! default and never a skip. An empty conntrack listing parses as an empty
//! list, and the judge refuses a NAT witness with no conntrack entry (C9),
//! so nothing built from an empty or unparsable listing can be proven.
//!
//! Formats, and where each one's shape comes from (dossier
//! `charter/design/natproof-vxlan-opus-2026-11-17.md` section 9):
//! - `ip -j link show dev <if>`, `ip -j -4 route show table main`, `ip netns list`,
//!   `stat -L -c %i /run/netns/<ns>`, `sysctl -n`, `/proc/uptime`,
//!   `nft -j list counter ip <table> <name>`: MEASURED on the hub kernel
//!   (6.8, iproute2 6.1, nftables 1.0.9) in a private user+net namespace.
//! - `conntrack -L -p udp` (conntrack-tools default output): NOT measured
//!   (no `conntrack` tool on the hub, `/proc/net/nf_conntrack` absent in an
//!   unprivileged namespace). The shape is taken from libnetfilter_conntrack
//!   `__snprintf_conntrack_default` (src/conntrack/snprintf_default.c): proto
//!   name, proto number, timeout, the original tuple, optional counters,
//!   optional `[UNREPLIED]`, the reply tuple, optional counters, optional
//!   `[ASSURED]`, then optional `mark=`, `secmark=`, `secctx=`, `zone=`,
//!   `delta-time=`, `helper=`, `use=`, `id=` in that order.
//!   The parser accepts exactly that grammar for UDP over IPv4 and refuses
//!   every other line.
//!
//! The probe report format is this tree's own guest tool
//! (`ops vm-lab-nat-probe observe`, `ops_vm_lab_nat_probe.rs`).
//!
//! The collector below the parsers is the producer of the witness: it runs
//! the probes and reads the guests, and writes what it saw. It is a pure
//! observer: the judge decides.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::netns::SudoRunner;
use super::scenario::relay_three_party::{
    RelaySession, guest_epoch_secs, parse_relay_sessions, relay_journal_argv,
};
use super::scenario::{capture_root, run_root_allow_failure, status};
use super::substrate::{
    NAT_COUNTER_LAN_OUT, NAT_COUNTER_PROBE_NEW_DROP, NAT_COUNTER_WAN_IN, NAT_COUNTER_WAN_NEW_DROP,
    NatProfileId, NetLeafRunner, PROBE_LOCAL_PORT, VXLAN_LAN_BRIDGE, VXLAN_LINK_NAME,
    VXLAN_NAT_TABLE, VXLAN_OBSERVER_NS, VXLAN_PROBE_HOST_IF, VXLAN_PROBE_NS, VXLAN_PROBE_ROUTER_IF,
    VXLAN_ROUTER_LAN_IF, VXLAN_ROUTER_NS, VXLAN_SITE_LAN_IF, transit_alias_ip, validate_netns_name,
};
use crate::ops_cross_network_nat_witness::{
    NAT_ENFORCEMENT_SCHEMA_ROUTED, NatPathExpectation, nat_phase_nonce,
};

// ───────────────────────────── parsers ─────────────────────────────

/// One UDP conntrack entry, both tuples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtFlow {
    pub orig_src: Ipv4Addr,
    pub orig_dst: Ipv4Addr,
    pub orig_sport: u16,
    pub orig_dport: u16,
    pub reply_src: Ipv4Addr,
    pub reply_dst: Ipv4Addr,
    pub reply_sport: u16,
    pub reply_dport: u16,
    pub unreplied: bool,
    pub assured: bool,
}

/// Trailing `key=value` fields `__snprintf_conntrack_default` may print
/// after `[ASSURED]`, in its print order.
const CT_TRAILING_KEYS: [&str; 8] = [
    "mark",
    "secmark",
    "secctx",
    "zone",
    "delta-time",
    "helper",
    "use",
    "id",
];

fn ct_value<'a>(token: Option<&&'a str>, key: &str, line: usize) -> Result<&'a str, String> {
    let token = token.ok_or_else(|| format!("conntrack line {line}: missing {key}="))?;
    token
        .strip_prefix(key)
        .and_then(|rest| rest.strip_prefix('='))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("conntrack line {line}: expected {key}=, got {token:?}"))
}

fn ct_addr(token: Option<&&str>, key: &str, line: usize) -> Result<Ipv4Addr, String> {
    let value = ct_value(token, key, line)?;
    value
        .parse()
        .map_err(|_| format!("conntrack line {line}: {key}={value} is not an IPv4 address"))
}

fn ct_port(token: Option<&&str>, key: &str, line: usize) -> Result<u16, String> {
    let value = ct_value(token, key, line)?;
    value
        .parse()
        .map_err(|_| format!("conntrack line {line}: {key}={value} is not a port"))
}

/// Skip an optional `packets=N bytes=M` pair (accounting enabled).
fn skip_ct_counters(tokens: &[&str], at: &mut usize, line: usize) -> Result<(), String> {
    if tokens.get(*at).is_some_and(|t| t.starts_with("packets=")) {
        ct_value(tokens.get(*at), "packets", line)?
            .parse::<u64>()
            .map_err(|_| format!("conntrack line {line}: bad packets="))?;
        ct_value(tokens.get(*at + 1), "bytes", line)?
            .parse::<u64>()
            .map_err(|_| format!("conntrack line {line}: bad bytes="))?;
        *at += 2;
    }
    Ok(())
}

/// Parse a `conntrack -L -p udp` listing (stdout only). An empty listing is
/// an empty list; every non-empty line must be a UDP/IPv4 entry of the
/// exact default shape, or the whole listing is refused.
pub fn parse_conntrack_udp_listing(text: &str) -> Result<Vec<CtFlow>, String> {
    let mut flows = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        if raw.trim().is_empty() {
            continue;
        }
        let tokens: Vec<&str> = raw.split_whitespace().collect();
        if tokens.first() != Some(&"udp") || tokens.get(1) != Some(&"17") {
            return Err(format!(
                "conntrack line {line}: not a UDP entry of the default format: {raw:?}"
            ));
        }
        tokens
            .get(2)
            .and_then(|t| t.parse::<u64>().ok())
            .ok_or_else(|| format!("conntrack line {line}: missing timeout"))?;
        let mut at = 3;
        let orig_src = ct_addr(tokens.get(at), "src", line)?;
        let orig_dst = ct_addr(tokens.get(at + 1), "dst", line)?;
        let orig_sport = ct_port(tokens.get(at + 2), "sport", line)?;
        let orig_dport = ct_port(tokens.get(at + 3), "dport", line)?;
        at += 4;
        skip_ct_counters(&tokens, &mut at, line)?;
        let unreplied = tokens.get(at) == Some(&"[UNREPLIED]");
        if unreplied {
            at += 1;
        }
        let reply_src = ct_addr(tokens.get(at), "src", line)?;
        let reply_dst = ct_addr(tokens.get(at + 1), "dst", line)?;
        let reply_sport = ct_port(tokens.get(at + 2), "sport", line)?;
        let reply_dport = ct_port(tokens.get(at + 3), "dport", line)?;
        at += 4;
        skip_ct_counters(&tokens, &mut at, line)?;
        let assured = tokens.get(at) == Some(&"[ASSURED]");
        if assured {
            at += 1;
        }
        if assured && unreplied {
            return Err(format!(
                "conntrack line {line}: [ASSURED] and [UNREPLIED] together"
            ));
        }
        let mut last_key = None;
        for token in tokens.get(at..).unwrap_or(&[]) {
            let (key, value) = token
                .split_once('=')
                .ok_or_else(|| format!("conntrack line {line}: unexpected token {token:?}"))?;
            let position = CT_TRAILING_KEYS
                .iter()
                .position(|known| *known == key)
                .ok_or_else(|| format!("conntrack line {line}: unknown field {key:?}"))?;
            if value.is_empty() || last_key.is_some_and(|last| position <= last) {
                return Err(format!(
                    "conntrack line {line}: field {key:?} empty, repeated or out of order"
                ));
            }
            last_key = Some(position);
        }
        flows.push(CtFlow {
            orig_src,
            orig_dst,
            orig_sport,
            orig_dport,
            reply_src,
            reply_dst,
            reply_sport,
            reply_dport,
            unreplied,
            assured,
        });
    }
    Ok(flows)
}

/// Which side of the router created a WireGuard conntrack entry of a site's
/// daemon host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtOrigin {
    /// The host's own packet came first: original tuple host -> peer, the
    /// router masqueraded the source, reply tuple peer -> mapped endpoint.
    /// Every profile can produce this one.
    Outbound,
    /// The peer's packet came first, to the site's public endpoint, and the
    /// router DNAT'ed it to the host: original tuple peer -> public endpoint,
    /// reply tuple host -> peer. Only `full_cone` has a DNAT to the host. The
    /// host's own packets to that peer are the REPLIES of this one entry, so
    /// no outbound entry exists for the pair (MEASURED, katana-xnet-1565: the
    /// client's router held this one entry and nothing else).
    Inbound,
}

/// What a conntrack entry shows of the site host's WireGuard mapping: the
/// remote endpoint, and the endpoint the router presents toward it (the
/// public side, what the peer sees and holds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WgMapping {
    pub origin: CtOrigin,
    pub peer: SocketAddrV4,
    pub mapped: SocketAddrV4,
}

/// The WireGuard mapping `flow` shows for the site's daemon host `host`, or
/// `None` when it is not that host's WireGuard flow in either orientation.
///
/// The LAN endpoint of the entry must be exactly the site host and the
/// WireGuard port, so the probe host's flows (its own address, its own
/// ports), another LAN host's and the host's other ports are never read as the
/// daemon's. Each orientation must also be consistent with what the router
/// does, so an entry with an unexpected tuple is not read as evidence of
/// anything: an outbound entry's reply must come from where the original went
/// (masquerade rewrites only the source), and an inbound entry's reply must go
/// back to where the original came from (DNAT rewrites only the destination)
/// and must have been answered. An entry that fits both readings (the host
/// talking to itself) is not taken.
pub fn wireguard_mapping(flow: &CtFlow, host: Ipv4Addr) -> Option<WgMapping> {
    let outbound = flow.orig_src == host
        && flow.orig_sport == WG_PORT
        && flow.reply_src == flow.orig_dst
        && flow.reply_sport == flow.orig_dport;
    let inbound = !flow.unreplied
        && flow.reply_src == host
        && flow.reply_sport == WG_PORT
        && flow.reply_dst == flow.orig_src
        && flow.reply_dport == flow.orig_sport;
    match (outbound, inbound) {
        (true, false) => Some(WgMapping {
            origin: CtOrigin::Outbound,
            peer: SocketAddrV4::new(flow.orig_dst, flow.orig_dport),
            mapped: SocketAddrV4::new(flow.reply_dst, flow.reply_dport),
        }),
        (false, true) => Some(WgMapping {
            origin: CtOrigin::Inbound,
            peer: SocketAddrV4::new(flow.orig_src, flow.orig_sport),
            mapped: SocketAddrV4::new(flow.orig_dst, flow.orig_dport),
        }),
        _ => None,
    }
}

/// Packets of one named counter from `nft -j list counter ip <table> <name>`:
/// exactly one counter object, of that family, table and name.
pub fn parse_nft_counter_packets(text: &str, table: &str, name: &str) -> Result<u64, String> {
    let value: Value = serde_json::from_str(text.trim())
        .map_err(|err| format!("nft counter {name}: not JSON: {err}"))?;
    let entries = value
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("nft counter {name}: no nftables array"))?;
    let mut found = None;
    for entry in entries {
        let object = entry
            .as_object()
            .ok_or_else(|| format!("nft counter {name}: entry is not an object"))?;
        if object.len() != 1 {
            return Err(format!(
                "nft counter {name}: entry with {} keys",
                object.len()
            ));
        }
        if object.contains_key("metainfo") {
            continue;
        }
        let counter = object
            .get("counter")
            .ok_or_else(|| format!("nft counter {name}: unexpected entry {entry}"))?;
        let field = |key: &str| counter.get(key).and_then(Value::as_str);
        if field("family") != Some("ip")
            || field("table") != Some(table)
            || field("name") != Some(name)
        {
            return Err(format!(
                "nft counter {name}: wrong family, table or name: {counter}"
            ));
        }
        let packets = counter
            .get("packets")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("nft counter {name}: no packets"))?;
        if found.replace(packets).is_some() {
            return Err(format!("nft counter {name}: listed twice"));
        }
    }
    found.ok_or_else(|| format!("nft counter {name}: not listed"))
}

/// MTU of `ifname` from `ip -j link show dev <ifname>`: exactly one link.
pub fn parse_ip_link_mtu(text: &str, ifname: &str) -> Result<u64, String> {
    let value: Value = serde_json::from_str(text.trim())
        .map_err(|err| format!("ip link {ifname}: not JSON: {err}"))?;
    match value.as_array().map(Vec::as_slice) {
        Some([link]) if link.get("ifname").and_then(Value::as_str) == Some(ifname) => link
            .get("mtu")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("ip link {ifname}: no mtu")),
        _ => Err(format!(
            "ip link {ifname}: expected exactly that one link: {text}"
        )),
    }
}

/// The route the daemon host takes to `peer` through the MAIN routing table,
/// from `ip -j -4 route show table main` (shape MEASURED on iproute2 6.1.0:
/// `dst` is `default`, a prefix, or a bare address for a /32; `gateway`,
/// `dev` and `metric` are left out when absent; a route that is not a plain
/// unicast one carries `type`; a multipath route carries `nexthops`).
///
/// Why the main table and not an unmarked `ip route get`: once a node has an
/// exit selected, the daemon's policy rule `from all lookup 51820` answers
/// that lookup from table 51820, and there the answer is the tunnel
/// (`... dev rustynet0 table 51820`) until the daemon has pinned the peer's
/// endpoint with a /32 that it copies from the main table. Nothing in the
/// daemon marks its own UDP socket (no fwmark, no SO_MARK), so a marked
/// lookup does not exist either. The main table does not depend on whether
/// an exit is selected, and it is the table the pin is copied from.
///
/// The answer is the kernel's own choice among the main table's routes: the
/// longest matching prefix first, then the lowest metric, and a dead route is
/// never chosen. A route that is not one unambiguous plain unicast route
/// (multipath, blackhole and the like, two routes of equal prefix and metric,
/// no matching route, no device) is an error, never a guess.
///
/// Returns `<peer> [via <gateway>] dev <dev> table main`: the `via` and `dev`
/// tokens are what the judge reads.
pub fn parse_main_table_route(text: &str, peer: Ipv4Addr) -> Result<String, String> {
    let what = format!("main table route to {peer}");
    let value: Value =
        serde_json::from_str(text.trim()).map_err(|err| format!("{what}: not JSON: {err}"))?;
    let routes = value
        .as_array()
        .ok_or_else(|| format!("{what}: expected a JSON array of routes"))?;
    let target = u32::from(peer);
    // (prefix length, metric, route) of the best match so far.
    let mut best: Option<(u8, u64, &serde_json::Map<String, Value>)> = None;
    let mut tied = false;
    for route in routes {
        let object = route
            .as_object()
            .ok_or_else(|| format!("{what}: a route is not an object: {route}"))?;
        let dst = object
            .get("dst")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{what}: a route has no dst: {route}"))?;
        let (network, length) = parse_route_destination(dst)
            .ok_or_else(|| format!("{what}: unparsable dst {dst:?} in {route}"))?;
        let mask = u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
        if (u32::from(network) ^ target) & mask != 0 {
            continue;
        }
        let dead = object
            .get("flags")
            .and_then(Value::as_array)
            .is_some_and(|flags| flags.iter().any(|flag| flag.as_str() == Some("dead")));
        if dead {
            continue;
        }
        let metric = match object.get("metric") {
            None => 0,
            Some(metric) => metric
                .as_u64()
                .ok_or_else(|| format!("{what}: bad metric in {route}"))?,
        };
        match best {
            None => best = Some((length, metric, object)),
            Some((best_length, best_metric, _)) => {
                if length > best_length || (length == best_length && metric < best_metric) {
                    best = Some((length, metric, object));
                    tied = false;
                } else if length == best_length && metric == best_metric {
                    tied = true;
                }
            }
        }
    }
    let (_, _, route) =
        best.ok_or_else(|| format!("{what}: no route in the main table covers it"))?;
    if tied {
        return Err(format!(
            "{what}: two routes of equal prefix and metric cover it, the kernel's choice is not determinable"
        ));
    }
    if let Some(kind) = route.get("type")
        && kind.as_str() != Some("unicast")
    {
        return Err(format!(
            "{what}: the best route is not a unicast route: {kind}"
        ));
    }
    if route.contains_key("nexthops") {
        return Err(format!("{what}: the best route is a multipath route"));
    }
    let dev = route
        .get("dev")
        .and_then(Value::as_str)
        .filter(|dev| !dev.is_empty() && !dev.contains(char::is_whitespace))
        .ok_or_else(|| format!("{what}: the best route names no device"))?;
    let gateway = match route.get("gateway") {
        None => None,
        Some(gateway) => Some(
            gateway
                .as_str()
                .and_then(|gateway| gateway.parse::<Ipv4Addr>().ok())
                .ok_or_else(|| format!("{what}: bad gateway {gateway}"))?,
        ),
    };
    Ok(match gateway {
        Some(gateway) => format!("{peer} via {gateway} dev {dev} table main"),
        None => format!("{peer} dev {dev} table main"),
    })
}

/// A route `dst` of `ip -j route`: `default`, `a.b.c.d/len`, or a bare address
/// (a /32). Anything else, an IPv6 destination included, is `None`.
fn parse_route_destination(dst: &str) -> Option<(Ipv4Addr, u8)> {
    if dst == "default" {
        return Some((Ipv4Addr::UNSPECIFIED, 0));
    }
    match dst.split_once('/') {
        None => Some((dst.parse().ok()?, 32)),
        Some((address, length)) => {
            let length: u8 = length.parse().ok().filter(|length| *length <= 32)?;
            Some((address.parse().ok()?, length))
        }
    }
}

/// A value that must be one unsigned decimal number and nothing else.
pub fn parse_single_u64(text: &str, what: &str) -> Result<u64, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{what}: expected one number, got {text:?}"));
    }
    trimmed
        .parse()
        .map_err(|_| format!("{what}: {trimmed:?} out of range"))
}

/// Whole seconds of `/proc/uptime` (`<secs>.<frac> <idle>`).
pub fn parse_uptime_secs(text: &str) -> Result<u64, String> {
    let first = text
        .split_whitespace()
        .next()
        .ok_or_else(|| "uptime: empty".to_owned())?;
    let (whole, frac) = first
        .split_once('.')
        .ok_or_else(|| format!("uptime: {first:?} has no fraction"))?;
    if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("uptime: bad fraction in {first:?}"));
    }
    parse_single_u64(whole, "uptime")
}

/// What one `ops vm-lab-nat-probe observe` reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub seen: Vec<(SocketAddrV4, SocketAddrV4, String)>,
    pub ignored: u64,
}

/// Parse an observe report: `rnnatprobe-seen` lines, then exactly one final
/// `rnnatprobe-done` line whose count matches. Anything else is refused, so
/// a truncated report is never read as "nothing arrived".
pub fn parse_probe_report(text: &str) -> Result<ProbeReport, String> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let (last, body) = lines
        .split_last()
        .ok_or_else(|| "nat probe report is empty".to_owned())?;
    let done: Vec<&str> = last.split_whitespace().collect();
    let (seen_count, ignored) = match done.as_slice() {
        ["rnnatprobe-done", seen, ignored] => (
            parse_single_u64(seen.strip_prefix("seen=").unwrap_or(""), "seen")?,
            parse_single_u64(ignored.strip_prefix("ignored=").unwrap_or(""), "ignored")?,
        ),
        _ => {
            return Err(format!(
                "nat probe report does not end in rnnatprobe-done: {last:?}"
            ));
        }
    };
    let mut seen = Vec::new();
    for line in body {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let ["rnnatprobe-seen", local, peer, tag] = fields.as_slice() else {
            return Err(format!("nat probe report: unexpected line {line:?}"));
        };
        let endpoint = |token: &str, key: &str| -> Result<SocketAddrV4, String> {
            token
                .strip_prefix(key)
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| format!("nat probe report: bad {key} in {line:?}"))
        };
        let tag = tag
            .strip_prefix("tag=")
            .filter(|t| !t.is_empty())
            .ok_or_else(|| format!("nat probe report: bad tag= in {line:?}"))?;
        seen.push((
            endpoint(local, "local=")?,
            endpoint(peer, "peer=")?,
            tag.to_owned(),
        ));
    }
    if u64::try_from(seen.len()).ok() != Some(seen_count) {
        return Err(format!(
            "nat probe report: {} seen lines but the report says {seen_count}",
            seen.len()
        ));
    }
    Ok(ProbeReport { seen, ignored })
}

/// The endpoint a daemon's `status` line holds for `node_id`, from its
/// `managed_peer_endpoints=` field (`id/addr:port` joined by `+`; `id/none`
/// = no endpoint). `None` when the peer is absent or has no endpoint. The
/// field itself must appear exactly once, and the peer at most once.
pub fn peer_endpoint_from_status(
    status_line: &str,
    node_id: &str,
) -> Result<Option<SocketAddrV4>, String> {
    let fields: Vec<&str> = status_line
        .split_whitespace()
        .filter_map(|token| token.strip_prefix("managed_peer_endpoints="))
        .collect();
    let [field] = fields.as_slice() else {
        return Err(format!(
            "status line carries {} managed_peer_endpoints fields, exactly one required",
            fields.len()
        ));
    };
    let mut found: Option<Option<SocketAddrV4>> = None;
    for entry in field.split('+').filter(|e| !e.is_empty()) {
        let (id, endpoint) = entry
            .split_once('/')
            .ok_or_else(|| format!("managed_peer_endpoints entry {entry:?} has no '/'"))?;
        if id != node_id {
            continue;
        }
        let parsed = if endpoint == "none" {
            None
        } else {
            Some(endpoint.parse::<SocketAddrV4>().map_err(|_| {
                format!("managed_peer_endpoints: {endpoint:?} for {id} is not ip:port")
            })?)
        };
        if found.replace(parsed).is_some() {
            return Err(format!("managed_peer_endpoints lists {node_id} twice"));
        }
    }
    Ok(found.flatten())
}

/// The command the relay's own host answers with its UDP conntrack: as root,
/// in the root network namespace (not in a router namespace). The relay is a
/// flat guest, so every datagram a site's router sends it arrives on its
/// transit address there, and its own conntrack records those flows. It is
/// the tool and the flags the routers' namespaces are read with (`flow`), so
/// the one parser, [`parse_conntrack_udp_listing`], reads both. A test pins
/// the line the fake guest answers, so a changed command is a failing test.
pub const RELAY_HOST_CONNTRACK_ARGV: [&str; 4] = ["conntrack", "-L", "-p", "udp"];

/// The newest session a site has in the relay's journal: the LAST
/// `session established` line whose hello came from `site_transit`, the
/// site's own address in the pool the relay is reached in (a session from any
/// other address is not this site's; assertion (d) of the stage refuses such
/// a session on its own account). `journalctl` prints oldest first, so the
/// last line is the newest.
///
/// A site legitimately shows several sessions: a daemon re-establishes its
/// session more than once (the stage mints four tokens per pair;
/// katana-xnet-1570 MEASURED five hellos per node in three minutes), and each
/// one was given its own port from the relay's range. Only the newest is the
/// site's current session. The older ones' flows can still linger in the
/// relay's conntrack (katana-xnet-1573: ports 40001 and 40000 beside 40002
/// and 40003), and they are not the endpoint the relay holds now.
///
/// Only the allocated PORT of the session is used, never the source of the
/// hello: the hello is sent to the relay's control port and its router entry
/// is gone within the UDP timeout, and under `symmetric` the hello and the
/// dataplane are different flows with different mapped ports (see
/// [`relay_dataplane_view`]). No session of the site: `None`, which the judge
/// refuses for a required view.
pub fn newest_session_of_site(
    sessions: &[RelaySession],
    site_transit: Ipv4Addr,
) -> Option<RelaySession> {
    sessions
        .iter()
        .rev()
        .find(|session| *session.from.ip() == site_transit)
        .copied()
}

/// The relay's view of a site under the three-party relay shape: the source
/// address and port of the site's DATAPLANE flow into the port `port` the
/// relay allocated for the site's newest session, read from the relay host's
/// own conntrack (`flows`, the parse of [`RELAY_HOST_CONNTRACK_ARGV`]).
///
/// Why this flow. The relay is no WireGuard peer of the client or the exit
/// there (`RelayShape::allow_spec`), so the endpoint its own daemon holds for
/// them is the address of their traversal bundles, never a NAT mapping. What
/// the relay learns is the source of the first frame each site sends to the
/// port it allocated (`transport.rs` `classify_source_tuple`): the site's
/// WireGuard socket through the site's router, a flow that stays alive on
/// keepalives. The router's own conntrack holds the same flow, and the judge
/// requires the relay's view to be the mapping of such a router entry (check
/// F). The hello flow to the relay's control port is another conntrack entry
/// that expires within the UDP timeout, and under `symmetric` it is mapped to
/// another port (katana-xnet-1573), so it can never be the answer.
///
/// A flow is a candidate when its original direction runs from `site_transit`
/// to `relay`:`port` and the entry has seen a reply (an `[UNREPLIED]` entry is
/// a datagram the relay never answered: no session ran over it). The result:
/// - no candidate: `Ok(None)`, which the judge refuses for a required view;
/// - one source (several entries with the same source are one view): that
///   source;
/// - two or more different sources: an error, never a pick. Which of them is
///   the site's current mapping cannot be decided from the relay's side, and a
///   pick could prove a mapping that is not the live one.
pub fn relay_dataplane_view(
    flows: &[CtFlow],
    relay: Ipv4Addr,
    site_transit: Ipv4Addr,
    port: u16,
) -> Result<Option<SocketAddrV4>, String> {
    let mut sources: Vec<SocketAddrV4> = flows
        .iter()
        .filter(|flow| {
            flow.orig_dst == relay
                && flow.orig_dport == port
                && flow.orig_src == site_transit
                && !flow.unreplied
        })
        .map(|flow| SocketAddrV4::new(flow.orig_src, flow.orig_sport))
        .collect();
    sources.sort();
    sources.dedup();
    match sources.as_slice() {
        [] => Ok(None),
        [view] => Ok(Some(*view)),
        many => Err(format!(
            "nat witness: the relay host's conntrack holds {} different sources for the \
             dataplane flow of {site_transit} into allocated port {port} ({}): the relay's view \
             of the site is ambiguous and is refused, never picked",
            many.len(),
            many.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

// ───────────────────────────── collector ─────────────────────────────
//
// The collector observes the guests and assembles the object
// `ops_cross_network_nat_witness::judge_nat_enforcement` judges (schema 2,
// the routed placement). It decides nothing: every field is a raw
// observation or a value read back from a guest, a missing part is written
// as missing, and a tool output it cannot parse with the exact expected
// shape is an error, never a default or a skip. The caller (the bracket)
// pre-judges the result before it lets a pass stand.
//
// Probe placement (dossier section 9.2, P1-P3): the daemon's killswitch
// drops every probe the node's own namespace sends, so the subject's probes
// are sent and received by the PROBE HOST (namespace `rustynet-vxp`,
// 10.G.H.3, behind the site's router) and the observer's by the OBSERVER
// (namespace `rustynet-vxo` on a flat guest, 172.20.G.250 and its transit
// alias). Both namespaces sit outside the daemon's output hook.
//
// The probe protocol (guest side: `ops vm-lab-nat-probe`): per site and
// phase, the observer listens on (A1,a), (A2,a), (A1,b) (its overlay
// address, its transit alias, two ports) while the probe host sends one
// datagram to each from `PROBE_LOCAL_PORT`; then the probe host listens on
// `PROBE_LOCAL_PORT` and `PROBE_OUTSIDE_PORT` while the observer sends the
// four filtering cases one at a time, the router's `probe_new_drop` counter
// read before and after each (applied phase only). The flat phase is the
// routed control (router present, no NAT rule), so its datagrams are seen
// from the probe host's own LAN address and the observer reaches the probe
// host at that address; the applied phase is aimed at the site's public
// address.

/// The probe host's second listener, outside the forwarded range.
pub const PROBE_OUTSIDE_PORT: u16 = 51919;
/// The observer's two ports. Outside the forwarded range, below the lab
/// relay's allocated range (40000-49999), so they never collide with it.
pub const OBSERVER_PORT_A: u16 = 38471;
pub const OBSERVER_PORT_B: u16 = 38472;
/// The two source ports the router's `probe_new_drop` rule matches
/// (`substrate::NAT_PROBE_REFUSED_SPORTS`); a test ties the two together.
pub const REFUSED_SPORT_OTHER_PORT: u16 = 51898;
pub const REFUSED_SPORT_OTHER_ADDR: u16 = 51899;
/// The WireGuard port every lab node listens on.
const WG_PORT: u16 = 51820;
/// The pinned guest binary; a transient systemd unit does not inherit a
/// login PATH.
const GUEST_RUSTYNET: &str = "/usr/local/bin/rustynet";
/// The most conntrack lines kept per site in the inputs of a relay view (the
/// diagnostic file, never the witness): a busy relay host must not make a
/// diagnostic grow without bound.
const RELAY_INPUT_LINE_CAP: usize = 200;
const MAPPING_WAIT_MS: u64 = 4_000;
const FILTERING_WAIT_MS: u64 = 20_000;
const SEND_SETTLE: Duration = Duration::from_millis(300);
const POLL_INTERVAL: Duration = Duration::from_millis(200);
const READY_POLLS: u32 = 50;
const REPORT_EXTRA_POLLS: u32 = 50;

/// Run `argv` as root inside `ns` (`sudo -n ip netns exec <ns> ...`, composed
/// under the validated trait path) and return trimmed stdout, failing closed
/// on a transport failure and on a non-zero exit.
fn capture_in_ns(runner: &dyn NetLeafRunner, ns: &str, argv: &[&str]) -> Result<String, String> {
    let output = SudoRunner::new(runner)
        .in_netns(ns, argv)
        .map_err(|err| format!("{ns}: {argv:?}: transport failure: {err}"))?;
    if output.success {
        Ok(output.stdout.trim().to_owned())
    } else {
        let stderr: String = output.stderr.trim().chars().take(400).collect();
        Err(format!(
            "{ns}: {argv:?} failed on the remote host: {stderr}"
        ))
    }
}

/// As [`capture_in_ns`], but only whether the command succeeded; a transport
/// failure still fails closed.
fn succeeds_in_ns(runner: &dyn NetLeafRunner, ns: &str, argv: &[&str]) -> Result<bool, String> {
    SudoRunner::new(runner)
        .in_netns(ns, argv)
        .map(|output| output.success)
        .map_err(|err| format!("{ns}: {argv:?}: transport failure: {err}"))
}

/// Packets of the named counter of the router table, read inside the router
/// namespace of the guest `runner` reaches. An unparsable listing, a missing
/// counter and a failed command are errors, never a zero.
pub(crate) fn read_router_counter(runner: &dyn NetLeafRunner, name: &str) -> Result<u64, String> {
    let text = capture_in_ns(
        runner,
        VXLAN_ROUTER_NS,
        &["nft", "-j", "list", "counter", "ip", VXLAN_NAT_TABLE, name],
    )?;
    parse_nft_counter_packets(&text, VXLAN_NAT_TABLE, name)
}

/// The site's daemon host address, `10.G.H.2` (`SiteAddressing::host_ip`).
pub fn site_lan_host(overlay: Ipv4Addr) -> Ipv4Addr {
    let o = overlay.octets();
    Ipv4Addr::new(10, o[2], o[3], 2)
}

/// The site's probe host address, `10.G.H.3` (`SiteAddressing::probe_ip`).
pub fn site_probe_host(overlay: Ipv4Addr) -> Ipv4Addr {
    let o = overlay.octets();
    Ipv4Addr::new(10, o[2], o[3], 3)
}

/// One node of the witness topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessNodeSpec {
    /// The witness alias: the report's name for this node. The observer is
    /// `<guest>-observer`.
    pub alias: String,
    /// `client` and `exit` are the NAT subjects; `observer` is the probe
    /// observer (exactly one); `relay` is a flat relay node; any other role
    /// is a flat node.
    pub role: String,
    /// The daemon's node id, read in every other node's `status`. `None`
    /// exactly for the observer, which runs no daemon.
    pub node_id: Option<String>,
    pub overlay: Ipv4Addr,
    pub underlay: String,
    /// The orchestrator alias of the guest whose runner executes this node's
    /// commands (the observer's is the flat guest that hosts its namespace).
    pub host: String,
}

impl WitnessNodeSpec {
    fn is_subject(&self) -> bool {
        self.role == "client" || self.role == "exit"
    }

    fn is_observer(&self) -> bool {
        self.role == "observer"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The routed control: router present, no NAT rule.
    Flat,
    Applied,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Flat => "flat",
            Self::Applied => "applied",
        }
    }
}

#[derive(Default)]
struct SiteRecord {
    structure: Option<Value>,
    probe_flat: Option<Value>,
    probe_applied: Option<Value>,
    ns_apply: Option<u64>,
    ns_probe: Option<u64>,
    ns_flow: Option<u64>,
    counters_before: Option<Value>,
    counters_after: Option<Value>,
    conntrack: Option<Vec<Value>>,
    peer_view: Vec<Value>,
    recorded: Vec<&'static str>,
}

/// Collects one (stage, NAT profile) witness. The bracket calls the steps in
/// the order the judge's C7 rule requires; the collector records each step
/// with the guest's uptime so the order is evidence, not a claim, and refuses
/// to record the same step of a site twice.
pub struct NatWitnessCollector<'a> {
    profile: String,
    run_nonce: String,
    nodes: Vec<WitnessNodeSpec>,
    runners: BTreeMap<String, &'a dyn NetLeafRunner>,
    pause: &'a dyn Fn(Duration),
    steps: Vec<Value>,
    sites: BTreeMap<String, SiteRecord>,
    next_unit: Cell<u32>,
    expectation: NatPathExpectation,
    /// The relay guest's clock when the scenario began: the start of the
    /// relay journal window the relay's view of each site is read from. Set
    /// by `scenario_start`, and only under a relayed path.
    relay_window_start: Option<u64>,
    /// What each relay view was computed from, by site alias: the journal's
    /// sessions, the relay host's conntrack lines and the view chosen (or the
    /// error). Kept only for the diagnostic file of a cell that ends NOT
    /// PROVEN ([`Self::relay_view_inputs`]); it is never part of the witness.
    relay_inputs: RefCell<BTreeMap<String, Value>>,
}

impl<'a> NatWitnessCollector<'a> {
    /// `profile` must be a NAT profile (`baseline_lan` has no collectable
    /// witness: with no router the probe would run in the node's own
    /// namespace and the killswitch drops it). `nodes` must hold exactly one
    /// client, one exit and one observer on a guest that is neither the
    /// client nor the exit; `runners` is keyed by each node's `host`.
    ///
    /// `expectation` is the path the stage must end on; it decides whose
    /// endpoint view is read at `flow` (see [`Self::reads_peer_view`]).
    pub fn new(
        profile: &NatProfileId,
        expectation: NatPathExpectation,
        run_nonce: &str,
        nodes: Vec<WitnessNodeSpec>,
        runners: BTreeMap<String, &'a dyn NetLeafRunner>,
        pause: &'a dyn Fn(Duration),
    ) -> Result<Self, String> {
        if profile.as_str() == "baseline_lan" {
            return Err(
                "nat witness: baseline_lan has no collectable witness (no router site: a probe \
                 from the node's own namespace is dropped by the daemon's killswitch)"
                    .to_owned(),
            );
        }
        if run_nonce.len() != 32
            || !run_nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("nat witness: run nonce must be 32 lower-case hex digits".to_owned());
        }
        for role in ["client", "exit", "observer"] {
            if nodes.iter().filter(|n| n.role == role).count() != 1 {
                return Err(format!("nat witness: exactly one {role} node required"));
            }
        }
        if expectation == NatPathExpectation::Relay
            && nodes.iter().filter(|n| n.role == "relay").count() != 1
        {
            return Err(
                "nat witness: a relayed path is expected, so exactly one relay node is required"
                    .to_owned(),
            );
        }
        for node in &nodes {
            if nodes.iter().filter(|n| n.alias == node.alias).count() != 1 {
                return Err(format!("nat witness: alias {} repeated", node.alias));
            }
            if !runners.contains_key(&node.host) {
                return Err(format!(
                    "nat witness: no runner for {} (host {})",
                    node.alias, node.host
                ));
            }
            if node.is_observer() == node.node_id.is_some() {
                return Err(format!(
                    "nat witness: {} must carry a node id exactly when it is not the observer",
                    node.alias
                ));
            }
        }
        let subject_hosts: Vec<&str> = nodes
            .iter()
            .filter(|n| n.is_subject())
            .map(|n| n.host.as_str())
            .collect();
        if nodes
            .iter()
            .any(|n| n.is_observer() && subject_hosts.contains(&n.host.as_str()))
        {
            return Err(
                "nat witness: the observer must sit on a flat guest, not on the client's or the exit's"
                    .to_owned(),
            );
        }
        let sites = nodes
            .iter()
            .filter(|n| n.is_subject())
            .map(|n| (n.alias.clone(), SiteRecord::default()))
            .collect();
        Ok(Self {
            profile: profile.as_str().to_owned(),
            run_nonce: run_nonce.to_owned(),
            nodes,
            runners,
            pause,
            steps: Vec::new(),
            sites,
            next_unit: Cell::new(0),
            expectation,
            relay_window_start: None,
            relay_inputs: RefCell::new(BTreeMap::new()),
        })
    }

    /// Whether `holder`'s endpoint for a site is read at `flow`. It mirrors
    /// the judge's `required` rule (`check_peer_view`): under a direct path
    /// the other site's view is what proves the mapping, under a relayed path
    /// the relay's view is. Any other holder is written as holding none:
    /// under a relayed path the other site's endpoint for a site is the
    /// relay's address (not a mapping of that site, so the judge would refuse
    /// it), and the observer runs no daemon.
    fn reads_peer_view(&self, holder: &WitnessNodeSpec) -> bool {
        match self.expectation {
            NatPathExpectation::Direct => holder.is_subject(),
            NatPathExpectation::Relay => holder.role == "relay",
            NatPathExpectation::NoPath => false,
        }
    }

    /// The endpoint `holder` holds for the site `subject` (whose daemon has
    /// the node id `subject_id`), read where the expectation says it can be
    /// read: under a direct path from the holder's daemon, under a relayed
    /// path from the relay host's own conntrack, found through the relay's
    /// journal ([`Self::relay_view`]). Only asked of a holder
    /// [`Self::reads_peer_view`] accepts.
    fn endpoint_held(
        &self,
        holder: &WitnessNodeSpec,
        subject: &WitnessNodeSpec,
        subject_id: &str,
    ) -> Result<Option<SocketAddrV4>, String> {
        match self.expectation {
            NatPathExpectation::Direct => {
                let line = status(self.runner(&holder.alias)?)?;
                peer_endpoint_from_status(&line, subject_id)
            }
            NatPathExpectation::Relay => self.relay_view(holder, subject),
            NatPathExpectation::NoPath => Ok(None),
        }
    }

    /// The relay's view of the site `subject`: the source of the site's
    /// dataplane flow into the port the relay allocated for the site's newest
    /// session ([`relay_dataplane_view`]). The journal says which port that is
    /// ([`newest_session_of_site`], read since the scenario began through the
    /// argv and the parser the stage's own assertion (d) uses); the relay
    /// HOST's own conntrack ([`RELAY_HOST_CONNTRACK_ARGV`], as root, in no
    /// namespace) says where the flow came from. The relay's daemon is not
    /// asked: under the relay shape it holds the address of the bundles, not a
    /// mapping. A clock, journal or conntrack that cannot be read or parsed is
    /// an error, never a missing endpoint, and so is an ambiguous view. With
    /// no session of the site there is nothing to look up: the answer is
    /// `None` and the conntrack is not read.
    ///
    /// What the view was computed from is kept for the diagnostic file
    /// ([`Self::relay_view_inputs`]), on every way out.
    fn relay_view(
        &self,
        relay: &WitnessNodeSpec,
        subject: &WitnessNodeSpec,
    ) -> Result<Option<SocketAddrV4>, String> {
        let mut inputs = serde_json::Map::new();
        let result = self.read_relay_view(relay, subject, &mut inputs);
        inputs.insert(
            "chosen_view".to_owned(),
            match &result {
                Ok(Some(view)) => json!(view.to_string()),
                _ => Value::Null,
            },
        );
        inputs.insert(
            "error".to_owned(),
            match &result {
                Err(err) => json!(err),
                Ok(_) => Value::Null,
            },
        );
        self.relay_inputs
            .borrow_mut()
            .insert(subject.alias.clone(), Value::Object(inputs));
        result
    }

    /// [`Self::relay_view`] without the bookkeeping: `inputs` is filled with
    /// everything read, as it is read, so an error part-way still leaves what
    /// led up to it.
    fn read_relay_view(
        &self,
        relay: &WitnessNodeSpec,
        subject: &WitnessNodeSpec,
        inputs: &mut serde_json::Map<String, Value>,
    ) -> Result<Option<SocketAddrV4>, String> {
        let site_transit = transit_alias_ip(subject.overlay);
        let relay_addr = transit_alias_ip(relay.overlay);
        inputs.insert("site".to_owned(), json!(subject.alias));
        inputs.insert("site_transit".to_owned(), json!(site_transit.to_string()));
        inputs.insert("relay_transit".to_owned(), json!(relay_addr.to_string()));
        let since = self.relay_window_start.ok_or_else(|| {
            "nat witness: the relay journal window was never opened (scenario_start opens it)"
                .to_owned()
        })?;
        inputs.insert("journal_since_epoch".to_owned(), json!(since));
        let runner = self.runner(&relay.alias)?;
        let argv = relay_journal_argv(since);
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let journal = capture_root(runner, &argv)?;
        let sessions = parse_relay_sessions(&journal)
            .map_err(|err| format!("nat witness: the journal of {}: {err}", relay.alias))?;
        let session_json = |session: &RelaySession| {
            json!({
                "allocated_port": session.port,
                "hello_source": session.from.to_string(),
            })
        };
        inputs.insert(
            "journal_sessions".to_owned(),
            Value::Array(sessions.iter().map(session_json).collect()),
        );
        let Some(session) = newest_session_of_site(&sessions, site_transit) else {
            inputs.insert("newest_session".to_owned(), Value::Null);
            return Ok(None);
        };
        inputs.insert("newest_session".to_owned(), session_json(&session));
        let listing = capture_root(runner, &RELAY_HOST_CONNTRACK_ARGV)
            .map_err(|err| format!("nat witness: the conntrack of {}: {err}", relay.alias))?;
        let flows = parse_conntrack_udp_listing(&listing)
            .map_err(|err| format!("nat witness: the conntrack of {}: {err}", relay.alias))?;
        // One flow per non-empty line, in order: the raw lines of every entry
        // aimed at the relay are what the diagnostic keeps.
        let lines: Vec<&str> = listing
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        let into_relay: Vec<&str> = lines
            .iter()
            .zip(&flows)
            .filter(|(_, flow)| flow.orig_dst == relay_addr)
            .map(|(line, _)| line.trim())
            .take(RELAY_INPUT_LINE_CAP)
            .collect();
        inputs.insert("conntrack_lines_total".to_owned(), json!(lines.len()));
        inputs.insert("conntrack_lines_into_relay".to_owned(), json!(into_relay));
        relay_dataplane_view(&flows, relay_addr, site_transit, session.port)
    }

    /// What the relay's view of each site was computed from: the window, and
    /// per site the journal's sessions, the relay host's conntrack lines aimed
    /// at the relay and the view chosen (or the error). `None` unless a
    /// relayed path is expected. It is for the diagnostic file of a cell that
    /// ends NOT PROVEN and is NOT part of the witness ([`Self::finish`] never
    /// writes it): the judge reads the views, a person reading a refusal
    /// reads what they were computed from.
    pub fn relay_view_inputs(&self) -> Option<Value> {
        (self.expectation == NatPathExpectation::Relay).then(|| {
            json!({
                "window_start_epoch": self.relay_window_start,
                "sites": self.relay_inputs.borrow().clone(),
            })
        })
    }

    fn node(&self, alias: &str) -> Result<&WitnessNodeSpec, String> {
        self.nodes
            .iter()
            .find(|n| n.alias == alias)
            .ok_or_else(|| format!("nat witness: {alias} is not a topology node"))
    }

    fn observer(&self) -> Result<&WitnessNodeSpec, String> {
        self.nodes
            .iter()
            .find(|n| n.is_observer())
            .ok_or_else(|| "nat witness: no observer node".to_owned())
    }

    /// The runner of the guest that executes `alias`'s commands.
    fn runner(&self, alias: &str) -> Result<&'a dyn NetLeafRunner, String> {
        let host = &self.node(alias)?.host;
        self.runners
            .get(host)
            .copied()
            .ok_or_else(|| format!("nat witness: no runner for {alias} (host {host})"))
    }

    fn site_mut(&mut self, alias: &str) -> Result<&mut SiteRecord, String> {
        self.sites
            .get_mut(alias)
            .ok_or_else(|| format!("nat witness: {alias} is not a client or exit site"))
    }

    /// Record one step with the site's guest uptime. A step is recorded at
    /// most once per site.
    fn step(&mut self, step: &'static str, alias: Option<&str>) -> Result<(), String> {
        let uptime = match alias {
            Some(alias) => {
                let site = self.site_mut(alias)?;
                if site.recorded.contains(&step) {
                    return Err(format!(
                        "nat witness: step {step} of {alias} recorded twice"
                    ));
                }
                site.recorded.push(step);
                Some(parse_uptime_secs(&capture_root(
                    self.runner(alias)?,
                    &["cat", "/proc/uptime"],
                )?)?)
            }
            None => {
                if self
                    .steps
                    .iter()
                    .any(|s| s["step"] == step && s["alias"].is_null())
                {
                    return Err(format!("nat witness: step {step} recorded twice"));
                }
                None
            }
        };
        let seq = self.steps.len() as u64 + 1;
        self.steps.push(json!({
            "seq": seq, "step": step, "alias": alias, "guest_uptime_s": uptime,
        }));
        Ok(())
    }

    fn router_ns_inode(&self, alias: &str) -> Result<u64, String> {
        let path = format!("/run/netns/{VXLAN_ROUTER_NS}");
        parse_single_u64(
            &capture_root(self.runner(alias)?, &["stat", "-L", "-c", "%i", &path])?,
            "router namespace inode",
        )
    }

    fn counter(&self, alias: &str, name: &str) -> Result<u64, String> {
        read_router_counter(self.runner(alias)?, name)
    }

    fn forward_counters(&self, alias: &str) -> Result<Value, String> {
        Ok(json!({
            "lan_out": self.counter(alias, NAT_COUNTER_LAN_OUT)?,
            "wan_in": self.counter(alias, NAT_COUNTER_WAN_IN)?,
            "wan_new_drop": self.counter(alias, NAT_COUNTER_WAN_NEW_DROP)?,
        }))
    }

    /// Start a bounded `observe` for `host` in namespace `ns` in the
    /// background, run `action`, then read the report. The listener is a
    /// transient systemd unit whose report file appears whole when its
    /// window has ended.
    fn observe_while(
        &self,
        alias: &str,
        ns: &str,
        binds: &[SocketAddrV4],
        tags: &[String],
        wait_ms: u64,
        action: &mut dyn FnMut() -> Result<(), String>,
    ) -> Result<ProbeReport, String> {
        validate_netns_name(ns)?;
        let unit_no = self.next_unit.get() + 1;
        self.next_unit.set(unit_no);
        let unit = format!("rn-natprobe-{}-{unit_no}", &self.run_nonce[..12]);
        let ready = format!("/run/{unit}.ready");
        let out = format!("/run/{unit}.out");
        let wait = wait_ms.to_string();
        let bind_text: Vec<String> = binds.iter().map(ToString::to_string).collect();
        let mut argv: Vec<&str> = vec![
            "systemd-run",
            "--unit",
            &unit,
            "--collect",
            "--quiet",
            "-p",
            "RuntimeMaxSec=90",
            "ip",
            "netns",
            "exec",
            ns,
            GUEST_RUSTYNET,
            "ops",
            "vm-lab-nat-probe",
            "observe",
        ];
        for bind in &bind_text {
            argv.extend_from_slice(&["--bind", bind]);
        }
        for tag in tags {
            argv.extend_from_slice(&["--tag", tag]);
        }
        argv.extend_from_slice(&["--wait-ms", &wait, "--ready", &ready, "--out", &out]);
        let runner = self.runner(alias)?;
        capture_root(runner, &argv)?;
        self.wait_for_file(runner, alias, &ready, READY_POLLS)?;
        action()?;
        let polls = u32::try_from(wait_ms / 200).unwrap_or(u32::MAX) + REPORT_EXTRA_POLLS;
        self.wait_for_file(runner, alias, &out, polls)?;
        let text = capture_root(runner, &["cat", &out])?;
        run_root_allow_failure(runner, &["rm", "-f", &out, &ready])?;
        parse_probe_report(&text)
    }

    fn wait_for_file(
        &self,
        runner: &dyn NetLeafRunner,
        alias: &str,
        path: &str,
        polls: u32,
    ) -> Result<(), String> {
        for _ in 0..polls {
            if run_root_allow_failure(runner, &["test", "-e", path])? {
                return Ok(());
            }
            (self.pause)(POLL_INTERVAL);
        }
        Err(format!("nat probe on {alias}: {path} never appeared"))
    }

    /// Send one datagram per target from `bind`, from namespace `ns` of
    /// `alias`'s guest.
    fn send(
        &self,
        alias: &str,
        ns: &str,
        bind: SocketAddrV4,
        to: &[SocketAddrV4],
        tag: &str,
    ) -> Result<(), String> {
        let bind_text = bind.to_string();
        let to_text: Vec<String> = to.iter().map(ToString::to_string).collect();
        let mut argv: Vec<&str> = vec![
            GUEST_RUSTYNET,
            "ops",
            "vm-lab-nat-probe",
            "send",
            "--bind",
            &bind_text,
        ];
        for target in &to_text {
            argv.extend_from_slice(&["--to", target]);
        }
        argv.extend_from_slice(&["--tag", tag]);
        capture_in_ns(self.runner(alias)?, ns, &argv).map(|_| ())
    }

    /// One probe of the site `alias` in `phase`.
    fn probe(&self, alias: &str, phase: Phase) -> Result<Value, String> {
        let counted = phase == Phase::Applied;
        let nonce = nat_phase_nonce(&self.run_nonce, phase.as_str());
        let subject = self.node(alias)?;
        let observer = self.observer()?;
        let a1 = observer.overlay;
        let a2 = transit_alias_ip(observer.overlay);
        let planned = [
            SocketAddrV4::new(a1, OBSERVER_PORT_A),
            SocketAddrV4::new(a2, OBSERVER_PORT_A),
            SocketAddrV4::new(a1, OBSERVER_PORT_B),
        ];
        let local = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PROBE_LOCAL_PORT);
        let mapping = self.observe_while(
            &observer.alias,
            VXLAN_OBSERVER_NS,
            &planned,
            std::slice::from_ref(&nonce),
            MAPPING_WAIT_MS,
            &mut || self.send(alias, VXLAN_PROBE_NS, local, &planned, &nonce),
        )?;
        let observations: Vec<Value> = mapping
            .seen
            .iter()
            .map(|(dst, seen, tag)| {
                json!({
                    "observer_alias": observer.alias, "dst_addr": dst.ip().to_string(),
                    "dst_port": dst.port(), "seen_src_addr": seen.ip().to_string(),
                    "seen_src_port": seen.port(), "phase_nonce": tag,
                })
            })
            .collect();
        let mapped_port = mapping
            .seen
            .iter()
            .find(|(dst, _, _)| *dst == planned[0])
            .map(|(_, seen, _)| seen.port())
            .ok_or_else(|| {
                format!(
                    "nat probe of {alias} ({}): no datagram reached {}",
                    phase.as_str(),
                    planned[0]
                )
            })?;
        // Where the observer aims the filtering cases: the probe host itself
        // in the routed control (no NAT in the way), the site's public
        // address once a profile is applied.
        let target = match phase {
            Phase::Flat => site_probe_host(subject.overlay),
            Phase::Applied => subject.overlay,
        };
        let cases: [(&str, SocketAddrV4, u16); 4] = [
            ("return_exact", planned[0], mapped_port),
            (
                "other_port",
                SocketAddrV4::new(a1, REFUSED_SPORT_OTHER_PORT),
                mapped_port,
            ),
            (
                "other_addr",
                SocketAddrV4::new(a2, REFUSED_SPORT_OTHER_ADDR),
                mapped_port,
            ),
            (
                "outside_forward",
                SocketAddrV4::new(a1, REFUSED_SPORT_OTHER_PORT),
                PROBE_OUTSIDE_PORT,
            ),
        ];
        let tags: Vec<String> = cases
            .iter()
            .map(|(case, _, _)| format!("{nonce}:{case}"))
            .collect();
        let binds = [
            local,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PROBE_OUTSIDE_PORT),
        ];
        let counts: RefCell<Vec<(Option<u64>, Option<u64>)>> = RefCell::new(Vec::new());
        let report = self.observe_while(
            alias,
            VXLAN_PROBE_NS,
            &binds,
            &tags,
            FILTERING_WAIT_MS,
            &mut || {
                for ((_, from, to_port), tag) in cases.iter().zip(&tags) {
                    let before = if counted {
                        Some(self.counter(alias, NAT_COUNTER_PROBE_NEW_DROP)?)
                    } else {
                        None
                    };
                    self.send(
                        &observer.alias,
                        VXLAN_OBSERVER_NS,
                        *from,
                        &[SocketAddrV4::new(target, *to_port)],
                        tag,
                    )?;
                    (self.pause)(SEND_SETTLE);
                    let after = if counted {
                        Some(self.counter(alias, NAT_COUNTER_PROBE_NEW_DROP)?)
                    } else {
                        None
                    };
                    counts.borrow_mut().push((before, after));
                }
                Ok(())
            },
        )?;
        let counts = counts.into_inner();
        let filtering: Vec<Value> = cases
            .iter()
            .zip(&tags)
            .zip(&counts)
            .map(|(((case, from, to_port), tag), (before, after))| {
                json!({
                    "case": case, "observer_alias": observer.alias,
                    "from_addr": from.ip().to_string(), "from_port": from.port(),
                    "to_port": to_port, "datagrams_sent": 1,
                    "delivered": report.seen.iter().any(|(_, _, seen)| seen == tag),
                    "probe_new_drop_before": before, "probe_new_drop_after": after,
                })
            })
            .collect();
        Ok(json!({
            "local_port": PROBE_LOCAL_PORT, "outside_port": PROBE_OUTSIDE_PORT,
            "planned": planned.iter().map(|p| json!({
                "observer_alias": observer.alias, "dst_addr": p.ip().to_string(),
                "dst_port": p.port(),
            })).collect::<Vec<_>>(),
            "observations": observations,
            "filtering": filtering,
        }))
    }

    /// Step `flat_probe`: the site's routed control, before any NAT is
    /// applied.
    pub fn flat_probe(&mut self, alias: &str) -> Result<(), String> {
        let probe = self.probe(alias, Phase::Flat)?;
        put(&mut self.site_mut(alias)?.probe_flat, probe, "flat probe")?;
        self.step("flat_probe", Some(alias))
    }

    /// Step `apply`: recorded right after the bracket applied the profile.
    pub fn after_apply(&mut self, alias: &str) -> Result<(), String> {
        let inode = self.router_ns_inode(alias)?;
        put(
            &mut self.site_mut(alias)?.ns_apply,
            inode,
            "apply namespace",
        )?;
        self.step("apply", Some(alias))
    }

    /// Step `structure`: what the guest kernel shows for the site.
    pub fn structure(&mut self, alias: &str) -> Result<(), String> {
        let runner = self.runner(alias)?;
        let subject = self.node(alias)?;
        let peer = self
            .nodes
            .iter()
            .find(|n| n.is_subject() && n.alias != subject.alias)
            .map(|n| n.overlay)
            .ok_or_else(|| "nat witness: no peer site".to_owned())?;
        let run_in_router = |argv: &[&str]| -> Result<String, String> {
            capture_in_ns(runner, VXLAN_ROUTER_NS, argv)
        };
        let netns = capture_root(runner, &["ip", "netns", "list"])?;
        let router_present = netns
            .lines()
            .filter_map(super::netns::parse_netns_list)
            .any(|name| name == VXLAN_ROUTER_NS);
        let link_show = ["ip", "-j", "link", "show", "dev", VXLAN_LINK_NAME];
        let in_router_ns = router_present && succeeds_in_ns(runner, VXLAN_ROUTER_NS, &link_show)?;
        let in_root_ns = run_root_allow_failure(runner, &link_show)?;
        // The route the host's own traffic to the peer site takes through the
        // router, read from the main table and not from an unmarked `ip route
        // get`: with an exit selected the daemon's policy rule answers that
        // lookup from table 51820 (the tunnel) whatever the substrate routes,
        // and before the daemon has pinned the peer it names no router at all.
        let main_table = capture_root(
            runner,
            &["ip", "-j", "-4", "route", "show", "table", "main"],
        )?;
        let route_line = parse_main_table_route(&main_table, peer)?;
        let overlay_mtu = if in_router_ns {
            parse_ip_link_mtu(&run_in_router(&link_show)?, VXLAN_LINK_NAME)?
        } else {
            parse_ip_link_mtu(&capture_root(runner, &link_show)?, VXLAN_LINK_NAME)?
        };
        let mut structure = json!({
            "router_ns": if router_present { "present" } else { "absent" },
            "overlay_dev_in_router_ns": in_router_ns, "overlay_dev_in_root_ns": in_root_ns,
            "route_to_peer": route_line, "ruleset_sha256": null, "udp_timeout": null,
            "udp_timeout_stream": null, "rp_filter": null, "ip_forward": null,
            "overlay_mtu": overlay_mtu, "lan_mtu": null,
        });
        if router_present {
            let ruleset =
                run_in_router(&["nft", "--stateless", "list", "table", "ip", VXLAN_NAT_TABLE])?;
            let digest = Sha256::digest(ruleset.as_bytes());
            let sysctl = |key: &str| -> Result<u64, String> {
                parse_single_u64(&run_in_router(&["sysctl", "-n", key])?, key)
            };
            structure["ruleset_sha256"] = json!(
                digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            structure["udp_timeout"] = json!(sysctl("net.netfilter.nf_conntrack_udp_timeout")?);
            structure["udp_timeout_stream"] =
                json!(sysctl("net.netfilter.nf_conntrack_udp_timeout_stream")?);
            structure["rp_filter"] = json!(sysctl("net.ipv4.conf.all.rp_filter")?);
            structure["ip_forward"] = json!(sysctl("net.ipv4.ip_forward")?);
            structure["lan_mtu"] = json!(parse_ip_link_mtu(
                &capture_root(
                    runner,
                    &["ip", "-j", "link", "show", "dev", VXLAN_SITE_LAN_IF]
                )?,
                VXLAN_SITE_LAN_IF,
            )?);
        }
        put(&mut self.site_mut(alias)?.structure, structure, "structure")?;
        self.step("structure", Some(alias))
    }

    /// Step `applied_probe`.
    pub fn applied_probe(&mut self, alias: &str) -> Result<(), String> {
        let inode = self.router_ns_inode(alias)?;
        put(
            &mut self.site_mut(alias)?.ns_probe,
            inode,
            "probe namespace",
        )?;
        let probe = self.probe(alias, Phase::Applied)?;
        put(
            &mut self.site_mut(alias)?.probe_applied,
            probe,
            "applied probe",
        )?;
        self.step("applied_probe", Some(alias))
    }

    /// Step `counters_before`.
    pub fn counters_before(&mut self, alias: &str) -> Result<(), String> {
        let counters = self.forward_counters(alias)?;
        put(
            &mut self.site_mut(alias)?.counters_before,
            counters,
            "counters before",
        )?;
        self.step("counters_before", Some(alias))
    }

    /// Step `scenario_start`. Under a relayed path it first opens the relay
    /// journal window: the relay guest's clock now, so the sessions the
    /// relay's view is read from are this scenario's and nobody's earlier.
    pub fn scenario_start(&mut self) -> Result<(), String> {
        if self.expectation == NatPathExpectation::Relay {
            let relay = self
                .nodes
                .iter()
                .find(|n| n.role == "relay")
                .map(|n| n.alias.clone())
                .ok_or_else(|| "nat witness: no relay node".to_owned())?;
            let epoch = guest_epoch_secs(self.runner(&relay)?)?;
            put(
                &mut self.relay_window_start,
                epoch,
                "relay journal window start",
            )?;
        }
        self.step("scenario_start", None)
    }

    pub fn scenario_end(&mut self) -> Result<(), String> {
        self.step("scenario_end", None)
    }

    /// Step `flow_collection`: the WireGuard flow the scenario left behind,
    /// and the endpoint every other node holds for this site (read from the
    /// holder's daemon under a direct path, from the relay host's own
    /// conntrack under a relayed one). Called while the scenario's state is
    /// still live (before the reset).
    pub fn flow(&mut self, alias: &str) -> Result<(), String> {
        let subject = self.node(alias)?.clone();
        let mut peer_view = Vec::new();
        for holder in self.nodes.iter().filter(|n| n.alias != alias) {
            let endpoint = match &subject.node_id {
                Some(subject_id) if self.reads_peer_view(holder) => {
                    self.endpoint_held(holder, &subject, subject_id)?
                }
                _ => None,
            };
            peer_view.push(json!({
                "observer_alias": holder.alias, "subject_alias": alias,
                "endpoint_seen": endpoint.map(|e| e.to_string()),
            }));
        }
        let inode = self.router_ns_inode(alias)?;
        let listing = capture_in_ns(
            self.runner(alias)?,
            VXLAN_ROUTER_NS,
            &["conntrack", "-L", "-p", "udp"],
        )?;
        let host = site_lan_host(subject.overlay);
        let mut conntrack: Vec<Value> = Vec::new();
        for flow in parse_conntrack_udp_listing(&listing)? {
            let Some(mapping) = wireguard_mapping(&flow, host) else {
                continue;
            };
            // Only `full_cone` DNATs the WireGuard range to the site host. An
            // entry created inbound and DNAT'ed to the host under any other
            // profile means the router is not what the profile says, and it
            // must not be read as that profile's mapping.
            if mapping.origin == CtOrigin::Inbound && self.profile != "full_cone" {
                return Err(format!(
                    "nat witness: {alias}: conntrack lists an inbound-created WireGuard entry DNAT'ed to the site host ({flow:?}), which no rule of profile {} creates",
                    self.profile
                ));
            }
            conntrack.push(json!({
                "dst_addr": mapping.peer.ip().to_string(), "dst_port": mapping.peer.port(),
                "mapped_addr": mapping.mapped.ip().to_string(), "mapped_port": mapping.mapped.port(),
                "assured": flow.assured,
            }));
        }
        let counters = self.forward_counters(alias)?;
        let site = self.site_mut(alias)?;
        put(&mut site.ns_flow, inode, "flow namespace")?;
        put(&mut site.conntrack, conntrack, "conntrack")?;
        put(&mut site.counters_after, counters, "counters after")?;
        site.peer_view = peer_view;
        self.step("flow_collection", Some(alias))
    }

    /// Step `reset`: recorded right after the bracket reset the site to flat.
    pub fn after_reset(&mut self, alias: &str) -> Result<(), String> {
        self.step("reset", Some(alias))
    }

    /// The witness object. Missing parts are written as missing (`null` or
    /// empty), never filled in: the judge decides what that means.
    /// `flow.guard_counters` is `null`: the routed placement has no honest
    /// source for it, and a counter without a source is not written as zeros.
    pub fn finish(mut self) -> Value {
        let topology: Vec<Value> = self
            .nodes
            .iter()
            .map(|n| {
                json!({
                    "alias": n.alias, "role": n.role, "nat": n.is_subject(),
                    "overlay_addr": n.overlay.to_string(),
                    "transit_alias": transit_alias_ip(n.overlay).to_string(),
                    "underlay_addr": n.underlay,
                })
            })
            .collect();
        let mut sites = Vec::new();
        let mut peer_view = Vec::new();
        for node in self.nodes.iter().filter(|n| n.is_subject()) {
            let Some(record) = self.sites.remove(&node.alias) else {
                continue;
            };
            peer_view.extend(record.peer_view);
            let router_ns_id = match (record.ns_apply, record.ns_probe, record.ns_flow) {
                (Some(a), Some(p), Some(f)) => json!({"at_apply": a, "at_probe": p, "at_flow": f}),
                _ => Value::Null,
            };
            sites.push(json!({
                "alias": node.alias, "role": node.role,
                "lan_addr": site_lan_host(node.overlay).to_string(),
                "wan_addrs": [node.overlay.to_string(), transit_alias_ip(node.overlay).to_string()],
                "router_ns_id": router_ns_id,
                "probe_host_addr": site_probe_host(node.overlay).to_string(),
                "structure": record.structure,
                "probe_flat": record.probe_flat,
                "probe_applied": record.probe_applied,
                "flow": {
                    "wg_local_port": WG_PORT,
                    "conntrack": record.conntrack.unwrap_or_default(),
                    "counters_before": record.counters_before,
                    "counters_after": record.counters_after,
                    "guard_counters": null,
                },
            }));
        }
        json!({
            "schema": NAT_ENFORCEMENT_SCHEMA_ROUTED, "substrate": "vxlan", "profile": self.profile,
            "run_nonce": self.run_nonce, "topology": topology, "steps": self.steps,
            "sites": sites, "peer_view": peer_view,
        })
    }
}

/// Fill a record slot exactly once.
fn put<T>(slot: &mut Option<T>, value: T, what: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("nat witness: {what} recorded twice"));
    }
    Ok(())
}

/// Give every interface of a router site the overlay device's MTU, read back
/// from the guest: the site veth pair (`rustynet-vxl`/`rustynet-vxg`), the
/// probe veth pair (`rustynet-vxq`/`rustynet-vxpl`) and the LAN bridge. A
/// site LAN wider than the overlay would let a host emit datagrams the
/// router then has to fragment or drop; the judge's S row requires
/// `lan_mtu == overlay_mtu`. Run by the bracket right after each router-site
/// build (`apply_routed_control`, `apply_nat_profile`). Returns the MTU.
pub fn align_site_mtus(runner: &dyn NetLeafRunner) -> Result<u64, String> {
    let in_router =
        |argv: &[&str]| -> Result<String, String> { capture_in_ns(runner, VXLAN_ROUTER_NS, argv) };
    let mtu = parse_ip_link_mtu(
        &in_router(&["ip", "-j", "link", "show", "dev", VXLAN_LINK_NAME])?,
        VXLAN_LINK_NAME,
    )?;
    let text = mtu.to_string();
    capture_root(
        runner,
        &["ip", "link", "set", VXLAN_SITE_LAN_IF, "mtu", &text],
    )?;
    // Ports before the bridge: a bridge never reports more than its ports.
    for ifname in [VXLAN_ROUTER_LAN_IF, VXLAN_PROBE_ROUTER_IF, VXLAN_LAN_BRIDGE] {
        in_router(&["ip", "link", "set", ifname, "mtu", &text])?;
    }
    capture_in_ns(
        runner,
        VXLAN_PROBE_NS,
        &["ip", "link", "set", VXLAN_PROBE_HOST_IF, "mtu", &text],
    )?;
    Ok(mtu)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── ip -j -4 route show table main: MEASURED on the hub (iproute2 6.1.0,
    // kernel 6.8) inside `unshare -Urn` with a dummy device `vxl`: a default
    // and a /16 via 10.10.3.1, a /32 via the same gateway with metric 5, the
    // kernel's on-link /24, an on-link /24 with metric 100, a blackhole and a
    // two-nexthop route.

    const MAIN_TABLE_JSON: &str = r#"[{"dst":"default","gateway":"10.10.3.1","dev":"vxl","flags":[]},{"dst":"10.10.3.0/24","dev":"vxl","protocol":"kernel","scope":"link","prefsrc":"10.10.3.2","flags":[]},{"dst":"172.20.0.0/16","gateway":"10.10.3.1","dev":"vxl","flags":[]},{"dst":"172.20.20.2","gateway":"10.10.3.1","dev":"vxl","metric":5,"flags":[]},{"dst":"172.30.0.0/16","flags":[],"nexthops":[{"gateway":"10.10.3.1","dev":"vxl","weight":1,"flags":[]},{"gateway":"10.10.3.9","dev":"vxl","weight":1,"flags":[]}]},{"dst":"192.0.2.0/24","dev":"vxl","scope":"link","metric":100,"flags":[]},{"type":"blackhole","dst":"198.51.100.0/24","flags":[]}]"#;

    fn main_route(text: &str, peer: &str) -> Result<String, String> {
        parse_main_table_route(text, peer.parse().unwrap())
    }

    #[test]
    fn the_main_table_route_is_the_longest_prefix_then_the_lowest_metric() {
        // The /32 wins over the /16 although its metric is higher: the kernel
        // takes the longest prefix first.
        assert_eq!(
            main_route(MAIN_TABLE_JSON, "172.20.20.2").unwrap(),
            "172.20.20.2 via 10.10.3.1 dev vxl table main"
        );
        assert_eq!(
            main_route(MAIN_TABLE_JSON, "172.20.20.3").unwrap(),
            "172.20.20.3 via 10.10.3.1 dev vxl table main"
        );
        // An on-link route has no gateway: the judge must see no `via`.
        assert_eq!(
            main_route(MAIN_TABLE_JSON, "192.0.2.7").unwrap(),
            "192.0.2.7 dev vxl table main"
        );
        assert_eq!(
            main_route(MAIN_TABLE_JSON, "10.10.3.9").unwrap(),
            "10.10.3.9 dev vxl table main"
        );
        // The default route answers what nothing else covers.
        assert_eq!(
            main_route(MAIN_TABLE_JSON, "8.8.8.8").unwrap(),
            "8.8.8.8 via 10.10.3.1 dev vxl table main"
        );
    }

    #[test]
    fn a_best_route_that_is_not_one_plain_unicast_route_is_an_error() {
        let multipath = main_route(MAIN_TABLE_JSON, "172.30.1.1").unwrap_err();
        assert!(multipath.contains("multipath"), "{multipath}");
        let blackhole = main_route(MAIN_TABLE_JSON, "198.51.100.9").unwrap_err();
        assert!(blackhole.contains("not a unicast route"), "{blackhole}");
        // A blackhole more specific than the router route is the kernel's
        // choice, so it is the answer, and the answer is an error.
        let text = r#"[{"dst":"172.20.0.0/16","gateway":"10.10.3.1","dev":"vxl","flags":[]},{"type":"blackhole","dst":"172.20.20.0/24","flags":[]}]"#;
        assert!(
            main_route(text, "172.20.20.2")
                .unwrap_err()
                .contains("not a unicast route")
        );
        // One that does not cover the peer is not.
        assert_eq!(
            main_route(text, "172.20.21.2").unwrap(),
            "172.20.21.2 via 10.10.3.1 dev vxl table main"
        );
    }

    #[test]
    fn a_more_specific_route_through_another_device_is_the_answer_not_the_router_route() {
        let text = r#"[{"dst":"172.20.0.0/16","gateway":"10.10.3.1","dev":"rustynet-vxl","flags":[]},{"dst":"172.20.20.2","dev":"enp1s0","flags":[]}]"#;
        // A lookup pinned to the router's device (`ip route get ... oif`)
        // would skip the /32 and name the router; the kernel's own choice,
        // and so the daemon's pin, is the /32.
        assert_eq!(
            main_route(text, "172.20.20.2").unwrap(),
            "172.20.20.2 dev enp1s0 table main"
        );
        assert_eq!(
            main_route(text, "172.20.20.3").unwrap(),
            "172.20.20.3 via 10.10.3.1 dev rustynet-vxl table main"
        );
    }

    #[test]
    fn equal_prefix_and_metric_is_ambiguous_otherwise_the_lowest_metric_wins() {
        let tie = r#"{"dst":"172.20.0.0/16","gateway":"10.10.3.1","dev":"a","flags":[]},{"dst":"172.20.0.0/16","gateway":"10.10.3.9","dev":"b","flags":[]}"#;
        let err = main_route(&format!("[{tie}]"), "172.20.20.2").unwrap_err();
        assert!(err.contains("equal prefix and metric"), "{err}");
        let metrics = r#"[{"dst":"172.20.0.0/16","gateway":"10.10.3.9","dev":"b","metric":200,"flags":[]},{"dst":"172.20.0.0/16","gateway":"10.10.3.1","dev":"a","metric":100,"flags":[]}]"#;
        assert_eq!(
            main_route(metrics, "172.20.20.2").unwrap(),
            "172.20.20.2 via 10.10.3.1 dev a table main"
        );
        // A tie below the best route is no ambiguity.
        let below = format!(
            r#"[{tie},{{"dst":"172.20.20.0/24","gateway":"10.10.3.5","dev":"c","flags":[]}}]"#
        );
        assert_eq!(
            main_route(&below, "172.20.20.2").unwrap(),
            "172.20.20.2 via 10.10.3.5 dev c table main"
        );
    }

    #[test]
    fn a_route_listed_without_a_metric_has_metric_zero_and_beats_a_listed_metric() {
        // `ip -j route` leaves the metric out when it is 0, the kernel's default:
        // a route with no metric field is the best one there is, whatever order
        // the listing has.
        let listed_first = r#"[{"dst":"172.20.0.0/16","gateway":"10.10.3.9","dev":"b","metric":100,"flags":[]},{"dst":"172.20.0.0/16","gateway":"10.10.3.1","dev":"a","flags":[]}]"#;
        let unlisted_first = r#"[{"dst":"172.20.0.0/16","gateway":"10.10.3.1","dev":"a","flags":[]},{"dst":"172.20.0.0/16","gateway":"10.10.3.9","dev":"b","metric":100,"flags":[]}]"#;
        for text in [listed_first, unlisted_first] {
            assert_eq!(
                main_route(text, "172.20.20.2").unwrap(),
                "172.20.20.2 via 10.10.3.1 dev a table main",
                "{text}"
            );
        }
        // An explicit metric of 0 is the same metric as none: a tie, not a guess.
        let zero = r#"[{"dst":"172.20.0.0/16","gateway":"10.10.3.9","dev":"b","metric":0,"flags":[]},{"dst":"172.20.0.0/16","gateway":"10.10.3.1","dev":"a","flags":[]}]"#;
        let err = main_route(zero, "172.20.20.2").unwrap_err();
        assert!(err.contains("equal prefix and metric"), "{err}");
    }

    #[test]
    fn dead_routes_are_skipped_and_unusable_listings_are_errors() {
        let dead = r#"[{"dst":"default","gateway":"192.168.122.1","dev":"enp1s0","flags":[]},{"dst":"172.20.0.0/16","gateway":"10.10.3.1","dev":"vxl","flags":["dead","linkdown"]}]"#;
        assert_eq!(
            main_route(dead, "172.20.20.2").unwrap(),
            "172.20.20.2 via 192.168.122.1 dev enp1s0 table main"
        );
        let no_default = r#"[{"dst":"10.10.3.0/24","dev":"vxl","flags":[]}]"#;
        for (text, expect) in [
            ("", "not JSON"),
            ("RTNETLINK answers: Operation not permitted", "not JSON"),
            ("{}", "JSON array"),
            ("[]", "no route"),
            (no_default, "no route"),
            ("[3]", "not an object"),
            (r#"[{"gateway":"10.10.3.1","dev":"vxl"}]"#, "no dst"),
            (r#"[{"dst":"172.20.0.0/33","dev":"vxl"}]"#, "unparsable dst"),
            (r#"[{"dst":"fd00::/8","dev":"vxl"}]"#, "unparsable dst"),
            (
                r#"[{"dst":"default","dev":"vxl","metric":"low"}]"#,
                "bad metric",
            ),
            (
                r#"[{"dst":"default","gateway":"fe80::1","dev":"vxl"}]"#,
                "bad gateway",
            ),
            (r#"[{"dst":"default","gateway":"10.10.3.1"}]"#, "no device"),
            (
                r#"[{"dst":"default","gateway":"10.10.3.1","dev":""}]"#,
                "no device",
            ),
        ] {
            let err = main_route(text, "172.20.20.2").expect_err(text);
            assert!(
                err.contains(expect),
                "{text:?}: expected {expect:?} in {err:?}"
            );
        }
    }

    // ── conntrack: shape from libnetfilter_conntrack __snprintf_conntrack_default
    // (NOT measured on a guest; see the module docs).

    /// A masqueraded WireGuard flow as the router namespace lists it: original
    /// tuple from the site host, reply tuple to the router's WAN address.
    const CT_ASSURED: &str = "udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 [ASSURED] mark=0 use=1";
    const CT_UNREPLIED_SYMMETRIC: &str = "udp      17 29 src=10.10.3.2 dst=198.18.10.4 sport=51820 dport=4500 [UNREPLIED] src=198.18.10.4 dst=198.18.10.3 sport=4500 dport=28217 mark=0 use=1";
    const CT_WITH_ACCOUNTING_AND_ZONE: &str = "udp      17 25 src=10.10.3.2 dst=172.20.10.2 sport=51897 dport=38471 packets=1 bytes=39 src=172.20.10.2 dst=172.20.10.3 sport=38471 dport=51897 packets=1 bytes=39 mark=0 zone=0 use=2 id=3735928559";

    #[test]
    fn conntrack_default_lines_parse_into_both_tuples() {
        let listing =
            format!("{CT_ASSURED}\n{CT_UNREPLIED_SYMMETRIC}\n\n{CT_WITH_ACCOUNTING_AND_ZONE}\n");
        let flows = parse_conntrack_udp_listing(&listing).unwrap();
        assert_eq!(flows.len(), 3);
        assert_eq!(
            flows[0],
            CtFlow {
                orig_src: "10.10.3.2".parse().unwrap(),
                orig_dst: "172.20.20.2".parse().unwrap(),
                orig_sport: 51820,
                orig_dport: 51820,
                reply_src: "172.20.20.2".parse().unwrap(),
                reply_dst: "172.20.10.3".parse().unwrap(),
                reply_sport: 51820,
                reply_dport: 51820,
                unreplied: false,
                assured: true,
            }
        );
        assert!(flows[1].unreplied && !flows[1].assured);
        assert_eq!(flows[1].reply_dport, 28217);
        assert_eq!(flows[2].orig_sport, 51897);
        assert!(!flows[2].assured && !flows[2].unreplied);
        assert_eq!(parse_conntrack_udp_listing(""), Ok(Vec::new()));
        assert_eq!(parse_conntrack_udp_listing("\n  \n"), Ok(Vec::new()));
    }

    /// Every line that is not exactly the default UDP shape refuses the whole
    /// listing: a parser that skipped what it did not understand could turn a
    /// listing full of the wrong flows into "no flows", or keep half a line.
    #[test]
    fn conntrack_lines_outside_the_exact_grammar_refuse_the_listing() {
        let bad = [
            // the stderr summary line, if it were ever mixed into stdout
            "conntrack v1.4.7 (conntrack-tools): 1 flow entries have been shown.",
            // other protocols and the extended (-o extended) layout
            "tcp      6 431999 ESTABLISHED src=10.0.0.1 dst=10.0.0.2 sport=1 dport=2 src=10.0.0.2 dst=10.0.0.1 sport=2 dport=1 [ASSURED] mark=0 use=1",
            "ipv4     2 udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 [ASSURED] mark=0 use=1",
            "udp      17 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820",
            // truncated reply tuple
            "udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3",
            // IPv6 address
            "udp      17 117 src=fd00::1 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820",
            // port out of range, tuple keys swapped
            "udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=70000 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820",
            "udp      17 117 dst=172.20.20.2 src=10.10.3.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820",
            // unknown, repeated, out-of-order or empty trailing fields
            "udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 [ASSURED] mark=0 surprise=1",
            "udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 use=1 mark=0",
            "udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 mark=0 mark=0",
            "udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 mark=",
            "udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 [ASSURED] [ASSURED]",
            // contradictory status
            "udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 [UNREPLIED] src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 [ASSURED]",
            // half an accounting pair
            "udp      17 117 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 packets=1 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820",
        ];
        for line in bad {
            let listing = format!("{CT_ASSURED}\n{line}\n");
            assert!(
                parse_conntrack_udp_listing(&listing).is_err(),
                "accepted: {line}"
            );
        }
    }

    // ── WireGuard conntrack entries in either orientation. The two lines are
    // MEASURED live (katana-xnet-1565, full_cone, the routers' namespaces): the
    // client's entry was created by the exit's packet to the client's public
    // endpoint and DNAT'ed to the client host (the client's own packets are
    // its replies, so no outbound entry exists), the exit's by the exit
    // host's own packet.

    const CT_REAL_CLIENT_INBOUND: &str = "udp      17 114 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 [ASSURED] mark=0 use=1";
    const CT_REAL_EXIT_OUTBOUND: &str = "udp      17 113 src=10.20.2.2 dst=172.20.10.3 sport=51820 dport=51820 src=172.20.10.3 dst=172.20.20.2 sport=51820 dport=51820 [ASSURED] mark=0 use=1";
    // katana-xnet-1566, port_restricted_cone, as the coordinator read the two
    // routers on katana (the trailing `mark=0 use=1` fields were not relayed):
    // both entries are outbound-first, the orientation the collector has
    // always kept.
    const CT_1566_CLIENT_OUTBOUND: &str = "udp      17 118 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 [ASSURED]";
    const CT_1566_EXIT_OUTBOUND: &str = "udp      17 117 src=10.20.2.2 dst=172.20.10.3 sport=51820 dport=51820 src=172.20.10.3 dst=172.20.20.2 sport=51820 dport=51820 [ASSURED]";

    fn mapping_of(line: &str, host: &str) -> Option<WgMapping> {
        let flows = parse_conntrack_udp_listing(line).unwrap();
        assert_eq!(flows.len(), 1, "{line}");
        wireguard_mapping(&flows[0], host.parse().unwrap())
    }

    fn endpoint(text: &str) -> SocketAddrV4 {
        text.parse().unwrap()
    }

    #[test]
    fn a_wireguard_entry_maps_from_either_orientation() {
        assert_eq!(
            mapping_of(CT_REAL_CLIENT_INBOUND, "10.10.3.2"),
            Some(WgMapping {
                origin: CtOrigin::Inbound,
                peer: endpoint("172.20.20.2:51820"),
                mapped: endpoint("172.20.10.3:51820"),
            })
        );
        assert_eq!(
            mapping_of(CT_REAL_EXIT_OUTBOUND, "10.20.2.2"),
            Some(WgMapping {
                origin: CtOrigin::Outbound,
                peer: endpoint("172.20.10.3:51820"),
                mapped: endpoint("172.20.20.2:51820"),
            })
        );
        assert_eq!(
            mapping_of(CT_ASSURED, "10.10.3.2"),
            Some(WgMapping {
                origin: CtOrigin::Outbound,
                peer: endpoint("172.20.20.2:51820"),
                mapped: endpoint("172.20.10.3:51820"),
            })
        );
        // port_restricted_cone (katana-xnet-1566): outbound-first on both sites.
        assert_eq!(
            mapping_of(CT_1566_CLIENT_OUTBOUND, "10.10.3.2"),
            Some(WgMapping {
                origin: CtOrigin::Outbound,
                peer: endpoint("172.20.20.2:51820"),
                mapped: endpoint("172.20.10.3:51820"),
            })
        );
        assert_eq!(
            mapping_of(CT_1566_EXIT_OUTBOUND, "10.20.2.2"),
            Some(WgMapping {
                origin: CtOrigin::Outbound,
                peer: endpoint("172.20.10.3:51820"),
                mapped: endpoint("172.20.20.2:51820"),
            })
        );
        // An unanswered OUTBOUND entry still shows the mapping the router
        // made for the host's own packet.
        let unreplied = CT_ASSURED.replace(
            " src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 [ASSURED]",
            " [UNREPLIED] src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820",
        );
        assert_eq!(
            mapping_of(&unreplied, "10.10.3.2").map(|mapping| mapping.origin),
            Some(CtOrigin::Outbound)
        );
    }

    #[test]
    fn an_entry_that_is_not_the_site_hosts_wireguard_flow_maps_to_nothing() {
        // The right entry, read for another host.
        assert_eq!(mapping_of(CT_REAL_CLIENT_INBOUND, "10.10.3.9"), None);
        assert_eq!(mapping_of(CT_REAL_EXIT_OUTBOUND, "10.20.2.9"), None);
        let inbound_reply = "src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820";
        let inbound = |reply: &str| CT_REAL_CLIENT_INBOUND.replace(inbound_reply, reply);
        let outbound_reply = "src=172.20.10.3 dst=172.20.20.2 sport=51820 dport=51820";
        let outbound = |reply: &str| CT_REAL_EXIT_OUTBOUND.replace(outbound_reply, reply);
        for (name, line, host) in [
            (
                "DNAT to another LAN host",
                inbound("src=10.10.3.9 dst=172.20.20.2 sport=51820 dport=51820"),
                "10.10.3.2",
            ),
            (
                "DNAT to the probe host",
                inbound("src=10.10.3.3 dst=172.20.20.2 sport=51897 dport=51820"),
                "10.10.3.2",
            ),
            (
                "DNAT to another port of the host",
                inbound("src=10.10.3.2 dst=172.20.20.2 sport=51821 dport=51820"),
                "10.10.3.2",
            ),
            (
                "the reply goes to a third party",
                inbound("src=10.10.3.2 dst=172.20.20.9 sport=51820 dport=51820"),
                "10.10.3.2",
            ),
            (
                "the reply goes to another peer port",
                inbound("src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51821"),
                "10.10.3.2",
            ),
            (
                "an inbound entry that was never answered",
                CT_REAL_CLIENT_INBOUND.replace(
                    " src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 [ASSURED]",
                    " [UNREPLIED] src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820",
                ),
                "10.10.3.2",
            ),
            (
                "an outbound entry from another port of the host",
                CT_REAL_EXIT_OUTBOUND.replace(
                    "src=10.20.2.2 dst=172.20.10.3 sport=51820",
                    "src=10.20.2.2 dst=172.20.10.3 sport=51821",
                ),
                "10.20.2.2",
            ),
            (
                "an outbound reply from another address than the destination",
                outbound("src=172.20.10.9 dst=172.20.20.2 sport=51820 dport=51820"),
                "10.20.2.2",
            ),
            (
                "an outbound reply from another port than the destination",
                outbound("src=172.20.10.3 dst=172.20.20.2 sport=51821 dport=51820"),
                "10.20.2.2",
            ),
            (
                "the other site's outbound entry, read for this site",
                CT_REAL_EXIT_OUTBOUND.to_owned(),
                "10.10.3.2",
            ),
            (
                "the other site's inbound entry, read for this site",
                CT_REAL_CLIENT_INBOUND.to_owned(),
                "10.20.2.2",
            ),
            (
                "the other site's port_restricted_cone entry, read for this site",
                CT_1566_CLIENT_OUTBOUND.to_owned(),
                "10.20.2.2",
            ),
            (
                "the host talking to itself fits both readings",
                "udp      17 29 src=10.10.3.2 dst=10.10.3.2 sport=51820 dport=51820 src=10.10.3.2 dst=10.10.3.2 sport=51820 dport=51820 [ASSURED] mark=0 use=1".to_owned(),
                "10.10.3.2",
            ),
        ] {
            assert_eq!(mapping_of(&line, host), None, "{name}");
        }
    }

    // ── nft / ip / sysctl / uptime: MEASURED on the hub (nftables 1.0.9,
    // iproute2 6.1, kernel 6.8) inside `unshare -Urnm`.

    const NFT_COUNTER: &str = r#"{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}}, {"counter": {"family": "ip", "name": "wan_new_drop", "table": "rustynet_vxnat", "handle": 3, "packets": 2, "bytes": 168}}]}"#;

    #[test]
    fn nft_counter_packets_are_read_from_exactly_the_named_counter() {
        assert_eq!(
            parse_nft_counter_packets(NFT_COUNTER, "rustynet_vxnat", "wan_new_drop"),
            Ok(2)
        );
        for (text, table, name) in [
            (NFT_COUNTER, "rustynet_vxnat", "lan_out"),
            (NFT_COUNTER, "rustynet_boot", "wan_new_drop"),
            (
                &NFT_COUNTER.replace("\"family\": \"ip\"", "\"family\": \"inet\"")[..],
                "rustynet_vxnat",
                "wan_new_drop",
            ),
            (
                &NFT_COUNTER.replace("\"packets\": 2, ", "")[..],
                "rustynet_vxnat",
                "wan_new_drop",
            ),
            (
                &NFT_COUNTER.replace("\"packets\": 2", "\"packets\": -2")[..],
                "rustynet_vxnat",
                "wan_new_drop",
            ),
            (
                r#"{"nftables": [{"metainfo": {}}]}"#,
                "rustynet_vxnat",
                "wan_new_drop",
            ),
            (
                r#"{"nftables": [{"rule": {}}]}"#,
                "rustynet_vxnat",
                "wan_new_drop",
            ),
            (
                "Error: No such file or directory",
                "rustynet_vxnat",
                "wan_new_drop",
            ),
            ("", "rustynet_vxnat", "wan_new_drop"),
        ] {
            assert!(
                parse_nft_counter_packets(text, table, name).is_err(),
                "{text}"
            );
        }
        let twice = NFT_COUNTER.replace(
            "}}]}",
            "}}, {\"counter\": {\"family\": \"ip\", \"name\": \"wan_new_drop\", \"table\": \"rustynet_vxnat\", \"handle\": 4, \"packets\": 9, \"bytes\": 1}}]}",
        );
        assert!(parse_nft_counter_packets(&twice, "rustynet_vxnat", "wan_new_drop").is_err());
    }

    const IP_LINK_VX0: &str = r#"[{"ifindex":3,"ifname":"rustynet-vx0","flags":["BROADCAST","NOARP","UP","LOWER_UP"],"mtu":1450,"qdisc":"noqueue","operstate":"UNKNOWN","linkmode":"DEFAULT","group":"default","txqlen":1000,"link_type":"ether","address":"a6:ef:69:b2:00:21","broadcast":"ff:ff:ff:ff:ff:ff"}]"#;

    #[test]
    fn link_mtu_comes_from_exactly_the_named_link() {
        assert_eq!(parse_ip_link_mtu(IP_LINK_VX0, "rustynet-vx0"), Ok(1450));
        assert!(parse_ip_link_mtu(IP_LINK_VX0, "rustynet-vxl").is_err());
        assert!(parse_ip_link_mtu("[]", "rustynet-vx0").is_err());
        assert!(
            parse_ip_link_mtu(
                &format!("[{0},{0}]", &IP_LINK_VX0[1..IP_LINK_VX0.len() - 1]),
                "rustynet-vx0"
            )
            .is_err()
        );
        assert!(
            parse_ip_link_mtu(&IP_LINK_VX0.replace("\"mtu\":1450,", ""), "rustynet-vx0").is_err()
        );
        assert!(
            parse_ip_link_mtu("Device \"rustynet-vx0\" does not exist.", "rustynet-vx0").is_err()
        );
    }

    #[test]
    fn single_numbers_and_uptime_are_exact() {
        assert_eq!(parse_single_u64("4026533003\n", "inode"), Ok(4_026_533_003));
        assert_eq!(parse_single_u64("30", "udp timeout"), Ok(30));
        for bad in ["", "1 2", "-1", "0x10", "12a", "99999999999999999999999"] {
            assert!(parse_single_u64(bad, "x").is_err(), "{bad}");
        }
        assert_eq!(parse_uptime_secs("678086.10 9050598.18\n"), Ok(678_086));
        for bad in [
            "",
            "678086 9050598.18",
            "678086. 1.0",
            "abc.10 1.0",
            "678086.1x 1.0",
        ] {
            assert!(parse_uptime_secs(bad).is_err(), "{bad}");
        }
    }

    // ── probe report: this tree's own guest tool.

    #[test]
    fn a_probe_report_is_accepted_only_whole() {
        let good = "rnnatprobe-seen local=172.20.10.2:38471 peer=172.20.10.3:51897 tag=ab\n\
                    rnnatprobe-seen local=198.18.10.2:38471 peer=198.18.10.3:28217 tag=ab\n\
                    rnnatprobe-done seen=2 ignored=1\n";
        let report = parse_probe_report(good).unwrap();
        assert_eq!(report.ignored, 1);
        assert_eq!(
            report.seen[1],
            (
                "198.18.10.2:38471".parse().unwrap(),
                "198.18.10.3:28217".parse().unwrap(),
                "ab".to_owned()
            )
        );
        assert_eq!(
            parse_probe_report("rnnatprobe-done seen=0 ignored=0\n")
                .unwrap()
                .seen,
            Vec::new()
        );
        for bad in [
            "",
            // truncated: the done line is missing
            "rnnatprobe-seen local=172.20.10.2:38471 peer=172.20.10.3:51897 tag=ab\n",
            // count mismatch
            "rnnatprobe-seen local=172.20.10.2:38471 peer=172.20.10.3:51897 tag=ab\nrnnatprobe-done seen=2 ignored=0\n",
            // done not last
            "rnnatprobe-done seen=0 ignored=0\nrnnatprobe-seen local=172.20.10.2:38471 peer=172.20.10.3:51897 tag=ab\n",
            // malformed seen lines
            "rnnatprobe-seen local=172.20.10.2 peer=172.20.10.3:51897 tag=ab\nrnnatprobe-done seen=1 ignored=0\n",
            "rnnatprobe-seen local=172.20.10.2:38471 peer=172.20.10.3:51897 tag=\nrnnatprobe-done seen=1 ignored=0\n",
            "rnnatprobe-seen local=172.20.10.2:38471 peer=172.20.10.3:51897 tag=ab extra\nrnnatprobe-done seen=1 ignored=0\n",
            "rnnatprobe-sent from=0.0.0.0:51897 to=172.20.10.2:38471 tag=ab\nrnnatprobe-done seen=1 ignored=0\n",
            "rnnatprobe-done seen=x ignored=0\n",
        ] {
            assert!(parse_probe_report(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn a_peer_endpoint_is_read_for_exactly_one_node() {
        let line = "node_id=c state=ExitActive managed_peer_endpoints=exit-1/172.20.20.2:51820+relay-1/198.18.10.4:40001+aux-1/none path_mode=direct_active";
        assert_eq!(
            peer_endpoint_from_status(line, "exit-1"),
            Ok(Some("172.20.20.2:51820".parse().unwrap()))
        );
        assert_eq!(peer_endpoint_from_status(line, "aux-1"), Ok(None));
        assert_eq!(peer_endpoint_from_status(line, "not-a-peer"), Ok(None));
        assert_eq!(
            peer_endpoint_from_status("managed_peer_endpoints= x=1", "exit-1"),
            Ok(None)
        );
        for bad in [
            "node_id=c state=ExitActive",
            "managed_peer_endpoints=a/1.2.3.4:5 managed_peer_endpoints=a/1.2.3.4:5",
            "managed_peer_endpoints=exit-1/172.20.20.2",
            "managed_peer_endpoints=exit-1/[fd00::1]:51820",
            "managed_peer_endpoints=exit-1/1.2.3.4:5+exit-1/none",
            "managed_peer_endpoints=exit-1",
        ] {
            assert!(peer_endpoint_from_status(bad, "exit-1").is_err(), "{bad}");
        }
    }

    // ── the relay's view of a site: its newest session, then its dataplane flow ──

    /// A `session established` line the way the relay prints it.
    fn session_line(port: u16, from: &str) -> String {
        format!(
            "Nov 18 10:00:00 relay rustynet-relay[11]: session established: [aa, bb, cc, dd] -> port {port} from {from}"
        )
    }

    fn sessions_of(lines: &[String]) -> Vec<RelaySession> {
        parse_relay_sessions(&lines.join("\n")).unwrap()
    }

    fn session(port: u16, from: &str) -> Option<RelaySession> {
        Some(RelaySession {
            from: from.parse().unwrap(),
            port,
        })
    }

    #[test]
    fn the_newest_session_of_a_site_is_the_last_line_from_its_transit_alias() {
        // A site's transit alias is its address in the pool the relay is
        // reached in; the literals below are tied to the real mapping here.
        assert_eq!(
            transit_alias_ip(Ipv4Addr::new(172, 20, 10, 11)),
            Ipv4Addr::new(198, 18, 10, 11)
        );
        let client = Ipv4Addr::new(198, 18, 10, 11);
        let exit = Ipv4Addr::new(198, 18, 20, 12);
        // The client's daemon said hello again after its first session's
        // mapping timed out: a second session, with a second port.
        let journal = [
            session_line(40_001, "198.18.10.11:20001"),
            session_line(40_002, "198.18.20.12:20002"),
            session_line(40_003, "198.18.10.11:20003"),
        ];
        let sessions = sessions_of(&journal);
        assert_eq!(
            newest_session_of_site(&sessions, client),
            session(40_003, "198.18.10.11:20003")
        );
        assert_eq!(
            newest_session_of_site(&sessions, exit),
            session(40_002, "198.18.20.12:20002")
        );
        // The journal is oldest first and that order is the rule: the same
        // lines the other way round name the other session.
        let mut reversed = journal.to_vec();
        reversed.reverse();
        assert_eq!(
            newest_session_of_site(&sessions_of(&reversed), client),
            session(40_001, "198.18.10.11:20001")
        );
        // A site that never said hello has no session; an empty journal
        // gives nobody one.
        assert_eq!(
            newest_session_of_site(&sessions, Ipv4Addr::new(198, 18, 30, 250)),
            None
        );
        assert_eq!(newest_session_of_site(&[], client), None);
        // The same source twice is still the newest line.
        let repeated = sessions_of(&[
            session_line(40_001, "198.18.10.11:20001"),
            session_line(40_002, "198.18.10.11:20001"),
        ]);
        assert_eq!(
            newest_session_of_site(&repeated, client),
            session(40_002, "198.18.10.11:20001")
        );
    }

    #[test]
    fn a_session_from_any_other_address_is_not_a_sites_session() {
        let client = Ipv4Addr::new(198, 18, 10, 11);
        // The client's own LAN host and overlay address, a management
        // address and the exit's transit alias: none is the client's site
        // toward the relay.
        let sessions = sessions_of(&[
            session_line(40_001, "10.10.11.2:51820"),
            session_line(40_002, "172.20.10.11:51820"),
            session_line(40_003, "192.168.122.7:50000"),
            session_line(40_004, "198.18.20.12:20002"),
        ]);
        assert_eq!(newest_session_of_site(&sessions, client), None);
        // The address alone decides: the port is whatever the router chose.
        let other_port = sessions_of(&[session_line(40_001, "198.18.10.11:1")]);
        assert_eq!(
            newest_session_of_site(&other_port, client),
            session(40_001, "198.18.10.11:1")
        );
    }

    /// A relay-host conntrack line the way `conntrack -L -p udp` prints it:
    /// the relay does no NAT, so the reply tuple mirrors the original.
    fn relay_ct_line(src: &str, dst: &str, unreplied: bool) -> String {
        let (src, dst): (SocketAddrV4, SocketAddrV4) = (src.parse().unwrap(), dst.parse().unwrap());
        let (flag, assured) = if unreplied {
            (" [UNREPLIED]", "")
        } else {
            ("", " [ASSURED]")
        };
        format!(
            "udp      17 119 src={} dst={} sport={} dport={}{flag} src={} dst={} sport={} dport={}{assured} mark=0 use=1",
            src.ip(),
            dst.ip(),
            src.port(),
            dst.port(),
            dst.ip(),
            src.ip(),
            dst.port(),
            src.port(),
        )
    }

    fn relay_flows_of(lines: &[String]) -> Vec<CtFlow> {
        parse_conntrack_udp_listing(&lines.join("\n")).unwrap()
    }

    const RELAY: Ipv4Addr = Ipv4Addr::new(198, 18, 10, 4);
    const CLIENT_SITE: Ipv4Addr = Ipv4Addr::new(198, 18, 10, 3);

    #[test]
    fn the_relays_view_is_the_source_of_the_dataplane_flow_into_the_allocated_port() {
        // The data of katana-xnet-1573: the client's session 40002 and the
        // exit's 40003, with the older sessions' entries still lingering.
        let flows = relay_flows_of(&[
            relay_ct_line("198.18.10.3:63128", "198.18.10.4:40001", false),
            relay_ct_line("198.18.10.3:29000", "198.18.10.4:40002", false),
            relay_ct_line("198.18.20.2:2338", "198.18.10.4:40003", false),
            relay_ct_line("198.18.20.2:50116", "198.18.10.4:40000", false),
        ]);
        let client_view = relay_dataplane_view(&flows, RELAY, CLIENT_SITE, 40_002);
        assert_eq!(client_view, Ok(Some("198.18.10.3:29000".parse().unwrap())));
        let exit_view = relay_dataplane_view(&flows, RELAY, Ipv4Addr::new(198, 18, 20, 2), 40_003);
        assert_eq!(exit_view, Ok(Some("198.18.20.2:2338".parse().unwrap())));
        // The port decides which session: the older one is the older source.
        let older = relay_dataplane_view(&flows, RELAY, CLIENT_SITE, 40_001);
        assert_eq!(older, Ok(Some("198.18.10.3:63128".parse().unwrap())));
    }

    #[test]
    fn no_candidate_entry_is_no_view() {
        assert_eq!(
            relay_dataplane_view(&[], RELAY, CLIENT_SITE, 40_002),
            Ok(None)
        );
        // Entries for other ports only.
        let flows = relay_flows_of(&[
            relay_ct_line("198.18.10.3:63128", "198.18.10.4:40001", false),
            relay_ct_line("198.18.10.3:48349", "198.18.10.4:4500", false),
        ]);
        assert_eq!(
            relay_dataplane_view(&flows, RELAY, CLIENT_SITE, 40_002),
            Ok(None)
        );
    }

    #[test]
    fn an_unreplied_entry_is_no_view() {
        let only_unreplied = relay_flows_of(&[relay_ct_line(
            "198.18.10.3:29000",
            "198.18.10.4:40002",
            true,
        )]);
        assert_eq!(
            relay_dataplane_view(&only_unreplied, RELAY, CLIENT_SITE, 40_002),
            Ok(None)
        );
        // Beside a replied entry it is not a second source either.
        let both = relay_flows_of(&[
            relay_ct_line("198.18.10.3:31000", "198.18.10.4:40002", true),
            relay_ct_line("198.18.10.3:29000", "198.18.10.4:40002", false),
        ]);
        assert_eq!(
            relay_dataplane_view(&both, RELAY, CLIENT_SITE, 40_002),
            Ok(Some("198.18.10.3:29000".parse().unwrap()))
        );
    }

    #[test]
    fn an_entry_for_another_port_destination_or_site_is_never_the_view() {
        let flows = relay_flows_of(&[
            // Another port of the relay.
            relay_ct_line("198.18.10.3:41001", "198.18.10.4:40003", false),
            // The same port, but not the relay's address.
            relay_ct_line("198.18.10.3:41002", "198.18.10.9:40002", false),
            // The same port, but another site's source.
            relay_ct_line("198.18.20.2:41003", "198.18.10.4:40002", false),
            // The relay's own address as the source.
            relay_ct_line("198.18.10.4:41004", "198.18.10.3:40002", false),
        ]);
        assert_eq!(
            relay_dataplane_view(&flows, RELAY, CLIENT_SITE, 40_002),
            Ok(None)
        );
        // The same decoys beside the real entry leave the real entry.
        let mut with_real = flows.clone();
        with_real.extend(relay_flows_of(&[relay_ct_line(
            "198.18.10.3:29000",
            "198.18.10.4:40002",
            false,
        )]));
        assert_eq!(
            relay_dataplane_view(&with_real, RELAY, CLIENT_SITE, 40_002),
            Ok(Some("198.18.10.3:29000".parse().unwrap()))
        );
    }

    #[test]
    fn two_different_sources_for_one_port_are_ambiguous_and_never_picked() {
        let flows = relay_flows_of(&[
            relay_ct_line("198.18.10.3:29000", "198.18.10.4:40002", false),
            relay_ct_line("198.18.10.3:31000", "198.18.10.4:40002", false),
        ]);
        let err = relay_dataplane_view(&flows, RELAY, CLIENT_SITE, 40_002).unwrap_err();
        assert!(err.contains("2 different sources"), "{err}");
        assert!(err.contains("198.18.10.3:29000"), "{err}");
        assert!(err.contains("198.18.10.3:31000"), "{err}");
        assert!(err.contains("ambiguous"), "{err}");
        // The same source twice is one view, not two.
        let same = relay_flows_of(&[
            relay_ct_line("198.18.10.3:29000", "198.18.10.4:40002", false),
            relay_ct_line("198.18.10.3:29000", "198.18.10.4:40002", false),
        ]);
        assert_eq!(
            relay_dataplane_view(&same, RELAY, CLIENT_SITE, 40_002),
            Ok(Some("198.18.10.3:29000".parse().unwrap()))
        );
    }

    #[test]
    fn the_relay_host_is_read_with_the_command_the_routers_are_read_with() {
        assert_eq!(RELAY_HOST_CONNTRACK_ARGV, ["conntrack", "-L", "-p", "udp"]);
    }
}

/// The collector against a fake guest model. The model implements just
/// enough of the guest (uptime, netns list, `ip`, `nft`, `sysctl`,
/// `conntrack`, the probe tool, the daemon's `status`) to answer every
/// command the collector issues, and a NAT router that maps and filters the
/// probe datagrams the way each profile's rules do. The output of the
/// collector is then fed to the real judge: the same chain the live run uses.
#[cfg(test)]
pub(crate) mod collector_tests {
    use super::super::substrate::mock::MockLeafRunner;
    use super::super::substrate::{LeafOutput, NAT_PROBE_REFUSED_SPORTS};
    use super::*;
    use crate::ops_cross_network_nat_witness::judge_nat_enforcement;
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    pub(crate) const NONCE: &str = "00112233445566778899aabbccddeeff";
    /// A fresh veth is 1500 while the overlay device is 1450.
    const FRESH_VETH_MTU: u64 = 1500;
    const OVERLAY_MTU: u64 = 1450;

    // ─────────────────────────── the fake guests ───────────────────────────

    #[derive(Clone)]
    struct Flow {
        /// The site host's own endpoint.
        orig_src: SocketAddrV4,
        /// The remote peer's endpoint.
        orig_dst: SocketAddrV4,
        /// The endpoint the router presents toward the peer.
        mapped: SocketAddrV4,
        replied: bool,
        /// Created by the peer's packet to the mapped endpoint and DNAT'ed to
        /// the host, so the conntrack entry lists the peer as its source.
        inbound: bool,
    }

    struct Site {
        overlay: Ipv4Addr,
        router: bool,
        /// `None` = the routed control (router, no NAT rule).
        profile: Option<String>,
        inode: u64,
        mtu: u64,
        counters: BTreeMap<String, u64>,
        flows: Vec<Flow>,
    }

    struct Listener {
        host: String,
        ns: String,
        binds: Vec<SocketAddrV4>,
        tags: Vec<String>,
        out: String,
        seen: Vec<(SocketAddrV4, SocketAddrV4, String)>,
    }

    /// One flow the relay HOST's own conntrack holds: `src` is a site's
    /// transit alias and the port its router mapped, `dst` the relay's
    /// transit alias and one of its ports (the control port for a hello, an
    /// allocated port for a session's dataplane).
    #[derive(Clone)]
    pub(crate) struct RelayFlow {
        pub(crate) src: SocketAddrV4,
        pub(crate) dst: SocketAddrV4,
        pub(crate) replied: bool,
    }

    /// What one session of a daemon with the relay leaves: the port the relay
    /// allocated, the source of the hello as the relay logged it, and the
    /// source of the dataplane flow as the relay host's conntrack holds it.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct RelayLeg {
        pub(crate) alloc: u16,
        pub(crate) hello: SocketAddrV4,
        pub(crate) dataplane: SocketAddrV4,
    }

    #[derive(Default)]
    pub(crate) struct World {
        sites: BTreeMap<String, Site>,
        observer_host: String,
        listeners: Vec<Listener>,
        files: BTreeMap<String, String>,
        /// (holder host, subject node id) -> endpoint the holder's daemon reports.
        views: BTreeMap<(String, String), SocketAddrV4>,
        node_ids: BTreeMap<String, String>,
        uptime: BTreeMap<String, u64>,
        /// Host -> scripted stdout of the router namespace's `conntrack -L -p udp`.
        raw_conntrack: BTreeMap<String, String>,
        next_symmetric_port: u16,
        next_inode: u64,
        /// Joined-argv substring -> scripted stdout (Ok) or failure (Err).
        overrides: Vec<(String, Result<String, String>)>,
        /// Host -> scripted stdout of an unmarked `ip route get`.
        raw_route_get: BTreeMap<String, String>,
        /// Host -> scripted stdout of `ip -j -4 route show table main`.
        raw_main_routes: BTreeMap<String, String>,
        /// The relay guest's clock, in epoch seconds, as `date +%s` reports
        /// it. It stands still until a test moves it.
        now_epoch: u64,
        /// The relay service's journal: (second a line was logged at, line).
        /// `journalctl --since @N` answers the lines logged at N or later.
        journal: Vec<(u64, String)>,
        /// The next port the relay allocates to a session.
        next_relay_alloc: u16,
        /// The relay's guest, when the lab has one, and its overlay address
        /// (the sites reach it on its transit alias).
        relay_host: Option<String>,
        relay_overlay: Option<Ipv4Addr>,
        /// The flows the relay host's own conntrack holds, oldest first.
        pub(crate) relay_flows: Vec<RelayFlow>,
        /// Scripted stdout of the relay host's `conntrack -L -p udp`.
        raw_relay_conntrack: Option<String>,
        pub(crate) log: Vec<(String, String)>,
        /// Make the leaf command with this 0-based index (over every guest)
        /// a transport failure.
        pub(crate) fail_command_at: Option<usize>,
    }

    fn ok(stdout: impl Into<String>) -> Result<LeafOutput, String> {
        Ok(LeafOutput {
            success: true,
            stdout: stdout.into(),
            stderr: String::new(),
        })
    }

    fn fail(stderr: &str) -> Result<LeafOutput, String> {
        Ok(LeafOutput {
            success: false,
            stdout: String::new(),
            stderr: stderr.to_owned(),
        })
    }

    fn v4(text: &str) -> SocketAddrV4 {
        text.parse().expect("test endpoint")
    }

    /// The main routing table the vxlan substrate leaves on a guest: the
    /// management default route, the guest's own on-link subnet, and, on a
    /// router site, the overlay and transit pools through the router
    /// (`ip route replace 172.20.0.0/16 via <gateway> dev rustynet-vxl`, the
    /// same for 198.18.0.0/16).
    fn main_table_json(site: &Site) -> String {
        let o = site.overlay.octets();
        let (g, h) = (o[2], o[3]);
        let management = r#"{"dst":"default","gateway":"192.168.122.1","dev":"enp1s0","protocol":"dhcp","prefsrc":"192.168.122.7","metric":100,"flags":[]}"#;
        if site.router {
            format!(
                r#"[{management},{{"dst":"10.{g}.{h}.0/24","dev":"{VXLAN_SITE_LAN_IF}","protocol":"kernel","scope":"link","prefsrc":"10.{g}.{h}.2","flags":[]}},{{"dst":"172.20.0.0/16","gateway":"10.{g}.{h}.1","dev":"{VXLAN_SITE_LAN_IF}","flags":[]}},{{"dst":"198.18.0.0/16","gateway":"10.{g}.{h}.1","dev":"{VXLAN_SITE_LAN_IF}","flags":[]}}]"#
            )
        } else {
            format!(
                r#"[{management},{{"dst":"172.20.0.0/16","dev":"{VXLAN_LINK_NAME}","protocol":"kernel","scope":"link","prefsrc":"{}","flags":[]}}]"#,
                site.overlay
            )
        }
    }

    impl World {
        fn new(observer_host: &str) -> Self {
            Self {
                observer_host: observer_host.to_owned(),
                next_symmetric_port: 20_000,
                next_inode: 4_026_532_000,
                now_epoch: 1_770_000_000,
                next_relay_alloc: 40_000,
                ..Self::default()
            }
        }

        fn add_site(&mut self, host: &str, overlay: &str, node_id: &str) {
            self.sites.insert(
                host.to_owned(),
                Site {
                    overlay: overlay.parse().unwrap(),
                    router: false,
                    profile: None,
                    inode: 0,
                    mtu: FRESH_VETH_MTU,
                    counters: BTreeMap::new(),
                    flows: Vec::new(),
                },
            );
            self.node_ids.insert(host.to_owned(), node_id.to_owned());
        }

        /// What `apply_routed_control` leaves: router site, no NAT rule.
        pub(crate) fn routed_control(&mut self, host: &str) {
            self.next_inode += 1;
            let inode = self.next_inode;
            let site = self.sites.get_mut(host).expect("site");
            site.router = true;
            site.profile = None;
            site.inode = inode;
            site.mtu = FRESH_VETH_MTU;
            site.flows.clear();
            site.counters = ["lan_out", "wan_in", "wan_new_drop", "probe_new_drop"]
                .into_iter()
                .map(|name| (name.to_owned(), 0))
                .collect();
        }

        /// What `apply_nat_profile` leaves: a fresh router site with the
        /// profile's rules.
        pub(crate) fn apply_profile(&mut self, host: &str, profile: &str) {
            self.routed_control(host);
            self.sites.get_mut(host).unwrap().profile = Some(profile.to_owned());
        }

        /// What `apply_nat_profile` did when the NAT rules were skipped: the
        /// router site is rebuilt and stays a routed control.
        pub(crate) fn rebuild_without_rules(&mut self, host: &str) {
            self.routed_control(host);
        }

        pub(crate) fn reset(&mut self, host: &str) {
            let site = self.sites.get_mut(host).unwrap();
            site.router = false;
            site.profile = None;
        }

        /// A mapped (translated) source endpoint for `src` toward `dst`.
        fn map_flow(&mut self, host: &str, src: SocketAddrV4, dst: SocketAddrV4) -> SocketAddrV4 {
            let site = self.sites.get_mut(host).unwrap();
            let Some(profile) = site.profile.clone() else {
                return src;
            };
            if let Some(flow) = site
                .flows
                .iter()
                .find(|f| f.orig_src == src && f.orig_dst == dst)
            {
                return flow.mapped;
            }
            let wan = if dst.ip().octets()[0] == 172 {
                site.overlay
            } else {
                transit_alias_ip(site.overlay)
            };
            let port = if profile == "symmetric" {
                self.next_symmetric_port += 1;
                self.next_symmetric_port
            } else {
                src.port()
            };
            let mapped = SocketAddrV4::new(wan, port);
            let site = self.sites.get_mut(host).unwrap();
            site.flows.push(Flow {
                orig_src: src,
                orig_dst: dst,
                mapped,
                replied: false,
                inbound: false,
            });
            *site.counters.get_mut("lan_out").unwrap() += 1;
            mapped
        }

        /// The WireGuard traffic a scenario leaves behind: flows from the
        /// site's daemon host toward each of `peers`, answered.
        pub(crate) fn scenario(&mut self, host: &str, peers: &[Ipv4Addr]) {
            let overlay = self.sites[host].overlay;
            let daemon = SocketAddrV4::new(site_lan_host(overlay), WG_PORT);
            for peer in peers {
                let dst = SocketAddrV4::new(*peer, WG_PORT);
                self.map_flow(host, daemon, dst);
                let site = self.sites.get_mut(host).unwrap();
                for flow in site.flows.iter_mut().filter(|f| f.orig_src == daemon) {
                    flow.replied = true;
                }
                *site.counters.get_mut("lan_out").unwrap() += 40;
                *site.counters.get_mut("wan_in").unwrap() += 35;
            }
        }

        /// What a flow that the peer started leaves behind on a `full_cone`
        /// site: the peer's packet to the site's public endpoint was DNAT'ed
        /// to the site host, and the host's WireGuard packets to that peer are
        /// the replies of that one entry, so no outbound entry exists.
        pub(crate) fn scenario_inbound(&mut self, host: &str, peer: Ipv4Addr) {
            let overlay = self.sites[host].overlay;
            let daemon = SocketAddrV4::new(site_lan_host(overlay), WG_PORT);
            let site = self.sites.get_mut(host).unwrap();
            site.flows.push(Flow {
                orig_src: daemon,
                orig_dst: SocketAddrV4::new(peer, WG_PORT),
                mapped: SocketAddrV4::new(overlay, WG_PORT),
                replied: true,
                inbound: true,
            });
            *site.counters.get_mut("lan_out").unwrap() += 40;
            *site.counters.get_mut("wan_in").unwrap() += 35;
        }

        /// The endpoint `subject_host`'s site presented toward `holder_addr`
        /// (the mapped endpoint of its WireGuard flow), as `holder_host`'s
        /// daemon will report it.
        pub(crate) fn learn_view(
            &mut self,
            holder_host: &str,
            subject_host: &str,
            holder_addr: Ipv4Addr,
        ) {
            let site = &self.sites[subject_host];
            // A site with no NAT rule (rules skipped or never applied) never
            // creates a mapping, so the holder sees the node's own address.
            let mapped = site
                .flows
                .iter()
                .find(|f| *f.orig_dst.ip() == holder_addr && f.orig_src.port() == WG_PORT)
                .map(|f| f.mapped)
                .unwrap_or_else(|| {
                    assert!(
                        site.profile.is_none(),
                        "a NAT site must have mapped a WireGuard flow toward the holder"
                    );
                    SocketAddrV4::new(site.overlay, WG_PORT)
                });
            let subject_id = self.node_ids[subject_host].clone();
            self.views
                .insert((holder_host.to_owned(), subject_id), mapped);
        }

        /// Move the relay guest's clock on.
        pub(crate) fn advance_clock(&mut self, secs: u64) {
            self.now_epoch += secs;
        }

        /// Add a line to the relay's journal as logged at second `at`.
        pub(crate) fn journal_line(&mut self, at: u64, text: &str) {
            self.journal.push((
                at,
                format!("Nov 18 10:00:00 relay rustynet-relay[11]: {text}"),
            ));
        }

        /// One session of `host`'s daemon with the relay, as the relay builds
        /// it. The daemon first says hello to the relay's control port from
        /// its WireGuard socket: a flow through the site's router, to which
        /// the router gives the profile's mapping, and the relay logs the
        /// session with the source it saw and the port it allocated. The
        /// daemon's WireGuard datagrams then go to that allocated port: a
        /// second flow through the router, with a mapping of its own (a new
        /// port under `symmetric`, the same endpoint under a cone profile),
        /// and the relay host's conntrack holds both flows. A flow the router
        /// still holds is reused; a new one gets the profile's next mapping.
        pub(crate) fn relay_session(&mut self, host: &str) -> RelayLeg {
            let overlay = self.sites[host].overlay;
            let daemon = SocketAddrV4::new(site_lan_host(overlay), WG_PORT);
            let relay_ip = transit_alias_ip(self.relay_overlay.expect("the lab has a relay"));
            let control = SocketAddrV4::new(relay_ip, RELAY_CONTROL_PORT);
            let (alloc, at) = (self.next_relay_alloc, self.now_epoch);
            self.next_relay_alloc += 1;
            let allocated = SocketAddrV4::new(relay_ip, alloc);
            let hello = self.map_flow(host, daemon, control);
            let dataplane = self.map_flow(host, daemon, allocated);
            let site = self.sites.get_mut(host).unwrap();
            for flow in site.flows.iter_mut().filter(|f| {
                f.orig_src == daemon && (f.orig_dst == control || f.orig_dst == allocated)
            }) {
                flow.replied = true;
            }
            for (counter, packets) in [("lan_out", 40), ("wan_in", 35)] {
                if let Some(count) = site.counters.get_mut(counter) {
                    *count += packets;
                }
            }
            self.relay_flows.push(RelayFlow {
                src: hello,
                dst: control,
                replied: true,
            });
            self.relay_flows.push(RelayFlow {
                src: dataplane,
                dst: allocated,
                replied: true,
            });
            self.journal_line(
                at,
                &format!("session established: [aa, bb, cc, dd] -> port {alloc} from {hello}"),
            );
            RelayLeg {
                alloc,
                hello,
                dataplane,
            }
        }

        /// The router forgets `host`'s flows toward the relay: a conntrack
        /// entry that saw only a hello and its answer lives a short time. The
        /// relay host's own conntrack is not touched.
        pub(crate) fn expire_relay_mappings(&mut self, host: &str) {
            let relay = transit_alias_ip(self.relay_overlay.expect("the lab has a relay"));
            self.sites
                .get_mut(host)
                .unwrap()
                .flows
                .retain(|f| *f.orig_dst.ip() != relay);
        }

        /// What the three-party relay stage leaves behind: both daemons made
        /// a session with the relay (hello, then dataplane), and the stage
        /// then took a second. The relay is a peer of nobody
        /// (`RelayShape::allow_spec`), so its own daemon holds no mapping
        /// toward the sites; the flows are in the sites' routers and on the
        /// relay host.
        pub(crate) fn relay_scenario(&mut self) {
            for host in ["c", "e"] {
                self.relay_session(host);
            }
            self.advance_clock(1);
        }

        fn deliver(
            &mut self,
            host: &str,
            ns: &str,
            dst: SocketAddrV4,
            peer: SocketAddrV4,
            tag: &str,
        ) {
            for listener in &mut self.listeners {
                let matches_bind = listener
                    .binds
                    .iter()
                    .find(|bind| {
                        bind.port() == dst.port() && (bind.ip().is_unspecified() || *bind == &dst)
                    })
                    .copied();
                if listener.host == host
                    && listener.ns == ns
                    && listener.tags.iter().any(|t| t == tag)
                    && let Some(bind) = matches_bind
                {
                    listener.seen.push((bind, peer, tag.to_owned()));
                }
            }
        }

        fn send_from_probe_host(
            &mut self,
            host: &str,
            bind: SocketAddrV4,
            to: &[SocketAddrV4],
            tag: &str,
        ) {
            let overlay = self.sites[host].overlay;
            if !self.sites[host].router {
                return;
            }
            let src = SocketAddrV4::new(site_probe_host(overlay), bind.port());
            for dst in to {
                let seen = self.map_flow(host, src, *dst);
                let observer_host = self.observer_host.clone();
                self.deliver(&observer_host, VXLAN_OBSERVER_NS, *dst, seen, tag);
            }
        }

        fn send_from_observer(&mut self, from: SocketAddrV4, to: SocketAddrV4, tag: &str) {
            let found = self
                .sites
                .iter()
                .find(|(_, s)| {
                    [
                        site_probe_host(s.overlay),
                        s.overlay,
                        transit_alias_ip(s.overlay),
                    ]
                    .contains(to.ip())
                })
                .map(|(h, s)| (h.clone(), s.router, s.overlay, s.profile.clone()));
            let Some((host, router, overlay, profile)) = found else {
                return;
            };
            if !router {
                return;
            }
            let probe_host = site_probe_host(overlay);
            let Some(profile) = profile else {
                // Routed control: the probe host is reachable at its LAN address.
                if *to.ip() == probe_host {
                    self.deliver(&host, VXLAN_PROBE_NS, to, from, tag);
                }
                return;
            };
            if *to.ip() == probe_host {
                return; // a NATed site's LAN is not reachable from outside
            }
            let site = self.sites.get_mut(&host).unwrap();
            let replied = site
                .flows
                .iter_mut()
                .find(|f| f.orig_dst == from && f.mapped == to);
            if let Some(flow) = replied {
                flow.replied = true;
                let port = flow.orig_src.port();
                *site.counters.get_mut("wan_in").unwrap() += 1;
                self.deliver(
                    &host,
                    VXLAN_PROBE_NS,
                    v4(&format!("0.0.0.0:{port}")),
                    from,
                    tag,
                );
                return;
            }
            let dnat = profile == "full_cone"
                && (to.port() == PROBE_LOCAL_PORT || (51820..=51900).contains(&to.port()));
            if dnat {
                *site.counters.get_mut("wan_in").unwrap() += 1;
                if to.port() == PROBE_LOCAL_PORT {
                    self.deliver(&host, VXLAN_PROBE_NS, to, from, tag);
                }
                return;
            }
            let counter =
                if [REFUSED_SPORT_OTHER_PORT, REFUSED_SPORT_OTHER_ADDR].contains(&from.port()) {
                    "probe_new_drop"
                } else {
                    "wan_new_drop"
                };
            *site.counters.get_mut(counter).unwrap() += 1;
        }

        fn status_line(&self, host: &str) -> String {
            let entries: Vec<String> = self
                .node_ids
                .iter()
                .filter(|(other, _)| other.as_str() != host)
                .map(
                    |(_, id)| match self.views.get(&(host.to_owned(), id.clone())) {
                        Some(endpoint) => format!("{id}/{endpoint}"),
                        None => format!("{id}/none"),
                    },
                )
                .collect();
            format!(
                "node_id={} state=ExitActive managed_peer_endpoints={} peers=2",
                self.node_ids[host],
                entries.join("+")
            )
        }

        /// The relay host's own `conntrack -L -p udp`: every flow it holds,
        /// the reply tuple the mirror of the original (the relay does no NAT).
        fn relay_conntrack_listing(&self) -> String {
            if let Some(raw) = &self.raw_relay_conntrack {
                return raw.clone();
            }
            self.relay_flows
                .iter()
                .map(|f| {
                    let (unreplied, assured) = if f.replied {
                        ("", "[ASSURED]")
                    } else {
                        ("[UNREPLIED]", "")
                    };
                    format!(
                        "udp      17 119 src={} dst={} sport={} dport={} {unreplied} src={} dst={} sport={} dport={} {assured} mark=0 use=1\n",
                        f.src.ip(), f.dst.ip(), f.src.port(), f.dst.port(),
                        f.dst.ip(), f.src.ip(), f.dst.port(), f.src.port(),
                    )
                })
                .collect()
        }

        fn conntrack_listing(&self, host: &str) -> String {
            if let Some(raw) = self.raw_conntrack.get(host) {
                return raw.clone();
            }
            self.sites[host]
                .flows
                .iter()
                .map(|f| {
                    let state = if f.replied { "[ASSURED]" } else { "[UNREPLIED]" };
                    let (unreplied, assured) = if f.replied { ("", state) } else { (state, "") };
                    if f.inbound {
                        // Original tuple peer -> public endpoint, reply tuple
                        // site host -> peer (the DNAT target).
                        format!(
                            "udp      17 29 src={} dst={} sport={} dport={} {unreplied} src={} dst={} sport={} dport={} {assured} mark=0 use=1\n",
                            f.orig_dst.ip(), f.mapped.ip(), f.orig_dst.port(), f.mapped.port(),
                            f.orig_src.ip(), f.orig_dst.ip(), f.orig_src.port(), f.orig_dst.port(),
                        )
                    } else {
                        format!(
                            "udp      17 29 src={} dst={} sport={} dport={} {unreplied} src={} dst={} sport={} dport={} {assured} mark=0 use=1\n",
                            f.orig_src.ip(), f.orig_dst.ip(), f.orig_src.port(), f.orig_dst.port(),
                            f.orig_dst.ip(), f.mapped.ip(), f.orig_dst.port(), f.mapped.port(),
                        )
                    }
                })
                .collect()
        }

        fn exec(&mut self, host: &str, argv: &[&str]) -> Result<LeafOutput, String> {
            let joined = argv.join(" ");
            let index = self.log.len();
            self.log.push((host.to_owned(), joined.clone()));
            if self.fail_command_at == Some(index) {
                return Err(format!(
                    "injected transport failure at leaf command {index}"
                ));
            }
            if let Some((_, scripted)) = self
                .overrides
                .iter()
                .find(|(needle, _)| joined.contains(needle.as_str()))
            {
                return match scripted {
                    Ok(stdout) => ok(stdout.clone()),
                    Err(stderr) => fail(stderr),
                };
            }
            let argv: Vec<&str> = match argv {
                ["sudo", "-n", rest @ ..] => rest.to_vec(),
                other => other.to_vec(),
            };
            match argv.as_slice() {
                ["cat", "/proc/uptime"] => {
                    let now = self.uptime.entry(host.to_owned()).or_insert(1_000);
                    *now += 1;
                    ok(format!("{now}.25 {now}.00\n"))
                }
                ["stat", "-L", "-c", "%i", path] => match self.sites.get(host) {
                    Some(site)
                        if site.router && *path == format!("/run/netns/{VXLAN_ROUTER_NS}") =>
                    {
                        ok(format!("{}\n", site.inode))
                    }
                    _ => fail("stat: cannot statx: No such file or directory"),
                },
                ["ip", "netns", "list"] => {
                    let mut out = String::new();
                    if self.sites.get(host).is_some_and(|s| s.router) {
                        out.push_str(&format!(
                            "{VXLAN_ROUTER_NS} (id: 0)\n{VXLAN_PROBE_NS} (id: 1)\n"
                        ));
                    }
                    if host == self.observer_host {
                        out.push_str(&format!("{VXLAN_OBSERVER_NS} (id: 2)\n"));
                    }
                    ok(out)
                }
                ["ip", "netns", "exec", ns, rest @ ..] => self.exec_ns(host, ns, rest),
                ["ip", "-j", "link", "show", "dev", ifname] => {
                    let site = self.sites.get(host);
                    match (*ifname, site) {
                        (n, Some(s)) if n == VXLAN_LINK_NAME && !s.router => {
                            ok(format!(r#"[{{"ifname":"{n}","mtu":{OVERLAY_MTU}}}]"#))
                        }
                        (n, Some(s)) if n == VXLAN_SITE_LAN_IF && s.router => {
                            ok(format!(r#"[{{"ifname":"{n}","mtu":{}}}]"#, s.mtu))
                        }
                        _ => fail("Device does not exist."),
                    }
                }
                ["ip", "route", "get", _] if self.raw_route_get.contains_key(host) => {
                    ok(self.raw_route_get[host].clone())
                }
                ["ip", "-j", "-4", "route", "show", "table", "main"] => {
                    match (self.raw_main_routes.get(host), self.sites.get(host)) {
                        (Some(raw), _) => ok(raw.clone()),
                        (None, Some(site)) => ok(main_table_json(site)),
                        (None, None) => fail("no such host"),
                    }
                }
                ["ip", "route", "get", target] => match self.sites.get(host) {
                    Some(site) if site.router => {
                        let o = site.overlay.octets();
                        ok(format!(
                            "{target} via 10.{}.{}.1 dev {VXLAN_SITE_LAN_IF} src 10.{}.{}.2 uid 0\n    cache \n",
                            o[2], o[3], o[2], o[3]
                        ))
                    }
                    Some(site) => ok(format!(
                        "{target} dev {VXLAN_LINK_NAME} src {} uid 0\n    cache \n",
                        site.overlay
                    )),
                    None => fail("no such host"),
                },
                ["ip", "link", "set", ifname, "mtu", mtu] if *ifname == VXLAN_SITE_LAN_IF => {
                    self.sites.get_mut(host).unwrap().mtu = mtu.parse().unwrap();
                    ok("")
                }
                [
                    "systemd-run",
                    "--unit",
                    unit,
                    "--collect",
                    "--quiet",
                    "-p",
                    "RuntimeMaxSec=90",
                    "ip",
                    "netns",
                    "exec",
                    ns,
                    bin,
                    "ops",
                    "vm-lab-nat-probe",
                    "observe",
                    rest @ ..,
                ] => {
                    assert_eq!(*bin, GUEST_RUSTYNET);
                    let (mut binds, mut tags) = (Vec::new(), Vec::new());
                    let (mut ready, mut out) = (String::new(), String::new());
                    let mut at = 0;
                    while at < rest.len() {
                        match rest[at] {
                            "--bind" => binds.push(v4(rest[at + 1])),
                            "--tag" => tags.push(rest[at + 1].to_owned()),
                            "--ready" => ready = rest[at + 1].to_owned(),
                            "--out" => out = rest[at + 1].to_owned(),
                            "--wait-ms" => {}
                            other => panic!("unexpected observe flag {other}"),
                        }
                        at += 2;
                    }
                    assert!(unit.starts_with("rn-natprobe-"));
                    self.files.insert(ready, String::new());
                    self.listeners.push(Listener {
                        host: host.to_owned(),
                        ns: (*ns).to_owned(),
                        binds,
                        tags,
                        out,
                        seen: Vec::new(),
                    });
                    ok("")
                }
                ["test", "-e", path] => {
                    if let Some(listener) = self.listeners.iter().find(|l| l.out == *path) {
                        let mut report: String = listener
                            .seen
                            .iter()
                            .map(|(local, peer, tag)| {
                                format!("rnnatprobe-seen local={local} peer={peer} tag={tag}\n")
                            })
                            .collect();
                        report.push_str(&format!(
                            "rnnatprobe-done seen={} ignored=0\n",
                            listener.seen.len()
                        ));
                        self.files.insert(listener.out.clone(), report);
                    }
                    if self.files.contains_key(*path) {
                        ok("")
                    } else {
                        fail("")
                    }
                }
                ["cat", path] => match self.files.get(*path) {
                    Some(content) => ok(content.clone()),
                    None => fail("cat: No such file or directory"),
                },
                ["rm", "-f", paths @ ..] => {
                    for path in paths {
                        self.files.remove(*path);
                    }
                    ok("")
                }
                // The relay host's own conntrack: as root, in no namespace. Only
                // the relay's guest answers it; any other guest asked is a test
                // failure, not an empty listing.
                ["conntrack", "-L", "-p", "udp"] if self.relay_host.as_deref() == Some(host) => {
                    ok(self.relay_conntrack_listing())
                }
                ["date", "+%s"] => ok(format!("{}\n", self.now_epoch)),
                ["journalctl", "-u", _, "--since", since, ..] => {
                    let epoch: u64 = since
                        .strip_prefix('@')
                        .and_then(|digits| digits.parse().ok())
                        .ok_or_else(|| {
                            format!("fake guest {host}: unreadable --since {since:?}")
                        })?;
                    let expected = relay_journal_argv(epoch);
                    if argv != expected {
                        return Err(format!(
                            "fake guest {host}: the journal was read with {argv:?}, not the \
                             stage's {expected:?}"
                        ));
                    }
                    ok(self
                        .journal
                        .iter()
                        .filter(|(at, _)| *at >= epoch)
                        .map(|(_, line)| format!("{line}\n"))
                        .collect::<String>())
                }
                ["env", socket, "rustynet", "status"] => {
                    assert!(socket.starts_with("RUSTYNET_DAEMON_SOCKET="));
                    ok(self.status_line(host))
                }
                other => Err(format!("fake guest {host}: unhandled command {other:?}")),
            }
        }

        fn exec_ns(&mut self, host: &str, ns: &str, rest: &[&str]) -> Result<LeafOutput, String> {
            let router = self.sites.get(host).is_some_and(|s| s.router);
            if ns == VXLAN_ROUTER_NS {
                if !router {
                    return fail("Cannot open network namespace: No such file or directory");
                }
                let site = &self.sites[host];
                return match rest {
                    ["nft", "-j", "list", "counter", "ip", table, name] => {
                        match site.counters.get(*name) {
                            Some(packets) if *table == VXLAN_NAT_TABLE => ok(format!(
                                r#"{{"nftables":[{{"metainfo":{{"version":"1.0.9"}}}},{{"counter":{{"family":"ip","name":"{name}","table":"{table}","handle":3,"packets":{packets},"bytes":0}}}}]}}"#
                            )),
                            _ => fail("Error: No such file or directory"),
                        }
                    }
                    ["nft", "--stateless", "list", "table", "ip", table] => ok(format!(
                        "table ip {table} {{\n # profile {}\n}}\n",
                        site.profile.as_deref().unwrap_or("none")
                    )),
                    ["sysctl", "-n", key] => match *key {
                        "net.netfilter.nf_conntrack_udp_timeout" => ok("30\n"),
                        "net.netfilter.nf_conntrack_udp_timeout_stream" => ok("120\n"),
                        "net.ipv4.conf.all.rp_filter" => ok("2\n"),
                        "net.ipv4.ip_forward" => ok("1\n"),
                        other => fail(&format!("sysctl: cannot stat {other}")),
                    },
                    ["ip", "-j", "link", "show", "dev", ifname] if *ifname == VXLAN_LINK_NAME => {
                        ok(format!(r#"[{{"ifname":"{ifname}","mtu":{OVERLAY_MTU}}}]"#))
                    }
                    ["ip", "link", "set", _, "mtu", _] => ok(""),
                    ["conntrack", "-L", "-p", "udp"] => ok(self.conntrack_listing(host)),
                    other => Err(format!(
                        "fake guest {host}: unhandled router command {other:?}"
                    )),
                };
            }
            if ns == VXLAN_PROBE_NS || ns == VXLAN_OBSERVER_NS {
                return match rest {
                    ["ip", "link", "set", _, "mtu", _] => ok(""),
                    [
                        bin,
                        "ops",
                        "vm-lab-nat-probe",
                        "send",
                        "--bind",
                        bind,
                        args @ ..,
                    ] => {
                        assert_eq!(*bin, GUEST_RUSTYNET);
                        let (mut to, mut tag) = (Vec::new(), String::new());
                        for pair in args.chunks(2) {
                            match pair {
                                ["--to", target] => to.push(v4(target)),
                                ["--tag", value] => tag = (*value).to_owned(),
                                other => panic!("unexpected send args {other:?}"),
                            }
                        }
                        if ns == VXLAN_PROBE_NS {
                            self.send_from_probe_host(host, v4(bind), &to, &tag);
                        } else {
                            for target in &to {
                                self.send_from_observer(v4(bind), *target, &tag);
                            }
                        }
                        ok("")
                    }
                    other => Err(format!(
                        "fake guest {host}: unhandled {ns} command {other:?}"
                    )),
                };
            }
            fail("unknown namespace")
        }
    }

    struct FakeGuest {
        host: String,
        world: Arc<Mutex<World>>,
    }

    impl NetLeafRunner for FakeGuest {
        fn run(&self, argv: &[&str]) -> Result<LeafOutput, String> {
            self.world.lock().unwrap().exec(&self.host, argv)
        }
    }

    // ───────────────────────────── the lab ─────────────────────────────

    pub(crate) const CLIENT_OVERLAY: &str = "172.20.10.11";
    pub(crate) const EXIT_OVERLAY: &str = "172.20.20.12";
    pub(crate) const RELAY_OVERLAY: &str = "172.20.30.6";
    /// The relay's control port (`rustynet-relay --bind 0.0.0.0:4500`): where
    /// a daemon's hello goes.
    const RELAY_CONTROL_PORT: u16 = 4500;

    fn spec(
        alias: &str,
        role: &str,
        node_id: Option<&str>,
        overlay: &str,
        host: &str,
    ) -> WitnessNodeSpec {
        WitnessNodeSpec {
            alias: alias.to_owned(),
            role: role.to_owned(),
            node_id: node_id.map(str::to_owned),
            overlay: overlay.parse().unwrap(),
            underlay: format!("192.168.122.{}", overlay.rsplit('.').next().unwrap()),
            host: host.to_owned(),
        }
    }

    pub(crate) fn nodes(with_relay: bool) -> Vec<WitnessNodeSpec> {
        nodes_at(CLIENT_OVERLAY, EXIT_OVERLAY, with_relay)
    }

    fn nodes_at(client: &str, exit: &str, with_relay: bool) -> Vec<WitnessNodeSpec> {
        nodes_with(client, exit, with_relay.then_some(RELAY_OVERLAY))
    }

    /// The witness topology, with the relay (when there is one) at `relay`.
    fn nodes_with(client: &str, exit: &str, relay: Option<&str>) -> Vec<WitnessNodeSpec> {
        let mut nodes = vec![
            spec("c", "client", Some("node-c"), client, "c"),
            spec("e", "exit", Some("node-e"), exit, "e"),
            spec("o-observer", "observer", None, "172.20.30.250", "o"),
        ];
        if let Some(relay) = relay {
            nodes.push(spec("r", "relay", Some("node-r"), relay, "r"));
        }
        nodes
    }

    pub(crate) struct Lab {
        world: Arc<Mutex<World>>,
        guests: Vec<FakeGuest>,
        client: String,
        exit: String,
        /// The relay's overlay address; `None` for a lab with no relay.
        relay: Option<String>,
    }

    impl Lab {
        pub(crate) fn new(with_relay: bool) -> Self {
            Self::at(with_relay, CLIENT_OVERLAY, EXIT_OVERLAY)
        }

        /// A lab whose client and exit sit at the given overlay addresses.
        fn at(with_relay: bool, client: &str, exit: &str) -> Self {
            Self::with_relay_at(with_relay.then_some(RELAY_OVERLAY), client, exit)
        }

        /// A lab whose client, exit and (when `relay` is given) relay sit at
        /// the given overlay addresses.
        fn with_relay_at(relay: Option<&str>, client: &str, exit: &str) -> Self {
            let mut world = World::new("o");
            world.add_site("c", client, "node-c");
            world.add_site("e", exit, "node-e");
            if let Some(relay) = relay {
                world.node_ids.insert("r".to_owned(), "node-r".to_owned());
                world.relay_host = Some("r".to_owned());
                world.relay_overlay = Some(relay.parse().unwrap());
            }
            let world = Arc::new(Mutex::new(world));
            let hosts = if relay.is_some() {
                vec!["c", "e", "o", "r"]
            } else {
                vec!["c", "e", "o"]
            };
            let guests = hosts
                .into_iter()
                .map(|host| FakeGuest {
                    host: host.to_owned(),
                    world: Arc::clone(&world),
                })
                .collect();
            Self {
                world,
                guests,
                client: client.to_owned(),
                exit: exit.to_owned(),
                relay: relay.map(str::to_owned),
            }
        }

        pub(crate) fn runners(&self) -> BTreeMap<String, &dyn NetLeafRunner> {
            self.guests
                .iter()
                .map(|g| (g.host.clone(), g as &dyn NetLeafRunner))
                .collect()
        }

        pub(crate) fn w(&self) -> std::sync::MutexGuard<'_, World> {
            self.world.lock().unwrap()
        }

        fn guest(&self, host: &str) -> &FakeGuest {
            self.guests.iter().find(|g| g.host == host).unwrap()
        }
    }

    /// What the bracket does around a scenario, in the order the judge's C7
    /// rule requires. `apply_nat` false models a bracket whose NAT rules were
    /// skipped (the router site is rebuilt but stays a routed control);
    /// `align_mtu` false models a bracket that never aligned the veth MTUs.
    fn collect(
        lab: &Lab,
        profile: &str,
        expectation: NatPathExpectation,
        apply_nat: bool,
        align_mtu: bool,
    ) -> Result<Value, String> {
        let pause = |_: Duration| {};
        collect_with_pause(lab, profile, expectation, apply_nat, align_mtu, &pause)
    }

    /// [`Self::collect`] with a caller-chosen pause, so a test can record the
    /// waits the collector actually takes (see the wait-pinning tests at the
    /// end of this module). Production hands a real sleeping pause through
    /// the bracket; the tests' default is a no-op.
    fn collect_with_pause(
        lab: &Lab,
        profile: &str,
        expectation: NatPathExpectation,
        apply_nat: bool,
        align_mtu: bool,
        pause: &dyn Fn(Duration),
    ) -> Result<Value, String> {
        let with_relay = expectation == NatPathExpectation::Relay;
        collect_scripted(
            lab,
            profile,
            expectation,
            apply_nat,
            align_mtu,
            pause,
            &|world: &mut World| default_scenario(world, lab, with_relay),
        )
    }

    /// [`collect_with_pause`] with the traffic the guests carry during the
    /// scenario supplied by the caller.
    fn collect_scripted(
        lab: &Lab,
        profile: &str,
        expectation: NatPathExpectation,
        apply_nat: bool,
        align_mtu: bool,
        pause: &dyn Fn(Duration),
        scenario: &dyn Fn(&mut World),
    ) -> Result<Value, String> {
        collect_with_inputs(
            lab,
            profile,
            expectation,
            apply_nat,
            align_mtu,
            pause,
            scenario,
        )
        .map(|(witness, _)| witness)
    }

    /// [`collect_scripted`], also returning what the relay views were
    /// computed from ([`NatWitnessCollector::relay_view_inputs`]).
    fn collect_with_inputs(
        lab: &Lab,
        profile: &str,
        expectation: NatPathExpectation,
        apply_nat: bool,
        align_mtu: bool,
        pause: &dyn Fn(Duration),
        scenario: &dyn Fn(&mut World),
    ) -> Result<(Value, Option<Value>), String> {
        let with_relay = expectation == NatPathExpectation::Relay;
        let runners = lab.runners();
        let mut col = NatWitnessCollector::new(
            &NatProfileId::parse(profile)?,
            expectation,
            NONCE,
            nodes_with(
                &lab.client,
                &lab.exit,
                with_relay.then_some(lab.relay.as_deref().unwrap_or(RELAY_OVERLAY)),
            ),
            runners,
            pause,
        )?;
        let sites = ["c", "e"];
        for host in sites {
            lab.w().routed_control(host);
            if align_mtu {
                align_site_mtus(lab.guest(host))?;
            }
        }
        for host in sites {
            col.flat_probe(host)?;
        }
        for host in sites {
            if apply_nat {
                lab.w().apply_profile(host, profile);
            } else {
                lab.w().rebuild_without_rules(host);
            }
            if align_mtu {
                align_site_mtus(lab.guest(host))?;
            }
        }
        for host in sites {
            col.after_apply(host)?;
        }
        for host in sites {
            col.structure(host)?;
        }
        for host in sites {
            col.applied_probe(host)?;
        }
        for host in sites {
            col.counters_before(host)?;
        }
        col.scenario_start()?;
        scenario(&mut lab.w());
        col.scenario_end()?;
        for host in sites {
            col.flow(host)?;
        }
        for host in sites {
            lab.w().reset(host);
        }
        for host in sites {
            col.after_reset(host)?;
        }
        let inputs = col.relay_view_inputs();
        Ok((col.finish(), inputs))
    }

    /// The traffic of the stage's scenario. Direct path: both daemons talk to
    /// each other and each learns the other's endpoint. Relayed path: both
    /// daemons say hello to the relay, which logs the sessions.
    fn default_scenario(world: &mut World, lab: &Lab, with_relay: bool) {
        let c: Ipv4Addr = lab.client.parse().unwrap();
        let e: Ipv4Addr = lab.exit.parse().unwrap();
        if with_relay {
            world.relay_scenario();
        } else {
            world.scenario("c", &[e, transit_alias_ip(e)]);
            world.scenario("e", &[c, transit_alias_ip(c)]);
            world.learn_view("e", "c", e);
            world.learn_view("c", "e", c);
        }
    }

    fn accepted(profile: &str, expectation: NatPathExpectation) -> Value {
        let lab = Lab::new(expectation == NatPathExpectation::Relay);
        let witness = collect(&lab, profile, expectation, true, true)
            .unwrap_or_else(|err| panic!("{profile}: collection failed: {err}"));
        judge_nat_enforcement(profile, expectation, &witness)
            .unwrap_or_else(|problems| panic!("{profile}: judge refused: {problems:#?}"));
        witness
    }

    // ─────────────────────── acceptance, per profile ───────────────────────

    #[test]
    fn a_collected_witness_of_each_cone_profile_is_accepted_for_a_direct_path() {
        for profile in ["full_cone", "port_restricted_cone"] {
            accepted(profile, NatPathExpectation::Direct);
        }
    }

    #[test]
    fn a_collected_symmetric_witness_is_accepted_for_a_relayed_path_and_for_a_direct_one() {
        accepted("symmetric", NatPathExpectation::Relay);
        accepted("symmetric", NatPathExpectation::Direct);
    }

    #[test]
    fn the_collected_witness_is_schema_two_with_the_probe_host_and_no_invented_counters() {
        let w = accepted("port_restricted_cone", NatPathExpectation::Direct);
        assert_eq!(w["schema"], json!(2));
        assert_eq!(w["substrate"], json!("vxlan"));
        assert_eq!(w["run_nonce"], json!(NONCE));
        for (index, probe_host) in ["10.10.11.3", "10.20.12.3"].into_iter().enumerate() {
            let site = &w["sites"][index];
            assert_eq!(site["probe_host_addr"], json!(probe_host));
            // No source exists for the guard counters: null, never zeros.
            assert!(site["flow"]["guard_counters"].is_null(), "{site}");
            assert_eq!(site["flow"]["wg_local_port"], json!(51820));
        }
        // The observer is a flat topology node that runs no daemon.
        let topology = w["topology"].as_array().unwrap();
        let observer = topology.iter().find(|n| n["role"] == "observer").unwrap();
        assert_eq!(observer["alias"], json!("o-observer"));
        assert_eq!(observer["nat"], json!(false));
        assert_eq!(observer["overlay_addr"], json!("172.20.30.250"));
        assert_eq!(observer["transit_alias"], json!("198.18.30.250"));
        assert_eq!(
            topology.iter().filter(|n| n["nat"] == json!(true)).count(),
            2
        );
        // The observer's own view is null by construction.
        for view in w["peer_view"].as_array().unwrap() {
            if view["observer_alias"] == json!("o-observer") {
                assert!(view["endpoint_seen"].is_null());
            }
        }
        // 5 steps before, 2 scenario markers, 2 steps after, per site.
        assert_eq!(w["steps"].as_array().unwrap().len(), 2 * 7 + 2);
    }

    #[test]
    fn every_probe_command_runs_in_the_probe_host_or_the_observer_namespace() {
        let lab = Lab::new(false);
        collect(&lab, "full_cone", NatPathExpectation::Direct, true, true).unwrap();
        let world = lab.w();
        let probe_commands: Vec<&(String, String)> = world
            .log
            .iter()
            .filter(|(_, argv)| argv.contains("vm-lab-nat-probe"))
            .collect();
        // 2 sites x 2 phases x (2 listeners + 1 mapping send + 4 case sends).
        assert_eq!(probe_commands.len(), 2 * 2 * 7);
        for (host, argv) in probe_commands {
            let in_probe_host =
                argv.contains(&format!("ip netns exec {VXLAN_PROBE_NS} {GUEST_RUSTYNET}"));
            let in_observer = argv.contains(&format!(
                "ip netns exec {VXLAN_OBSERVER_NS} {GUEST_RUSTYNET}"
            ));
            assert!(in_probe_host != in_observer, "{host}: {argv}");
            // The observer's commands run on the observer guest, and only there.
            assert_eq!(in_observer, host == "o", "{host}: {argv}");
            assert!(argv.starts_with("sudo -n "), "{argv}");
        }
    }

    #[test]
    fn the_collected_probe_shows_each_profiles_mapping_and_filtering() {
        let expect = |profile: &str| -> [bool; 4] {
            match profile {
                "full_cone" => [true, true, true, false],
                _ => [true, false, false, false],
            }
        };
        for (profile, expectation) in [
            ("full_cone", NatPathExpectation::Direct),
            ("port_restricted_cone", NatPathExpectation::Direct),
            ("symmetric", NatPathExpectation::Relay),
        ] {
            let w = accepted(profile, expectation);
            let site = &w["sites"][0];
            let flat: Vec<bool> = site["probe_flat"]["filtering"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f["delivered"].as_bool().unwrap())
                .collect();
            assert_eq!(flat, [true; 4], "{profile} flat");
            for (index, case) in site["probe_applied"]["filtering"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
            {
                assert_eq!(
                    case["delivered"],
                    json!(expect(profile)[index]),
                    "{profile} case {index}"
                );
                // A refused datagram is counted exactly once, a delivered one never.
                let delta = case["probe_new_drop_after"].as_u64().unwrap()
                    - case["probe_new_drop_before"].as_u64().unwrap();
                assert_eq!(
                    delta,
                    u64::from(!expect(profile)[index]),
                    "{profile} case {index}"
                );
            }
            // The flat phase counts nothing: there is no rule to count.
            for case in site["probe_flat"]["filtering"].as_array().unwrap() {
                assert!(
                    case["probe_new_drop_before"].is_null()
                        && case["probe_new_drop_after"].is_null()
                );
            }
            let ports: Vec<u64> = site["probe_applied"]["observations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| o["seen_src_port"].as_u64().unwrap())
                .collect();
            if profile == "symmetric" {
                assert!(ports[0] != ports[1], "{profile}: {ports:?}");
            } else {
                assert_eq!(ports, [51897; 3], "{profile}");
            }
        }
    }

    // ──────────────────────────── rejection ────────────────────────────

    #[test]
    fn a_collected_witness_whose_nat_rules_were_skipped_is_rejected_for_every_profile() {
        for (profile, expectation) in [
            ("full_cone", NatPathExpectation::Direct),
            ("port_restricted_cone", NatPathExpectation::Direct),
            ("symmetric", NatPathExpectation::Relay),
        ] {
            let lab = Lab::new(expectation == NatPathExpectation::Relay);
            let witness = collect(&lab, profile, expectation, false, true)
                .unwrap_or_else(|err| panic!("{profile}: the collector must still observe: {err}"));
            let problems = judge_nat_enforcement(profile, expectation, &witness).expect_err(
                &format!("{profile}: a witness with no NAT rule was accepted"),
            );
            // The routed control has no filter chain and no mapping, so the
            // witness carries no refusal counts and no conntrack entry for
            // the WireGuard port: the judge refuses it on that evidence.
            for needle in [
                "applied case",
                "has no conntrack entry for its WireGuard port",
            ] {
                assert!(
                    problems.iter().any(|p| p.contains(needle)),
                    "{profile}: no problem names {needle:?}: {problems:#?}"
                );
            }
        }
    }

    #[test]
    fn a_collected_witness_whose_site_mtus_were_never_aligned_is_rejected() {
        let lab = Lab::new(false);
        let witness = collect(&lab, "full_cone", NatPathExpectation::Direct, true, false).unwrap();
        let problems = judge_nat_enforcement("full_cone", NatPathExpectation::Direct, &witness)
            .expect_err("an unaligned site LAN was accepted");
        assert!(
            problems
                .iter()
                .any(|p| p.contains("lan_mtu equal to overlay_mtu")),
            "{problems:#?}"
        );
    }

    #[test]
    fn the_collector_records_the_order_things_happened_in_and_the_judge_reads_it() {
        let lab = Lab::new(false);
        let runners = lab.runners();
        let pause = |_: Duration| {};
        let mut col = NatWitnessCollector::new(
            &NatProfileId::parse("full_cone").unwrap(),
            NatPathExpectation::Direct,
            NONCE,
            nodes(false),
            runners,
            &pause,
        )
        .unwrap();
        for host in ["c", "e"] {
            lab.w().routed_control(host);
            align_site_mtus(lab.guest(host)).unwrap();
            col.flat_probe(host).unwrap();
            lab.w().apply_profile(host, "full_cone");
            align_site_mtus(lab.guest(host)).unwrap();
        }
        // The applied probe is taken BEFORE the apply step is recorded.
        for host in ["c", "e"] {
            col.structure(host).unwrap();
            col.applied_probe(host).unwrap();
            col.after_apply(host).unwrap();
            col.counters_before(host).unwrap();
        }
        col.scenario_start().unwrap();
        {
            let mut w = lab.w();
            let (c, e): (Ipv4Addr, Ipv4Addr) = (
                CLIENT_OVERLAY.parse().unwrap(),
                EXIT_OVERLAY.parse().unwrap(),
            );
            w.scenario("c", &[e, transit_alias_ip(e)]);
            w.scenario("e", &[c, transit_alias_ip(c)]);
            w.learn_view("e", "c", e);
            w.learn_view("c", "e", c);
        }
        col.scenario_end().unwrap();
        for host in ["c", "e"] {
            col.flow(host).unwrap();
        }
        for host in ["c", "e"] {
            lab.w().reset(host);
            col.after_reset(host).unwrap();
        }
        let problems =
            judge_nat_enforcement("full_cone", NatPathExpectation::Direct, &col.finish())
                .expect_err("steps out of order were accepted");
        assert!(
            problems.iter().any(|p| p.contains("C7 order")),
            "{problems:#?}"
        );
    }

    #[test]
    fn a_step_recorded_twice_is_an_error() {
        let lab = Lab::new(false);
        let runners = lab.runners();
        let pause = |_: Duration| {};
        let mut col = NatWitnessCollector::new(
            &NatProfileId::parse("full_cone").unwrap(),
            NatPathExpectation::Direct,
            NONCE,
            nodes(false),
            runners,
            &pause,
        )
        .unwrap();
        lab.w().routed_control("c");
        lab.w().routed_control("e");
        col.flat_probe("c").unwrap();
        let err = col.flat_probe("c").unwrap_err();
        assert!(err.contains("recorded twice"), "{err}");
        col.scenario_start().unwrap();
        assert!(col.scenario_start().unwrap_err().contains("recorded twice"));
    }

    // ─────────────── the route to the peer is read from the main table ───────────────

    const PROFILES_AND_PATHS: [(&str, NatPathExpectation); 3] = [
        ("full_cone", NatPathExpectation::Direct),
        ("port_restricted_cone", NatPathExpectation::Direct),
        ("symmetric", NatPathExpectation::Relay),
    ];

    /// Collect and judge one witness over `lab`, as the stage does.
    fn judged(
        lab: &Lab,
        profile: &str,
        expectation: NatPathExpectation,
    ) -> Result<Value, Vec<String>> {
        let witness = collect(lab, profile, expectation, true, true)
            .unwrap_or_else(|err| panic!("{profile}: collection failed: {err}"));
        judge_nat_enforcement(profile, expectation, &witness).map(|()| witness)
    }

    #[test]
    fn the_route_to_the_peer_is_the_routers_even_when_the_node_has_an_exit_selected() {
        for (profile, expectation) in PROFILES_AND_PATHS {
            let lab = Lab::new(expectation == NatPathExpectation::Relay);
            // MEASURED (katana-xnet-1565): with an exit selected, the daemon's
            // policy rule answers an unmarked lookup of the peer from table
            // 51820, the tunnel, before the daemon has pinned the peer.
            lab.w().raw_route_get.insert(
                "c".to_owned(),
                format!(
                    "{EXIT_OVERLAY} dev rustynet0 table 51820 src 100.79.225.150 uid 0\n    cache \n"
                ),
            );
            let witness = judged(&lab, profile, expectation)
                .unwrap_or_else(|problems| panic!("{profile}: judge refused: {problems:#?}"));
            assert_eq!(
                witness["sites"][0]["structure"]["route_to_peer"],
                json!(format!(
                    "{EXIT_OVERLAY} via 10.10.11.1 dev rustynet-vxl table main"
                )),
                "{profile}"
            );
            assert_eq!(
                witness["sites"][1]["structure"]["route_to_peer"],
                json!(format!(
                    "{CLIENT_OVERLAY} via 10.20.12.1 dev rustynet-vxl table main"
                )),
                "{profile}"
            );
        }
    }

    #[test]
    fn a_main_table_that_does_not_send_the_peer_through_the_router_is_refused() {
        let tables: [(&str, String); 4] = [
            (
                "only the management default",
                r#"[{"dst":"default","gateway":"192.168.122.1","dev":"enp1s0","flags":[]}]"#
                    .to_owned(),
            ),
            (
                "a more specific route through another device",
                format!(
                    r#"[{{"dst":"172.20.0.0/16","gateway":"10.10.11.1","dev":"rustynet-vxl","flags":[]}},{{"dst":"{EXIT_OVERLAY}","dev":"enp1s0","flags":[]}}]"#
                ),
            ),
            (
                "the router device but another gateway",
                r#"[{"dst":"172.20.0.0/16","gateway":"10.10.99.1","dev":"rustynet-vxl","flags":[]}]"#
                    .to_owned(),
            ),
            (
                "the right gateway on another device",
                r#"[{"dst":"172.20.0.0/16","gateway":"10.10.11.1","dev":"enp1s0","flags":[]}]"#
                    .to_owned(),
            ),
        ];
        for (profile, expectation) in PROFILES_AND_PATHS {
            for (name, table) in &tables {
                let lab = Lab::new(expectation == NatPathExpectation::Relay);
                lab.w()
                    .raw_main_routes
                    .insert("c".to_owned(), table.clone());
                let problems = judged(&lab, profile, expectation)
                    .expect_err(&format!("{profile}, {name}: the witness was accepted"));
                assert!(
                    problems
                        .iter()
                        .any(|problem| problem.contains("route to its peer")),
                    "{profile}, {name}: {problems:#?}"
                );
            }
        }
    }

    #[test]
    fn a_main_table_route_that_cannot_be_determined_stops_the_collection() {
        let cases = [
            (
                "a multipath route",
                r#"[{"dst":"172.20.0.0/16","flags":[],"nexthops":[{"gateway":"10.10.11.1","dev":"rustynet-vxl"},{"gateway":"10.10.11.9","dev":"rustynet-vxl"}]}]"#,
                "multipath",
            ),
            (
                "a blackhole",
                r#"[{"type":"blackhole","dst":"172.20.0.0/16","flags":[]}]"#,
                "not a unicast route",
            ),
            ("an empty table", "[]", "no route"),
            (
                "not JSON",
                "RTNETLINK answers: Operation not permitted",
                "not JSON",
            ),
        ];
        for (name, table, expect) in cases {
            let err =
                collect_with_override("ip -j -4 route show table main", Ok(table)).expect_err(name);
            assert!(err.contains(expect), "{name}: {err}");
        }
    }

    // ─────────────────── WireGuard flows of either orientation ───────────────────

    /// Collect and judge one witness over `lab`, the traffic of the scenario
    /// supplied by the test.
    fn judged_with(
        lab: &Lab,
        profile: &str,
        expectation: NatPathExpectation,
        scenario: &dyn Fn(&mut World),
    ) -> Result<Value, Vec<String>> {
        let witness = collect_scripted(
            lab,
            profile,
            expectation,
            true,
            true,
            &|_: Duration| {},
            scenario,
        )
        .unwrap_or_else(|err| panic!("{profile}: collection failed: {err}"));
        judge_nat_enforcement(profile, expectation, &witness).map(|()| witness)
    }

    /// The exit's packet came first: it reached the client's public endpoint
    /// and was DNAT'ed to the client host, whose own packets are the replies
    /// of that one entry. The exit's own flows are outbound.
    fn inbound_first_scenario(world: &mut World, lab: &Lab) {
        let c: Ipv4Addr = lab.client.parse().unwrap();
        let e: Ipv4Addr = lab.exit.parse().unwrap();
        world.scenario_inbound("c", e);
        world.scenario("e", &[c, transit_alias_ip(c)]);
        world.learn_view("e", "c", e);
        world.learn_view("c", "e", c);
    }

    #[test]
    fn a_flow_the_peer_started_is_recorded_as_the_sites_wireguard_mapping() {
        let lab = Lab::new(false);
        let witness = judged_with(&lab, "full_cone", NatPathExpectation::Direct, &|world| {
            inbound_first_scenario(world, &lab)
        })
        .unwrap_or_else(|problems| panic!("the judge refused: {problems:#?}"));
        assert_eq!(
            witness["sites"][0]["flow"]["conntrack"],
            json!([{
                "dst_addr": EXIT_OVERLAY, "dst_port": 51820,
                "mapped_addr": CLIENT_OVERLAY, "mapped_port": 51820, "assured": true,
            }])
        );
    }

    #[test]
    fn an_inbound_created_entry_under_a_profile_with_no_dnat_stops_the_collection() {
        for profile in ["port_restricted_cone", "symmetric"] {
            let lab = Lab::new(false);
            let err = collect_scripted(
                &lab,
                profile,
                NatPathExpectation::Direct,
                true,
                true,
                &|_: Duration| {},
                &|world| inbound_first_scenario(world, &lab),
            )
            .expect_err(&format!("{profile}: an inbound-created entry was recorded"));
            assert!(err.contains("inbound-created"), "{profile}: {err}");
        }
    }

    #[test]
    fn conntrack_entries_of_other_hosts_and_ports_are_not_the_sites_wireguard_flow() {
        // The client site is 10.10.11.0/24: its daemon host is 10.10.11.2 and
        // its probe host 10.10.11.3.
        let foreign = [
            // another LAN host's flow, outbound and inbound
            "udp      17 29 src=10.10.11.9 dst=172.20.20.12 sport=51820 dport=51820 src=172.20.20.12 dst=172.20.10.11 sport=51820 dport=51820 [ASSURED] mark=0 use=1",
            "udp      17 29 src=172.20.20.12 dst=172.20.10.11 sport=51820 dport=51820 src=10.10.11.9 dst=172.20.20.12 sport=51820 dport=51820 [ASSURED] mark=0 use=1",
            // another port of the daemon host
            "udp      17 29 src=10.10.11.2 dst=172.20.20.12 sport=51821 dport=51820 src=172.20.20.12 dst=172.20.10.11 sport=51820 dport=51821 [ASSURED] mark=0 use=1",
            "udp      17 29 src=172.20.20.12 dst=172.20.10.11 sport=51820 dport=51820 src=10.10.11.2 dst=172.20.20.12 sport=51821 dport=51820 [ASSURED] mark=0 use=1",
            // the probe host's own flows, outbound and DNAT'ed inbound
            "udp      17 29 src=10.10.11.3 dst=172.20.20.12 sport=51897 dport=51897 src=172.20.20.12 dst=172.20.10.11 sport=51897 dport=51897 [ASSURED] mark=0 use=1",
            "udp      17 29 src=172.20.20.12 dst=172.20.10.11 sport=51897 dport=51897 src=10.10.11.3 dst=172.20.20.12 sport=51897 dport=51897 [ASSURED] mark=0 use=1",
        ]
        .join("\n");
        let lab = Lab::new(false);
        lab.w().raw_conntrack.insert("c".to_owned(), foreign);
        let problems = judged_with(&lab, "full_cone", NatPathExpectation::Direct, &|world| {
            default_scenario(world, &lab, false)
        })
        .expect_err("a witness of other hosts' flows was accepted");
        assert!(
            problems
                .iter()
                .any(|problem| problem.contains("has no conntrack entry for its WireGuard port")),
            "{problems:#?}"
        );
    }

    #[test]
    fn both_orientations_of_one_site_are_recorded() {
        let c: Ipv4Addr = CLIENT_OVERLAY.parse().unwrap();
        let e: Ipv4Addr = EXIT_OVERLAY.parse().unwrap();
        let (c_alias, e_alias) = (transit_alias_ip(c), transit_alias_ip(e));
        let listing = format!(
            "udp      17 29 src={e} dst={c} sport=51820 dport=51820 src=10.10.11.2 dst={e} sport=51820 dport=51820 [ASSURED] mark=0 use=1\n\
             udp      17 29 src=10.10.11.2 dst={e_alias} sport=51820 dport=51820 src={e_alias} dst={c_alias} sport=51820 dport=51820 [ASSURED] mark=0 use=1\n"
        );
        let lab = Lab::new(false);
        lab.w().raw_conntrack.insert("c".to_owned(), listing);
        let witness = judged_with(&lab, "full_cone", NatPathExpectation::Direct, &|world| {
            inbound_first_scenario(world, &lab)
        })
        .unwrap_or_else(|problems| panic!("the judge refused: {problems:#?}"));
        assert_eq!(
            witness["sites"][0]["flow"]["conntrack"],
            json!([
                {"dst_addr": e.to_string(), "dst_port": 51820,
                 "mapped_addr": c.to_string(), "mapped_port": 51820, "assured": true},
                {"dst_addr": e_alias.to_string(), "dst_port": 51820,
                 "mapped_addr": c_alias.to_string(), "mapped_port": 51820, "assured": true},
            ])
        );
    }

    /// The whole run of katana-xnet-1565 (full_cone, direct): the two routers'
    /// conntrack listings and the two route lookups exactly as the guests
    /// printed them (MEASURED, remote_exit_dns transcript). The client's
    /// lookup landed in the tunnel's table 51820 and its only conntrack entry
    /// was created inbound; the judge refused the old collector's witness on
    /// both, the same refusals a direct stage ended NOT PROVEN on.
    #[test]
    fn the_lines_captured_in_katana_xnet_1565_make_an_accepted_full_cone_witness() {
        let lab = Lab::at(false, "172.20.10.3", "172.20.20.2");
        {
            let mut w = lab.w();
            w.raw_route_get.insert(
                "c".to_owned(),
                "172.20.20.2 dev rustynet0 table 51820 src 100.79.225.150 uid 0\n    cache \n"
                    .to_owned(),
            );
            w.raw_route_get.insert(
                "e".to_owned(),
                "172.20.10.3 via 10.20.2.1 dev rustynet-vxl src 10.20.2.2 uid 0\n    cache \n"
                    .to_owned(),
            );
            w.raw_conntrack.insert(
                "c".to_owned(),
                "udp      17 114 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 [ASSURED] mark=0 use=1\n".to_owned(),
            );
            w.raw_conntrack.insert(
                "e".to_owned(),
                "udp      17 113 src=10.20.2.2 dst=172.20.10.3 sport=51820 dport=51820 src=172.20.10.3 dst=172.20.20.2 sport=51820 dport=51820 [ASSURED] mark=0 use=1\n".to_owned(),
            );
        }
        let witness = judged_with(&lab, "full_cone", NatPathExpectation::Direct, &|world| {
            inbound_first_scenario(world, &lab)
        })
        .unwrap_or_else(|problems| panic!("the judge refused the real shape: {problems:#?}"));
        assert_eq!(
            witness["sites"][0]["flow"]["conntrack"],
            json!([{
                "dst_addr": "172.20.20.2", "dst_port": 51820,
                "mapped_addr": "172.20.10.3", "mapped_port": 51820, "assured": true,
            }])
        );
        assert_eq!(
            witness["sites"][1]["flow"]["conntrack"],
            json!([{
                "dst_addr": "172.20.10.3", "dst_port": 51820,
                "mapped_addr": "172.20.20.2", "mapped_port": 51820, "assured": true,
            }])
        );
        assert_eq!(
            witness["sites"][0]["structure"]["route_to_peer"],
            json!("172.20.20.2 via 10.10.3.1 dev rustynet-vxl table main")
        );
        assert_eq!(
            witness["sites"][1]["structure"]["route_to_peer"],
            json!("172.20.10.3 via 10.20.2.1 dev rustynet-vxl table main")
        );
    }

    /// katana-xnet-1566 (port_restricted_cone): both routers' entries are
    /// outbound-first (as relayed by the coordinator, see CT_1566_*). The
    /// orientation the collector has always kept must still be kept beside
    /// the inbound one, and the judge must still accept the witness.
    #[test]
    fn the_outbound_first_lines_of_katana_xnet_1566_make_an_accepted_port_restricted_witness() {
        let lab = Lab::at(false, "172.20.10.3", "172.20.20.2");
        {
            let mut w = lab.w();
            w.raw_conntrack.insert(
                "c".to_owned(),
                "udp      17 118 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=51820 [ASSURED]\n".to_owned(),
            );
            w.raw_conntrack.insert(
                "e".to_owned(),
                "udp      17 117 src=10.20.2.2 dst=172.20.10.3 sport=51820 dport=51820 src=172.20.10.3 dst=172.20.20.2 sport=51820 dport=51820 [ASSURED]\n".to_owned(),
            );
        }
        let witness = judged_with(
            &lab,
            "port_restricted_cone",
            NatPathExpectation::Direct,
            &|world| default_scenario(world, &lab, false),
        )
        .unwrap_or_else(|problems| panic!("the judge refused: {problems:#?}"));
        assert_eq!(
            witness["sites"][0]["flow"]["conntrack"],
            json!([{
                "dst_addr": "172.20.20.2", "dst_port": 51820,
                "mapped_addr": "172.20.10.3", "mapped_port": 51820, "assured": true,
            }])
        );
        assert_eq!(
            witness["sites"][1]["flow"]["conntrack"],
            json!([{
                "dst_addr": "172.20.10.3", "dst_port": 51820,
                "mapped_addr": "172.20.20.2", "mapped_port": 51820, "assured": true,
            }])
        );
    }

    /// An entry of the other site in a router's listing is not this site's
    /// WireGuard flow: the exit's own entry listed in the client's router
    /// leaves the client with no entry, and the judge refuses that.
    #[test]
    fn another_sites_entry_in_the_listing_is_not_this_sites_wireguard_flow() {
        for foreign in ["outbound", "inbound"] {
            let lab = Lab::at(false, "172.20.10.3", "172.20.20.2");
            let line = match foreign {
                "outbound" => {
                    "udp      17 117 src=10.20.2.2 dst=172.20.10.3 sport=51820 dport=51820 src=172.20.10.3 dst=172.20.20.2 sport=51820 dport=51820 [ASSURED]\n"
                }
                _ => {
                    "udp      17 114 src=172.20.10.3 dst=172.20.20.2 sport=51820 dport=51820 src=10.20.2.2 dst=172.20.10.3 sport=51820 dport=51820 [ASSURED]\n"
                }
            };
            lab.w()
                .raw_conntrack
                .insert("c".to_owned(), line.to_owned());
            let problems = judged_with(&lab, "full_cone", NatPathExpectation::Direct, &|world| {
                default_scenario(world, &lab, false)
            })
            .expect_err("the other site's entry was taken for this site's flow");
            assert!(
                problems.iter().any(
                    |problem| problem.contains("has no conntrack entry for its WireGuard port")
                ),
                "{foreign}: {problems:#?}"
            );
        }
    }

    // ───────────────── tool output that cannot be parsed is an error ─────────────────

    /// Run the full collection with one scripted guest answer.
    fn collect_with_override(needle: &str, scripted: Result<&str, &str>) -> Result<Value, String> {
        let lab = Lab::new(false);
        lab.w().overrides.push((
            needle.to_owned(),
            scripted.map(str::to_owned).map_err(str::to_owned),
        ));
        collect(&lab, "full_cone", NatPathExpectation::Direct, true, true)
    }

    #[test]
    fn unparsable_tool_output_is_an_error_never_a_default() {
        let cases: [(&str, Result<&str, &str>, &str); 13] = [
            ("cat /proc/uptime", Ok("garbage"), "uptime"),
            (
                "stat -L -c %i",
                Ok("not-a-number"),
                "router namespace inode",
            ),
            ("conntrack -L -p udp", Ok("tcp 6 100 weird"), "conntrack"),
            (
                "list counter ip rustynet_vxnat lan_out",
                Ok("{}"),
                "nft counter",
            ),
            (
                "list counter ip rustynet_vxnat wan_in",
                Ok("not json"),
                "nft counter",
            ),
            (
                "sysctl -n net.ipv4.ip_forward",
                Ok("one"),
                "net.ipv4.ip_forward",
            ),
            (
                "sysctl -n net.netfilter.nf_conntrack_udp_timeout",
                Ok(""),
                "nf_conntrack_udp_timeout",
            ),
            ("ip -j link show dev rustynet-vxl", Ok("[]"), "ip link"),
            (
                "env RUSTYNET_DAEMON_SOCKET",
                Ok("node_id=x state=y"),
                "managed_peer_endpoints",
            ),
            (
                "cat /run/rn-natprobe-",
                Ok("rnnatprobe-seen local=1.2.3.4:5"),
                "nat probe report",
            ),
            (
                "ip -j -4 route show table main",
                Err("RTNETLINK answers: Operation not permitted"),
                "Operation not permitted",
            ),
            (
                "systemd-run --unit",
                Err("Failed to start transient service"),
                "Failed to start transient service",
            ),
            // A router site with no NAT table cannot be collected.
            (
                "list counter ip rustynet_vxnat probe_new_drop",
                Err("Error: No such file or directory"),
                "No such file or directory",
            ),
        ];
        for (needle, scripted, expect) in cases {
            let err = collect_with_override(needle, scripted)
                .expect_err(&format!("{needle}: unparsable output was accepted"));
            assert!(
                err.contains(expect),
                "{needle}: expected {expect:?} in {err:?}"
            );
        }
    }

    #[test]
    fn a_probe_that_reaches_nobody_and_a_report_that_never_appears_are_errors() {
        // Every datagram to the observer's first destination is lost.
        let lab = Lab::new(false);
        lab.w()
            .overrides
            .push(("--bind 0.0.0.0:51897".to_owned(), Ok(String::new())));
        let err = collect(&lab, "full_cone", NatPathExpectation::Direct, true, true).unwrap_err();
        assert!(err.contains("no datagram reached"), "{err}");
        // The report file never appears.
        let lab = Lab::new(false);
        lab.w()
            .overrides
            .push(("test -e /run/rn-natprobe-".to_owned(), Err(String::new())));
        let err = collect(&lab, "full_cone", NatPathExpectation::Direct, true, true).unwrap_err();
        assert!(err.contains("never appeared"), "{err}");
    }

    #[test]
    fn a_peer_view_the_daemon_cannot_report_is_an_error_not_a_missing_endpoint() {
        let lab = Lab::new(false);
        let err = {
            lab.w().overrides.push((
                "rustynet status".to_owned(),
                Ok("node_id=x managed_peer_endpoints=node-c/10.0.0.1 managed_peer_endpoints=node-c/none".to_owned()),
            ));
            collect(&lab, "full_cone", NatPathExpectation::Direct, true, true).unwrap_err()
        };
        assert!(err.contains("managed_peer_endpoints"), "{err}");
    }

    // ───────────────────────── constructor and helpers ─────────────────────────

    fn build(
        profile: &str,
        nonce: &str,
        nodes: Vec<WitnessNodeSpec>,
        lab: &Lab,
    ) -> Result<(), String> {
        let pause = |_: Duration| {};
        NatWitnessCollector::new(
            &NatProfileId::parse(profile)?,
            NatPathExpectation::Direct,
            nonce,
            nodes,
            lab.runners(),
            &pause,
        )
        .map(|_| ())
    }

    #[test]
    fn the_collector_refuses_a_topology_it_cannot_witness() {
        let lab = Lab::new(true);
        build("full_cone", NONCE, nodes(false), &lab).unwrap();
        // baseline_lan has no collectable witness.
        let err = build("baseline_lan", NONCE, nodes(false), &lab).unwrap_err();
        assert!(
            err.contains("baseline_lan has no collectable witness"),
            "{err}"
        );
        // Nonce: exactly 32 lower-case hex digits.
        let bad_nonces: Vec<String> = vec![
            "short".to_owned(),
            NONCE.to_uppercase(),
            format!("{NONCE}0"),
            "zz112233445566778899aabbccddeeff".to_owned(),
        ];
        for bad in &bad_nonces {
            assert!(
                build("full_cone", bad, nodes(false), &lab)
                    .unwrap_err()
                    .contains("nonce"),
                "{bad}"
            );
        }
        // Exactly one client, one exit and one observer.
        for role in ["client", "exit", "observer"] {
            let missing: Vec<_> = nodes(false)
                .into_iter()
                .filter(|n| n.role != role)
                .collect();
            assert!(
                build("full_cone", NONCE, missing, &lab)
                    .unwrap_err()
                    .contains(role),
                "{role}"
            );
        }
        let mut doubled = nodes(false);
        doubled.push(spec("c2", "client", Some("node-c2"), "172.20.10.13", "c"));
        assert!(
            build("full_cone", NONCE, doubled, &lab)
                .unwrap_err()
                .contains("exactly one client")
        );
        // Repeated alias, missing runner, node id rules, observer placement.
        let mut repeated = nodes(false);
        repeated.push(spec("c", "aux", Some("node-x"), "172.20.30.9", "o"));
        assert!(
            build("full_cone", NONCE, repeated, &lab)
                .unwrap_err()
                .contains("repeated")
        );
        let mut no_runner = nodes(false);
        no_runner.push(spec("z", "aux", Some("node-z"), "172.20.30.9", "z"));
        assert!(
            build("full_cone", NONCE, no_runner, &lab)
                .unwrap_err()
                .contains("no runner")
        );
        let mut observer_with_id = nodes(false);
        observer_with_id[2].node_id = Some("node-o".to_owned());
        assert!(
            build("full_cone", NONCE, observer_with_id, &lab)
                .unwrap_err()
                .contains("node id")
        );
        let mut daemon_without_id = nodes(false);
        daemon_without_id[0].node_id = None;
        assert!(
            build("full_cone", NONCE, daemon_without_id, &lab)
                .unwrap_err()
                .contains("node id")
        );
        let mut on_the_clients_guest = nodes(false);
        on_the_clients_guest[2].host = "c".to_owned();
        assert!(
            build("full_cone", NONCE, on_the_clients_guest, &lab)
                .unwrap_err()
                .contains("flat guest")
        );
    }

    #[test]
    fn the_probe_constants_are_tied_to_the_routers_rules() {
        // The router's probe_new_drop rule matches exactly the two source
        // ports the collector's refused cases send from.
        assert_eq!(
            NAT_PROBE_REFUSED_SPORTS,
            format!("{{ {REFUSED_SPORT_OTHER_PORT}, {REFUSED_SPORT_OTHER_ADDR} }}")
        );
        // The probe host's ports: one inside the forwarded range (not the
        // WireGuard port), one outside; the observer's below the relay range.
        assert!((51820..=51900).contains(&PROBE_LOCAL_PORT) && PROBE_LOCAL_PORT != WG_PORT);
        assert!(!(51820..=51900).contains(&PROBE_OUTSIDE_PORT) && PROBE_OUTSIDE_PORT >= 1024);
        const _: () = assert!(
            OBSERVER_PORT_A < 40_000
                && OBSERVER_PORT_B < 40_000
                && OBSERVER_PORT_A != OBSERVER_PORT_B
        );
        for overlay in ["172.20.10.11", "172.20.20.12", "172.20.3.200"] {
            let overlay: Ipv4Addr = overlay.parse().unwrap();
            let site = super::super::substrate::SiteAddressing::for_overlay(overlay);
            assert_eq!(site_lan_host(overlay).to_string(), site.host_ip);
            assert_eq!(site_probe_host(overlay).to_string(), site.probe_ip);
        }
    }

    fn align_calls(mock: &MockLeafRunner) -> Vec<String> {
        mock.recorded().iter().map(|call| call.join(" ")).collect()
    }

    #[test]
    fn site_mtus_are_aligned_to_the_overlay_device_mtu_read_from_the_guest() {
        let mock = MockLeafRunner {
            stdout_by_match: vec![(
                "ip -j link show dev rustynet-vx0".to_owned(),
                r#"[{"ifname":"rustynet-vx0","mtu":1380}]"#.to_owned(),
            )],
            ..MockLeafRunner::default()
        };
        assert_eq!(align_site_mtus(&mock), Ok(1380));
        assert_eq!(
            align_calls(&mock),
            [
                "sudo -n ip netns exec rustynet-vxr ip -j link show dev rustynet-vx0",
                "sudo -n ip link set rustynet-vxl mtu 1380",
                "sudo -n ip netns exec rustynet-vxr ip link set rustynet-vxg mtu 1380",
                "sudo -n ip netns exec rustynet-vxr ip link set rustynet-vxq mtu 1380",
                "sudo -n ip netns exec rustynet-vxr ip link set rustynet-vxb mtu 1380",
                "sudo -n ip netns exec rustynet-vxp ip link set rustynet-vxpl mtu 1380",
            ]
        );
    }

    #[test]
    fn site_mtu_alignment_fails_closed_before_and_during_the_changes() {
        // An unreadable overlay MTU: nothing is changed.
        let mock = MockLeafRunner {
            stdout_by_match: vec![("link show dev rustynet-vx0".to_owned(), "[]".to_owned())],
            ..MockLeafRunner::default()
        };
        assert!(align_site_mtus(&mock).unwrap_err().contains("ip link"));
        assert_eq!(mock.recorded().len(), 1);
        // A refused change stops the run there (call 3 = the vxq port).
        let mock = MockLeafRunner {
            stdout_by_match: vec![(
                "link show dev rustynet-vx0".to_owned(),
                r#"[{"ifname":"rustynet-vx0","mtu":1450}]"#.to_owned(),
            )],
            fail_on: vec![3],
            failure_stderr: "RTNETLINK answers: Invalid argument".to_owned(),
            ..MockLeafRunner::default()
        };
        let err = align_site_mtus(&mock).unwrap_err();
        assert!(
            err.contains("rustynet-vxq") && err.contains("Invalid argument"),
            "{err}"
        );
        assert_eq!(mock.recorded().len(), 4);
        // A transport failure is an error too.
        let mock = MockLeafRunner {
            transport_error_on: vec![0],
            ..MockLeafRunner::default()
        };
        assert!(
            align_site_mtus(&mock)
                .unwrap_err()
                .contains("transport failure")
        );
    }

    #[test]
    fn only_the_holders_the_expectation_needs_are_read() {
        // Direct: the other site's daemon is read. Relay: the relay's. The
        // sets are disjoint from the daemons the judge would refuse a value
        // from, and the observer is never asked.
        let lab = Lab::new(true);
        let relay_nodes = nodes(true);
        let pause = |_: Duration| {};
        for (expectation, readers) in [
            (NatPathExpectation::Direct, BTreeSet::from(["c", "e"])),
            (NatPathExpectation::Relay, BTreeSet::from(["r"])),
            (NatPathExpectation::NoPath, BTreeSet::new()),
        ] {
            let col = NatWitnessCollector::new(
                &NatProfileId::parse("symmetric").unwrap(),
                expectation,
                NONCE,
                relay_nodes.clone(),
                lab.runners(),
                &pause,
            )
            .unwrap();
            let read: BTreeSet<&str> = relay_nodes
                .iter()
                .filter(|n| col.reads_peer_view(n))
                .map(|n| n.alias.as_str())
                .collect();
            assert_eq!(read, readers, "{expectation:?}");
        }
    }

    // ───────────────────── wait pins ─────────────────────
    //
    // The witness's pacing constants are load-bearing: the two `*_WAIT_MS`
    // windows are handed to the guest observer as `--wait-ms`
    // (observe_while), and the two Durations pace the collector's own
    // sleeps. Each floor/ceiling below names the failure mode it prevents,
    // so a retune that breaks an invariant fails a test here instead of
    // silently flaking or slowing a live lab.

    #[test]
    fn send_settle_stays_in_a_sane_window() {
        // Each settle pause (filtering action, `(self.pause)(SEND_SETTLE)`)
        // must actually let the exit's counters settle, but a settle must
        // never dominate the wait budget (16 settles per full collect sit
        // inside the two filtering windows, see
        // collect_takes_sixteen_settle_pauses…).
        assert!(SEND_SETTLE >= Duration::from_millis(50), "{SEND_SETTLE:?}");
        assert!(
            SEND_SETTLE <= Duration::from_millis(5_000),
            "{SEND_SETTLE:?}"
        );
    }

    #[test]
    fn poll_interval_stays_in_a_sane_window() {
        // wait_for_file sleeps POLL_INTERVAL between `test -e` checks.
        // Below 150 ms the witness hammers the guest with a poll per
        // 150 ms of a window up to 20 s; above 2 s a ready file can sit
        // unnoticed for most of a short mapping window.
        assert!(
            POLL_INTERVAL >= Duration::from_millis(150),
            "{POLL_INTERVAL:?}"
        );
        assert!(
            POLL_INTERVAL <= Duration::from_millis(2_000),
            "{POLL_INTERVAL:?}"
        );
    }

    #[test]
    fn mapping_wait_stays_inside_the_probe_unit_budget() {
        // MAPPING_WAIT_MS is passed as `--wait-ms` while the same systemd
        // unit runs under `RuntimeMaxSec=90` (observe_while builds both).
        // The window must be long enough to catch a slow reply, yet far
        // under the unit kill point, or systemd tears the observer down
        // mid-window and the report never appears.
        assert!(
            Duration::from_millis(MAPPING_WAIT_MS) >= Duration::from_secs(1),
            "{MAPPING_WAIT_MS}"
        );
        assert!(
            Duration::from_millis(MAPPING_WAIT_MS) <= Duration::from_secs(60),
            "{MAPPING_WAIT_MS}"
        );
    }

    #[test]
    fn filtering_wait_stays_inside_the_probe_unit_budget() {
        // FILTERING_WAIT_MS carries the same `RuntimeMaxSec=90` ceiling as
        // the mapping window, but it must also stay long: it is the window
        // the four-case filtering sweep (send, settle, counter) lives
        // inside, so it must not shrink towards the mapping window's
        // shorter horizon.
        assert!(
            Duration::from_millis(FILTERING_WAIT_MS) >= Duration::from_secs(10),
            "{FILTERING_WAIT_MS}"
        );
        assert!(
            Duration::from_millis(FILTERING_WAIT_MS) <= Duration::from_secs(60),
            "{FILTERING_WAIT_MS}"
        );
    }

    #[test]
    fn filtering_window_outlasts_its_own_settle_work() {
        // The filtering window's action runs 4 cases, each ending in a
        // SEND_SETTLE pause before the counter is re-read. The window must
        // cover that work plus margin (counter reads, scheduler jitter), or
        // the observer closes before the last case settles and the sweep
        // under-reports.
        let work_ms = 4 * SEND_SETTLE.as_millis();
        assert!(
            u128::from(FILTERING_WAIT_MS) >= work_ms + 5_000,
            "{FILTERING_WAIT_MS} must cover {work_ms} ms of settle work + margin"
        );
    }

    #[test]
    fn every_wait_window_has_a_poll_budget_that_covers_it() {
        // observe_while polls the output file once per POLL_INTERVAL,
        // `wait_ms / 200` times plus REPORT_EXTRA_POLLS (the /200 divisor
        // is hardcoded next to the wait in observe_while). The pickup
        // budget must cover the whole window: otherwise a report written
        // near the end of the window would be abandoned unread. This is
        // what ties POLL_INTERVAL's ceiling to the waits: growing it
        // without touching the divisor shrinks the budget below the
        // window.
        let poll_ms = POLL_INTERVAL.as_millis();
        for wait_ms in [MAPPING_WAIT_MS, FILTERING_WAIT_MS] {
            let polls = wait_ms / 200 + u64::from(REPORT_EXTRA_POLLS);
            let budget_ms = u128::from(polls) * poll_ms;
            assert!(
                u128::from(wait_ms) <= budget_ms,
                "wait {wait_ms} ms vs {budget_ms} ms budget \
                 ({polls} polls x {poll_ms} ms)"
            );
        }
    }

    #[test]
    fn collect_takes_sixteen_settle_pauses_and_hands_the_waits_to_the_guest() {
        // Layering pin: the real collect path must reach the collector with
        // a pause that is not silently swapped for a no-op (the bracket's
        // tests all hand their own no-ops, so only the full path proves the
        // wiring). Every settle must equal the pinned constant AND clear an
        // absolute floor, so a retune cannot quietly zero the settle. The
        // waits must also reach the guest argv verbatim: a profile's
        // windows are only real if `observe` is launched with them.
        let lab = Lab::new(false);
        let taken: std::cell::RefCell<Vec<Duration>> = std::cell::RefCell::new(Vec::new());
        let pause = |d: Duration| taken.borrow_mut().push(d);
        collect_with_pause(
            &lab,
            "full_cone",
            NatPathExpectation::Direct,
            true,
            true,
            &pause,
        )
        .unwrap_or_else(|err| panic!("collection failed: {err}"));
        let taken = taken.into_inner();
        // MEASURED against the world fake: a full two-site collect (flat
        // probe + applied probe, 4 cases each, every case settled once)
        // takes exactly 16 settles.
        assert_eq!(taken.len(), 16, "settles: {taken:?}");
        for wait in &taken {
            assert_eq!(*wait, SEND_SETTLE, "{taken:?}");
            assert!(*wait >= Duration::from_millis(50), "{taken:?}");
        }
        let log = lab.w().log.clone();
        let mapping = log
            .iter()
            .filter(|(_, cmd)| cmd.contains(&format!("--wait-ms {MAPPING_WAIT_MS}")))
            .count();
        let filtering = log
            .iter()
            .filter(|(_, cmd)| cmd.contains(&format!("--wait-ms {FILTERING_WAIT_MS}")))
            .count();
        assert_eq!(mapping, 4, "mapping observes: {log:?}");
        assert_eq!(filtering, 4, "filtering observes: {log:?}");
    }

    #[test]
    fn wait_for_file_sleeps_between_polls_and_gives_up_after_the_last_one() {
        // Direct pin on wait_for_file's pacing: between checks the
        // collector sleeps a full POLL_INTERVAL (never a shorter or zero
        // sleep), and after the final check it reports the file as
        // never-appeared instead of hanging. MockLeafRunner.fail_on marks
        // consecutive `test -e` runs as failed ("file absent") without a
        // transport error, so each iteration is one poll plus one pause.
        let lab = Lab::new(false);
        let taken: std::cell::RefCell<Vec<Duration>> = std::cell::RefCell::new(Vec::new());
        let record = |d: Duration| taken.borrow_mut().push(d);
        let col = NatWitnessCollector::new(
            &NatProfileId::parse("full_cone").unwrap(),
            NatPathExpectation::Direct,
            NONCE,
            nodes(false),
            lab.runners(),
            &record,
        )
        .unwrap();
        let absent_once = MockLeafRunner {
            fail_on: vec![0],
            ..Default::default()
        };
        col.wait_for_file(&absent_once, "c", "/run/unit.out", 5)
            .unwrap_or_else(|err| panic!("present file missed: {err}"));
        let always_absent = MockLeafRunner {
            fail_on: vec![0, 1, 2],
            ..Default::default()
        };
        let err = col
            .wait_for_file(&always_absent, "c", "/run/unit.out", 3)
            .unwrap_err();
        assert!(err.contains("never appeared"), "{err}");
        let taken = taken.into_inner();
        // First case: one poll that missed, then the file showed up, so
        // exactly one pause. Second case: all 3 polls missed, so 3 more.
        assert_eq!(taken.len(), 4, "{taken:?}");
        for wait in &taken {
            assert_eq!(*wait, POLL_INTERVAL, "{taken:?}");
            assert!(*wait >= Duration::from_millis(100), "{taken:?}");
        }
    }

    // ───── the relay's view of a site is its dataplane flow, read on the relay host ─────

    /// The command line the relay host's conntrack is read with, as the fake
    /// guest logs it: as root, in no namespace.
    const RELAY_HOST_READ: &str = "sudo -n conntrack -L -p udp";

    /// The `endpoint_seen` the witness records for `observer`'s view of the
    /// site `subject`.
    fn view_of(witness: &Value, observer: &str, subject: &str) -> Value {
        let hits: Vec<&Value> = witness["peer_view"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|view| {
                view["observer_alias"] == json!(observer) && view["subject_alias"] == json!(subject)
            })
            .collect();
        assert_eq!(hits.len(), 1, "{observer} of {subject}: {witness}");
        hits[0]["endpoint_seen"].clone()
    }

    /// A symmetric collection for a relayed path, with the traffic
    /// `scenario` leaves in the world.
    fn relay_collect(lab: &Lab, scenario: &dyn Fn(&mut World)) -> Result<Value, String> {
        let pause = |_: Duration| {};
        collect_scripted(
            lab,
            "symmetric",
            NatPathExpectation::Relay,
            true,
            true,
            &pause,
            scenario,
        )
    }

    fn relay_judged(witness: &Value) -> Result<(), Vec<String>> {
        judge_nat_enforcement("symmetric", NatPathExpectation::Relay, witness)
    }

    /// The relay's address as the sites reach it.
    fn relay_transit(lab: &Lab) -> Ipv4Addr {
        transit_alias_ip(lab.relay.as_deref().unwrap().parse().unwrap())
    }

    #[test]
    fn the_relays_view_of_each_site_is_the_source_of_its_dataplane_flow_into_its_allocated_port() {
        let lab = Lab::new(true);
        let legs = RefCell::new(Vec::new());
        let witness = relay_collect(&lab, &|world: &mut World| {
            for host in ["c", "e"] {
                legs.borrow_mut().push((host, world.relay_session(host)));
            }
            world.advance_clock(1);
        })
        .unwrap();
        let legs = legs.into_inner();
        assert_eq!(legs.len(), 2);
        for (host, leg) in &legs {
            // Under symmetric the hello and the dataplane are two flows with
            // two mapped ports. The relay's view is the dataplane's.
            assert_ne!(leg.hello, leg.dataplane, "{host}");
            assert_eq!(
                view_of(&witness, "r", host),
                json!(leg.dataplane.to_string()),
                "{host}"
            );
        }
        assert_ne!(view_of(&witness, "r", "c"), view_of(&witness, "r", "e"));
        // Nobody else is asked for a view: the sites' daemons and the
        // observer hold none for a relayed path.
        for view in witness["peer_view"].as_array().unwrap() {
            if view["observer_alias"] != json!("r") {
                assert!(view["endpoint_seen"].is_null(), "{view}");
            }
        }
        relay_judged(&witness).unwrap_or_else(|problems| panic!("judge refused: {problems:#?}"));
    }

    #[test]
    fn the_relay_host_is_read_with_exactly_the_pinned_command_and_never_its_daemon() {
        // The fake guest answers the literal command line, so a changed
        // command is an unhandled command here, never a silent pass.
        assert_eq!(RELAY_HOST_CONNTRACK_ARGV, ["conntrack", "-L", "-p", "udp"]);
        let lab = Lab::new(true);
        relay_collect(&lab, &|world: &mut World| world.relay_scenario()).unwrap();
        let log = lab.w().log.clone();
        assert!(
            log.iter().all(|(_, cmd)| !cmd.contains("rustynet status")),
            "{log:?}"
        );
        // As root, in no namespace, on the relay's own guest, once per site.
        let host_reads: Vec<&str> = log
            .iter()
            .filter(|(_, cmd)| cmd == RELAY_HOST_READ)
            .map(|(host, _)| host.as_str())
            .collect();
        assert_eq!(host_reads, ["r", "r"], "{log:?}");
        // Every other conntrack read is a router's, inside its namespace, on
        // a site's own guest.
        let router_read = format!("sudo -n ip netns exec {VXLAN_ROUTER_NS} conntrack -L -p udp");
        for (host, cmd) in log.iter().filter(|(_, cmd)| cmd.contains("conntrack -L")) {
            let relay_host_read = cmd == RELAY_HOST_READ && host == "r";
            let router = *cmd == router_read && (host == "c" || host == "e");
            assert!(relay_host_read || router, "{host}: {cmd}");
        }
        // The clock is read once, on the relay, before anything else of the
        // relay is read, and each site's journal read comes right before its
        // conntrack read.
        let on = |needle: &str| -> Vec<&str> {
            log.iter()
                .filter(|(_, cmd)| cmd.contains(needle))
                .map(|(host, _)| host.as_str())
                .collect()
        };
        assert_eq!(on("date +%s"), ["r"]);
        assert_eq!(on("journalctl"), ["r", "r"]);
        let first = |needle: &str| {
            log.iter()
                .position(|(_, cmd)| cmd.contains(needle))
                .unwrap()
        };
        assert!(first("date +%s") < first("journalctl"), "{log:?}");
        let relay_reads: Vec<&str> = log
            .iter()
            .filter(|(host, cmd)| {
                host == "r" && (cmd.contains("journalctl") || cmd == RELAY_HOST_READ)
            })
            .map(|(_, cmd)| {
                if cmd.contains("journalctl") {
                    "journal"
                } else {
                    "conntrack"
                }
            })
            .collect();
        assert_eq!(
            relay_reads,
            ["journal", "conntrack", "journal", "conntrack"],
            "{log:?}"
        );
    }

    #[test]
    fn a_direct_collection_reads_the_daemons_and_nothing_on_the_relay() {
        // A lab with a relay guest in it, but a path expected direct: the
        // relay guest is never asked anything.
        let lab = Lab::new(true);
        collect(&lab, "full_cone", NatPathExpectation::Direct, true, true).unwrap();
        let log = lab.w().log.clone();
        assert!(log.iter().all(|(host, _)| host != "r"), "{log:?}");
        assert!(
            log.iter().all(|(_, cmd)| !cmd.contains("date +%s")
                && !cmd.contains("journalctl")
                && cmd != RELAY_HOST_READ),
            "{log:?}"
        );
        let status_hosts: BTreeSet<&str> = log
            .iter()
            .filter(|(_, cmd)| cmd.contains("rustynet status"))
            .map(|(host, _)| host.as_str())
            .collect();
        assert_eq!(status_hosts, BTreeSet::from(["c", "e"]));
        // Opening a scenario under a direct path opens no relay window and
        // runs no command.
        let lab = Lab::new(false);
        let pause = |_: Duration| {};
        let mut col = NatWitnessCollector::new(
            &NatProfileId::parse("full_cone").unwrap(),
            NatPathExpectation::Direct,
            NONCE,
            nodes(false),
            lab.runners(),
            &pause,
        )
        .unwrap();
        col.scenario_start().unwrap();
        assert_eq!(col.relay_window_start, None);
        assert!(lab.w().log.is_empty(), "{:?}", lab.w().log);
        assert_eq!(col.relay_view_inputs(), None);
    }

    #[test]
    fn a_collection_expecting_no_path_reads_no_peer_view_and_nothing_on_the_relay() {
        let lab = Lab::new(true);
        collect(&lab, "symmetric", NatPathExpectation::NoPath, true, true).unwrap();
        let log = lab.w().log.clone();
        assert!(log.iter().all(|(host, _)| host != "r"), "{log:?}");
        assert!(
            log.iter().all(|(_, cmd)| !cmd.contains("date +%s")
                && !cmd.contains("journalctl")
                && !cmd.contains("rustynet status")
                && cmd != RELAY_HOST_READ),
            "{log:?}"
        );
    }

    #[test]
    fn a_site_with_no_session_in_the_relays_journal_has_no_view_and_the_judge_refuses_it() {
        let lab = Lab::new(true);
        let witness = relay_collect(&lab, &|world: &mut World| {
            world.relay_session("c");
            // The exit's flows are in its router and on the relay host, but
            // the relay's journal has no session of it: there is no
            // allocated port to look for.
            let leg = world.relay_session("e");
            world
                .journal
                .retain(|(_, line)| !line.contains(&format!("from {}", leg.hello)));
            world.advance_clock(1);
        })
        .unwrap();
        assert!(view_of(&witness, "r", "c").is_string());
        assert!(view_of(&witness, "r", "e").is_null());
        let problems = relay_judged(&witness).unwrap_err();
        assert_eq!(problems.len(), 1, "{problems:#?}");
        assert!(
            problems[0].contains("F flow: r holds no endpoint for e"),
            "{problems:#?}"
        );
        // With no session there was nothing to look up: the relay host's
        // conntrack was read for the client only.
        let reads = lab
            .w()
            .log
            .iter()
            .filter(|(_, cmd)| cmd == RELAY_HOST_READ)
            .count();
        assert_eq!(reads, 1);
    }

    #[test]
    fn a_session_logged_before_the_scenario_began_is_not_this_runs_view() {
        let lab = Lab::new(true);
        let client_transit = transit_alias_ip(lab.client.parse().unwrap());
        let relay = relay_transit(&lab);
        let witness = relay_collect(&lab, &|world: &mut World| {
            // The journal still holds a session of the client's site from an
            // earlier run, ten minutes before the scenario began, and the
            // relay host's conntrack still holds its flow.
            let earlier = world.now_epoch - 600;
            world.journal_line(
                earlier,
                &format!(
                    "session established: [aa, bb, cc, dd] -> port 40999 from {client_transit}:29999"
                ),
            );
            world.relay_flows.push(RelayFlow {
                src: SocketAddrV4::new(client_transit, 29_999),
                dst: SocketAddrV4::new(relay, 40_999),
                replied: true,
            });
            // This run's session of the client is not in the journal.
            let leg = world.relay_session("c");
            world
                .journal
                .retain(|(_, line)| !line.contains(&format!("from {}", leg.hello)));
            world.relay_session("e");
            world.advance_clock(1);
        })
        .unwrap();
        assert!(view_of(&witness, "r", "c").is_null(), "{witness}");
        assert!(view_of(&witness, "r", "e").is_string());
        let problems = relay_judged(&witness).unwrap_err();
        assert!(
            problems
                .iter()
                .any(|p| p.contains("F flow: r holds no endpoint for c")),
            "{problems:#?}"
        );
    }

    #[test]
    fn a_site_that_said_hello_twice_is_read_at_the_flow_of_its_newest_session() {
        // The older session's flow lingers in the relay host's conntrack
        // (katana-xnet-1573: ports 40001 and 40000 beside 40002 and 40003),
        // and may linger in the site's router too. It is never the view.
        for router_forgot_the_older_session in [true, false] {
            let lab = Lab::new(true);
            let legs = RefCell::new(Vec::new());
            let witness = relay_collect(&lab, &|world: &mut World| {
                legs.borrow_mut().push(world.relay_session("c"));
                if router_forgot_the_older_session {
                    // The first session's mappings timed out in the router:
                    // choosing its source would be refused by the judge.
                    world.expire_relay_mappings("c");
                }
                world.advance_clock(40);
                legs.borrow_mut().push(world.relay_session("c"));
                world.relay_session("e");
                world.advance_clock(1);
            })
            .unwrap();
            let legs = legs.into_inner();
            let (older, newer) = (legs[0], legs[1]);
            assert_ne!(older.alloc, newer.alloc);
            assert_ne!(older.dataplane, newer.dataplane);
            // Both sessions' flows are on the relay host.
            let on_relay_host: Vec<SocketAddrV4> =
                lab.w().relay_flows.iter().map(|flow| flow.src).collect();
            assert!(on_relay_host.contains(&older.dataplane));
            assert!(on_relay_host.contains(&newer.dataplane));
            assert_eq!(
                view_of(&witness, "r", "c"),
                json!(newer.dataplane.to_string()),
                "router forgot the older session: {router_forgot_the_older_session}"
            );
            relay_judged(&witness)
                .unwrap_or_else(|problems| panic!("judge refused: {problems:#?}"));
        }
    }

    #[test]
    fn a_relay_view_the_router_no_longer_backs_is_refused_by_the_judge() {
        // The relay is read correctly, but the client's flows left the router
        // before the collector read it: what the relay saw is no mapping the
        // witness can show, and the cell is refused, not passed.
        let lab = Lab::new(true);
        let exit: Ipv4Addr = lab.exit.parse().unwrap();
        let witness = relay_collect(&lab, &|world: &mut World| {
            world.relay_scenario();
            // The client's daemon also tried the exit: a flow of its own,
            // still in the router.
            world.scenario("c", &[exit, transit_alias_ip(exit)]);
            world.expire_relay_mappings("c");
        })
        .unwrap();
        assert!(view_of(&witness, "r", "c").is_string(), "{witness}");
        let problems = relay_judged(&witness).unwrap_err();
        assert_eq!(problems.len(), 1, "{problems:#?}");
        assert!(
            problems[0].contains("F flow: the endpoint r holds for c")
                && problems[0].contains("is not a mapping of that site toward that peer"),
            "{problems:#?}"
        );
    }

    #[test]
    fn a_relay_host_with_no_flow_into_the_allocated_port_has_no_view_and_the_judge_refuses_it() {
        let lab = Lab::new(true);
        let witness = relay_collect(&lab, &|world: &mut World| {
            let leg = world.relay_session("c");
            world.relay_session("e");
            // The client's dataplane flow is not on the relay host (it timed
            // out, or never came): its hello flow is, but nothing is aimed at
            // the allocated port.
            world
                .relay_flows
                .retain(|flow| flow.dst.port() != leg.alloc);
            world.advance_clock(1);
        })
        .unwrap();
        assert!(view_of(&witness, "r", "c").is_null(), "{witness}");
        assert!(view_of(&witness, "r", "e").is_string());
        let problems = relay_judged(&witness).unwrap_err();
        assert!(
            problems
                .iter()
                .any(|p| p.contains("F flow: r holds no endpoint for c")),
            "{problems:#?}"
        );
    }

    #[test]
    fn an_unreplied_dataplane_entry_is_no_view_and_the_judge_refuses_it() {
        let lab = Lab::new(true);
        let witness = relay_collect(&lab, &|world: &mut World| {
            let leg = world.relay_session("c");
            world.relay_session("e");
            for flow in world
                .relay_flows
                .iter_mut()
                .filter(|flow| flow.dst.port() == leg.alloc)
            {
                flow.replied = false;
            }
            world.advance_clock(1);
        })
        .unwrap();
        assert!(view_of(&witness, "r", "c").is_null(), "{witness}");
        assert!(view_of(&witness, "r", "e").is_string());
        let problems = relay_judged(&witness).unwrap_err();
        assert!(
            problems
                .iter()
                .any(|p| p.contains("F flow: r holds no endpoint for c")),
            "{problems:#?}"
        );
    }

    #[test]
    fn entries_for_another_port_destination_or_site_never_become_a_view() {
        let lab = Lab::new(true);
        let client_transit = transit_alias_ip(lab.client.parse().unwrap());
        let exit_transit = transit_alias_ip(lab.exit.parse().unwrap());
        let relay = relay_transit(&lab);
        let legs = RefCell::new(Vec::new());
        let witness = relay_collect(&lab, &|world: &mut World| {
            let client = world.relay_session("c");
            let exit = world.relay_session("e");
            legs.borrow_mut().push((client, exit));
            let decoys = [
                // The client's source into another port of the relay.
                (client_transit, 41_001, relay, client.alloc + 100),
                // The exit's source into the client's allocated port.
                (exit_transit, 41_002, relay, client.alloc),
                // The client's source into the client's port at another address.
                (
                    client_transit,
                    41_003,
                    Ipv4Addr::new(198, 18, 30, 99),
                    client.alloc,
                ),
                // The client's source into the exit's port.
                (client_transit, 41_004, relay, exit.alloc),
            ];
            for (src, sport, dst, dport) in decoys {
                world.relay_flows.push(RelayFlow {
                    src: SocketAddrV4::new(src, sport),
                    dst: SocketAddrV4::new(dst, dport),
                    replied: true,
                });
            }
            world.advance_clock(1);
        })
        .unwrap();
        let (client, exit) = legs.into_inner()[0];
        assert_eq!(
            view_of(&witness, "r", "c"),
            json!(client.dataplane.to_string())
        );
        assert_eq!(
            view_of(&witness, "r", "e"),
            json!(exit.dataplane.to_string())
        );
    }

    #[test]
    fn two_sources_for_one_allocated_port_fail_the_collection_and_are_never_picked() {
        let lab = Lab::new(true);
        let client_transit = transit_alias_ip(lab.client.parse().unwrap());
        let relay = relay_transit(&lab);
        let err = relay_collect(&lab, &|world: &mut World| {
            let leg = world.relay_session("c");
            world.relay_session("e");
            // An entry of an earlier run that reused the port number.
            world.relay_flows.push(RelayFlow {
                src: SocketAddrV4::new(client_transit, 31_000),
                dst: SocketAddrV4::new(relay, leg.alloc),
                replied: true,
            });
            world.advance_clock(1);
        })
        .unwrap_err();
        assert!(err.contains("2 different sources"), "{err}");
        assert!(err.contains("ambiguous"), "{err}");
        assert!(err.contains(&format!("{client_transit}:31000")), "{err}");
    }

    #[test]
    fn a_relay_clock_journal_or_conntrack_that_cannot_be_read_is_an_error_never_a_missing_view() {
        let unreadable = "Nov 18 10:00:00 relay rustynet-relay[11]: session established: [aa, bb, cc, dd] -> port 40001 from not-an-address";
        let ipv6 = "udp      17 119 src=fe80::1 dst=ff02::fb sport=5353 dport=5353 [UNREPLIED] src=ff02::fb dst=fe80::1 sport=5353 dport=5353 mark=0 use=1";
        let cases: [(&str, Result<&str, &str>, &str); 8] = [
            (
                "journalctl",
                Err("Failed to open journal"),
                "Failed to open journal",
            ),
            ("journalctl", Ok(unreadable), "the journal of r"),
            (
                "journalctl",
                Ok(unreadable),
                "unreadable relay session line",
            ),
            ("date +%s", Ok("not a time"), "not epoch seconds"),
            ("date +%s", Err("date: write error"), "write error"),
            (
                RELAY_HOST_READ,
                Err("conntrack v1.4.8: Operation not permitted"),
                "Operation not permitted",
            ),
            (RELAY_HOST_READ, Ok("garbage"), "the conntrack of r"),
            (RELAY_HOST_READ, Ok(ipv6), "the conntrack of r"),
        ];
        for (needle, scripted, expect) in cases {
            let lab = Lab::new(true);
            lab.w().overrides.push((
                needle.to_owned(),
                scripted.map(str::to_owned).map_err(str::to_owned),
            ));
            let err = collect(&lab, "symmetric", NatPathExpectation::Relay, true, true)
                .expect_err(&format!("{needle}: {scripted:?} was accepted"));
            assert!(
                err.contains(expect),
                "{needle}: expected {expect:?} in {err:?}"
            );
        }
    }

    #[test]
    fn the_relay_window_opens_once_at_the_scenarios_start_and_no_view_is_read_before_it() {
        let lab = Lab::new(true);
        let pause = |_: Duration| {};
        let relay_nodes = nodes(true);
        let mut col = NatWitnessCollector::new(
            &NatProfileId::parse("symmetric").unwrap(),
            NatPathExpectation::Relay,
            NONCE,
            relay_nodes.clone(),
            lab.runners(),
            &pause,
        )
        .unwrap();
        let find = |role: &str| relay_nodes.iter().find(|n| n.role == role).unwrap();
        let (relay, client) = (find("relay"), find("client"));
        let err = col.relay_view(relay, client).unwrap_err();
        assert!(err.contains("window was never opened"), "{err}");
        assert!(
            lab.w().log.is_empty(),
            "a journal was read without a window: {:?}",
            lab.w().log
        );
        // The window starts at the relay guest's own clock.
        lab.w().advance_clock(7);
        col.scenario_start().unwrap();
        assert_eq!(col.relay_window_start, Some(lab.w().now_epoch));
        let log = lab.w().log.clone();
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(log[0].0, "r");
        assert!(log[0].1.ends_with("date +%s"), "{log:?}");
        // It opens once; an empty journal is no view, not an error, and with
        // no session there is no conntrack read.
        let err = col.scenario_start().unwrap_err();
        assert!(
            err.contains("relay journal window start recorded twice"),
            "{err}"
        );
        assert_eq!(col.relay_view(relay, client), Ok(None));
        let log = lab.w().log.clone();
        assert!(log.iter().all(|(_, cmd)| cmd != RELAY_HOST_READ), "{log:?}");
    }

    #[test]
    fn a_relayed_path_needs_exactly_one_relay_node_to_read_the_view_from() {
        let lab = Lab::new(true);
        let pause = |_: Duration| {};
        let build_for_relay = |nodes: Vec<WitnessNodeSpec>| {
            NatWitnessCollector::new(
                &NatProfileId::parse("symmetric").unwrap(),
                NatPathExpectation::Relay,
                NONCE,
                nodes,
                lab.runners(),
                &pause,
            )
            .map(|_| ())
        };
        build_for_relay(nodes(true)).unwrap();
        let err = build_for_relay(nodes(false)).unwrap_err();
        assert!(err.contains("exactly one relay node"), "{err}");
        let mut two = nodes(true);
        two.push(spec("r2", "relay", Some("node-r2"), "172.20.30.7", "r"));
        let err = build_for_relay(two).unwrap_err();
        assert!(err.contains("exactly one relay node"), "{err}");
        // A direct path reads no relay, so it does not need one.
        build("full_cone", NONCE, nodes(false), &lab).unwrap();
    }

    // ───── the data of katana-xnet-1573 (reconstructed where it was not captured), through the real judge ─────

    /// The relay's journal: the exit's session 40000, the client's 40001
    /// (both older), the client's 40002 and the exit's 40003 (the newest).
    /// The ports and the source addresses and ports are the measured ones;
    /// the session id bytes are placeholders (the parser does not read them).
    const XNET_1573_JOURNAL: [&str; 4] = [
        "session established: [aa, bb, cc, dd] -> port 40000 from 198.18.20.2:52939",
        "session established: [aa, bb, cc, dd] -> port 40001 from 198.18.10.3:18625",
        "session established: [aa, bb, cc, dd] -> port 40002 from 198.18.10.3:48349",
        "session established: [aa, bb, cc, dd] -> port 40003 from 198.18.20.2:49660",
    ];

    /// The client's router held only dataplane flows when it was read: the
    /// newest session's, the older session's stale entry and an unreplied
    /// flow toward the exit. The hello flows had expired. The mapped
    /// endpoints of the newest sessions (29000 and 2338) and the destination
    /// ports are the measured ones; the timeouts of the older and unreplied
    /// entries, the reply port of the unreplied exit entry, the listing order
    /// and the trailing mark and use keys are NOT the captured ones.
    const XNET_1573_CLIENT_ROUTER_NEWEST: &str = "udp 17 114 src=10.10.3.2 dst=198.18.10.4 sport=51820 dport=40002 src=198.18.10.4 dst=198.18.10.3 sport=40002 dport=29000 [ASSURED]";
    const XNET_1573_CLIENT_ROUTER_REST: &str = "\
udp 17 87 src=10.10.3.2 dst=198.18.10.4 sport=51820 dport=40001 src=198.18.10.4 dst=198.18.10.3 sport=40001 dport=63128 [ASSURED]
udp 17 29 src=10.10.3.2 dst=172.20.20.2 sport=51820 dport=51820 [UNREPLIED] src=172.20.20.2 dst=172.20.10.3 sport=51820 dport=11926";

    const XNET_1573_EXIT_ROUTER: &str = "\
udp 17 119 src=10.20.2.2 dst=198.18.10.4 sport=51820 dport=40003 src=198.18.10.4 dst=198.18.20.2 sport=40003 dport=2338 [ASSURED]
udp 17 100 src=10.20.2.2 dst=198.18.10.4 sport=51820 dport=40000 src=198.18.10.4 dst=198.18.20.2 sport=40000 dport=50116 [ASSURED]
udp 17 29 src=10.20.2.2 dst=172.20.10.3 sport=51820 dport=51820 [UNREPLIED] src=172.20.10.3 dst=172.20.20.2 sport=51820 dport=34567";

    /// RECONSTRUCTED, NOT CAPTURED: run katana-xnet-1573 did not read the relay
    /// host's conntrack. These lines are what the relay host must have held for
    /// the measured router mappings, in the shape measured later on the live
    /// relay guest (katana-xnet-1576): the dataplane flow of each site into the
    /// port the relay allocated, the older sessions' entries lingering (their
    /// source ports 63128 and 50116 are the mapped ports of the router
    /// listings), and no hello flow (they expire within the UDP timeout).
    const XNET_1573_RELAY_HOST: &str = "\
udp 17 119 src=198.18.10.3 dst=198.18.10.4 sport=29000 dport=40002 src=198.18.10.4 dst=198.18.10.3 sport=40002 dport=29000 [ASSURED]
udp 17 119 src=198.18.20.2 dst=198.18.10.4 sport=2338 dport=40003 src=198.18.10.4 dst=198.18.20.2 sport=40003 dport=2338 [ASSURED]
udp 17 87 src=198.18.10.3 dst=198.18.10.4 sport=63128 dport=40001 src=198.18.10.4 dst=198.18.10.3 sport=40001 dport=63128 [ASSURED]
udp 17 100 src=198.18.20.2 dst=198.18.10.4 sport=50116 dport=40000 src=198.18.10.4 dst=198.18.20.2 sport=40000 dport=50116 [ASSURED]";

    /// A symmetric relayed collection over the data of katana-xnet-1573 as
    /// labelled above (the relay host's listing is reconstructed), the
    /// client's router listing given by the caller.
    fn xnet_1573(client_router: &str) -> (Value, Option<Value>) {
        let lab = Lab::with_relay_at(Some("172.20.10.4"), "172.20.10.3", "172.20.20.2");
        let pause = |_: Duration| {};
        collect_with_inputs(
            &lab,
            "symmetric",
            NatPathExpectation::Relay,
            true,
            true,
            &pause,
            &|world: &mut World| {
                // The scenario's traffic moves the routers' counters; the
                // listings the guests print are then the ones of the constants above.
                world.relay_scenario();
                world.journal.clear();
                let at = world.now_epoch;
                for line in XNET_1573_JOURNAL {
                    world.journal_line(at, line);
                }
                world
                    .raw_conntrack
                    .insert("c".to_owned(), client_router.to_owned());
                world
                    .raw_conntrack
                    .insert("e".to_owned(), XNET_1573_EXIT_ROUTER.to_owned());
                world.raw_relay_conntrack = Some(XNET_1573_RELAY_HOST.to_owned());
                world.advance_clock(1);
            },
        )
        .unwrap()
    }

    #[test]
    fn the_literal_data_of_katana_xnet_1573_gives_the_views_the_judge_accepts() {
        let client_router =
            format!("{XNET_1573_CLIENT_ROUTER_NEWEST}\n{XNET_1573_CLIENT_ROUTER_REST}");
        let (witness, inputs) = xnet_1573(&client_router);
        // The dataplane flows of the NEWEST sessions, as the relay host
        // holds them: not the hello sources (48349, 49660), not the
        // lingering entries of the older sessions (63128, 50116).
        assert_eq!(view_of(&witness, "r", "c"), json!("198.18.10.3:29000"));
        assert_eq!(view_of(&witness, "r", "e"), json!("198.18.20.2:2338"));
        relay_judged(&witness)
            .unwrap_or_else(|problems| panic!("judge refused the data of 1573: {problems:#?}"));
        let inputs = inputs.expect("a relayed path keeps the inputs of its views");
        assert_eq!(
            inputs["sites"]["c"]["newest_session"]["allocated_port"],
            40_002
        );
        assert_eq!(
            inputs["sites"]["e"]["newest_session"]["allocated_port"],
            40_003
        );

        // The same relay views with a client router that no longer holds the
        // newest session's flow: the judge refuses, the view is not backed.
        let (witness, _) = xnet_1573(XNET_1573_CLIENT_ROUTER_REST);
        assert_eq!(view_of(&witness, "r", "c"), json!("198.18.10.3:29000"));
        let problems = relay_judged(&witness).unwrap_err();
        assert!(
            problems
                .iter()
                .any(|p| p.contains("F flow: the endpoint r holds for c")
                    && p.contains("is not a mapping of that site toward that peer")),
            "{problems:#?}"
        );
    }

    #[test]
    fn what_each_relay_view_was_computed_from_is_kept_for_the_diagnostic_and_never_in_the_witness()
    {
        let lab = Lab::new(true);
        let legs = RefCell::new(Vec::new());
        let pause = |_: Duration| {};
        let (witness, inputs) = collect_with_inputs(
            &lab,
            "symmetric",
            NatPathExpectation::Relay,
            true,
            true,
            &pause,
            &|world: &mut World| {
                for host in ["c", "e"] {
                    legs.borrow_mut().push((host, world.relay_session(host)));
                }
                world.advance_clock(1);
            },
        )
        .unwrap();
        let inputs = inputs.expect("a relayed path keeps the inputs of its views");
        assert_eq!(inputs["window_start_epoch"], json!(lab.w().now_epoch - 1));
        for (host, leg) in legs.into_inner() {
            let site = &inputs["sites"][host];
            assert_eq!(site["chosen_view"], json!(leg.dataplane.to_string()));
            assert_eq!(site["error"], Value::Null);
            assert_eq!(site["newest_session"]["allocated_port"], json!(leg.alloc));
            assert_eq!(
                site["newest_session"]["hello_source"],
                json!(leg.hello.to_string())
            );
            // Every session of the journal, and every flow aimed at the
            // relay (a hello and a dataplane flow per site).
            assert_eq!(site["journal_sessions"].as_array().unwrap().len(), 2);
            let lines = site["conntrack_lines_into_relay"].as_array().unwrap();
            assert_eq!(lines.len(), 4, "{site}");
            assert!(
                lines.iter().any(|line| line
                    .as_str()
                    .unwrap()
                    .contains(&format!("dport={}", leg.alloc))),
                "{site}"
            );
        }
        // The witness is what the judge reads: none of it is in there.
        let text = witness.to_string();
        for key in [
            "journal_sessions",
            "conntrack_lines_into_relay",
            "chosen_view",
            "newest_session",
            "window_start_epoch",
        ] {
            assert!(!text.contains(key), "{key} leaked into the witness");
        }
        // A direct path keeps none.
        let lab = Lab::new(false);
        let (_, inputs) = collect_with_inputs(
            &lab,
            "full_cone",
            NatPathExpectation::Direct,
            true,
            true,
            &pause,
            &|world: &mut World| default_scenario(world, &lab, false),
        )
        .unwrap();
        assert_eq!(inputs, None);
    }

    // Kills mutant A24 (dropping the RELAY_INPUT_LINE_CAP in
    // `read_relay_view`): the diagnostic keeps at most the cap of the relay
    // host's conntrack lines aimed at the relay, while the total is honest.
    #[test]
    fn the_diagnostic_keeps_at_most_the_line_cap_of_relay_conntrack_lines() {
        let mut listing = String::new();
        for _ in 0..(RELAY_INPUT_LINE_CAP + 100) {
            listing.push_str(
                "udp 17 119 src=198.18.10.3 dst=198.18.10.4 sport=29000 dport=40002 \
                 src=198.18.10.4 dst=198.18.10.3 sport=40002 dport=29000 [ASSURED]\n",
            );
        }
        let lab = Lab::with_relay_at(Some("172.20.10.4"), "172.20.10.3", "172.20.20.2");
        let pause = |_: Duration| {};
        let (_, inputs) = collect_with_inputs(
            &lab,
            "symmetric",
            NatPathExpectation::Relay,
            true,
            true,
            &pause,
            &|world: &mut World| {
                world.relay_scenario();
                world.journal.clear();
                let at = world.now_epoch;
                for line in XNET_1573_JOURNAL {
                    world.journal_line(at, line);
                }
                world.raw_relay_conntrack = Some(listing.clone());
                world.advance_clock(1);
            },
        )
        .unwrap();
        let inputs = inputs.expect("a relayed path keeps the relay view inputs");
        let client = &inputs["sites"]["c"];
        assert_eq!(
            client["conntrack_lines_total"],
            json!(RELAY_INPUT_LINE_CAP + 100)
        );
        assert_eq!(
            client["conntrack_lines_into_relay"]
                .as_array()
                .map(Vec::len),
            Some(RELAY_INPUT_LINE_CAP)
        );
    }
}
