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
//! - `ip -j link show dev <if>`, `ip route get`, `ip netns list`,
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

use std::net::{Ipv4Addr, SocketAddrV4};

use serde_json::Value;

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
