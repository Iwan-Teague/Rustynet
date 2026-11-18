//! NAT enforcement witness for cross-network scenario reports: the schema
//! and the one judge.
//!
//! A scenario report that names a NAT profile says nothing about whether
//! that NAT existed. The witness is the evidence: what the guest kernel
//! showed (structure), what a probe through the site showed (behaviour) and
//! what the stage's own WireGuard flow left behind (flow). No field of the
//! witness says "enforced" or "ok"; `judge_nat_enforcement` computes the
//! verdict from raw observations, and it is the only place that does.
//!
//! The judge is fail closed in the way `pass_certificate::evaluate` is: a
//! rule about a list is true of an empty list, so every list is checked for
//! its exact expected content before any row is evaluated, and a witness in
//! which nothing was verified is a rejection.
//!
//! Design: `charter/design/nat-wiring-design-v0.2-2026-11-16.md` section 4
//! with the v0.3 delta (exact drop-counter delta, the `outside_forward`
//! case). `double_nat_cgnat` has no rules here and is always rejected.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const NAT_ENFORCEMENT_SCHEMA: u64 = 1;
/// Schema 2, the routed probe placement (natproof design P1-P3): the probe
/// runs from a probe host behind the site's router (`10.G.H.3`), and the
/// flat phase is the routed control (router present, no NAT rule), so a
/// flat observation is seen from the probe host's own LAN address. Defined
/// for NAT profiles only. Every schema-1 rule applies unchanged; the one
/// row that differs is the flat source address, which is an equality
/// either way, and schema 2 adds the probe-host address rule. Schema 2 also
/// lets `flow.guard_counters` be null (schema 1 requires it): the routed
/// collector has no source for it, and no rule reads its values.
pub const NAT_ENFORCEMENT_SCHEMA_ROUTED: u64 = 2;
/// First and last UDP port a `full_cone` site forwards to its host
/// (`NAT_WAN_UDP_PORTS` in the vxlan substrate).
pub const NAT_FORWARD_PORT_FIRST: u16 = 51820;
pub const NAT_FORWARD_PORT_LAST: u16 = 51900;
const OVERLAY_DEV: &str = "rustynet-vx0";
const SITE_LAN_DEV: &str = "rustynet-vxl";
const PHASE_FLAT: &str = "flat";
const PHASE_APPLIED: &str = "applied";
const CASES: [&str; 4] = [
    "return_exact",
    "other_port",
    "other_addr",
    "outside_forward",
];

/// The path a (suite, profile) cell expects the product to end on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatPathExpectation {
    Direct,
    Relay,
    NoPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    BaselineLan,
    FullCone,
    PortRestrictedCone,
    Symmetric,
}

impl Profile {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "baseline_lan" => Ok(Self::BaselineLan),
            "full_cone" => Ok(Self::FullCone),
            "port_restricted_cone" => Ok(Self::PortRestrictedCone),
            "symmetric" => Ok(Self::Symmetric),
            "double_nat_cgnat" => Err(
                "nat_enforcement: no witness rules exist for double_nat_cgnat (the carrier chain is not built)"
                    .to_owned(),
            ),
            other => Err(format!("nat_enforcement: unknown NAT profile {other:?}")),
        }
    }

    fn is_nat(self) -> bool {
        self != Self::BaselineLan
    }

    /// Expected `delivered` per case, in the order of `CASES`.
    fn deliveries(self) -> [bool; 4] {
        match self {
            Self::BaselineLan => [true, true, true, true],
            Self::FullCone => [true, true, true, false],
            Self::PortRestrictedCone | Self::Symmetric => [true, false, false, false],
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    schema: u64,
    substrate: String,
    profile: String,
    run_nonce: String,
    topology: Vec<Node>,
    steps: Vec<Step>,
    sites: Vec<Site>,
    peer_view: Vec<PeerView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    alias: String,
    role: String,
    nat: bool,
    overlay_addr: Ipv4Addr,
    transit_alias: Ipv4Addr,
    underlay_addr: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    seq: u64,
    step: String,
    alias: Option<String>,
    guest_uptime_s: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    alias: String,
    role: String,
    lan_addr: Option<Ipv4Addr>,
    wan_addrs: Vec<Ipv4Addr>,
    router_ns_id: Option<RouterNsId>,
    /// Schema 2 only: the probe host's address, `10.G.H.3` of the site.
    #[serde(default)]
    probe_host_addr: Option<Ipv4Addr>,
    structure: Structure,
    probe_flat: Probe,
    probe_applied: Option<Probe>,
    flow: Flow,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouterNsId {
    at_apply: u64,
    at_probe: u64,
    at_flow: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Structure {
    router_ns: String,
    overlay_dev_in_router_ns: bool,
    overlay_dev_in_root_ns: bool,
    route_to_peer: String,
    ruleset_sha256: Option<String>,
    udp_timeout: Option<u64>,
    udp_timeout_stream: Option<u64>,
    rp_filter: Option<u64>,
    ip_forward: Option<u64>,
    overlay_mtu: u64,
    lan_mtu: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    local_port: u16,
    outside_port: u16,
    planned: Vec<Planned>,
    observations: Vec<Observation>,
    filtering: Vec<Filtering>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Planned {
    observer_alias: String,
    dst_addr: Ipv4Addr,
    dst_port: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    observer_alias: String,
    dst_addr: Ipv4Addr,
    dst_port: u16,
    seen_src_addr: Ipv4Addr,
    seen_src_port: u16,
    phase_nonce: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Filtering {
    case: String,
    observer_alias: String,
    from_addr: Ipv4Addr,
    from_port: u16,
    to_port: u16,
    datagrams_sent: u64,
    delivered: bool,
    probe_new_drop_before: Option<u64>,
    probe_new_drop_after: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Flow {
    wg_local_port: u16,
    conntrack: Vec<Conntrack>,
    counters_before: Option<Counters>,
    counters_after: Option<Counters>,
    /// Recorded for the reader; no rule of the judge reads its VALUES. Under
    /// schema 1 the key must carry an object (a schema-1 collector had the
    /// management-NIC guard to read it from). Under schema 2 the key may be
    /// `null` or absent: the routed collector has no honest source for it
    /// until the Q1 guard exists, and a counter without a source must not be
    /// written as zeros. A value that is present must still be well formed.
    guard_counters: Option<GuardCounters>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Conntrack {
    dst_addr: Ipv4Addr,
    #[allow(dead_code)]
    dst_port: u16,
    mapped_addr: Ipv4Addr,
    mapped_port: u16,
    #[allow(dead_code)]
    assured: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counters {
    lan_out: u64,
    wan_in: u64,
    wan_new_drop: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct GuardCounters {
    wg_underlay_out: u64,
    wg_underlay_in: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerView {
    observer_alias: String,
    subject_alias: String,
    endpoint_seen: Option<String>,
}

/// The path `suite` must end on under `profile`, or `None` when the suite has
/// no defined expectation there (not made NAT-aware, or an unknown profile).
/// `None` is never a pass: a report that cannot be judged is rejected.
pub fn nat_path_expectation(suite: &str, profile: &str) -> Option<NatPathExpectation> {
    use NatPathExpectation::{Direct, NoPath, Relay};
    let baseline = profile == "baseline_lan";
    let cone = matches!(profile, "full_cone" | "port_restricted_cone");
    let symmetric = profile == "symmetric";
    if !(baseline || cone || symmetric) {
        return None;
    }
    match suite {
        // The scenario has no relay: two symmetric sites must fail closed.
        "cross_network_direct_remote_exit" => Some(if symmetric { NoPath } else { Direct }),
        // The relay claim is "no direct path exists, so the pair is relayed".
        // Only `symmetric` makes that true: under both cone profiles the two
        // sites keep their WireGuard port toward every peer (measured, v0.3
        // K1 and the K3 table) and both daemons send, so a correct product
        // hole-punches DIRECT, and under `baseline_lan` nothing denies the
        // direct leg at all. A Relay expectation there would fail every honest
        // run or invite someone to deny direct by other means; no expectation
        // means no pass can be judged (NotProven upstream), never a pass.
        "cross_network_relay_remote_exit" if symmetric => Some(Relay),
        "cross_network_remote_exit_dns"
        | "cross_network_remote_exit_soak"
        | "cross_network_traversal_adversarial"
            if !symmetric =>
        {
            Some(Direct)
        }
        // The roam moves the exit's underlay address; undefined behind a NAT.
        "cross_network_failback_roaming" if baseline => Some(Direct),
        _ => None,
    }
}

/// Whether an expected path is one a run can PASS under: a direct path or a
/// relayed one. `NoPath` is the judge's answer for a claim that has to fail
/// closed (the scenario has no relay), so no pass shape exists for it and it is
/// not a cell any matrix can fill. This is the one place that says which cells
/// are defined; the stage that opens a cell and the matrix that demands one both
/// read it, so they cannot disagree.
pub fn nat_expectation_defines_a_pass(expectation: NatPathExpectation) -> bool {
    matches!(
        expectation,
        NatPathExpectation::Direct | NatPathExpectation::Relay
    )
}

/// The `network_context.nat_profile` of the report a composed baseline writes
/// when its composing stage runs inside a NAT bracket
/// (`scenario::baseline::compose`).
///
/// The composed baseline is the stage's own bootstrap: it runs the plain direct
/// (or relay) scenario to get a working path before the stage perturbs it. It
/// runs while the bracket's NAT is already in place, but it is not the scenario
/// the bracket's witness is collected for and it proves nothing about the NAT.
/// Under the outer profile's label it would be a report that claims a NAT
/// profile without a witness, which [`nat_witness_problems`] refuses (the
/// composing stage then failed before it started: katana-xnet-1565,
/// remote_exit_dns and remote_exit_soak); under `baseline_lan` it would claim
/// a flat LAN it did not run on and could fill the baseline cell of the
/// matrix. This label claims neither: it names no profile, so no matrix cell
/// ever counts it, and [`nat_witness_problems`] accepts it only for the two
/// suites a stage can compose, and only for a report that carries no witness.
pub const NAT_LABEL_BRACKET_CHILD: &str = "nat_bracket_child";

/// What a `pass` report must add about its NAT label. Empty means the label
/// is backed by a judged witness (or is `baseline_lan` without one, which
/// stays accepted until the scenarios ride the overlay).
pub fn nat_witness_problems(
    suite: &str,
    network_context: &serde_json::Map<String, Value>,
) -> Vec<String> {
    let profile = network_context
        .get("nat_profile")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    let witness = network_context.get("nat_enforcement");
    if profile == "baseline_lan" && witness.is_none() {
        return Vec::new();
    }
    if profile == NAT_LABEL_BRACKET_CHILD {
        return bracket_child_problems(suite, witness.is_some());
    }
    let Some(expectation) = nat_path_expectation(suite, profile) else {
        return vec![format!(
            "nat_profile {profile:?}: {suite} has no defined expected path under this profile, so a pass cannot be judged"
        )];
    };
    if expectation == NatPathExpectation::NoPath {
        return vec![format!(
            "nat_profile {profile:?}: {suite} expects no path under this profile and no pass shape is defined for that yet"
        )];
    }
    let Some(witness) = witness else {
        return vec![format!(
            "nat_profile {profile:?}: status=pass requires network_context.nat_enforcement; a NAT label without a witness proves nothing"
        )];
    };
    match judge_nat_enforcement(profile, expectation, witness) {
        Ok(()) => Vec::new(),
        Err(problems) => problems,
    }
}

/// What a report under [`NAT_LABEL_BRACKET_CHILD`] must satisfy: it is one of
/// the two baselines a stage composes, and it carries no witness (a witness
/// would make it a NAT claim that has to be judged under a real profile).
fn bracket_child_problems(suite: &str, carries_a_witness: bool) -> Vec<String> {
    let mut problems = Vec::new();
    if !matches!(
        suite,
        "cross_network_direct_remote_exit" | "cross_network_relay_remote_exit"
    ) {
        problems.push(format!(
            "nat_profile {NAT_LABEL_BRACKET_CHILD:?}: {suite} is not a baseline a stage composes, so the label is not defined for it"
        ));
    }
    if carries_a_witness {
        problems.push(format!(
            "nat_profile {NAT_LABEL_BRACKET_CHILD:?}: a composed baseline claims no NAT profile and must not carry network_context.nat_enforcement"
        ));
    }
    problems
}

/// The run nonce of a report's witness, for the matrix rule that one witness
/// fills one cell.
pub fn nat_witness_run_nonce(network_context: &serde_json::Map<String, Value>) -> Option<String> {
    network_context
        .get("nat_enforcement")?
        .get("run_nonce")?
        .as_str()
        .map(str::to_owned)
}

/// The nonce every probe datagram of one phase carries: bound to the run
/// nonce, different per phase, so a flat observation cannot stand in for an
/// applied one and an observation of another run cannot stand in for either.
pub fn nat_phase_nonce(run_nonce: &str, phase: &str) -> String {
    let digest = Sha256::digest(format!("{run_nonce}:{phase}").as_bytes());
    let mut out = String::with_capacity(32);
    for byte in &digest[..16] {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn in_overlay_pool(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    o[0] == 172 && o[1] == 20
}

fn in_transit_pool(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    o[0] == 198 && o[1] == 18
}

fn is_subject_role(role: &str) -> bool {
    role == "client" || role == "exit"
}

/// The address of `node` a packet toward `dst` is seen from: the one in the
/// destination's own pool (measured: the kernel picks the source by route).
fn wan_addr_toward(node: &Node, dst: Ipv4Addr) -> Option<Ipv4Addr> {
    if in_overlay_pool(dst) {
        Some(node.overlay_addr)
    } else if in_transit_pool(dst) {
        Some(node.transit_alias)
    } else {
        None
    }
}

fn node_owns(node: &Node, addr: Ipv4Addr) -> bool {
    node.overlay_addr == addr || node.transit_alias == addr
}

/// What a complete probe showed, one value per planned destination and per
/// filtering case (in the order of `CASES`).
struct ProbeFacts {
    local_port: u16,
    seen: Vec<(Ipv4Addr, Ipv4Addr, u16)>,
    delivered: [bool; 4],
}

/// Judge the NAT enforcement witness of one scenario report.
///
/// `profile` is the report's own `nat_profile` label; `witness` is the
/// report's `network_context.nat_enforcement` value. `Ok` means every
/// completeness rule and every row for that profile held.
pub fn judge_nat_enforcement(
    profile: &str,
    expectation: NatPathExpectation,
    witness: &Value,
) -> Result<(), Vec<String>> {
    judge_nat_enforcement_with(profile, expectation, witness, Profile::deliveries)
}

/// [`judge_nat_enforcement`] with the per-profile delivery table passed in.
/// Production always passes [`Profile::deliveries`]. The seam exists so a test
/// can hand the judge a deliberately degenerate table and prove that the
/// controls which only a degenerate table can trip (control A) still refuse.
fn judge_nat_enforcement_with(
    profile: &str,
    expectation: NatPathExpectation,
    witness: &Value,
    deliveries: fn(Profile) -> [bool; 4],
) -> Result<(), Vec<String>> {
    let prof = Profile::parse(profile).map_err(|err| vec![err])?;
    let w: Witness = serde_json::from_value(witness.clone())
        .map_err(|err| vec![format!("nat_enforcement: malformed witness: {err}")])?;
    let mut problems = Vec::new();
    if w.schema != NAT_ENFORCEMENT_SCHEMA && w.schema != NAT_ENFORCEMENT_SCHEMA_ROUTED {
        problems.push(format!(
            "nat_enforcement: schema {} is not {NAT_ENFORCEMENT_SCHEMA} or {NAT_ENFORCEMENT_SCHEMA_ROUTED}",
            w.schema
        ));
    }
    if w.schema == NAT_ENFORCEMENT_SCHEMA_ROUTED && !prof.is_nat() {
        problems.push(format!(
            "nat_enforcement: schema {NAT_ENFORCEMENT_SCHEMA_ROUTED} (routed probe) is defined for NAT profiles only, not {}",
            w.profile
        ));
    }
    if w.substrate != "vxlan" {
        problems.push(format!(
            "nat_enforcement: substrate {:?} has no witness rules",
            w.substrate
        ));
    }
    if w.profile != profile {
        problems.push(format!(
            "nat_enforcement: witness is for profile {:?}, the report says {profile:?}",
            w.profile
        ));
    }
    if !is_lower_hex(&w.run_nonce, 32) {
        problems.push("nat_enforcement: run_nonce must be 32 lower-case hex digits".to_owned());
    }
    check_topology(prof, &w, &mut problems);
    check_site_set(prof, &w, &mut problems);
    if !problems.is_empty() {
        // The rows below index sites by topology node; do not evaluate them
        // over a topology or site set that is already known to be wrong.
        return Err(problems);
    }
    check_steps(prof, &w, &mut problems);
    let mut verified_rows = 0usize;
    for site in &w.sites {
        let Some(node) = w.topology.iter().find(|node| node.alias == site.alias) else {
            problems.push(format!(
                "C1 sites: site {:?} is not a topology node",
                site.alias
            ));
            continue;
        };
        verified_rows += judge_site(prof, expectation, &w, node, site, deliveries, &mut problems);
    }
    verified_rows += check_peer_view(prof, expectation, &w, &mut problems);
    conclude(problems, verified_rows)
}

/// The verdict: every problem found, or acceptance. A run that found no
/// problem but also verified no row is refused: an empty proof proves nothing.
///
/// Defence in depth, and unreachable through [`judge_nat_enforcement`] today:
/// `check_topology` demands a client and an exit, `check_site_set` demands
/// exactly one site entry for each, and `judge_site` counts three verified
/// rows for every site that raised no problem, so a problem-free run has
/// verified at least six rows. It is kept (not deleted) as its own function so
/// the backstop is tested directly and still holds if those rules are ever
/// relaxed; `the_verdict_*` and `a_witness_without_sites_*` pin both facts.
fn conclude(mut problems: Vec<String>, verified_rows: usize) -> Result<(), Vec<String>> {
    if problems.is_empty() && verified_rows == 0 {
        problems
            .push("nat_enforcement: no row was verified; an empty proof is a rejection".to_owned());
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// C2: addresses in the lab's pools, the NAT flag exactly on the roles the
/// profile translates, and a flat node left to observe from.
fn check_topology(prof: Profile, w: &Witness, problems: &mut Vec<String>) {
    let mut aliases = BTreeSet::new();
    for node in &w.topology {
        if node.alias.is_empty() || !aliases.insert(node.alias.as_str()) {
            problems.push(format!(
                "C2 topology: alias {:?} is empty or repeated",
                node.alias
            ));
        }
        let (o, t) = (node.overlay_addr.octets(), node.transit_alias.octets());
        if !in_overlay_pool(node.overlay_addr) {
            problems.push(format!(
                "C2 topology: {} overlay_addr is outside 172.20.0.0/16",
                node.alias
            ));
        }
        if !in_transit_pool(node.transit_alias) || o[2] != t[2] || o[3] != t[3] {
            problems.push(format!(
                "C2 topology: {} transit_alias is not the overlay address's twin in 198.18.0.0/16",
                node.alias
            ));
        }
        if node.underlay_addr.trim().is_empty() {
            problems.push(format!(
                "C2 topology: {} underlay_addr is empty",
                node.alias
            ));
        }
        let expect_nat = prof.is_nat() && is_subject_role(&node.role);
        if node.nat != expect_nat {
            problems.push(format!(
                "C2 topology: {} (role {}) has nat={}, profile {} requires nat={expect_nat}",
                node.alias, node.role, node.nat, w.profile
            ));
        }
    }
    for role in ["client", "exit"] {
        if !w.topology.iter().any(|node| node.role == role) {
            problems.push(format!("C2 topology: no node with role {role}"));
        }
    }
    if !w.topology.iter().any(|node| !is_subject_role(&node.role)) {
        problems.push(
            "C2 topology: no flat node besides the client and exit to observe from".to_owned(),
        );
    }
}

/// C1: exactly one site per client and exit node, with that node's own
/// addresses.
fn check_site_set(prof: Profile, w: &Witness, problems: &mut Vec<String>) {
    let subjects: Vec<&Node> = w
        .topology
        .iter()
        .filter(|node| is_subject_role(&node.role))
        .collect();
    for node in &subjects {
        let count = w
            .sites
            .iter()
            .filter(|site| site.alias == node.alias)
            .count();
        if count != 1 {
            problems.push(format!(
                "C1 sites: {} site entries for {}, exactly one required",
                count, node.alias
            ));
        }
    }
    for site in &w.sites {
        let Some(node) = subjects.iter().find(|node| node.alias == site.alias) else {
            problems.push(format!(
                "C1 sites: site {:?} is not a client or exit of the topology",
                site.alias
            ));
            continue;
        };
        if site.role != node.role {
            problems.push(format!(
                "C1 sites: {} role differs from the topology",
                site.alias
            ));
        }
        if site.wan_addrs != [node.overlay_addr, node.transit_alias] {
            problems.push(format!(
                "C1 sites: {} wan_addrs must be its overlay address and transit alias",
                site.alias
            ));
        }
        let o = node.overlay_addr.octets();
        let expect_lan = prof.is_nat().then(|| Ipv4Addr::new(10, o[2], o[3], 2));
        if site.lan_addr != expect_lan {
            problems.push(format!(
                "C1 sites: {} lan_addr must be {expect_lan:?}",
                site.alias
            ));
        }
    }
}

/// C7: the collector's own record of the order it worked in.
fn check_steps(prof: Profile, w: &Witness, problems: &mut Vec<String>) {
    let (before, after): (&[&str], &[&str]) = if prof.is_nat() {
        (
            &[
                "flat_probe",
                "apply",
                "structure",
                "applied_probe",
                "counters_before",
            ],
            &["flow_collection", "reset"],
        )
    } else {
        (&["flat_probe", "structure"], &["flow_collection"])
    };
    for pair in w.steps.windows(2) {
        if pair[1].seq <= pair[0].seq {
            problems.push(format!(
                "C7 order: seq {} does not rise after {}",
                pair[1].seq, pair[0].seq
            ));
        }
    }
    let position = |step: &str, alias: Option<&str>| -> Result<usize, String> {
        let hits: Vec<usize> = w
            .steps
            .iter()
            .enumerate()
            .filter(|(_, s)| s.step == step && s.alias.as_deref() == alias)
            .map(|(index, _)| index)
            .collect();
        match hits.as_slice() {
            [one] => Ok(*one),
            _ => Err(format!(
                "C7 order: step {step} for {} recorded {} times, exactly once required",
                alias.unwrap_or("the scenario"),
                hits.len()
            )),
        }
    };
    let (start, end) = match (
        position("scenario_start", None),
        position("scenario_end", None),
    ) {
        (Ok(start), Ok(end)) => (start, end),
        (start, end) => {
            problems.extend(start.err());
            problems.extend(end.err());
            return;
        }
    };
    let mut expected_len = 2;
    for site in &w.sites {
        let mut chain = Vec::new();
        for step in before
            .iter()
            .chain(["scenario_start", "scenario_end"].iter())
            .chain(after)
        {
            match *step {
                "scenario_start" => chain.push(start),
                "scenario_end" => chain.push(end),
                step => match position(step, Some(site.alias.as_str())) {
                    Ok(index) => chain.push(index),
                    Err(err) => problems.push(err),
                },
            }
        }
        expected_len += before.len() + after.len();
        if chain.windows(2).any(|pair| pair[1] <= pair[0]) {
            problems.push(format!(
                "C7 order: steps for {} are out of order",
                site.alias
            ));
        }
        let mut last_uptime = 0u64;
        for step in w
            .steps
            .iter()
            .filter(|s| s.alias.as_deref() == Some(site.alias.as_str()))
        {
            match step.guest_uptime_s {
                Some(uptime) if uptime >= last_uptime => last_uptime = uptime,
                _ => problems.push(format!(
                    "C7 order: guest uptime of {} is missing or falls at step {}",
                    site.alias, step.step
                )),
            }
        }
    }
    if w.steps.len() != expected_len {
        problems.push(format!(
            "C7 order: {} steps recorded, exactly {expected_len} expected",
            w.steps.len()
        ));
    }
}

/// S, B and F for one site. Returns the number of rows verified.
fn judge_site(
    prof: Profile,
    expectation: NatPathExpectation,
    w: &Witness,
    node: &Node,
    site: &Site,
    deliveries: fn(Profile) -> [bool; 4],
    problems: &mut Vec<String>,
) -> usize {
    let before = problems.len();
    let alias = &site.alias;
    let s = &site.structure;
    let route: Vec<&str> = s.route_to_peer.split_whitespace().collect();
    let route_value = |key: &str| {
        route
            .iter()
            .position(|token| *token == key)
            .and_then(|i| route.get(i + 1))
            .copied()
    };
    if prof.is_nat() {
        let o = node.overlay_addr.octets();
        let gateway = Ipv4Addr::new(10, o[2], o[3], 1).to_string();
        if s.router_ns != "present" || !s.overlay_dev_in_router_ns || s.overlay_dev_in_root_ns {
            problems.push(format!(
                "S structure: {alias} overlay device must be in the router namespace only"
            ));
        }
        if route_value("via") != Some(gateway.as_str()) || route_value("dev") != Some(SITE_LAN_DEV)
        {
            problems.push(format!(
                "S structure: {alias} route to its peer must be via {gateway} dev {SITE_LAN_DEV}"
            ));
        }
        if !s
            .ruleset_sha256
            .as_deref()
            .is_some_and(|digest| is_lower_hex(digest, 64))
        {
            problems.push(format!("S structure: {alias} ruleset digest is missing"));
        }
        if s.ip_forward != Some(1)
            || s.rp_filter.is_none()
            || s.udp_timeout.is_none()
            || s.udp_timeout_stream.is_none()
            || s.lan_mtu != Some(s.overlay_mtu)
        {
            problems.push(format!(
                "S structure: {alias} router settings incomplete (ip_forward=1, rp_filter, both udp timeouts, lan_mtu equal to overlay_mtu)"
            ));
        }
        match &site.router_ns_id {
            Some(id) if id.at_apply == id.at_probe && id.at_probe == id.at_flow => {}
            _ => problems.push(format!(
                "C8 one namespace: {alias} router namespace identity is missing or changed between apply, probe and flow"
            )),
        }
    } else {
        if s.router_ns != "absent"
            || s.overlay_dev_in_router_ns
            || !s.overlay_dev_in_root_ns
            || site.router_ns_id.is_some()
        {
            problems.push(format!("S structure: {alias} must have no router namespace and the overlay device in the root namespace"));
        }
        if route_value("via").is_some() || route_value("dev") != Some(OVERLAY_DEV) {
            problems.push(format!(
                "S structure: {alias} route to its peer must be on-link dev {OVERLAY_DEV}"
            ));
        }
    }

    // Schema 2: the probe host must be exactly the site's 10.G.H.3, and only
    // schema 2 may name one.
    let routed = w.schema == NAT_ENFORCEMENT_SCHEMA_ROUTED;
    let o = node.overlay_addr.octets();
    let probe_host = Ipv4Addr::new(10, o[2], o[3], 3);
    match (routed, site.probe_host_addr) {
        (true, Some(addr)) if addr == probe_host => {}
        (true, other) => problems.push(format!(
            "B behaviour: {alias} probe_host_addr is {other:?}, schema {NAT_ENFORCEMENT_SCHEMA_ROUTED} requires {probe_host}"
        )),
        (false, None) => {}
        (false, Some(_)) => problems.push(format!(
            "B behaviour: {alias} names a probe host under schema {}, which has none",
            w.schema
        )),
    }
    // B. The flat probe is complete and looks flat for every profile (C6):
    // schema 1 from the site's public address (no router), schema 2 from the
    // probe host's LAN address (the routed control: router, no NAT rule).
    let flat_seen = if routed {
        SeenFrom::Lan(probe_host)
    } else {
        SeenFrom::Public
    };
    let flat = probe_facts(w, node, &site.probe_flat, PHASE_FLAT, false, problems);
    if let Some(flat) = &flat {
        problems.extend(
            behaviour_rows(
                Profile::BaselineLan,
                deliveries(Profile::BaselineLan),
                node,
                flat,
                flat_seen,
            )
            .into_iter()
            .map(|row| format!("C6 flat probe: {row}")),
        );
    }
    match (prof.is_nat(), &site.probe_applied) {
        (false, None) => {}
        (false, Some(_)) => problems.push(format!(
            "B behaviour: {alias} has an applied probe under baseline_lan"
        )),
        (true, None) => problems.push(format!("B behaviour: {alias} has no applied probe")),
        (true, Some(applied)) => {
            if let Some(facts) = probe_facts(w, node, applied, PHASE_APPLIED, true, problems) {
                problems.extend(behaviour_rows(
                    prof,
                    deliveries(prof),
                    node,
                    &facts,
                    SeenFrom::Public,
                ));
            }
            // Control A: the instrument must tell this profile from no NAT.
            if let Some(flat) = &flat
                && behaviour_rows(prof, deliveries(prof), node, flat, SeenFrom::Public).is_empty()
            {
                problems.push(format!(
                    "control A: {alias} flat probe satisfies the {} rows, so the probe cannot tell this NAT from none",
                    w.profile
                ));
            }
        }
    }

    // F.
    let f = &site.flow;
    if w.schema == NAT_ENFORCEMENT_SCHEMA && f.guard_counters.is_none() {
        problems.push(format!(
            "F flow: {alias} guard_counters is required under schema {NAT_ENFORCEMENT_SCHEMA} (only schema {NAT_ENFORCEMENT_SCHEMA_ROUTED} may leave it null)"
        ));
    }
    if prof.is_nat() {
        if f.conntrack.is_empty() {
            problems.push(format!(
                "C9 flow: {alias} has no conntrack entry for its WireGuard port"
            ));
        }
        for entry in &f.conntrack {
            if wan_addr_toward(node, entry.dst_addr) != Some(entry.mapped_addr) {
                problems.push(format!(
                    "F flow: {alias} conntrack entry toward {} is not mapped to the site's WAN address in that pool",
                    entry.dst_addr
                ));
            }
            if prof != Profile::Symmetric && entry.mapped_port != f.wg_local_port {
                problems.push(format!(
                    "F flow: {alias} WireGuard port was not preserved toward {}",
                    entry.dst_addr
                ));
            }
        }
        match (&f.counters_before, &f.counters_after) {
            (Some(b), Some(a)) => {
                if a.lan_out < b.lan_out || a.wan_in < b.wan_in || a.wan_new_drop < b.wan_new_drop {
                    problems.push(format!(
                        "C7 order: {alias} counters fell during the scenario"
                    ));
                }
                if expectation != NatPathExpectation::NoPath
                    && (a.lan_out <= b.lan_out || a.wan_in <= b.wan_in)
                {
                    problems.push(format!("F flow: {alias} forwarded no traffic in both directions during the scenario"));
                }
            }
            _ => problems.push(format!("F flow: {alias} forward counters are missing")),
        }
    } else if !f.conntrack.is_empty() || f.counters_before.is_some() || f.counters_after.is_some() {
        problems.push(format!(
            "F flow: {alias} reports NAT state under baseline_lan"
        ));
    }
    if problems.len() == before { 3 } else { 0 }
}

/// C3, C4, C5 for one probe. `Some` only when the probe is complete.
fn probe_facts(
    w: &Witness,
    subject: &Node,
    probe: &Probe,
    phase: &str,
    counted: bool,
    problems: &mut Vec<String>,
) -> Option<ProbeFacts> {
    let before = problems.len();
    let alias = &subject.alias;
    let nonce = nat_phase_nonce(&w.run_nonce, phase);
    let observer_node = |name: &str, addr: Ipv4Addr| {
        w.topology.iter().find(|node| {
            node.alias == name && node.alias != *alias && !node.nat && node_owns(node, addr)
        })
    };
    let forwarded = NAT_FORWARD_PORT_FIRST..=NAT_FORWARD_PORT_LAST;
    if !forwarded.contains(&probe.local_port) || probe.local_port == NAT_FORWARD_PORT_FIRST {
        problems.push(format!("C3 probe plan: {alias} {phase} local port must be inside the forwarded range and not the WireGuard port"));
    }
    if forwarded.contains(&probe.outside_port) || probe.outside_port < 1024 {
        problems.push(format!("C3 probe plan: {alias} {phase} outside port must be unprivileged and outside the forwarded range"));
    }
    // C3: (A1, a), (A2, a), (A1, b).
    match probe.planned.as_slice() {
        [p1, p2, p3]
            if p1.dst_addr != p2.dst_addr
                && p1.dst_port == p2.dst_port
                && p3.dst_addr == p1.dst_addr
                && p3.dst_port != p1.dst_port
                && in_overlay_pool(p1.dst_addr) != in_overlay_pool(p2.dst_addr) =>
        {
            for planned in &probe.planned {
                if observer_node(&planned.observer_alias, planned.dst_addr).is_none() {
                    problems.push(format!(
                        "C3 probe plan: {alias} {phase} destination {} is not an address of a flat node other than the subject",
                        planned.dst_addr
                    ));
                }
            }
        }
        _ => problems.push(format!(
            "C3 probe plan: {alias} {phase} plan must be exactly (A1,a), (A2,a), (A1,b) with one address in each pool"
        )),
    }
    // C4: every planned destination was observed, nothing else was.
    let mut seen = Vec::new();
    for planned in &probe.planned {
        let hits: Vec<&Observation> = probe
            .observations
            .iter()
            .filter(|o| {
                o.observer_alias == planned.observer_alias
                    && o.dst_addr == planned.dst_addr
                    && o.dst_port == planned.dst_port
            })
            .collect();
        match hits.first() {
            None => problems.push(format!(
                "C4 mapping observations: {alias} {phase} has no observation for {}:{}",
                planned.dst_addr, planned.dst_port
            )),
            Some(first) => {
                if hits.iter().any(|o| {
                    o.seen_src_addr != first.seen_src_addr || o.seen_src_port != first.seen_src_port
                }) {
                    problems.push(format!(
                        "C4 mapping observations: {alias} {phase} observations for {}:{} disagree",
                        planned.dst_addr, planned.dst_port
                    ));
                }
                seen.push((planned.dst_addr, first.seen_src_addr, first.seen_src_port));
            }
        }
    }
    for o in &probe.observations {
        if o.phase_nonce != nonce {
            problems.push(format!(
                "nonce: {alias} {phase} observation does not carry this phase's nonce"
            ));
        }
        if !probe.planned.iter().any(|p| {
            p.observer_alias == o.observer_alias
                && p.dst_addr == o.dst_addr
                && p.dst_port == o.dst_port
        }) {
            problems.push(format!(
                "C4 mapping observations: {alias} {phase} observation for an unplanned destination"
            ));
        }
    }
    // C5: exactly one entry per case, each provably sent.
    let mut delivered = [false; 4];
    let mut entries: Vec<&Filtering> = Vec::new();
    for (index, case) in CASES.iter().enumerate() {
        let hits: Vec<&Filtering> = probe.filtering.iter().filter(|f| f.case == *case).collect();
        match hits.as_slice() {
            [one] => {
                delivered[index] = one.delivered;
                entries.push(one);
            }
            _ => problems.push(format!(
                "C5 filtering: {alias} {phase} has {} entries for case {case}, exactly one required",
                hits.len()
            )),
        }
    }
    if probe.filtering.len() != CASES.len() {
        problems.push(format!(
            "C5 filtering: {alias} {phase} must hold exactly {} entries",
            CASES.len()
        ));
    }
    if let [exact, other_port, other_addr, _] = entries.as_slice() {
        let planned_pair = |f: &Filtering| {
            probe
                .planned
                .iter()
                .any(|p| p.dst_addr == f.from_addr && p.dst_port == f.from_port)
        };
        let exact_plan = probe.planned.iter().position(|p| {
            p.observer_alias == exact.observer_alias
                && p.dst_addr == exact.from_addr
                && p.dst_port == exact.from_port
        });
        if exact_plan.is_none() {
            problems.push(format!("C5 filtering: {alias} {phase} return_exact does not come from a planned destination"));
        }
        if other_port.from_addr != exact.from_addr || planned_pair(other_port) {
            problems.push(format!("C5 filtering: {alias} {phase} other_port must come from the same address and a port never sent to"));
        }
        if other_addr.from_addr == exact.from_addr || planned_pair(other_addr) {
            problems.push(format!("C5 filtering: {alias} {phase} other_addr must come from another address and an endpoint never sent to"));
        }
        let mapped_port = exact_plan
            .and_then(|index| seen.get(index))
            .map(|(_, _, port)| *port);
        for entry in &entries {
            if observer_node(&entry.observer_alias, entry.from_addr).is_none() {
                problems.push(format!("C5 filtering: {alias} {phase} case {} is not sent from a flat node other than the subject", entry.case));
            }
            if entry.datagrams_sent != 1 {
                problems.push(format!(
                    "C5 filtering: {alias} {phase} case {} must send exactly one datagram",
                    entry.case
                ));
            }
            let expect_to = if entry.case == "outside_forward" {
                Some(probe.outside_port)
            } else {
                mapped_port
            };
            if Some(entry.to_port) != expect_to {
                problems.push(format!(
                    "C5 filtering: {alias} {phase} case {} is aimed at the wrong port",
                    entry.case
                ));
            }
            let delta = match (entry.probe_new_drop_before, entry.probe_new_drop_after) {
                (Some(b), Some(a)) => a.checked_sub(b),
                _ => None,
            };
            let counter_ok = match (counted, entry.delivered) {
                // No router, no counter: nothing may claim one.
                (false, _) => {
                    entry.probe_new_drop_before.is_none() && entry.probe_new_drop_after.is_none()
                }
                // The router's own counter proves the datagram arrived and was refused.
                (true, false) => delta == Some(entry.datagrams_sent),
                (true, true) => delta == Some(0),
            };
            if !counter_ok {
                problems.push(format!(
                    "C5 filtering: {alias} {phase} case {} drop counter does not match (a refused datagram must be counted exactly once, a delivered one never)",
                    entry.case
                ));
            }
        }
    }
    (problems.len() == before).then_some(ProbeFacts {
        local_port: probe.local_port,
        seen,
        delivered,
    })
}

/// Which source address a probe's observations must show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeenFrom {
    /// The site's WAN address in the destination's pool.
    Public,
    /// The probe host's own LAN address (schema 2 routed control).
    Lan(Ipv4Addr),
}

/// The B rows of `prof` over a complete probe. Empty means the probe shows
/// exactly that profile's mapping and filtering class. `expected` is the
/// profile's delivery row (`Profile::deliveries`), passed in so the judge's
/// callers choose the table.
fn behaviour_rows(
    prof: Profile,
    expected: [bool; 4],
    subject: &Node,
    facts: &ProbeFacts,
    seen_from: SeenFrom,
) -> Vec<String> {
    let mut rows = Vec::new();
    let alias = &subject.alias;
    for (dst, seen_addr, _) in &facts.seen {
        match seen_from {
            SeenFrom::Public => {
                if wan_addr_toward(subject, *dst) != Some(*seen_addr) {
                    rows.push(format!("B behaviour: {alias} was seen from {seen_addr} by {dst}, not from its public address in that pool"));
                }
            }
            SeenFrom::Lan(lan) => {
                if *seen_addr != lan {
                    rows.push(format!("B behaviour: {alias} was seen from {seen_addr} by {dst}, not from its probe host {lan} (routed control)"));
                }
            }
        }
    }
    let ports: Vec<u16> = facts.seen.iter().map(|(_, _, port)| *port).collect();
    if prof == Profile::Symmetric {
        if ports.len() != 3 || (ports[0] == ports[1] && ports[1] == ports[2]) {
            rows.push(format!("B behaviour: {alias} mapped port is the same toward all three destinations, symmetric needs at least two to differ"));
        }
    } else if ports.len() != 3 || ports.iter().any(|port| *port != facts.local_port) {
        rows.push(format!(
            "B behaviour: {alias} mapped port is not the local port toward every destination"
        ));
    }
    for (index, case) in CASES.iter().enumerate() {
        if facts.delivered[index] != expected[index] {
            rows.push(format!(
                "B behaviour: {alias} case {case} delivered={}, the profile requires {}",
                facts.delivered[index], expected[index]
            ));
        }
    }
    rows
}

/// C9 and the F row "the remote peer holds the mapped endpoint". Returns
/// the number of endpoints verified.
fn check_peer_view(
    prof: Profile,
    expectation: NatPathExpectation,
    w: &Witness,
    problems: &mut Vec<String>,
) -> usize {
    let mut verified = 0;
    let mut expected_entries = 0;
    if expectation == NatPathExpectation::Relay
        && !w.topology.iter().any(|node| node.role == "relay")
    {
        problems.push(
            "C9 flow: the expected path is the relay and the topology has no relay node".to_owned(),
        );
    }
    for site in &w.sites {
        let Some(subject) = w.topology.iter().find(|node| node.alias == site.alias) else {
            continue;
        };
        for observer in w.topology.iter().filter(|node| node.alias != site.alias) {
            expected_entries += 1;
            let hits: Vec<&PeerView> = w
                .peer_view
                .iter()
                .filter(|view| {
                    view.observer_alias == observer.alias && view.subject_alias == site.alias
                })
                .collect();
            let [view] = hits.as_slice() else {
                problems.push(format!(
                    "C9 flow: {} peer_view entries for observer {} of {}, exactly one required",
                    hits.len(),
                    observer.alias,
                    site.alias
                ));
                continue;
            };
            let required = match expectation {
                NatPathExpectation::Direct => is_subject_role(&observer.role),
                NatPathExpectation::Relay => observer.role == "relay",
                NatPathExpectation::NoPath => false,
            };
            let Some(endpoint) = view.endpoint_seen.as_deref() else {
                if required {
                    problems.push(format!(
                        "F flow: {} holds no endpoint for {}",
                        observer.alias, site.alias
                    ));
                }
                continue;
            };
            let Ok(endpoint) = endpoint.parse::<SocketAddrV4>() else {
                problems.push(format!(
                    "F flow: endpoint {} holds for {} is not an IPv4 address and port",
                    observer.alias, site.alias
                ));
                continue;
            };
            let matches = if prof.is_nat() {
                site.flow.conntrack.iter().any(|entry| {
                    node_owns(observer, entry.dst_addr)
                        && entry.mapped_addr == *endpoint.ip()
                        && entry.mapped_port == endpoint.port()
                })
            } else {
                node_owns(subject, *endpoint.ip()) && endpoint.port() == site.flow.wg_local_port
            };
            if matches {
                verified += 1;
            } else {
                problems.push(format!(
                    "F flow: the endpoint {} holds for {} ({endpoint}) is not a mapping of that site toward that peer",
                    observer.alias, site.alias
                ));
            }
        }
    }
    if w.peer_view.len() != expected_entries {
        problems.push(format!(
            "C9 flow: {} peer_view entries, exactly {expected_entries} expected",
            w.peer_view.len()
        ));
    }
    verified
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    const NONCE: &str = "00112233445566778899aabbccddeeff";
    const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn probe(profile: &str, phase: &str, subject_octets: (u8, u8)) -> Value {
        let (g, h) = subject_octets;
        let nonce = nat_phase_nonce(NONCE, phase);
        let flat = phase == PHASE_FLAT;
        let ports: [u16; 3] = if profile == "symmetric" && !flat {
            [28217, 13017, 3589]
        } else {
            [51897; 3]
        };
        let deliveries = if flat {
            [true; 4]
        } else {
            Profile::parse(profile).unwrap().deliveries()
        };
        let case = |name: &str,
                    observer: &str,
                    from: &str,
                    from_port: u16,
                    to_port: u16,
                    delivered: bool| {
            let (before, after) = match (flat, delivered) {
                (true, _) => (Value::Null, Value::Null),
                (false, true) => (json!(7), json!(7)),
                (false, false) => (json!(7), json!(8)),
            };
            json!({"case": name, "observer_alias": observer, "from_addr": from, "from_port": from_port,
                   "to_port": to_port, "datagrams_sent": 1, "delivered": delivered,
                   "probe_new_drop_before": before, "probe_new_drop_after": after})
        };
        let obs = |dst: &str, dst_port: u16, src: String, port: u16| {
            json!({"observer_alias": "r1", "dst_addr": dst, "dst_port": dst_port,
                   "seen_src_addr": src, "seen_src_port": port, "phase_nonce": nonce})
        };
        json!({
            "local_port": 51897,
            "outside_port": 51919,
            "planned": [
                {"observer_alias": "r1", "dst_addr": "172.20.3.13", "dst_port": 40001},
                {"observer_alias": "r1", "dst_addr": "198.18.3.13", "dst_port": 40001},
                {"observer_alias": "r1", "dst_addr": "172.20.3.13", "dst_port": 40002},
            ],
            "observations": [
                obs("172.20.3.13", 40001, format!("172.20.{g}.{h}"), ports[0]),
                obs("198.18.3.13", 40001, format!("198.18.{g}.{h}"), ports[1]),
                obs("172.20.3.13", 40002, format!("172.20.{g}.{h}"), ports[2]),
            ],
            "filtering": [
                case("return_exact", "r1", "172.20.3.13", 40001, ports[0], deliveries[0]),
                case("other_port", "r1", "172.20.3.13", 51898, ports[0], deliveries[1]),
                case("other_addr", "a1", "172.20.4.14", 51899, ports[0], deliveries[2]),
                case("outside_forward", "r1", "172.20.3.13", 51898, 51919, deliveries[3]),
            ],
        })
    }

    fn site(profile: &str, alias: &str, role: &str, octets: (u8, u8), peer: &str) -> Value {
        let (g, h) = octets;
        let nat = profile != "baseline_lan";
        let mapped_port = if profile == "symmetric" { 40777 } else { 51820 };
        let mut site = json!({
            "alias": alias, "role": role,
            "lan_addr": Value::Null,
            "wan_addrs": [format!("172.20.{g}.{h}"), format!("198.18.{g}.{h}")],
            "router_ns_id": Value::Null,
            "structure": {
                "router_ns": "absent", "overlay_dev_in_router_ns": false, "overlay_dev_in_root_ns": true,
                "route_to_peer": format!("{peer} dev rustynet-vx0 src 172.20.{g}.{h} uid 0"),
                "ruleset_sha256": Value::Null, "udp_timeout": Value::Null, "udp_timeout_stream": Value::Null,
                "rp_filter": Value::Null, "ip_forward": Value::Null, "overlay_mtu": 1450, "lan_mtu": Value::Null,
            },
            "probe_flat": probe(profile, PHASE_FLAT, octets),
            "probe_applied": Value::Null,
            "flow": {
                "wg_local_port": 51820, "conntrack": [],
                "counters_before": Value::Null, "counters_after": Value::Null,
                "guard_counters": {"wg_underlay_out": 0, "wg_underlay_in": 0},
            },
        });
        if nat {
            site["lan_addr"] = json!(format!("10.{g}.{h}.2"));
            site["router_ns_id"] = json!({"at_apply": 4026532001u64, "at_probe": 4026532001u64, "at_flow": 4026532001u64});
            site["structure"] = json!({
                "router_ns": "present", "overlay_dev_in_router_ns": true, "overlay_dev_in_root_ns": false,
                "route_to_peer": format!("{peer} via 10.{g}.{h}.1 dev rustynet-vxl src 10.{g}.{h}.2 uid 0"),
                "ruleset_sha256": DIGEST, "udp_timeout": 30, "udp_timeout_stream": 120,
                "rp_filter": 2, "ip_forward": 1, "overlay_mtu": 1450, "lan_mtu": 1450,
            });
            site["probe_applied"] = probe(profile, PHASE_APPLIED, octets);
            site["flow"]["conntrack"] = json!([
                {"dst_addr": peer, "dst_port": 51820, "mapped_addr": format!("172.20.{g}.{h}"), "mapped_port": mapped_port, "assured": true},
                {"dst_addr": "198.18.3.13", "dst_port": 51820, "mapped_addr": format!("198.18.{g}.{h}"), "mapped_port": mapped_port + 1 - u16::from(profile != "symmetric"), "assured": true},
            ]);
            site["flow"]["counters_before"] =
                json!({"lan_out": 10, "wan_in": 9, "wan_new_drop": 2});
            site["flow"]["counters_after"] =
                json!({"lan_out": 500, "wan_in": 480, "wan_new_drop": 2});
        }
        site
    }

    /// An accepted witness: client c1 and exit e1 (the subjects), relay r1
    /// and aux a1 flat.
    pub(crate) fn good(profile: &str) -> Value {
        let nat = profile != "baseline_lan";
        let node = |alias: &str, role: &str, nat: bool, g: u8, h: u8| {
            json!({"alias": alias, "role": role, "nat": nat, "overlay_addr": format!("172.20.{g}.{h}"),
                   "transit_alias": format!("198.18.{g}.{h}"), "underlay_addr": format!("192.168.122.{h}")})
        };
        let mut steps = Vec::new();
        let mut push = |step: &str, alias: Option<&str>| {
            let seq = steps.len() as u64 + 1;
            steps.push(json!({"seq": seq, "step": step, "alias": alias, "guest_uptime_s": alias.map(|_| 1000 + seq)}));
        };
        let (before, after): (&[&str], &[&str]) = if nat {
            (
                &[
                    "flat_probe",
                    "apply",
                    "structure",
                    "applied_probe",
                    "counters_before",
                ],
                &["flow_collection", "reset"],
            )
        } else {
            (&["flat_probe", "structure"], &["flow_collection"])
        };
        for alias in ["c1", "e1"] {
            for step in before {
                push(step, Some(alias));
            }
        }
        push("scenario_start", None);
        push("scenario_end", None);
        for alias in ["c1", "e1"] {
            for step in after {
                push(step, Some(alias));
            }
        }
        let mapped = |site: &str| -> Value {
            let port = if profile == "symmetric" { 40777 } else { 51820 };
            json!(format!("{site}:{port}"))
        };
        json!({
            "schema": 1, "substrate": "vxlan", "profile": profile, "run_nonce": NONCE,
            "topology": [node("c1", "client", nat, 1, 11), node("e1", "exit", nat, 2, 12),
                         node("r1", "relay", false, 3, 13), node("a1", "aux", false, 4, 14)],
            "steps": steps,
            "sites": [site(profile, "c1", "client", (1, 11), "172.20.2.12"),
                      site(profile, "e1", "exit", (2, 12), "172.20.1.11")],
            "peer_view": [
                {"observer_alias": "e1", "subject_alias": "c1", "endpoint_seen": mapped("172.20.1.11")},
                {"observer_alias": "r1", "subject_alias": "c1", "endpoint_seen": Value::Null},
                {"observer_alias": "a1", "subject_alias": "c1", "endpoint_seen": Value::Null},
                {"observer_alias": "c1", "subject_alias": "e1", "endpoint_seen": mapped("172.20.2.12")},
                {"observer_alias": "r1", "subject_alias": "e1", "endpoint_seen": Value::Null},
                {"observer_alias": "a1", "subject_alias": "e1", "endpoint_seen": Value::Null},
            ],
        })
    }

    const PROFILES: [&str; 4] = [
        "baseline_lan",
        "full_cone",
        "port_restricted_cone",
        "symmetric",
    ];
    const NAT_PROFILES: [&str; 3] = ["full_cone", "port_restricted_cone", "symmetric"];

    fn judge(profile: &str, witness: &Value) -> Result<(), Vec<String>> {
        judge_nat_enforcement(profile, NatPathExpectation::Direct, witness)
    }

    /// `edit` must turn the accepted witness of every listed profile into a
    /// rejected one whose problems name `needle`.
    fn rejected(profiles: &[&str], needle: &str, edit: impl Fn(&mut Value)) {
        for profile in profiles {
            let mut witness = good(profile);
            edit(&mut witness);
            let problems = judge(profile, &witness)
                .expect_err(&format!("{profile}: accepted, expected {needle}"));
            assert!(
                problems.iter().any(|problem| problem.contains(needle)),
                "{profile}: expected a problem naming {needle:?}, got {problems:#?}"
            );
        }
    }

    /// The accepted witness of `profile` in the routed placement (schema 2):
    /// each site names its probe host and the flat (routed-control) probe is
    /// seen from that host's LAN address.
    fn good_routed(profile: &str) -> Value {
        let mut w = good(profile);
        w["schema"] = json!(NAT_ENFORCEMENT_SCHEMA_ROUTED);
        for (index, (g, h)) in [(1u8, 11u8), (2, 12)].into_iter().enumerate() {
            let host = format!("10.{g}.{h}.3");
            let site = &mut w["sites"][index];
            site["probe_host_addr"] = json!(host);
            for observation in site["probe_flat"]["observations"].as_array_mut().unwrap() {
                observation["seen_src_addr"] = json!(host);
            }
        }
        w
    }

    #[test]
    fn the_routed_witness_of_every_nat_profile_is_accepted() {
        for profile in NAT_PROFILES {
            assert_eq!(judge(profile, &good_routed(profile)), Ok(()), "{profile}");
        }
        // And the report validator accepts it as a pass witness.
        let mut map = serde_json::Map::new();
        map.insert("nat_profile".to_owned(), json!("port_restricted_cone"));
        map.insert(
            "nat_enforcement".to_owned(),
            good_routed("port_restricted_cone"),
        );
        assert_eq!(
            nat_witness_problems("cross_network_direct_remote_exit", &map),
            Vec::<String>::new()
        );
    }

    /// The redefined control must still catch a site where no NAT rule was
    /// applied: an applied probe that looks like the routed control (seen
    /// from the probe host, port kept, everything delivered, no drop counted)
    /// is rejected under every NAT profile.
    #[test]
    fn a_routed_witness_whose_applied_phase_had_no_nat_rule_is_rejected() {
        for profile in NAT_PROFILES {
            let mut w = good_routed(profile);
            let applied_nonce = nat_phase_nonce(NONCE, PHASE_APPLIED);
            for index in 0..2 {
                let mut applied = w["sites"][index]["probe_flat"].clone();
                for observation in applied["observations"].as_array_mut().unwrap() {
                    observation["phase_nonce"] = json!(applied_nonce);
                }
                for case in applied["filtering"].as_array_mut().unwrap() {
                    case["probe_new_drop_before"] = json!(7);
                    case["probe_new_drop_after"] = json!(7);
                }
                w["sites"][index]["probe_applied"] = applied;
            }
            let problems = judge(profile, &w).expect_err(profile);
            assert!(
                problems
                    .iter()
                    .any(|p| p.contains("not from its public address in that pool")),
                "{profile}: {problems:#?}"
            );
        }
    }

    #[test]
    fn the_routed_schema_is_strict_about_its_probe_host_and_its_profile() {
        // A flat probe seen from the public address is not the routed control.
        rejected(&NAT_PROFILES, "C6 flat probe", |w| {
            let routed = good_routed(w["profile"].as_str().unwrap());
            *w = routed;
            for observation in w["sites"][0]["probe_flat"]["observations"]
                .as_array_mut()
                .unwrap()
            {
                let dst = observation["dst_addr"].as_str().unwrap().to_owned();
                observation["seen_src_addr"] = json!(if dst.starts_with("198.18.") {
                    "198.18.1.11"
                } else {
                    "172.20.1.11"
                });
            }
        });
        // The probe host must be exactly 10.G.H.3: not the daemon host, not absent.
        rejected(&NAT_PROFILES, "probe_host_addr", |w| {
            *w = good_routed(w["profile"].as_str().unwrap());
            w["sites"][1]["probe_host_addr"] = json!("10.2.12.2");
        });
        rejected(&NAT_PROFILES, "probe_host_addr", |w| {
            *w = good_routed(w["profile"].as_str().unwrap());
            w["sites"][0]
                .as_object_mut()
                .unwrap()
                .remove("probe_host_addr");
        });
        // Schema 1 names no probe host.
        rejected(&PROFILES, "names a probe host", |w| {
            w["sites"][0]["probe_host_addr"] = json!("10.1.11.3");
        });
        // Schema 2 is defined for NAT profiles only.
        let mut baseline = good("baseline_lan");
        baseline["schema"] = json!(NAT_ENFORCEMENT_SCHEMA_ROUTED);
        let problems = judge("baseline_lan", &baseline).unwrap_err();
        assert!(
            problems.iter().any(|p| p.contains("NAT profiles only")),
            "{problems:#?}"
        );
        // An unknown schema is still refused.
        rejected(&PROFILES, "schema 3 is not", |w| w["schema"] = json!(3));
    }

    /// `flow.guard_counters` has no honest source in the routed placement
    /// until the Q1 guard exists, so schema 2 may leave it null (or absent)
    /// and a collector must not write zeros in its place. Schema 1 keeps it
    /// required, and a value that is present is well formed under both.
    #[test]
    fn guard_counters_may_be_null_only_under_the_routed_schema() {
        for profile in NAT_PROFILES {
            let mut null = good_routed(profile);
            let mut absent = good_routed(profile);
            for index in 0..2 {
                null["sites"][index]["flow"]["guard_counters"] = Value::Null;
                absent["sites"][index]["flow"]
                    .as_object_mut()
                    .unwrap()
                    .remove("guard_counters");
            }
            assert_eq!(judge(profile, &null), Ok(()), "{profile}: null");
            assert_eq!(judge(profile, &absent), Ok(()), "{profile}: absent");
            assert_eq!(
                judge(profile, &good_routed(profile)),
                Ok(()),
                "{profile}: present"
            );
        }
        // Schema 1 still requires it, null and absent alike, for every profile.
        rejected(
            &PROFILES,
            "guard_counters is required under schema 1",
            |w| {
                w["sites"][0]["flow"]["guard_counters"] = Value::Null;
            },
        );
        rejected(
            &PROFILES,
            "guard_counters is required under schema 1",
            |w| {
                w["sites"][1]["flow"]
                    .as_object_mut()
                    .unwrap()
                    .remove("guard_counters");
            },
        );
        // A present value must still be the exact object, under schema 2 too.
        for bad in [
            json!({"wg_underlay_out": 0}),
            json!({"wg_underlay_out": -1, "wg_underlay_in": 0}),
            json!({"wg_underlay_out": 0, "wg_underlay_in": 0, "extra": 1}),
            json!(0),
        ] {
            rejected(&NAT_PROFILES, "malformed witness", |w| {
                *w = good_routed(w["profile"].as_str().unwrap());
                w["sites"][0]["flow"]["guard_counters"] = bad.clone();
            });
        }
    }

    #[test]
    fn the_accepted_witness_of_every_profile_is_accepted() {
        for profile in PROFILES {
            assert_eq!(judge(profile, &good(profile)), Ok(()), "{profile}");
        }
    }

    #[test]
    fn a_profile_without_rules_and_a_malformed_witness_are_rejected() {
        assert!(judge("double_nat_cgnat", &good("symmetric")).is_err());
        let mut relabelled = good("symmetric");
        relabelled["profile"] = json!("double_nat_cgnat");
        let problems = judge("double_nat_cgnat", &relabelled).unwrap_err();
        assert!(
            problems[0].contains("no witness rules exist"),
            "{problems:#?}"
        );
        assert!(judge("nonsense", &good("symmetric")).is_err());
        assert!(judge("symmetric", &json!({})).is_err());
        assert!(judge("symmetric", &Value::Null).is_err());
        rejected(&PROFILES, "malformed witness", |w| {
            w["enforced"] = json!(true)
        });
        rejected(&PROFILES, "schema", |w| w["schema"] = json!(2));
        rejected(&PROFILES, "substrate", |w| w["substrate"] = json!("netns"));
        rejected(&PROFILES, "run_nonce", |w| w["run_nonce"] = json!("short"));
    }

    #[test]
    fn a_witness_of_one_profile_does_not_pass_as_another() {
        for have in PROFILES {
            for want in PROFILES {
                if have == want {
                    continue;
                }
                // The witness as collected: its own label says `have`.
                assert!(
                    judge(want, &good(have)).is_err(),
                    "{have} witness accepted for {want}"
                );
                // The same with the label inside the witness changed too.
                let mut relabelled = good(have);
                relabelled["profile"] = json!(want);
                assert!(
                    judge(want, &relabelled).is_err(),
                    "relabelled {have} witness accepted for {want}"
                );
            }
        }
    }

    #[test]
    fn empty_lists_are_rejections_not_vacuous_passes() {
        rejected(&PROFILES, "C2 topology", |w| w["topology"] = json!([]));
        rejected(&PROFILES, "C1 sites", |w| w["sites"] = json!([]));
        rejected(&PROFILES, "C7 order", |w| w["steps"] = json!([]));
        rejected(&PROFILES, "C9 flow", |w| w["peer_view"] = json!([]));
        rejected(&PROFILES, "C3 probe plan", |w| {
            w["sites"][0]["probe_flat"]["planned"] = json!([])
        });
        rejected(&PROFILES, "C4 mapping observations", |w| {
            w["sites"][0]["probe_flat"]["observations"] = json!([])
        });
        rejected(&PROFILES, "C5 filtering", |w| {
            w["sites"][0]["probe_flat"]["filtering"] = json!([])
        });
        rejected(&NAT_PROFILES, "C3 probe plan", |w| {
            w["sites"][1]["probe_applied"]["planned"] = json!([])
        });
        rejected(&NAT_PROFILES, "C4 mapping observations", |w| {
            w["sites"][1]["probe_applied"]["observations"] = json!([])
        });
        rejected(&NAT_PROFILES, "C5 filtering", |w| {
            w["sites"][1]["probe_applied"]["filtering"] = json!([])
        });
        rejected(&NAT_PROFILES, "C9 flow", |w| {
            w["sites"][0]["flow"]["conntrack"] = json!([])
        });
        rejected(&NAT_PROFILES, "no applied probe", |w| {
            w["sites"][0]["probe_applied"] = Value::Null
        });
    }

    #[test]
    fn c1_the_site_set_is_exact() {
        rejected(&PROFILES, "C1 sites", |w| {
            w["sites"].as_array_mut().unwrap().pop();
        });
        rejected(&PROFILES, "C1 sites", |w| {
            let copy = w["sites"][0].clone();
            w["sites"].as_array_mut().unwrap().push(copy);
        });
        rejected(&PROFILES, "C1 sites", |w| {
            w["sites"][0]["alias"] = json!("r1")
        });
        rejected(&PROFILES, "C1 sites", |w| {
            w["sites"][0]["role"] = json!("exit")
        });
        rejected(&PROFILES, "wan_addrs", |w| {
            w["sites"][0]["wan_addrs"] = json!(["172.20.1.11"])
        });
        rejected(&PROFILES, "lan_addr", |w| {
            w["sites"][0]["lan_addr"] = json!("10.9.9.2")
        });
    }

    #[test]
    fn c2_the_topology_is_in_the_pools_and_translates_exactly_client_and_exit() {
        rejected(&PROFILES, "overlay_addr", |w| {
            w["topology"][2]["overlay_addr"] = json!("10.0.3.13")
        });
        rejected(&PROFILES, "transit_alias", |w| {
            w["topology"][2]["transit_alias"] = json!("198.18.3.99")
        });
        rejected(&PROFILES, "repeated", |w| {
            w["topology"][3]["alias"] = json!("r1")
        });
        rejected(&PROFILES, "requires nat=", |w| {
            w["topology"][2]["nat"] = json!(true)
        });
        rejected(&PROFILES, "requires nat=", |w| {
            let flip = !w["topology"][0]["nat"].as_bool().unwrap();
            w["topology"][0]["nat"] = json!(flip);
        });
        rejected(&PROFILES, "no node with role exit", |w| {
            w["topology"][1]["role"] = json!("aux")
        });
        rejected(&PROFILES, "no flat node", |w| {
            w["topology"].as_array_mut().unwrap().truncate(2);
        });
    }

    #[test]
    fn c3_the_probe_plan_is_the_three_pinned_destinations_on_flat_nodes() {
        for (key, profiles) in [
            ("probe_flat", &PROFILES[..]),
            ("probe_applied", &NAT_PROFILES[..]),
        ] {
            rejected(profiles, "C3 probe plan", |w| {
                w["sites"][0][key]["planned"].as_array_mut().unwrap().pop();
            });
            rejected(profiles, "C3 probe plan", |w| {
                w["sites"][0][key]["planned"][1]["dst_addr"] = json!("172.20.3.13")
            });
            rejected(profiles, "C3 probe plan", |w| {
                w["sites"][0][key]["planned"][2]["dst_port"] = json!(40001)
            });
            // Both addresses in one pool: the second pool would go unprobed.
            // (The destination is a real address of a real flat node, so only
            // the pool rule can refuse it.)
            rejected(profiles, "one address in each pool", |w| {
                w["sites"][0][key]["planned"][1] =
                    json!({"observer_alias": "a1", "dst_addr": "172.20.4.14", "dst_port": 40001});
            });
            // A destination on a 10.x address, and one on the subject itself.
            rejected(profiles, "C3 probe plan", |w| {
                for index in [0, 2] {
                    w["sites"][0][key]["planned"][index]["dst_addr"] = json!("10.1.11.1");
                }
            });
            rejected(profiles, "not an address of a flat node", |w| {
                for index in 0..3 {
                    w["sites"][0][key]["planned"][index]["observer_alias"] = json!("c1");
                }
            });
            rejected(profiles, "local port", |w| {
                w["sites"][0][key]["local_port"] = json!(51820)
            });
            rejected(profiles, "local port", |w| {
                w["sites"][0][key]["local_port"] = json!(40000)
            });
            rejected(profiles, "outside port", |w| {
                w["sites"][0][key]["outside_port"] = json!(51850)
            });
        }
        // The other subject is not a flat node under a NAT profile.
        rejected(&NAT_PROFILES, "not an address of a flat node", |w| {
            let plan = &mut w["sites"][0]["probe_applied"]["planned"];
            plan[1] = json!({"observer_alias": "e1", "dst_addr": "198.18.2.12", "dst_port": 40001});
        });
    }

    #[test]
    fn c4_every_planned_destination_is_observed_with_this_phase_nonce() {
        for (key, profiles) in [
            ("probe_flat", &PROFILES[..]),
            ("probe_applied", &NAT_PROFILES[..]),
        ] {
            rejected(profiles, "has no observation for", |w| {
                w["sites"][0][key]["observations"]
                    .as_array_mut()
                    .unwrap()
                    .remove(1);
            });
            rejected(profiles, "unplanned destination", |w| {
                w["sites"][0][key]["observations"][1]["dst_port"] = json!(40009)
            });
            rejected(profiles, "disagree", |w| {
                let mut copy = w["sites"][0][key]["observations"][0].clone();
                copy["seen_src_port"] = json!(1234);
                w["sites"][0][key]["observations"]
                    .as_array_mut()
                    .unwrap()
                    .push(copy);
            });
            rejected(profiles, "nonce", |w| {
                w["sites"][0][key]["observations"][2]["phase_nonce"] = json!(NONCE)
            });
        }
        // The flat observations offered as the applied ones carry the flat nonce.
        rejected(&NAT_PROFILES, "nonce", |w| {
            let flat = w["sites"][0]["probe_flat"]["observations"].clone();
            w["sites"][0]["probe_applied"]["observations"] = flat;
        });
        // A replayed witness of another run.
        rejected(&PROFILES, "nonce", |w| {
            w["run_nonce"] = json!("ffeeddccbbaa99887766554433221100")
        });
    }

    #[test]
    fn c5_each_filtering_case_is_present_once_aimed_right_and_provably_sent() {
        for (key, profiles) in [
            ("probe_flat", &PROFILES[..]),
            ("probe_applied", &NAT_PROFILES[..]),
        ] {
            for index in 0..4 {
                rejected(profiles, "exactly one required", |w| {
                    w["sites"][0][key]["filtering"]
                        .as_array_mut()
                        .unwrap()
                        .remove(index);
                });
                rejected(profiles, "exactly one datagram", |w| {
                    w["sites"][0][key]["filtering"][index]["datagrams_sent"] = json!(0)
                });
                rejected(profiles, "wrong port", |w| {
                    w["sites"][0][key]["filtering"][index]["to_port"] = json!(2222)
                });
                rejected(profiles, "not sent from a flat node", |w| {
                    w["sites"][0][key]["filtering"][index]["observer_alias"] = json!("c1")
                });
            }
            rejected(profiles, "exactly one required", |w| {
                w["sites"][0][key]["filtering"][1]["case"] = json!("return_exact")
            });
            rejected(profiles, "return_exact does not come", |w| {
                w["sites"][0][key]["filtering"][0]["from_port"] = json!(40003)
            });
            rejected(profiles, "other_port must", |w| {
                w["sites"][0][key]["filtering"][1]["from_port"] = json!(40002)
            });
            rejected(profiles, "other_addr must", |w| {
                w["sites"][0][key]["filtering"][2]["observer_alias"] = json!("r1");
                w["sites"][0][key]["filtering"][2]["from_addr"] = json!("172.20.3.13");
            });
        }
        // Flat: there is no router, so nothing may claim its counter.
        rejected(&PROFILES, "drop counter", |w| {
            w["sites"][0]["probe_flat"]["filtering"][0]["probe_new_drop_before"] = json!(1)
        });
        for profile in NAT_PROFILES {
            let deliveries = Profile::parse(profile).unwrap().deliveries();
            for (index, delivered) in deliveries.iter().enumerate() {
                if *delivered {
                    // A delivered datagram that the router also counted as refused.
                    rejected(&[profile], "drop counter", |w| {
                        w["sites"][0]["probe_applied"]["filtering"][index]["probe_new_drop_after"] =
                            json!(8)
                    });
                } else {
                    // "Not delivered" with the counter unchanged: never arrived.
                    rejected(&[profile], "drop counter", |w| {
                        w["sites"][0]["probe_applied"]["filtering"][index]["probe_new_drop_after"] =
                            json!(7)
                    });
                    // Counted twice: something else hit the counter.
                    rejected(&[profile], "drop counter", |w| {
                        w["sites"][0]["probe_applied"]["filtering"][index]["probe_new_drop_after"] =
                            json!(9)
                    });
                    rejected(&[profile], "drop counter", |w| {
                        w["sites"][0]["probe_applied"]["filtering"][index]["probe_new_drop_before"] =
                            Value::Null
                    });
                    rejected(&[profile], "drop counter", |w| {
                        w["sites"][0]["probe_applied"]["filtering"][index]["probe_new_drop_after"] =
                            json!(6)
                    });
                }
            }
        }
    }

    #[test]
    fn c6_and_control_a_the_flat_probe_is_flat_and_distinguishable() {
        // A flat probe that already shows a NAT is not a control.
        rejected(&PROFILES, "C6 flat probe", |w| {
            w["sites"][0]["probe_flat"]["filtering"][1]["delivered"] = json!(false)
        });
        rejected(&PROFILES, "C6 flat probe", |w| {
            w["sites"][0]["probe_flat"]["observations"][1]["seen_src_port"] = json!(40123)
        });
        rejected(&PROFILES, "C6 flat probe", |w| {
            w["sites"][0]["probe_flat"]["observations"][1]["seen_src_addr"] = json!("172.20.1.11")
        });
        // The rows of each NAT profile reject what the flat site showed.
        for profile in NAT_PROFILES {
            let witness = good(profile);
            let w: Witness = serde_json::from_value(witness).unwrap();
            let mut problems = Vec::new();
            let facts = probe_facts(
                &w,
                &w.topology[0],
                &w.sites[0].probe_flat,
                PHASE_FLAT,
                false,
                &mut problems,
            )
            .unwrap();
            let prof = Profile::parse(profile).unwrap();
            assert!(
                !behaviour_rows(
                    prof,
                    prof.deliveries(),
                    &w.topology[0],
                    &facts,
                    SeenFrom::Public
                )
                .is_empty()
            );
            assert!(
                behaviour_rows(
                    Profile::BaselineLan,
                    Profile::BaselineLan.deliveries(),
                    &w.topology[0],
                    &facts,
                    SeenFrom::Public
                )
                .is_empty()
            );
        }
    }

    /// The label-mismatch check alone would reject `judge("nonsense",
    /// &good("symmetric"))`; a witness that repeats the unknown label gets
    /// past it, so only the profile parse itself can refuse it.
    #[test]
    fn an_unknown_profile_is_rejected_even_when_the_witness_repeats_its_label() {
        let mut witness = good("baseline_lan");
        witness["profile"] = json!("nonsense");
        let problems = judge("nonsense", &witness).expect_err("an unknown profile is rejected");
        assert_eq!(problems.len(), 1, "{problems:#?}");
        assert!(problems[0].contains("unknown NAT profile"), "{problems:#?}");
    }

    /// Control A: the instrument must tell the profile from no NAT. With the
    /// shipped table it can never trip, because C6 already forces a flat probe
    /// to the baseline row and every NAT profile's row differs from it; only a
    /// degenerate table gets a flat probe past the rows. So this feeds one
    /// (every profile delivers every case) and proves the control still
    /// refuses, once per site, with nothing else left to refuse.
    #[test]
    fn control_a_refuses_a_table_that_a_flat_probe_satisfies() {
        fn degenerate(_: Profile) -> [bool; 4] {
            [true; 4]
        }
        let mut witness = good("full_cone");
        for site in 0..2 {
            // The applied probe agrees with the degenerate table.
            let entry = &mut witness["sites"][site]["probe_applied"]["filtering"][3];
            entry["delivered"] = json!(true);
            entry["probe_new_drop_after"] = json!(7);
        }
        // The shipped table refuses the same witness on its rows, not on A.
        let shipped = judge("full_cone", &witness).expect_err("the shipped table refuses it");
        assert!(
            shipped
                .iter()
                .all(|problem| problem.contains("the profile requires")),
            "{shipped:#?}"
        );
        let problems = judge_nat_enforcement_with(
            "full_cone",
            NatPathExpectation::Direct,
            &witness,
            degenerate,
        )
        .expect_err("control A must refuse a probe that cannot tell this NAT from none");
        assert_eq!(problems.len(), 2, "{problems:#?}");
        assert!(
            problems
                .iter()
                .all(|problem| problem.starts_with("control A: ")),
            "{problems:#?}"
        );
        for alias in ["c1", "e1"] {
            assert!(
                problems
                    .iter()
                    .any(|problem| problem.starts_with(&format!("control A: {alias} "))),
                "no control A problem for {alias}: {problems:#?}"
            );
        }
    }

    /// The zero-verified-rows backstop, tested on its own because the judge
    /// cannot reach it (see [`conclude`]).
    #[test]
    fn the_verdict_refuses_an_empty_proof_and_keeps_real_problems() {
        assert_eq!(conclude(Vec::new(), 6), Ok(()));
        assert_eq!(
            conclude(Vec::new(), 0),
            Err(vec![
                "nat_enforcement: no row was verified; an empty proof is a rejection".to_owned()
            ])
        );
        // A run that already has a problem reports it and does not add noise.
        assert_eq!(
            conclude(vec!["C1 sites: x".to_owned()], 0),
            Err(vec!["C1 sites: x".to_owned()])
        );
        assert_eq!(
            conclude(vec!["C1 sites: x".to_owned()], 6),
            Err(vec!["C1 sites: x".to_owned()])
        );
    }

    /// Why the backstop is dead code through the judge: a witness with no
    /// sites at all never reaches it, because C1 refuses first.
    #[test]
    fn a_witness_without_sites_is_refused_by_c1_before_the_backstop_can_matter() {
        for profile in PROFILES {
            let mut witness = good(profile);
            witness["sites"] = json!([]);
            let problems = judge(profile, &witness).expect_err("no sites is a rejection");
            assert!(
                problems
                    .iter()
                    .any(|problem| problem.contains("C1 sites: 0 site entries for c1")),
                "{profile}: {problems:#?}"
            );
            assert!(
                problems
                    .iter()
                    .all(|problem| !problem.contains("no row was verified")),
                "{profile}: {problems:#?}"
            );
        }
    }

    #[test]
    fn c7_the_steps_are_complete_and_in_order() {
        rejected(&PROFILES, "C7 order", |w| {
            w["steps"].as_array_mut().unwrap().remove(0);
        });
        rejected(&PROFILES, "C7 order", |w| {
            let copy = w["steps"][0].clone();
            w["steps"].as_array_mut().unwrap().push(copy);
        });
        rejected(&PROFILES, "does not rise", |w| {
            w["steps"][1]["seq"] = json!(1)
        });
        rejected(&PROFILES, "out of order", |w| {
            let steps = w["steps"].as_array_mut().unwrap();
            let (a, b) = (steps[0]["step"].clone(), steps[1]["step"].clone());
            steps[0]["step"] = b;
            steps[1]["step"] = a;
        });
        rejected(&PROFILES, "guest uptime", |w| {
            w["steps"][1]["guest_uptime_s"] = json!(5)
        });
        rejected(&PROFILES, "guest uptime", |w| {
            w["steps"][1]["guest_uptime_s"] = Value::Null
        });
        rejected(&PROFILES, "C7 order", |w| {
            let steps = w["steps"].as_array_mut().unwrap();
            let start = steps
                .iter()
                .position(|s| s["step"] == "scenario_start")
                .unwrap();
            steps.remove(start);
        });
        // The flow was collected before the scenario ran.
        rejected(&PROFILES, "out of order", |w| {
            let steps = w["steps"].as_array_mut().unwrap();
            let end = steps
                .iter()
                .position(|s| s["step"] == "scenario_end")
                .unwrap();
            let flow = steps
                .iter()
                .position(|s| s["step"] == "flow_collection")
                .unwrap();
            let (a, b) = (steps[end].clone(), steps[flow].clone());
            for (index, mut value, seq) in [(end, b, end), (flow, a, flow)] {
                value["seq"] = json!(seq as u64 + 1);
                steps[index] = value;
            }
        });
        rejected(&NAT_PROFILES, "counters fell", |w| {
            w["sites"][0]["flow"]["counters_after"]["wan_new_drop"] = json!(1)
        });
    }

    #[test]
    fn structure_rows_and_c8_one_namespace() {
        rejected(&NAT_PROFILES, "S structure", |w| {
            w["sites"][0]["structure"]["router_ns"] = json!("absent")
        });
        rejected(&NAT_PROFILES, "S structure", |w| {
            w["sites"][0]["structure"]["overlay_dev_in_root_ns"] = json!(true)
        });
        rejected(&NAT_PROFILES, "S structure", |w| {
            w["sites"][0]["structure"]["overlay_dev_in_router_ns"] = json!(false)
        });
        rejected(&NAT_PROFILES, "route to its peer", |w| {
            w["sites"][0]["structure"]["route_to_peer"] =
                json!("172.20.2.12 dev rustynet-vx0 src 172.20.1.11")
        });
        rejected(&NAT_PROFILES, "route to its peer", |w| {
            w["sites"][0]["structure"]["route_to_peer"] =
                json!("172.20.2.12 via 10.2.12.1 dev rustynet-vxl")
        });
        rejected(&NAT_PROFILES, "route to its peer", |w| {
            w["sites"][0]["structure"]["route_to_peer"] =
                json!("172.20.2.12 via 10.1.11.1 dev enp1s0")
        });
        rejected(&NAT_PROFILES, "ruleset digest", |w| {
            w["sites"][0]["structure"]["ruleset_sha256"] = Value::Null
        });
        for (field, value) in [
            ("ip_forward", json!(0)),
            ("rp_filter", Value::Null),
            ("udp_timeout", Value::Null),
            ("udp_timeout_stream", Value::Null),
            ("lan_mtu", json!(1500)),
        ] {
            rejected(&NAT_PROFILES, "router settings", |w| {
                w["sites"][0]["structure"][field] = value.clone()
            });
        }
        rejected(&NAT_PROFILES, "C8 one namespace", |w| {
            w["sites"][0]["router_ns_id"]["at_flow"] = json!(4026532002u64)
        });
        rejected(&NAT_PROFILES, "C8 one namespace", |w| {
            w["sites"][0]["router_ns_id"]["at_probe"] = json!(4026532002u64)
        });
        rejected(&NAT_PROFILES, "C8 one namespace", |w| {
            w["sites"][0]["router_ns_id"] = Value::Null
        });
        // Baseline: a leaked router from a crashed run is not a baseline.
        let base = &PROFILES[..1];
        rejected(base, "S structure", |w| {
            w["sites"][0]["structure"]["router_ns"] = json!("present")
        });
        rejected(base, "S structure", |w| {
            w["sites"][0]["structure"]["overlay_dev_in_root_ns"] = json!(false)
        });
        rejected(base, "S structure", |w| {
            w["sites"][0]["structure"]["overlay_dev_in_router_ns"] = json!(true)
        });
        rejected(base, "S structure", |w| {
            w["sites"][0]["router_ns_id"] = json!({"at_apply": 1, "at_probe": 1, "at_flow": 1})
        });
        rejected(base, "on-link", |w| {
            w["sites"][0]["structure"]["route_to_peer"] =
                json!("172.20.2.12 via 10.1.11.1 dev rustynet-vx0")
        });
        rejected(base, "on-link", |w| {
            w["sites"][0]["structure"]["route_to_peer"] = json!("172.20.2.12 dev enp1s0")
        });
        rejected(base, "applied probe under baseline", |w| {
            let flat = w["sites"][0]["probe_flat"].clone();
            w["sites"][0]["probe_applied"] = flat;
        });
        rejected(base, "NAT state under baseline", |w| {
            w["sites"][0]["flow"]["conntrack"] = json!([{"dst_addr": "172.20.2.12", "dst_port": 51820, "mapped_addr": "172.20.1.11", "mapped_port": 51820, "assured": true}])
        });
        rejected(base, "NAT state under baseline", |w| {
            w["sites"][0]["flow"]["counters_after"] =
                json!({"lan_out": 1, "wan_in": 1, "wan_new_drop": 0})
        });
    }

    #[test]
    fn behaviour_rows_per_profile() {
        let key = "probe_applied";
        // Seen from the LAN address: the router forwarded without translating.
        rejected(&NAT_PROFILES, "not from its public address", |w| {
            w["sites"][0][key]["observations"][0]["seen_src_addr"] = json!("10.1.11.2")
        });
        // Seen from the other pool's address.
        rejected(&NAT_PROFILES, "not from its public address", |w| {
            w["sites"][0][key]["observations"][1]["seen_src_addr"] = json!("172.20.1.11")
        });
        // A cone whose port was not kept toward one destination.
        rejected(&NAT_PROFILES[..2], "not the local port", |w| {
            w["sites"][0][key]["observations"][2]["seen_src_port"] = json!(43786)
        });
        // A "symmetric" NAT that maps like a cone.
        rejected(&NAT_PROFILES[2..], "at least two to differ", |w| {
            for index in 0..3 {
                w["sites"][0][key]["observations"][index]["seen_src_port"] = json!(51897);
            }
            for index in 0..3 {
                w["sites"][0][key]["filtering"][index]["to_port"] = json!(51897);
            }
        });
        // Delivery contrary to the profile, with a counter that agrees with
        // the delivery claimed (so only the row can catch it).
        for profile in NAT_PROFILES {
            let deliveries = Profile::parse(profile).unwrap().deliveries();
            for (index, delivered) in deliveries.iter().enumerate() {
                rejected(&[profile], "the profile requires", |w| {
                    let entry = &mut w["sites"][0][key]["filtering"][index];
                    entry["delivered"] = json!(!*delivered);
                    entry["probe_new_drop_after"] = json!(if *delivered { 8 } else { 7 });
                });
            }
        }
    }

    #[test]
    fn flow_rows_and_the_peer_view() {
        rejected(&NAT_PROFILES, "not mapped to the site's WAN address", |w| {
            w["sites"][0]["flow"]["conntrack"][0]["mapped_addr"] = json!("10.1.11.2")
        });
        rejected(&NAT_PROFILES, "not mapped to the site's WAN address", |w| {
            w["sites"][0]["flow"]["conntrack"][0]["dst_addr"] = json!("192.168.122.12")
        });
        rejected(&NAT_PROFILES[..2], "was not preserved", |w| {
            w["sites"][0]["flow"]["conntrack"][1]["mapped_port"] = json!(40001)
        });
        rejected(&NAT_PROFILES, "forward counters are missing", |w| {
            w["sites"][0]["flow"]["counters_before"] = Value::Null
        });
        rejected(&NAT_PROFILES, "forwarded no traffic", |w| {
            w["sites"][0]["flow"]["counters_after"]["wan_in"] = json!(9)
        });
        rejected(&NAT_PROFILES, "forwarded no traffic", |w| {
            w["sites"][0]["flow"]["counters_after"]["lan_out"] = json!(10)
        });
        // The remote peer holds an endpoint the site's NAT never mapped.
        rejected(&PROFILES, "is not a mapping", |w| {
            w["peer_view"][0]["endpoint_seen"] = json!("192.168.122.11:51820")
        });
        rejected(&PROFILES, "is not a mapping", |w| {
            w["peer_view"][0]["endpoint_seen"] = json!("172.20.1.11:40778")
        });
        // A mapping toward another peer does not prove this peer's view.
        rejected(&NAT_PROFILES, "is not a mapping", |w| {
            w["sites"][0]["flow"]["conntrack"][0]["dst_addr"] = json!("172.20.4.14")
        });
        rejected(&PROFILES, "not an IPv4 address and port", |w| {
            w["peer_view"][0]["endpoint_seen"] = json!("c1")
        });
        rejected(&PROFILES, "holds no endpoint", |w| {
            w["peer_view"][0]["endpoint_seen"] = Value::Null
        });
        rejected(&PROFILES, "C9 flow", |w| {
            w["peer_view"].as_array_mut().unwrap().remove(1);
        });
        rejected(&PROFILES, "C9 flow", |w| {
            let copy = w["peer_view"][1].clone();
            w["peer_view"].as_array_mut().unwrap().push(copy);
        });
        rejected(&PROFILES, "C9 flow", |w| {
            w["peer_view"].as_array_mut().unwrap().push(json!({"observer_alias": "zz", "subject_alias": "c1", "endpoint_seen": Value::Null}));
        });
    }

    #[test]
    fn the_path_expectation_decides_which_peer_must_hold_the_endpoint() {
        for profile in PROFILES {
            let direct = good(profile);
            // Relay expected: the relay must hold the endpoint, and the
            // accepted direct witness has none there.
            let problems =
                judge_nat_enforcement(profile, NatPathExpectation::Relay, &direct).unwrap_err();
            assert!(
                problems.iter().any(|p| p.contains("r1 holds no endpoint")),
                "{problems:#?}"
            );
            // No path expected: no peer needs one, and a counter that did
            // not grow is not a rejection.
            let mut idle = good(profile);
            for index in [0, 3] {
                idle["peer_view"][index]["endpoint_seen"] = Value::Null;
            }
            if profile != "baseline_lan" {
                idle["sites"][0]["flow"]["counters_after"] =
                    idle["sites"][0]["flow"]["counters_before"].clone();
            }
            assert_eq!(
                judge_nat_enforcement(profile, NatPathExpectation::NoPath, &idle),
                Ok(()),
                "{profile}"
            );
            assert!(
                judge_nat_enforcement(profile, NatPathExpectation::Direct, &idle).is_err(),
                "{profile}"
            );
            // Relay expected and no relay in the topology.
            let mut no_relay = good(profile);
            no_relay["topology"][2]["role"] = json!("entry");
            let problems =
                judge_nat_enforcement(profile, NatPathExpectation::Relay, &no_relay).unwrap_err();
            assert!(
                problems.iter().any(|p| p.contains("no relay node")),
                "{problems:#?}"
            );
        }
        // Relay path, relay holds the mapped endpoint of both sites.
        let mut relayed = good("symmetric");
        for (index, mapped) in [
            (0, Value::Null),
            (1, json!("198.18.1.11:40778")),
            (3, Value::Null),
            (4, json!("198.18.2.12:40778")),
        ] {
            relayed["peer_view"][index]["endpoint_seen"] = mapped;
        }
        assert_eq!(
            judge_nat_enforcement("symmetric", NatPathExpectation::Relay, &relayed),
            Ok(())
        );
    }

    #[test]
    fn gaps_a_looser_check_would_leave_open() {
        // A fifth filtering entry under a case name the judge does not know.
        for (key, profiles) in [
            ("probe_flat", &PROFILES[..]),
            ("probe_applied", &NAT_PROFILES[..]),
        ] {
            rejected(profiles, "must hold exactly", |w| {
                let mut extra = w["sites"][0][key]["filtering"][0].clone();
                extra["case"] = json!("bogus");
                w["sites"][0][key]["filtering"]
                    .as_array_mut()
                    .unwrap()
                    .push(extra);
            });
        }
        // A digest field that is present and is not a digest.
        rejected(&NAT_PROFILES, "ruleset digest", |w| {
            w["sites"][0]["structure"]["ruleset_sha256"] = json!("not-a-digest")
        });
        // The second site is judged like the first.
        rejected(&NAT_PROFILES, "e1 case other_addr", |w| {
            let entry = &mut w["sites"][1]["probe_applied"]["filtering"][2];
            let delivered = entry["delivered"].as_bool().unwrap();
            entry["delivered"] = json!(!delivered);
            entry["probe_new_drop_after"] = json!(if delivered { 8 } else { 7 });
        });
        rejected(&PROFILES, "S structure: e1", |w| {
            w["sites"][1]["structure"]["route_to_peer"] = json!("172.20.1.11 dev enp1s0")
        });
    }

    #[test]
    fn the_expected_path_table() {
        use NatPathExpectation::{Direct, NoPath, Relay};
        let direct = "cross_network_direct_remote_exit";
        let relay = "cross_network_relay_remote_exit";
        let roam = "cross_network_failback_roaming";
        let soak = "cross_network_remote_exit_soak";
        for profile in PROFILES {
            let symmetric = profile == "symmetric";
            // Relay is the claim only where direct is impossible.
            assert_eq!(
                nat_path_expectation(relay, profile),
                symmetric.then_some(Relay),
                "{profile}"
            );
            assert_eq!(
                nat_path_expectation(direct, profile),
                Some(if symmetric { NoPath } else { Direct })
            );
            assert_eq!(
                nat_path_expectation(soak, profile),
                (!symmetric).then_some(Direct)
            );
            assert_eq!(
                nat_path_expectation(roam, profile),
                (profile == "baseline_lan").then_some(Direct)
            );
            assert_eq!(nat_path_expectation("cross_network_made_up", profile), None);
        }
        for profile in ["double_nat_cgnat", "made_up", "", "Symmetric"] {
            for suite in [direct, relay, roam, soak] {
                assert_eq!(
                    nat_path_expectation(suite, profile),
                    None,
                    "{suite} {profile}"
                );
            }
        }
    }

    /// A relay remote-exit pass under a cone profile, or under a baseline label
    /// that carries a witness, cannot be judged: under those profiles direct is
    /// possible, so "relayed because direct is impossible" is not the claim the
    /// run made. A witness that is complete and relayed in every row is still
    /// refused there, and accepted under `symmetric`.
    #[test]
    fn a_relay_pass_is_judged_only_where_direct_is_impossible() {
        let context = |profile: &str, witness: Value| {
            let mut map = serde_json::Map::new();
            map.insert("nat_profile".to_owned(), json!(profile));
            map.insert("nat_enforcement".to_owned(), witness);
            map
        };
        let relay = "cross_network_relay_remote_exit";
        let relayed = |profile: &str| {
            let port = if profile == "symmetric" { 40778 } else { 51820 };
            let mut w = good(profile);
            for (index, mapped) in [
                (0, Value::Null),
                (1, json!(format!("198.18.1.11:{port}"))),
                (3, Value::Null),
                (4, json!(format!("198.18.2.12:{port}"))),
            ] {
                w["peer_view"][index]["endpoint_seen"] = mapped;
            }
            w
        };
        assert_eq!(
            nat_witness_problems(relay, &context("symmetric", relayed("symmetric"))),
            Vec::<String>::new()
        );
        for profile in ["full_cone", "port_restricted_cone", "baseline_lan"] {
            // The witness itself is sound: judged as a relay witness it holds.
            if profile != "baseline_lan" {
                assert_eq!(
                    judge_nat_enforcement(profile, NatPathExpectation::Relay, &relayed(profile)),
                    Ok(()),
                    "{profile}"
                );
            }
            let problems = nat_witness_problems(relay, &context(profile, relayed(profile)));
            assert_eq!(problems.len(), 1, "{profile}: {problems:#?}");
            assert!(
                problems[0].contains("no defined expected path"),
                "{profile}: {problems:#?}"
            );
        }
    }

    #[test]
    fn a_pass_needs_a_judged_witness_for_every_label_but_plain_baseline() {
        let context = |profile: &str, witness: Option<Value>| {
            let mut map = serde_json::Map::new();
            map.insert("nat_profile".to_owned(), json!(profile));
            if let Some(witness) = witness {
                map.insert("nat_enforcement".to_owned(), witness);
            }
            map
        };
        let direct = "cross_network_direct_remote_exit";
        let relay = "cross_network_relay_remote_exit";
        // Baseline without a witness: accepted for now. With one: judged.
        assert!(nat_witness_problems(direct, &context("baseline_lan", None)).is_empty());
        assert!(
            nat_witness_problems(direct, &context("baseline_lan", Some(good("baseline_lan"))))
                .is_empty()
        );
        assert!(
            !nat_witness_problems(direct, &context("baseline_lan", Some(good("full_cone"))))
                .is_empty()
        );
        assert!(
            !nat_witness_problems(direct, &context("baseline_lan", Some(json!({})))).is_empty()
        );
        for profile in NAT_PROFILES {
            // The label alone.
            for suite in [direct, relay] {
                let problems = nat_witness_problems(suite, &context(profile, None));
                assert_eq!(problems.len(), 1, "{problems:#?}");
                assert!(problems[0].contains("nat_profile"), "{problems:#?}");
            }
            // An empty object is not a witness.
            assert!(!nat_witness_problems(relay, &context(profile, Some(json!({})))).is_empty());
        }
        // A judged witness is accepted where the expected path is defined.
        for profile in ["full_cone", "port_restricted_cone"] {
            assert!(
                nat_witness_problems(direct, &context(profile, Some(good(profile)))).is_empty()
            );
            // The relay suite reads the same witness against the relay path.
            assert!(
                !nat_witness_problems(relay, &context(profile, Some(good(profile)))).is_empty()
            );
            // No defined expectation: not judged, rejected.
            let problems = nat_witness_problems(
                "cross_network_failback_roaming",
                &context(profile, Some(good(profile))),
            );
            assert!(
                problems[0].contains("no defined expected path"),
                "{problems:#?}"
            );
        }
        // No-path cell: no pass shape exists yet, even with a witness.
        let problems = nat_witness_problems(direct, &context("symmetric", Some(good("symmetric"))));
        assert!(problems[0].contains("no pass shape"), "{problems:#?}");
        // Labels with no rules at all.
        for profile in ["double_nat_cgnat", "made_up", "", " "] {
            assert!(
                !nat_witness_problems(relay, &context(profile, Some(good("symmetric")))).is_empty(),
                "{profile:?}"
            );
            assert!(
                !nat_witness_problems(relay, &context(profile, None)).is_empty(),
                "{profile:?}"
            );
        }
        assert_eq!(
            nat_witness_run_nonce(&context("full_cone", Some(good("full_cone")))).as_deref(),
            Some(NONCE)
        );
        assert_eq!(nat_witness_run_nonce(&context("full_cone", None)), None);
    }

    #[test]
    fn the_phase_nonce_is_bound_to_run_and_phase() {
        let flat = nat_phase_nonce(NONCE, PHASE_FLAT);
        assert!(is_lower_hex(&flat, 32));
        assert_ne!(flat, nat_phase_nonce(NONCE, PHASE_APPLIED));
        assert_ne!(
            flat,
            nat_phase_nonce("ffeeddccbbaa99887766554433221100", PHASE_FLAT)
        );
        assert_eq!(flat, nat_phase_nonce(NONCE, PHASE_FLAT));
    }

    #[test]
    fn more_gaps_a_looser_check_would_leave_open() {
        // Everything inside the witness fits the profile asked for; only the
        // witness's own label names another one.
        for profile in PROFILES {
            for other in PROFILES {
                if other == profile {
                    continue;
                }
                let mut witness = good(profile);
                witness["profile"] = json!(other);
                let problems = judge(profile, &witness).unwrap_err();
                assert!(
                    problems
                        .iter()
                        .any(|p| p.contains("witness is for profile")),
                    "{problems:#?}"
                );
            }
        }
        // A step the judge does not know, recorded after the known ones.
        rejected(&PROFILES, "steps recorded", |w| {
            let steps = w["steps"].as_array_mut().unwrap();
            let seq = steps.len() as u64 + 1;
            steps
                .push(json!({"seq": seq, "step": "bogus", "alias": "c1", "guest_uptime_s": 99999}));
        });
        // The subject observing itself, on its own addresses. Under
        // baseline_lan the subject is a flat node, so only the "other than
        // the subject" half of the rule can refuse it.
        rejected(&PROFILES, "not an address of a flat node", |w| {
            for (index, addr) in ["172.20.1.11", "198.18.1.11", "172.20.1.11"]
                .iter()
                .enumerate()
            {
                let planned = &mut w["sites"][0]["probe_flat"]["planned"][index];
                planned["observer_alias"] = json!("c1");
                planned["dst_addr"] = json!(addr);
            }
        });
    }

    // Two peer_view rows for one (observer, subject) pair that disagree on
    // the mapped endpoint: the per-pair "exactly one" check must refuse this
    // and NAME the pair. The total-count backstop alone ("N peer_view
    // entries, exactly M expected") does not mention the pair, so a check
    // that quietly accepted the duplicate would pass every assertion that
    // only looks for the "C9 flow" prefix.
    #[test]
    fn more_gaps_two_contradictory_peer_view_rows_for_one_pair_are_refused() {
        for profile in PROFILES {
            let mut witness = good(profile);
            let mut contradictory = witness["peer_view"][0].clone();
            contradictory["endpoint_seen"] = json!("172.20.9.9:40000");
            witness["peer_view"]
                .as_array_mut()
                .expect("peer_view is an array")
                .push(contradictory);
            let problems = judge(profile, &witness).unwrap_err();
            assert!(
                problems.iter().any(|problem| {
                    problem
                        .contains("2 peer_view entries for observer e1 of c1, exactly one required")
                }),
                "{profile}: expected the per-pair problem naming the pair, got {problems:#?}"
            );
        }
    }

    // Zero peer_view rows for a REQUIRED pair: under the direct expectation
    // the exit must have observed the client, so removing its row must be
    // refused naming that pair (the existing remove test drops the relay's
    // optional row; this one drops a row the profile actually needs).
    #[test]
    fn more_gaps_zero_peer_view_rows_for_a_required_pair_are_refused() {
        for profile in PROFILES {
            let mut witness = good(profile);
            witness["peer_view"]
                .as_array_mut()
                .expect("peer_view is an array")
                .remove(0);
            let problems = judge(profile, &witness).unwrap_err();
            assert!(
                problems.iter().any(|problem| {
                    problem
                        .contains("0 peer_view entries for observer e1 of c1, exactly one required")
                }),
                "{profile}: expected the per-pair problem naming the required pair, got {problems:#?}"
            );
        }
    }

    /// The device names and the forwarded range are the vxlan substrate's;
    /// this module must compile without `vm-lab`, so it pins them by text.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn device_names_and_forward_range_match_the_vxlan_substrate() {
        let substrate = include_str!("vm_lab/orchestrator/stage/cross_network/substrate.rs");
        for line in [
            format!("pub const VXLAN_LINK_NAME: &str = \"{OVERLAY_DEV}\";"),
            format!("pub const VXLAN_SITE_LAN_IF: &str = \"{SITE_LAN_DEV}\";"),
            format!(
                "pub const NAT_WAN_UDP_PORTS: &str = \"{NAT_FORWARD_PORT_FIRST}-{NAT_FORWARD_PORT_LAST}\";"
            ),
        ] {
            assert!(substrate.contains(&line), "substrate no longer has: {line}");
        }
    }
}
