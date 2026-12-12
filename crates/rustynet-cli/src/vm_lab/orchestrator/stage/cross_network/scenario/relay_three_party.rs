//! `cross_network_relay_remote_exit` as a three-party claim, for the vxlan
//! substrate under a NAT profile.
//!
//! # What this proves
//!
//! The client reaches the exit's internet over a RELAYED WireGuard path because
//! no direct path exists between their two NATed sites. Three parties: the
//! client (site A, behind a router), the exit (site B, behind another router)
//! and the relay, a third flat node that hosts the relay service and is NOT a
//! WireGuard hop. The client's exit is the EXIT; the relay is assigned nothing,
//! advertises no route and carries no `exit_server` capability. (The original
//! stage, kept in [`super::relay_remote_exit`] for the two scenarios that
//! compose it as a baseline, made the relay the client's exit and chained it
//! to the final exit; on a flat overlay that proves nothing about a relay: the
//! daemon simply found a fresh direct handshake, katana-xnet-1550..1553.)
//!
//! # The assertions (all required)
//!
//! * (a) `client_path_is_relayed`: the client's netcheck says `relay_active`,
//!   `path_live_proven=true`, `relay_session_state=live`, and its status says
//!   the EXIT is its selected exit. The client's path is read after the
//!   forced-traffic window until it shows that, at most `RELAYED_PATH_READS`
//!   times, 5 s apart (a relayed handshake lands a few seconds after the
//!   window; one early reading is not a verdict). A path that never shows it
//!   fails here with the last reading in the report. For this to be possible
//!   at all the relay is NOT a managed peer of the client or the exit
//!   (`RelayShape::allow_spec`): its own daemon has no relay client, so a
//!   session toward it can never pair, and a daemon is `relay_active` only
//!   when every one of its programmed peers is live.
//! * (b) `client_exit_endpoint_is_the_relay`: the endpoint the client's daemon
//!   programmed for the exit is the relay's transit alias with a port inside
//!   the range the relay allocates (read from the relay guest), never the
//!   relay CONTROL port and never an address of the exit. A control port
//!   programmed as a WireGuard endpoint (dossier A.6) fails here.
//! * (c) `exit_datagrams_arrive_through_the_relay`: across a window with
//!   traffic forced through the tunnel, the exit's router counted no
//!   forwarded datagram from the client's own addresses and at least one from
//!   the relay's transit alias.
//! * (d) `relay_sessions_come_from_the_sites`: the relay's journal since the
//!   stage began shows sessions established from the client's and the exit's
//!   transit aliases, and from no other address.
//! * (e) The in-run negative control is [`negative_control`]: the NAT bracket
//!   runs it after both sites are back to flat, and the SAME pair must then be
//!   `direct_active`. If it is not, the relayed result is not attributable to
//!   the NAT and the stage FAILS (the lab is broken).
//! * `relay_is_not_an_exit` and `final_exit_serves`: the relay serves no exit
//!   route and the exit does. The relay node was the chain hop of earlier
//!   stages of the same run and its daemon restores their default-route
//!   advertisement on every start, so provisioning retracts one it still serves
//!   (`withdraw_default_route`) before the window; the check itself still reads
//!   the relay's own status after the window.
//!
//! Plus what every remote-exit stage keeps: leak resistance, the narrow
//! server-IP bypass, the topology heuristic, the route through the tunnel and
//! no plaintext passphrase files.
//!
//! # What is not here
//!
//! This stage only RUNS inside the NAT bracket
//! ([`super::super::nat_bracket`]): the bracket applies `symmetric` with the two
//! counters installed on the exit's router, judges the NAT witness, resets the
//! sites, runs the control and restores the direct baseline. So a failure here
//! does not restore the baseline itself; the bracket always does, with the
//! management addresses, and doing it here with overlay addresses while the
//! sites are still behind their routers would be wrong. Under any profile but
//! `symmetric` it refuses before the first command: a relayed path is not the
//! claim where a direct one is possible.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use super::super::nat_witness::{peer_endpoint_from_status, read_router_counter};
use super::super::substrate::{
    NAT_COUNTER_DIRECT_FROM_PEER, NAT_COUNTER_RELAY_FORWARDED, NetLeafRunner, RelayCounters,
    transit_alias_ip,
};
use super::host::ScenarioHost;
use super::provisioning::{self, LabContext, during};
use super::relay_remote_exit::{
    Artifacts, BYPASS_LOG_FILE, BYPASS_REPORT_FILE, RelayShape, TRUST_SUMMARY_FILE, finish,
    provision_shape, record_bypass_verdicts, reissue_relay_token_spools,
};
use super::remote_exit_common::write_trust_summary;
use super::{
    Checks, ScenarioInputs, ScenarioNode, ScenarioOutcome, WIREGUARD_PORT, capture_peer_endpoints,
    capture_root, capture_root_allow_failure, client_exit_selected, exit_serving_route, netcheck,
    no_plaintext_passphrase_check, path_proven_direct, path_proven_relay, relay_session_live,
    route_via_rustynet, signed_state_healthy, status, wait_for_daemon_socket,
};

/// The suite name the report carries: the same suite as the original stage.
pub const SUITE: &str = super::relay_remote_exit::SUITE;

/// The one NAT profile under which a relayed path is the claim (dossier
/// natproof-vxlan 9.4): under the cone profiles a direct path is possible.
pub const RELAY_PROFILE: &str = "symmetric";

/// The report's check names, aggregate first.
pub const CHECKS: &[&str] = &[
    "relay_remote_exit_success",
    "remote_exit_no_underlay_leak",
    "remote_exit_server_ip_bypass_is_narrow",
    "cross_network_topology_heuristic",
    "client_path_is_relayed",
    "client_exit_endpoint_is_the_relay",
    "exit_datagrams_arrive_through_the_relay",
    "relay_sessions_come_from_the_sites",
    "relay_is_not_an_exit",
    "final_exit_serves",
    "client_route_via_rustynet0",
    "no_plaintext_passphrase_files",
];

/// What `relay_remote_exit_success` aggregates.
const STEADY_STATE_CHECKS: &[&str] = &[
    "client_path_is_relayed",
    "client_exit_endpoint_is_the_relay",
    "exit_datagrams_arrive_through_the_relay",
    "relay_sessions_come_from_the_sites",
    "relay_is_not_an_exit",
    "final_exit_serves",
    "client_route_via_rustynet0",
    "no_plaintext_passphrase_files",
    "cross_network_topology_heuristic",
];

/// Remote path of the relay's environment file; a range set there overrides
/// the unit's.
const RELAY_ENV_FILE: &str = "/etc/default/rustynet-relay";
/// The relay's systemd unit.
const RELAY_UNIT: &str = "rustynet-relay";
/// The environment variable that carries the relay's allocation range.
const RELAY_RANGE_VAR: &str = "RUSTYNET_RELAY_PORT_RANGE";
/// Pings that force traffic through the tunnel, and the gap between them. 20
/// pings 3 s apart last about a minute, at least two WireGuard keepalive
/// periods (ESTIMATED: the keepalive period is not read from the guest).
const FORCED_PINGS: &str = "20";
const FORCED_PING_GAP_SECS: &str = "3";
/// Where the forced traffic goes. It only has to enter the tunnel; no reply is
/// required.
const FORCED_TRAFFIC_TARGET: &str = "1.1.1.1";
/// Lines of the relay journal read, so the read itself is bounded.
const RELAY_JOURNAL_LINES: &str = "2000";
/// How often, and how long, the control polls for the direct path.
const CONTROL_ATTEMPTS: u32 = 24;
const CONTROL_POLL: Duration = Duration::from_secs(5);
/// How the stage waits for the client's relayed path after the forced-traffic
/// window: at most [`RELAYED_PATH_READS`] readings, [`RELAYED_PATH_POLL`] apart.
///
/// A relayed handshake needs a moment after the last relay session
/// (re-)establishment, and the stage used to read once, right after the
/// window. katana-xnet-1570 (MEASURED): the netcheck read at 09:12:35 showed
/// no live peer (`relay_handshake_unproven`); the handshake completed at
/// 09:12:43, 8 s later and 10 s after the last re-hello of both nodes. A
/// WireGuard initiation is retried about every 5 s (READ from the protocol,
/// not measured here), hence the 5 s interval. Six readings are five waits:
/// 25 s of sleeping plus the guest commands of each round (ESTIMATED at 3 s,
/// not measured), so the last reading lands about 40 s after the window: four
/// times the lag 1570 showed, and inside the 120 s life of the relay tokens
/// minted 69 s before the first reading (MEASURED, 1570: minted 09:11:26, first
/// read 09:12:35). A longer wait would read a path whose own tokens had
/// expired; the answer to a path that is later than that is a fresh token
/// generation, not a longer wait.
pub(super) const RELAYED_PATH_READS: u32 = 6;
const RELAYED_PATH_POLL: Duration = Duration::from_secs(5);
/// One packet between two readings, so a WireGuard initiation is pending
/// while the relay sessions settle: the same traffic the window forces.
const RELAYED_PATH_NUDGE: [&str; 7] = ["ping", "-n", "-c", "1", "-W", "1", FORCED_TRAFFIC_TARGET];

/// The addresses the assertions compare against, all derived from the overlay
/// addresses the scenario runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    pub client_overlay: Ipv4Addr,
    pub exit_overlay: Ipv4Addr,
    pub client_transit: Ipv4Addr,
    pub exit_transit: Ipv4Addr,
}

impl Facts {
    /// The scenario runs on the overlay addresses under NAT; anything else is
    /// refused rather than guessed.
    pub fn from_inputs(inputs: &ScenarioInputs<'_>) -> Result<Self, String> {
        let parse = |label: &str, address: &str| -> Result<Ipv4Addr, String> {
            address.parse().map_err(|_| {
                format!(
                    "the relayed-path stage runs on overlay addresses; the {label} address \
                     {address:?} is not an IPv4 literal"
                )
            })
        };
        let client_overlay = parse("client", &inputs.client.address)?;
        let exit_overlay = parse("exit", &inputs.exit.address)?;
        Ok(Self {
            client_overlay,
            exit_overlay,
            client_transit: transit_alias_ip(client_overlay),
            exit_transit: transit_alias_ip(exit_overlay),
        })
    }
}

/// The relay stage's two counters for the EXIT's router: datagrams forwarded
/// from the client's own public addresses (a direct path) and from the relay's
/// transit alias (a relayed one).
pub fn exit_relay_counters(
    client_overlay: Ipv4Addr,
    relay_overlay: Ipv4Addr,
) -> Result<RelayCounters, String> {
    RelayCounters::new(
        vec![client_overlay, transit_alias_ip(client_overlay)],
        transit_alias_ip(relay_overlay),
    )
}

// ───────────────────────────── pure assertions ─────────────────────────────

/// The relay's allocation range from `systemctl show -p Environment <unit>`:
/// one `Environment=` line of `NAME=value` words. Absent, repeated, unreadable
/// or inverted is an error; there is no default, because assertion (b) would
/// then pass against a range nobody read.
pub fn parse_relay_port_range(show_output: &str) -> Result<(u16, u16), String> {
    let lines: Vec<&str> = show_output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Environment="))
        .collect();
    let [line] = lines.as_slice() else {
        return Err(format!(
            "expected exactly one Environment= line from systemctl show, found {}",
            lines.len()
        ));
    };
    let prefix = format!("{RELAY_RANGE_VAR}=");
    let values: Vec<&str> = line
        .split_whitespace()
        .map(|word| word.trim_matches('"'))
        .filter_map(|word| word.strip_prefix(prefix.as_str()))
        .collect();
    let [value] = values.as_slice() else {
        return Err(format!(
            "{RELAY_RANGE_VAR} appears {} times in the relay unit's environment, exactly one \
             required",
            values.len()
        ));
    };
    let (start, end) = value
        .split_once('-')
        .ok_or_else(|| format!("{RELAY_RANGE_VAR}={value:?} is not START-END"))?;
    let parse = |text: &str| -> Result<u16, String> {
        text.parse()
            .map_err(|_| format!("{RELAY_RANGE_VAR}={value:?}: {text:?} is not a port"))
    };
    let (start, end) = (parse(start)?, parse(end)?);
    if start == 0 || start > end {
        return Err(format!("{RELAY_RANGE_VAR}={value:?} is not a usable range"));
    }
    Ok((start, end))
}

/// Whether the relay's environment file sets the range (and so overrides the
/// unit's `Environment=`): then the unit's value is not what the relay uses
/// and the stage refuses to assert against it.
pub fn env_file_overrides_the_range(env_file: &str) -> bool {
    env_file.lines().any(|line| {
        line.trim()
            .trim_start_matches("export ")
            .trim_start()
            .starts_with(&format!("{RELAY_RANGE_VAR}="))
    })
}

/// A relay transport endpoint `<ip>:<port>` as the resolver prints it.
pub fn parse_transport_endpoint(endpoint: &str) -> Result<SocketAddrV4, String> {
    endpoint
        .parse()
        .map_err(|_| format!("relay transport endpoint {endpoint:?} is not an IPv4 ip:port"))
}

/// Assertion (b): the client's programmed endpoint for the exit is the relay.
///
/// `exit_addrs` are the exit's own addresses; an endpoint on any of them is a
/// direct path whatever else is true. The relay CONTROL port is named on its
/// own because that is the shape of the bug this assertion exists for: the
/// control address programmed as a WireGuard endpoint.
pub fn relay_endpoint_programmed(
    client_status: &str,
    exit_node_id: &str,
    relay: SocketAddrV4,
    relay_range: (u16, u16),
    exit_addrs: &[Ipv4Addr],
) -> Result<SocketAddrV4, String> {
    let endpoint = peer_endpoint_from_status(client_status, exit_node_id)?.ok_or_else(|| {
        format!("the client's daemon holds no endpoint for the exit {exit_node_id}")
    })?;
    if exit_addrs.contains(endpoint.ip()) {
        return Err(format!(
            "the client's endpoint for the exit is {endpoint}, an address of the exit itself: \
             the path is direct"
        ));
    }
    if *endpoint.ip() == *relay.ip() && endpoint.port() == relay.port() {
        return Err(format!(
            "the client's endpoint for the exit is the relay CONTROL address {endpoint}, \
             programmed as a WireGuard endpoint"
        ));
    }
    if endpoint.ip() != relay.ip() {
        return Err(format!(
            "the client's endpoint for the exit is {endpoint}, not the relay's transit alias {}",
            relay.ip()
        ));
    }
    let (start, end) = relay_range;
    if !(start..=end).contains(&endpoint.port()) {
        return Err(format!(
            "the client's endpoint for the exit is {endpoint}: its port is outside the \
             relay's allocation range {start}-{end}"
        ));
    }
    Ok(endpoint)
}

/// Assertion (c): the exit's router counters across the traffic window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterWindow {
    pub direct_before: u64,
    pub direct_after: u64,
    pub relay_before: u64,
    pub relay_after: u64,
}

impl CounterWindow {
    /// No datagram from the client's own addresses, at least one from the
    /// relay. A counter that went down (the ruleset was rebuilt under the
    /// window) cannot be read as a delta and is an error.
    pub fn verdict(&self) -> Result<(), String> {
        let delta = |name: &str, before: u64, after: u64| -> Result<u64, String> {
            after.checked_sub(before).ok_or_else(|| {
                format!("the {name} counter went from {before} down to {after} during the window")
            })
        };
        let direct = delta("direct_from_peer", self.direct_before, self.direct_after)?;
        let relayed = delta("relay_forwarded", self.relay_before, self.relay_after)?;
        if direct != 0 {
            return Err(format!(
                "the exit's router forwarded {direct} datagram(s) straight from the client's \
                 own addresses during the window: the path is not relay-only"
            ));
        }
        if relayed == 0 {
            return Err(
                "the exit's router forwarded no datagram from the relay during the window: \
                 nothing proves the traffic went through the relay"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// The argv that reads the relay's journal since `since_epoch` (seconds on the
/// relay guest's own clock): at most [`RELAY_JOURNAL_LINES`] lines, oldest
/// first. Assertion (d) below and the NAT witness collector (`nat_witness`,
/// the relay's view of each site) both read the relay's sessions through this
/// argv and [`parse_relay_sessions`], so they cannot disagree about which
/// lines were read or how.
pub fn relay_journal_argv(since_epoch: u64) -> Vec<String> {
    vec![
        "journalctl".to_owned(),
        "-u".to_owned(),
        RELAY_UNIT.to_owned(),
        "--since".to_owned(),
        format!("@{since_epoch}"),
        "--lines".to_owned(),
        RELAY_JOURNAL_LINES.to_owned(),
        "--no-pager".to_owned(),
    ]
}

/// One `session established` line of the relay journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelaySession {
    /// Where the hello came from, as the relay saw it.
    pub from: SocketAddrV4,
    /// The port the relay allocated.
    pub port: u16,
}

/// The sessions in a relay journal excerpt. The relay prints
/// `session established: [aa, bb, cc, dd] -> port <port> from <ip>:<port>`
/// (`rustynet-relay` `main.rs`, from source: the grammar was not read from a
/// guest). A line that names a session and cannot be read is an error, never
/// skipped.
pub fn parse_relay_sessions(journal: &str) -> Result<Vec<RelaySession>, String> {
    const MARKER: &str = "session established:";
    let mut sessions = Vec::new();
    for line in journal.lines() {
        let Some(at) = line.find(MARKER) else {
            continue;
        };
        let bad = |why: &str| {
            format!(
                "unreadable relay session line ({why}): {:?}",
                line.chars().take(160).collect::<String>()
            )
        };
        let rest = &line[at + MARKER.len()..];
        let (_, after_port) = rest.split_once("-> port ").ok_or_else(|| bad("no port"))?;
        let (port_text, from_text) = after_port
            .split_once(" from ")
            .ok_or_else(|| bad("no source"))?;
        sessions.push(RelaySession {
            port: port_text
                .trim()
                .parse()
                .map_err(|_| bad("port is not a number"))?,
            from: from_text
                .trim()
                .parse()
                .map_err(|_| bad("source is not an IPv4 ip:port"))?,
        });
    }
    Ok(sessions)
}

/// Assertion (d): at least one session from each site's transit alias, none
/// from anywhere else (a management address or a LAN address means a path
/// outside the NAT), and every allocated port inside the relay's range. The
/// journal carries no peer, so "one per peer" cannot be counted; what it can
/// show is who asked.
pub fn sessions_come_from_the_sites(
    sessions: &[RelaySession],
    facts: &Facts,
    relay_range: (u16, u16),
) -> Result<(), String> {
    for session in sessions {
        let source = *session.from.ip();
        if source != facts.client_transit && source != facts.exit_transit {
            return Err(format!(
                "a relay session was established from {}, which is neither the client's nor \
                 the exit's transit alias",
                session.from
            ));
        }
        if !(relay_range.0..=relay_range.1).contains(&session.port) {
            return Err(format!(
                "a relay session was allocated port {}, outside the range {}-{}",
                session.port, relay_range.0, relay_range.1
            ));
        }
    }
    for (label, transit) in [
        ("client", facts.client_transit),
        ("exit", facts.exit_transit),
    ] {
        if !sessions.iter().any(|session| *session.from.ip() == transit) {
            return Err(format!(
                "the relay journal shows no session from the {label}'s transit alias {transit}"
            ));
        }
    }
    Ok(())
}

/// Assertion (e), the verdict half: with the NAT removed the SAME pair is
/// `direct_active` with a live proof, the client's endpoint for the exit is
/// the exit's overlay address on the WireGuard port, and the exit's endpoint
/// table holds the client's overlay address.
pub fn direct_control_verdict(
    facts: &Facts,
    exit_node_id: &str,
    client_netcheck: &str,
    client_status: &str,
    exit_endpoints: &str,
) -> Result<(), String> {
    if !path_proven_direct(client_netcheck) {
        return Err("the client's path is not direct_active with a live proof".to_owned());
    }
    match peer_endpoint_from_status(client_status, exit_node_id)? {
        None => return Err("the client holds no endpoint for the exit".to_owned()),
        Some(endpoint)
            if *endpoint.ip() == facts.exit_overlay && endpoint.port() == WIREGUARD_PORT => {}
        Some(endpoint) => {
            return Err(format!(
                "the client's endpoint for the exit is {endpoint}, expected {}:{WIREGUARD_PORT}",
                facts.exit_overlay
            ));
        }
    }
    let sees_client = exit_endpoints.lines().any(|line| {
        line.trim()
            .parse::<SocketAddrV4>()
            .is_ok_and(|endpoint| *endpoint.ip() == facts.client_overlay)
    });
    if !sees_client {
        return Err(format!(
            "the exit's endpoint table holds no endpoint on the client's overlay address {}",
            facts.client_overlay
        ));
    }
    Ok(())
}

// ───────────────────────────── the stage ─────────────────────────────

/// Run the three-party relay stage. Only the NAT bracket calls this, under
/// `symmetric`.
pub fn run(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
) -> ScenarioOutcome {
    let mut checks = Checks::new();
    checks.declare(CHECKS);
    let mut path_status_line = None;
    let mut entry_status_line = None;
    let mut artifacts = Artifacts::default();
    match execute(
        host,
        inputs,
        lab,
        &mut checks,
        &mut path_status_line,
        &mut entry_status_line,
        &mut artifacts,
    ) {
        Ok(()) => finish(
            ScenarioOutcome::passed(checks),
            path_status_line,
            entry_status_line,
            artifacts,
        ),
        Err(summary) => finish(
            ScenarioOutcome::failed(checks, summary).with_entry_status_uncaptured_reason(
                "entry status was not captured: the scenario failed before the steady-state capture",
            ),
            path_status_line,
            entry_status_line,
            artifacts,
        ),
    }
}

/// Seconds since the epoch on a guest, for the journal window.
fn guest_epoch(node: &ScenarioNode<'_>) -> Result<u64, String> {
    guest_epoch_secs(node.runner)
}

/// As [`guest_epoch`], for the guest `runner` reaches: the NAT witness
/// collector opens the relay's journal window with it too.
pub fn guest_epoch_secs(runner: &dyn NetLeafRunner) -> Result<u64, String> {
    let text = capture_root(runner, &["date", "+%s"])?;
    text.trim()
        .parse()
        .map_err(|_| format!("the guest clock answered {text:?}, not epoch seconds"))
}

/// The relay's allocation range, refusing when its environment file may
/// override the unit.
fn read_relay_port_range(relay: &ScenarioNode<'_>) -> Result<(u16, u16), String> {
    let env_file = capture_root_allow_failure(relay.runner, &["cat", RELAY_ENV_FILE])?;
    if env_file_overrides_the_range(&env_file) {
        return Err(format!(
            "{RELAY_ENV_FILE} sets {RELAY_RANGE_VAR}: the unit's value is not what the relay \
             uses, so the endpoint assertion has no range to compare with"
        ));
    }
    let shown = capture_root(
        relay.runner,
        &["systemctl", "show", "-p", "Environment", RELAY_UNIT],
    )?;
    parse_relay_port_range(&shown)
}

/// The exit router's two relay counters.
fn read_counters(exit: &ScenarioNode<'_>) -> Result<(u64, u64), String> {
    Ok((
        read_router_counter(exit.runner, NAT_COUNTER_DIRECT_FROM_PEER)?,
        read_router_counter(exit.runner, NAT_COUNTER_RELAY_FORWARDED)?,
    ))
}

/// Assertion (a) over ONE reading: the client's path is a live relayed path to
/// the exit. All three clauses are required, exactly as before the stage
/// waited for them; the wait below and the check use this one predicate, so
/// the wait can never accept what the check would refuse.
fn client_path_is_relayed(netcheck_output: &str, status_output: &str, exit_node_id: &str) -> bool {
    path_proven_relay(netcheck_output)
        && relay_session_live(netcheck_output)
        && client_exit_selected(status_output, exit_node_id)
}

/// The client's status and netcheck as the wait left them.
struct RelayedPathReading {
    status: String,
    netcheck: String,
    /// Readings taken, the last one included.
    readings: u32,
    /// Whether the last reading shows [`client_path_is_relayed`].
    relayed: bool,
}

/// Read the client's status and netcheck until they show a live relayed path
/// to the exit, at most [`RELAYED_PATH_READS`] times. The reading that ends
/// the wait is the one the check judges and the report carries: a path that
/// came up is judged on the reading that saw it, a path that did not is
/// judged (and reported) on the last reading, never passed. A failing read is
/// an error, as it was before the wait existed.
fn await_relayed_path(
    client: &ScenarioNode<'_>,
    exit_node_id: &str,
    lab: &LabContext,
) -> Result<RelayedPathReading, String> {
    let mut readings = 0;
    loop {
        readings += 1;
        let client_status = status(client.runner)?;
        let client_netcheck = netcheck(client.runner)?;
        let relayed = client_path_is_relayed(&client_netcheck, &client_status, exit_node_id);
        if relayed || readings >= RELAYED_PATH_READS {
            return Ok(RelayedPathReading {
                status: client_status,
                netcheck: client_netcheck,
                readings,
                relayed,
            });
        }
        // The nudge may fail (no reply is required, and a daemon that is
        // still settling may refuse the packet): the next reading decides.
        provisioning::capture_allow_failure(client.runner, &RELAYED_PATH_NUDGE)?;
        lab.sleep(RELAYED_PATH_POLL);
    }
}

/// The value of `key=` in a one-line `rustynet netcheck` answer, `absent` when
/// the answer has no such field.
fn netcheck_field<'a>(netcheck_output: &'a str, key: &str) -> &'a str {
    netcheck_output
        .split_whitespace()
        .find_map(|word| word.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or("absent")
}

/// The path fields a report reader needs to see why a relayed path was or was
/// not live, in one line.
fn relayed_path_summary(netcheck_output: &str) -> String {
    [
        "path_mode",
        "path_reason",
        "path_live_proven",
        "path_programmed_relay_peers",
        "path_live_relay_peers",
        "path_live_peer_count",
        "path_latest_live_handshake_unix",
        "relay_session_state",
    ]
    .iter()
    .map(|key| format!("{key}={}", netcheck_field(netcheck_output, key)))
    .collect::<Vec<_>>()
    .join(" ")
}

/// The report note a wait that took more than one reading leaves, so the next
/// run can tune the wait from a measurement. `None` for a path that was live
/// on the first reading: nothing was waited for.
fn relayed_path_wait_note(reading: &RelayedPathReading) -> Option<String> {
    if reading.relayed && reading.readings == 1 {
        return None;
    }
    let summary = relayed_path_summary(&reading.netcheck);
    Some(if reading.relayed {
        format!(
            "the client's relayed path was live on reading {} of at most {RELAYED_PATH_READS}, \
             {} s apart, after the forced-traffic window: {summary}",
            reading.readings,
            RELAYED_PATH_POLL.as_secs()
        )
    } else {
        format!(
            "the client's relayed path was NOT live on any of {} readings, {} s apart, after the \
             forced-traffic window; the last reading: {summary}",
            reading.readings,
            RELAYED_PATH_POLL.as_secs()
        )
    })
}

fn execute(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    checks: &mut Checks,
    path_status_line: &mut Option<String>,
    entry_status_line: &mut Option<String>,
    artifacts: &mut Artifacts,
) -> Result<(), String> {
    // Before ANY command: a relayed path is the claim under one profile only.
    if inputs.nat_profile.as_str() != RELAY_PROFILE {
        return Err(format!(
            "a relayed path is not the claim under NAT profile `{}`: a direct path is possible \
             there; the relayed-path stage is defined under `{RELAY_PROFILE}` only",
            inputs.nat_profile
        ));
    }
    let facts = Facts::from_inputs(inputs)?;
    let client = &inputs.client;
    let exit = &inputs.exit;
    let relay = inputs.require_relay(SUITE)?;
    let relay_ssh_target = lab.require_relay_ssh_target(SUITE)?;
    let relay_src_dir = lab.relay_src_dir.as_deref().ok_or_else(|| {
        format!("{SUITE} requires a relay source directory but none was resolved")
    })?;

    artifacts
        .source
        .push(provisioning::path_arg(&lab.artifact(BYPASS_REPORT_FILE)));
    artifacts
        .source
        .push(provisioning::path_arg(&lab.artifact(TRUST_SUMMARY_FILE)));
    artifacts
        .logs
        .push(provisioning::path_arg(&lab.artifact(BYPASS_LOG_FILE)));
    write_trust_summary(
        host,
        &lab.artifact(TRUST_SUMMARY_FILE),
        SUITE,
        &[
            ("client-host", lab.client_ssh_target.as_str()),
            ("exit-host", lab.exit_ssh_target.as_str()),
            ("relay-host", relay_ssh_target),
        ],
    )?;

    // The journal window starts on the relay guest's own clock, before the
    // service is (re)deployed.
    let stage_start = during("reading the relay guest's clock", guest_epoch(relay))?;
    let (nodes, allow, transport_endpoint) = provision_shape(
        RelayShape::ThreeParty,
        host,
        inputs,
        lab,
        relay,
        relay_src_dir,
        &mut artifacts.evidence,
    )?;
    let transport = during(
        "resolving the relay transport endpoint",
        parse_transport_endpoint(&transport_endpoint),
    )?;
    let relay_overlay: Ipv4Addr = relay.address.parse().map_err(|_| {
        format!(
            "the relay address {:?} is not an IPv4 literal",
            relay.address
        )
    })?;
    if *transport.ip() != transit_alias_ip(relay_overlay) {
        return Err(format!(
            "the relay's transport alias {} is not the transit alias {} of its flat address \
             {relay_overlay}: the exit's counters would watch the wrong address",
            transport.ip(),
            transit_alias_ip(relay_overlay)
        ));
    }
    // Relay session tokens live at most 120 s: mint a fresh generation before
    // the measured window.
    during(
        "refreshing relay session tokens",
        reissue_relay_token_spools(RelayShape::ThreeParty, exit, client, relay, &nodes, &allow),
    )?;
    let relay_range = during(
        "reading the relay's port range",
        read_relay_port_range(relay),
    )?;

    // ── the measured window: the exit's counters around forced traffic ──
    let phase = "measuring the exit router's counters across a traffic window";
    let (direct_before, relay_before) = during(phase, read_counters(exit))?;
    during(
        phase,
        provisioning::capture_allow_failure(
            client.runner,
            &[
                "ping",
                "-n",
                "-c",
                FORCED_PINGS,
                "-i",
                FORCED_PING_GAP_SECS,
                "-W",
                "2",
                FORCED_TRAFFIC_TARGET,
            ],
        ),
    )?;
    let (direct_after, relay_after) = during(phase, read_counters(exit))?;
    let window = CounterWindow {
        direct_before,
        direct_after,
        relay_before,
        relay_after,
    };

    // ── steady-state evidence ──
    // The client's path is read until it shows the relayed claim or the wait
    // is spent (see `RELAYED_PATH_READS`): a relayed handshake lands a few
    // seconds after the window, and a single early reading is not a verdict.
    let phase = "waiting for the client's relayed path";
    let reading = during(phase, await_relayed_path(client, &exit.node_id, lab))?;
    if let Some(note) = relayed_path_wait_note(&reading) {
        artifacts.evidence.push(note);
    }
    let RelayedPathReading {
        status: client_status,
        netcheck: client_netcheck,
        relayed: path_is_relayed,
        ..
    } = reading;
    let phase = "capturing relayed remote-exit steady-state evidence";
    *path_status_line = Some(client_netcheck.clone());
    let relay_status = during(phase, status(relay.runner))?;
    let exit_status = during(phase, status(exit.runner))?;
    *entry_status_line = Some(relay_status.clone());
    let client_route = during(
        phase,
        provisioning::capture_allow_failure(
            client.runner,
            &["ip", "-4", "route", "get", FORCED_TRAFFIC_TARGET],
        ),
    )?;
    let journal_argv = relay_journal_argv(stage_start);
    let journal_argv: Vec<&str> = journal_argv.iter().map(String::as_str).collect();
    let journal = during(
        phase,
        capture_root_allow_failure(relay.runner, &journal_argv),
    )?;
    let sessions = during(phase, parse_relay_sessions(&journal))?;
    let plaintext_ok = during(phase, no_plaintext_passphrase_check(client.runner))?
        && during(phase, no_plaintext_passphrase_check(relay.runner))?
        && during(phase, no_plaintext_passphrase_check(exit.runner))?;
    let signed_state_ok = signed_state_healthy(&client_netcheck);

    // (a) a live relayed path to the exit: `client_path_is_relayed` on the
    // reading the wait ended on.
    checks.record_bool("client_path_is_relayed", path_is_relayed);
    // (b) the endpoint the client programmed for the exit is the relay.
    let endpoint = relay_endpoint_programmed(
        &client_status,
        &exit.node_id,
        transport,
        relay_range,
        &[facts.exit_overlay, facts.exit_transit],
    );
    note_failure(artifacts, "(b) the client's exit endpoint", &endpoint);
    checks.record_bool("client_exit_endpoint_is_the_relay", endpoint.is_ok());
    // (c) the exit's router saw the relay and never the client.
    let counted = window.verdict();
    note_failure(artifacts, "(c) the exit router's counters", &counted);
    checks.record_bool("exit_datagrams_arrive_through_the_relay", counted.is_ok());
    // (d) the relay's sessions came from the two sites.
    let sourced = sessions_come_from_the_sites(&sessions, &facts, relay_range);
    note_failure(artifacts, "(d) the relay's sessions", &sourced);
    checks.record_bool("relay_sessions_come_from_the_sites", sourced.is_ok());
    // The relay is a third party, not a hop.
    checks.record_bool("relay_is_not_an_exit", !exit_serving_route(&relay_status));
    checks.record_bool("final_exit_serves", exit_serving_route(&exit_status));
    checks.record_bool(
        "client_route_via_rustynet0",
        route_via_rustynet(&client_route),
    );
    checks.record_bool("no_plaintext_passphrase_files", plaintext_ok);
    let topology_distinct = during(
        phase,
        provisioning::classify_cross_network_topology(&client.address, &exit.address),
    )?;
    checks.record_bool("cross_network_topology_heuristic", topology_distinct);
    checks.record_bool(
        "relay_remote_exit_success",
        checks.all_passed(STEADY_STATE_CHECKS) && signed_state_ok,
    );

    // ── leak resistance and bypass narrowness ──
    record_bypass_verdicts(host, lab, checks)?;

    if !checks.passed("relay_remote_exit_success") {
        if !checks.passed("cross_network_topology_heuristic") {
            return Err(
                "client and exit underlay addresses share the same local prefix; refusing to \
                 claim a cross-network relayed path on a same-subnet topology"
                    .to_owned(),
            );
        }
        if let Some(note) = super::capture_relay_session_failure_evidence(
            host,
            lab,
            &[("exit", exit), ("client", client)],
            relay,
            exit,
            &transport_endpoint,
        ) {
            artifacts.evidence.push(note);
        }
        return Err("relayed remote-exit steady-state checks did not all pass".to_owned());
    }
    if !checks.passed("remote_exit_no_underlay_leak") {
        return Err(
            "relayed remote-exit path leaked or could not prove leak resistance".to_owned(),
        );
    }
    if !checks.passed("remote_exit_server_ip_bypass_is_narrow") {
        return Err(
            "server-IP bypass on the relayed remote-exit path was broader than allowed".to_owned(),
        );
    }
    Ok(())
}

/// Carry a failed assertion's reason into the report as an evidence note.
fn note_failure<T>(artifacts: &mut Artifacts, what: &str, result: &Result<T, String>) {
    if let Err(reason) = result {
        artifacts
            .evidence
            .push(format!("relay assertion {what} failed: {reason}"));
    }
}

/// Assertion (e): with the NAT removed the SAME pair must go direct. The NAT
/// bracket calls this once both sites are flat again and only when the stage
/// itself passed.
///
/// Re-enforcing the roles lets the egress pin follow the overlay device back
/// to its flat interface; the exit then advertises its route again and the
/// pair is polled for the direct path. A failure here means the relayed
/// result above is not attributable to the NAT: the lab is broken, and the
/// caller makes it a `Failed`, never a `NotProven`.
pub fn negative_control(inputs: &ScenarioInputs<'_>, lab: &LabContext) -> Result<(), String> {
    let facts = Facts::from_inputs(inputs)?;
    let client = &inputs.client;
    let exit = &inputs.exit;
    let relay = inputs.require_relay(SUITE)?;
    let relay_src_dir = lab.relay_src_dir.as_deref().ok_or_else(|| {
        format!("{SUITE} requires a relay source directory but none was resolved")
    })?;
    let phase = "re-enforcing roles after the NAT was removed";
    for (node, role, src_dir) in [
        (exit, "admin", lab.exit_src_dir.as_str()),
        (relay, "admin", relay_src_dir),
        (client, "client", lab.client_src_dir.as_str()),
    ] {
        during(
            phase,
            provisioning::enforce_host(
                node.runner,
                role,
                &node.node_id,
                src_dir,
                &lab.ssh_allow_cidrs,
            ),
        )?;
    }
    for node in [exit, relay, client] {
        during(phase, wait_for_daemon_socket(node.runner))?;
    }
    during(
        phase,
        super::advertise_default_route(exit.runner, lab.pace(super::ROUTE_ADVERTISE_SLEEP)),
    )?;
    let mut last = String::new();
    for attempt in 0..CONTROL_ATTEMPTS {
        if attempt > 0 {
            lab.sleep(CONTROL_POLL);
        }
        // A capture that fails (the daemon has no endpoint for the peer yet,
        // a restart is still settling) is one more reason to look again; it
        // is never a pass, and the last reason is in the final error.
        let observed = (|| -> Result<(), String> {
            let client_netcheck = netcheck(client.runner)?;
            let client_status = status(client.runner)?;
            let exit_endpoints = capture_peer_endpoints(exit.runner)?;
            direct_control_verdict(
                &facts,
                &exit.node_id,
                &client_netcheck,
                &client_status,
                &exit_endpoints,
            )
        })();
        match observed {
            Ok(()) => return Ok(()),
            Err(reason) => last = reason,
        }
    }
    Err(format!(
        "with the NAT removed the same pair did not go direct within {CONTROL_ATTEMPTS} checks, \
         so the relayed result is not attributable to the NAT: {last}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY_ID: &str = "katana-relay-1";
    const EXIT_ID: &str = "katana-exit-1";

    fn facts() -> Facts {
        Facts {
            client_overlay: Ipv4Addr::new(172, 20, 10, 11),
            exit_overlay: Ipv4Addr::new(172, 20, 20, 12),
            client_transit: Ipv4Addr::new(198, 18, 10, 11),
            exit_transit: Ipv4Addr::new(198, 18, 20, 12),
        }
    }

    fn relay() -> SocketAddrV4 {
        "198.18.30.13:4500".parse().unwrap()
    }

    const RANGE: (u16, u16) = (40000, 49999);

    fn status_with(endpoints: &str) -> String {
        format!(
            "node_id=katana-client-1 state=ExitActive exit_node={EXIT_ID} managed_peer_endpoints={endpoints}"
        )
    }

    fn exit_addrs() -> [Ipv4Addr; 2] {
        [facts().exit_overlay, facts().exit_transit]
    }

    // ── the check list ──

    #[test]
    fn the_checks_lead_with_the_aggregate_and_carry_every_name_the_report_reads() {
        assert_eq!(CHECKS.first(), Some(&"relay_remote_exit_success"));
        for required in [
            "relay_remote_exit_success",
            "remote_exit_no_underlay_leak",
            "remote_exit_server_ip_bypass_is_narrow",
            "cross_network_topology_heuristic",
            "no_plaintext_passphrase_files",
            "client_route_via_rustynet0",
        ] {
            assert!(CHECKS.contains(&required), "{required}");
        }
        for aggregated in STEADY_STATE_CHECKS {
            assert!(CHECKS.contains(aggregated), "{aggregated} is not declared");
        }
        assert_eq!(SUITE, "cross_network_relay_remote_exit");
    }

    // ── (a) the relayed path, and the wait for it ──

    const LIVE_NETCHECK: &str =
        "path_mode=relay_active path_live_proven=true relay_session_state=live";
    const EXIT_SELECTED: &str = "node_id=katana-client-1 state=ExitActive exit_node=katana-exit-1";

    /// All three clauses of (a) are required, on one reading: the wait must
    /// never accept what the check refuses.
    /// MUTANTS: any one clause dropped, `&&` turned into `||`.
    #[test]
    fn a_relayed_path_needs_the_mode_the_proof_the_live_session_and_the_selected_exit() {
        assert!(client_path_is_relayed(
            LIVE_NETCHECK,
            EXIT_SELECTED,
            EXIT_ID
        ));
        // The 1570 reading at the stage's read: relay programmed, nothing proven.
        assert!(!client_path_is_relayed(
            "path_mode=relay_programmed path_live_proven=false relay_session_state=established_unproven",
            EXIT_SELECTED,
            EXIT_ID
        ));
        // Relay mode and proof, but the session itself not live.
        assert!(!client_path_is_relayed(
            "path_mode=relay_active path_live_proven=true relay_session_state=established_unproven",
            EXIT_SELECTED,
            EXIT_ID
        ));
        // One of two peers live (the shape of 1570's later reading).
        assert!(!client_path_is_relayed(
            "path_mode=mixed_active path_live_proven=false relay_session_state=live",
            EXIT_SELECTED,
            EXIT_ID
        ));
        // Relay mode, proof and session live, but another node is the exit.
        assert!(!client_path_is_relayed(
            LIVE_NETCHECK,
            "node_id=katana-client-1 state=ExitActive exit_node=katana-other-1",
            EXIT_ID
        ));
        assert!(!client_path_is_relayed(
            LIVE_NETCHECK,
            "node_id=katana-client-1 state=Active exit_node=katana-exit-1",
            EXIT_ID
        ));
    }

    #[test]
    fn a_netcheck_field_is_read_whole_and_a_missing_one_says_absent() {
        let line = "path_mode=mixed_active path_reason=partial_live_proof path_live_peer_count=1 \
                    path_live_peer_count_total=9 relay_session_state=live";
        assert_eq!(netcheck_field(line, "path_mode"), "mixed_active");
        assert_eq!(netcheck_field(line, "path_live_peer_count"), "1");
        assert_eq!(
            netcheck_field(line, "path_latest_live_handshake_unix"),
            "absent"
        );
        // A key that is only the start of a longer key is not that key.
        assert_eq!(netcheck_field(line, "path_live"), "absent");
        assert_eq!(netcheck_field("", "path_mode"), "absent");
    }

    /// The note a wait leaves: nothing for a first-reading pass, the reading
    /// count and the path fields for a late pass, and the last reading for a
    /// wait that was spent.
    /// MUTANTS: a note for a first-reading pass, the failure worded as a pass.
    #[test]
    fn the_wait_note_says_nothing_for_a_first_reading_and_the_last_reading_for_a_spent_wait() {
        let reading = |netcheck: &str, readings: u32, relayed: bool| RelayedPathReading {
            status: EXIT_SELECTED.to_owned(),
            netcheck: netcheck.to_owned(),
            readings,
            relayed,
        };
        assert_eq!(
            relayed_path_wait_note(&reading(LIVE_NETCHECK, 1, true)),
            None
        );
        let late = relayed_path_wait_note(&reading(LIVE_NETCHECK, 3, true)).expect("a note");
        assert!(late.contains("live on reading 3 of at most 6"), "{late}");
        assert!(late.contains("path_mode=relay_active"), "{late}");
        let spent = relayed_path_wait_note(&reading(
            "path_mode=mixed_active path_reason=partial_live_proof path_programmed_relay_peers=2 \
             path_live_relay_peers=1 relay_session_state=live",
            6,
            false,
        ))
        .expect("a note");
        assert!(spent.contains("NOT live on any of 6 readings"), "{spent}");
        assert!(spent.contains("path_reason=partial_live_proof"), "{spent}");
        assert!(spent.contains("path_live_relay_peers=1"), "{spent}");
        assert!(
            spent.contains("path_latest_live_handshake_unix=absent"),
            "{spent}"
        );
    }

    const _: () = assert!(RELAYED_PATH_READS >= 2, "a wait of one reading is no wait");

    /// The wait is bounded and shorter than the life of the tokens it follows
    /// (120 s, minted about 69 s before the first reading, MEASURED in 1570).
    #[test]
    fn the_wait_is_bounded_and_fits_inside_the_token_life_left_after_the_window() {
        let sleeping = RELAYED_PATH_POLL * (RELAYED_PATH_READS - 1);
        assert!(sleeping >= Duration::from_secs(20), "{sleeping:?}");
        // Sleeping plus an ESTIMATED 3 s of guest commands per round.
        let worst = sleeping + Duration::from_secs(3) * RELAYED_PATH_READS;
        assert!(worst <= Duration::from_secs(120 - 69), "{worst:?}");
    }

    // ── (b) the endpoint the client programmed ──

    #[test]
    fn a_relay_endpoint_inside_the_range_is_accepted() {
        let status = status_with(&format!(
            "{EXIT_ID}/198.18.30.13:41234+{RELAY_ID}/198.18.30.13:4500"
        ));
        let endpoint =
            relay_endpoint_programmed(&status, EXIT_ID, relay(), RANGE, &exit_addrs()).unwrap();
        assert_eq!(endpoint.port(), 41234);
    }

    #[test]
    fn the_relay_control_port_programmed_as_a_wireguard_endpoint_fails_b() {
        // The A.6 shape: the exit's endpoint is the relay's control address.
        let status = status_with(&format!("{EXIT_ID}/198.18.30.13:4500"));
        let err =
            relay_endpoint_programmed(&status, EXIT_ID, relay(), RANGE, &exit_addrs()).unwrap_err();
        assert!(err.contains("CONTROL address"), "{err}");
    }

    /// The control-port check stands on its own: a relay whose allocation
    /// range happens to cover the control port still fails the A.6 shape.
    /// MUTANT: the control-port check removed.
    #[test]
    fn the_control_port_fails_b_even_when_the_range_covers_it() {
        let status = status_with(&format!("{EXIT_ID}/198.18.30.13:4500"));
        let err =
            relay_endpoint_programmed(&status, EXIT_ID, relay(), (4000, 49999), &exit_addrs())
                .unwrap_err();
        assert!(err.contains("CONTROL address"), "{err}");
        // And a port beside it, inside the same range, is accepted.
        let status = status_with(&format!("{EXIT_ID}/198.18.30.13:4501"));
        assert!(
            relay_endpoint_programmed(&status, EXIT_ID, relay(), (4000, 49999), &exit_addrs())
                .is_ok()
        );
    }

    #[test]
    fn an_endpoint_that_is_not_the_relay_fails_b() {
        for (endpoint, needle) in [
            ("172.20.20.12:51820", "an address of the exit itself"),
            ("198.18.20.12:51820", "an address of the exit itself"),
            ("198.18.30.99:41234", "not the relay's transit alias"),
            ("198.18.30.13:51820", "outside the relay's allocation range"),
            ("198.18.30.13:39999", "outside the relay's allocation range"),
            ("198.18.30.13:50000", "outside the relay's allocation range"),
        ] {
            let status = status_with(&format!("{EXIT_ID}/{endpoint}"));
            let err = relay_endpoint_programmed(&status, EXIT_ID, relay(), RANGE, &exit_addrs())
                .unwrap_err();
            assert!(err.contains(needle), "{endpoint}: {err}");
        }
    }

    #[test]
    fn range_bounds_are_inclusive() {
        for port in [40000, 49999] {
            let status = status_with(&format!("{EXIT_ID}/198.18.30.13:{port}"));
            assert!(
                relay_endpoint_programmed(&status, EXIT_ID, relay(), RANGE, &exit_addrs()).is_ok(),
                "{port}"
            );
        }
    }

    #[test]
    fn a_missing_or_unreadable_endpoint_fails_b_and_never_defaults() {
        for status in [
            status_with(&format!("{EXIT_ID}/none")),
            status_with(&format!("{RELAY_ID}/198.18.30.13:41234")),
            "node_id=katana-client-1 state=ExitActive".to_owned(),
            status_with(&format!("{EXIT_ID}/not-an-endpoint")),
        ] {
            assert!(
                relay_endpoint_programmed(&status, EXIT_ID, relay(), RANGE, &exit_addrs()).is_err(),
                "{status}"
            );
        }
    }

    // ── the relay's range ──

    #[test]
    fn the_range_is_read_from_the_unit_environment_and_never_defaulted() {
        let shown = "Environment=RUSTYNET_RELAY_ID=relay-local RUSTYNET_RELAY_BIND=127.0.0.1:4500 \
                     RUSTYNET_RELAY_PORT_RANGE=40000-49999 RUSTYNET_RELAY_MAX_SESSIONS_PER_NODE=8\n";
        assert_eq!(parse_relay_port_range(shown), Ok((40000, 49999)));
        assert_eq!(
            parse_relay_port_range("Environment=\"RUSTYNET_RELAY_PORT_RANGE=1024-2047\"\n"),
            Ok((1024, 2047))
        );
        for bad in [
            "",
            "Environment=RUSTYNET_RELAY_ID=x\n",
            "Environment=RUSTYNET_RELAY_PORT_RANGE=40000\n",
            "Environment=RUSTYNET_RELAY_PORT_RANGE=49999-40000\n",
            "Environment=RUSTYNET_RELAY_PORT_RANGE=0-100\n",
            "Environment=RUSTYNET_RELAY_PORT_RANGE=a-b\n",
            "Environment=RUSTYNET_RELAY_PORT_RANGE=1-70000\n",
            "Environment=RUSTYNET_RELAY_PORT_RANGE=1-2 RUSTYNET_RELAY_PORT_RANGE=3-4\n",
            "Environment=A=b\nEnvironment=RUSTYNET_RELAY_PORT_RANGE=1-2\n",
        ] {
            assert!(parse_relay_port_range(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_env_file_that_sets_the_range_is_an_override() {
        assert!(env_file_overrides_the_range(
            "RUSTYNET_RELAY_ID=x\nRUSTYNET_RELAY_PORT_RANGE=50000-59999\n"
        ));
        assert!(env_file_overrides_the_range(
            "  export RUSTYNET_RELAY_PORT_RANGE=1-2\n"
        ));
        assert!(!env_file_overrides_the_range(
            "RUSTYNET_RELAY_ID=x\nRUSTYNET_RELAY_BIND=198.18.30.13:4500\n"
        ));
        assert!(!env_file_overrides_the_range(""));
    }

    // ── (c) the counters ──

    fn window(direct: (u64, u64), relayed: (u64, u64)) -> CounterWindow {
        CounterWindow {
            direct_before: direct.0,
            direct_after: direct.1,
            relay_before: relayed.0,
            relay_after: relayed.1,
        }
    }

    #[test]
    fn only_relay_forwarding_and_no_direct_forwarding_passes_c() {
        assert_eq!(window((0, 0), (10, 40)).verdict(), Ok(()));
        assert_eq!(window((7, 7), (0, 1)).verdict(), Ok(()));
    }

    #[test]
    fn a_client_with_a_direct_path_fails_c() {
        // direct_active with a fresh handshake: datagrams arrive straight from
        // the client and none through the relay.
        let err = window((0, 25), (3, 3)).verdict().unwrap_err();
        assert!(err.contains("straight from the client"), "{err}");
        // Even with relay traffic alongside, one direct datagram fails.
        assert!(window((0, 1), (0, 50)).verdict().is_err());
    }

    #[test]
    fn a_window_without_relay_traffic_or_with_a_reset_counter_fails_c() {
        let err = window((0, 0), (5, 5)).verdict().unwrap_err();
        assert!(err.contains("no datagram from the relay"), "{err}");
        let err = window((9, 2), (0, 5)).verdict().unwrap_err();
        assert!(err.contains("went from 9 down to 2"), "{err}");
        assert!(window((0, 0), (9, 2)).verdict().is_err());
    }

    // ── (d) the relay journal ──

    fn journal(lines: &[&str]) -> String {
        lines.join("\n")
    }

    const SESSION_CLIENT: &str = "Nov 18 10:00:01 relay rustynet-relay[11]: session established: [aa, bb, cc, dd] -> port 41234 from 198.18.10.11:50001";
    const SESSION_EXIT: &str = "Nov 18 10:00:02 relay rustynet-relay[11]: session established: [11, 22, 33, 44] -> port 41235 from 198.18.20.12:50002";

    #[test]
    fn sessions_are_read_from_the_journal_grammar() {
        let sessions = parse_relay_sessions(&journal(&[
            "Nov 18 10:00:00 relay systemd[1]: Started rustynet-relay.",
            SESSION_CLIENT,
            "Nov 18 10:00:01 relay rustynet-relay[11]: something else",
            SESSION_EXIT,
        ]))
        .unwrap();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].port, 41234);
        assert_eq!(sessions[1].from.to_string(), "198.18.20.12:50002");
        assert_eq!(parse_relay_sessions("").unwrap(), Vec::new());
    }

    #[test]
    fn a_session_line_that_cannot_be_read_is_an_error_not_a_skip() {
        for bad in [
            "x session established: [aa] from 198.18.10.11:1",
            "x session established: [aa] -> port 41234",
            "x session established: [aa] -> port abc from 198.18.10.11:1",
            "x session established: [aa] -> port 41234 from not-an-address",
        ] {
            assert!(parse_relay_sessions(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sessions_from_both_transit_aliases_pass_d() {
        let sessions = parse_relay_sessions(&journal(&[SESSION_CLIENT, SESSION_EXIT])).unwrap();
        assert_eq!(
            sessions_come_from_the_sites(&sessions, &facts(), RANGE),
            Ok(())
        );
    }

    #[test]
    fn a_missing_site_a_foreign_source_or_a_foreign_port_fails_d() {
        let client_only = parse_relay_sessions(SESSION_CLIENT).unwrap();
        let err = sessions_come_from_the_sites(&client_only, &facts(), RANGE).unwrap_err();
        assert!(
            err.contains("no session from the exit's transit alias"),
            "{err}"
        );
        assert!(sessions_come_from_the_sites(&[], &facts(), RANGE).is_err());

        for foreign in [
            "198.18.10.11:50001".replace("198.18.10.11", "10.10.2.2"),
            "198.18.10.11:50001".replace("198.18.10.11", "172.20.10.11"),
            "198.18.10.11:50001".replace("198.18.10.11", "192.168.64.10"),
        ] {
            let line =
                format!("session established: [aa, bb, cc, dd] -> port 41236 from {foreign}");
            let mut sessions =
                parse_relay_sessions(&journal(&[SESSION_CLIENT, SESSION_EXIT])).unwrap();
            sessions.extend(parse_relay_sessions(&line).unwrap());
            let err = sessions_come_from_the_sites(&sessions, &facts(), RANGE).unwrap_err();
            assert!(
                err.contains("neither the client's nor the exit's"),
                "{foreign}: {err}"
            );
        }

        let outside = parse_relay_sessions(
            "session established: [aa, bb, cc, dd] -> port 22 from 198.18.10.11:50001",
        )
        .unwrap();
        let err = sessions_come_from_the_sites(&outside, &facts(), RANGE).unwrap_err();
        assert!(err.contains("outside the range"), "{err}");
    }

    #[test]
    fn the_journal_argv_is_the_one_read_the_stage_and_the_witness_collector_share() {
        assert_eq!(
            relay_journal_argv(1_770_000_000),
            [
                "journalctl",
                "-u",
                "rustynet-relay",
                "--since",
                "@1770000000",
                "--lines",
                "2000",
                "--no-pager"
            ]
        );
        // The window is part of the argv: another start is another read.
        assert_ne!(relay_journal_argv(1), relay_journal_argv(2));
    }

    /// `execute` needs a whole relay world to run, so the stage's own read of
    /// the journal is pinned by its text: the window opens at the clock read
    /// when the stage starts, and the journal is read from there, never from
    /// the beginning of time.
    #[test]
    fn the_stage_reads_the_relay_journal_since_the_clock_it_read_at_its_start() {
        let production =
            crate::vm_lab::implementation_source_slice(include_str!("relay_three_party.rs"))
                .expect("implementation slice of the relay stage");
        let compact: String = production.split_whitespace().collect();
        let at = |needle: &str| {
            let mut found = compact.match_indices(needle);
            let first = found
                .next()
                .unwrap_or_else(|| panic!("{needle} is missing from the stage"));
            assert!(found.next().is_none(), "{needle} appears more than once");
            first.0
        };
        let clock =
            at("letstage_start=during(\"readingtherelayguest'sclock\",guest_epoch(relay))?;");
        let argv = at("letjournal_argv=relay_journal_argv(stage_start);");
        let read = at("capture_root_allow_failure(relay.runner,&journal_argv)");
        assert!(
            clock < argv && argv < read,
            "the clock is read first, the argv is built from it, then the journal is read"
        );
        assert!(
            !compact.contains("relay_journal_argv(0"),
            "the journal is never read from the beginning of time"
        );
    }

    #[test]
    fn the_guest_clock_is_read_as_root_and_anything_but_a_number_is_an_error() {
        use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;
        let runner = MockLeafRunner {
            stdout_by_match: vec![("date +%s".to_owned(), "1770000123\n".to_owned())],
            ..Default::default()
        };
        assert_eq!(guest_epoch_secs(&runner), Ok(1_770_000_123));
        let calls = runner.recorded();
        assert_eq!(calls.len(), 1, "{calls:?}");
        let joined = calls[0].join(" ");
        assert!(
            joined.starts_with("sudo -n ") && joined.ends_with("date +%s"),
            "{joined}"
        );
        let garbled = MockLeafRunner {
            stdout_by_match: vec![("date +%s".to_owned(), "soon\n".to_owned())],
            ..Default::default()
        };
        assert!(
            guest_epoch_secs(&garbled)
                .unwrap_err()
                .contains("not epoch seconds")
        );
        let failing = MockLeafRunner {
            fail_on: vec![0],
            failure_stderr: "date: broken".to_owned(),
            ..Default::default()
        };
        assert!(
            guest_epoch_secs(&failing)
                .unwrap_err()
                .contains("date: broken")
        );
    }

    // ── (e) the control's verdict ──

    const DIRECT_NETCHECK: &str = "path_mode=direct_active path_live_proven=true";
    const RELAY_NETCHECK: &str =
        "path_mode=relay_active path_live_proven=true relay_session_state=live";

    #[test]
    fn the_same_pair_going_direct_passes_the_control() {
        let status = status_with(&format!("{EXIT_ID}/172.20.20.12:51820"));
        let endpoints = "172.20.10.11:51820\n198.18.30.13:41235";
        assert_eq!(
            direct_control_verdict(&facts(), EXIT_ID, DIRECT_NETCHECK, &status, endpoints),
            Ok(())
        );
    }

    #[test]
    fn a_pair_that_stays_relayed_or_programs_another_endpoint_fails_the_control() {
        let direct_status = status_with(&format!("{EXIT_ID}/172.20.20.12:51820"));
        let endpoints = "172.20.10.11:51820";
        for (netcheck, status, endpoints, needle) in [
            (
                RELAY_NETCHECK,
                direct_status.as_str(),
                endpoints,
                "not direct_active",
            ),
            (
                "path_mode=direct_active",
                direct_status.as_str(),
                endpoints,
                "not direct_active",
            ),
            (
                DIRECT_NETCHECK,
                &status_with(&format!("{EXIT_ID}/198.18.30.13:41234")),
                endpoints,
                "expected 172.20.20.12:51820",
            ),
            (
                DIRECT_NETCHECK,
                &status_with(&format!("{EXIT_ID}/none")),
                endpoints,
                "no endpoint",
            ),
            (
                DIRECT_NETCHECK,
                direct_status.as_str(),
                "198.18.30.13:41235",
                "client's overlay address",
            ),
            (
                DIRECT_NETCHECK,
                direct_status.as_str(),
                "",
                "client's overlay address",
            ),
        ] {
            let err =
                direct_control_verdict(&facts(), EXIT_ID, netcheck, status, endpoints).unwrap_err();
            assert!(err.contains(needle), "{needle}: {err}");
        }
    }

    // ── addresses and counters for the bracket ──

    #[test]
    fn facts_are_derived_from_the_overlay_addresses_and_refuse_anything_else() {
        use super::super::super::substrate::NatProfileId;
        use super::super::super::substrate::mock::MockLeafRunner;
        let runner = MockLeafRunner::default();
        let make = |client: &str| ScenarioInputs {
            client: ScenarioNode::new(&runner, "c", client),
            exit: ScenarioNode::new(&runner, "e", "172.20.20.12"),
            relay: None,
            probe: None,
            nat_profile: NatProfileId::parse("symmetric").unwrap(),
            impairment_profile: String::new(),
        };
        let got = Facts::from_inputs(&make("172.20.10.11")).unwrap();
        assert_eq!(got, facts());
        assert!(Facts::from_inputs(&make("client.example")).is_err());
        assert!(
            runner.recorded().is_empty(),
            "deriving facts runs no command"
        );
    }

    #[test]
    fn the_exit_counters_watch_the_client_and_the_relay_and_nobody_else() {
        let counters = exit_relay_counters(
            Ipv4Addr::new(172, 20, 10, 11),
            Ipv4Addr::new(172, 20, 30, 13),
        )
        .unwrap();
        assert_eq!(
            counters.peer_addrs(),
            [
                Ipv4Addr::new(172, 20, 10, 11),
                Ipv4Addr::new(198, 18, 10, 11)
            ]
        );
        assert_eq!(counters.relay_addr(), Ipv4Addr::new(198, 18, 30, 13));
        // A relay on the client's own group would make the two counters count
        // the same datagrams; the constructor refuses it.
        assert!(
            exit_relay_counters(
                Ipv4Addr::new(172, 20, 10, 11),
                Ipv4Addr::new(172, 20, 10, 11)
            )
            .is_err()
        );
    }
}
