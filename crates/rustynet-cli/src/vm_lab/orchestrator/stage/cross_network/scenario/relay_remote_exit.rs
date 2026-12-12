//! `cross_network_relay_remote_exit`, ported from
//! `scripts/e2e/live_linux_cross_network_relay_remote_exit_test.sh`.
//!
//! # What this proves
//!
//! A client reaches the internet through *two* hops on distinct underlay
//! prefixes: it selects the relay as its exit, and the relay in turn selects the
//! final exit. That chain is what makes this different from the direct
//! scenario, and it is why the evidence is asymmetric — the client must name the
//! RELAY as `exit_node`, while the relay must name the FINAL EXIT as its own,
//! and both intermediate hops must report `serving_exit_node=true`.
//!
//! A single node reporting `ExitActive` proves nothing about a chain, so the
//! aggregate additionally requires `relay_peer_visibility`: the relay's
//! WireGuard endpoint table must name BOTH the client's and the final exit's
//! real underlay endpoints. A relay that has one but not the other is a
//! half-built chain that could still satisfy every per-node status check.
//!
//! # Checks the shell performed that are now structural
//!
//! The four common to every scenario (see the module docs), plus `live_lab_init`
//! / `live_lab_push_sudo_password` and `live_lab_resolved_target_address` — for
//! the same reasons the direct scenario drops them, and additionally the
//! `--relay-host` distinctness guards, since the caller resolves the relay from
//! its own role slot.

use std::time::Duration;

use rustynet_control::roles::RoleCapability;

use super::host::ScenarioHost;
use super::provisioning::{
    self, AllowSpec, AssignmentsSpec, EnvFile, LabContext, NodeSpec, RELAY_ID_LABEL,
    RELAY_TOKEN_ISSUE_ENV_PATH, deploy_relay_service, during, install_relay_token_spool,
    issue_relay_session_tokens_from_env, parse_relay_token_name, prepare_relay_token_spool,
    read_issued_relay_token_files,
};
use super::remote_exit_common::{BypassRun, run_bypass_validator, write_trust_summary};
use super::{
    Checks, ScenarioInputs, ScenarioNode, ScenarioOutcome, WIREGUARD_PORT, capture_peer_endpoints,
    exit_serving_route, netcheck, no_plaintext_passphrase_check, path_proven_relay,
    relay_session_live, route_via_rustynet, signed_state_healthy, status, wait_for_daemon_socket,
};

/// The scenario name used in fail-closed errors and the report suite field.
pub const SUITE: &str = "cross_network_relay_remote_exit";

/// The report's check names, in the shell's emission order.
pub const CHECKS: &[&str] = &[
    "relay_remote_exit_success",
    "remote_exit_no_underlay_leak",
    "remote_exit_server_ip_bypass_is_narrow",
    "cross_network_topology_heuristic",
    "client_exit_is_relay",
    "relay_exit_is_final",
    "relay_serves_exit",
    "final_exit_serves",
    "client_route_via_rustynet0",
    "relay_peer_visibility",
    "no_plaintext_passphrase_files",
];

/// The steady-state checks `relay_remote_exit_success` aggregates. Named once so
/// the aggregate cannot drift from the list the shell spelled inline.
const STEADY_STATE_CHECKS: &[&str] = &[
    "client_exit_is_relay",
    "relay_exit_is_final",
    "relay_serves_exit",
    "final_exit_serves",
    "client_route_via_rustynet0",
    "relay_peer_visibility",
    "no_plaintext_passphrase_files",
    "cross_network_topology_heuristic",
];

/// The `sleep 5` that lets both advertised routes converge before evidence is
/// captured. Sampling before it turns slow convergence into a false failure.
const POST_ADVERTISE_SETTLE: Duration = Duration::from_secs(5);

/// Capabilities the FINAL exit must carry in `NODES_SPEC`.
///
/// It provides exit service to the relay, so `exit_server` is mandatory or
/// `validate_assignment_exit_provider` refuses the relay's bundle; and it is
/// enforced as `admin`, which the daemon requires `anchor` for.
pub const CHAIN_EXIT_NODE_CAPABILITIES: [RoleCapability; 2] =
    [RoleCapability::Anchor, RoleCapability::ExitServer];

/// Capabilities the RELAY must carry in `NODES_SPEC`.
///
/// This chain is the one case where a node that is not the final exit is itself
/// an exit provider: the client's bundle names the relay as its `exit_node`, so
/// the relay needs `exit_server` for the same reason the final exit does. It
/// also consumes the final exit's traffic, so it keeps `client`, and it is
/// enforced as `admin`, so it needs `anchor`. These are the sets
/// `live_linux_two_hop_test` already signs for a two-hop chain.
pub const CHAIN_RELAY_NODE_CAPABILITIES: [RoleCapability; 3] = [
    RoleCapability::Anchor,
    RoleCapability::Client,
    RoleCapability::ExitServer,
];

/// Capabilities the RELAY carries when it is a third party and not a hop
/// ([`RelayShape::ThreeParty`]): the set `failback_roaming` already signs for
/// a relay nobody exits through. `anchor` because the relay is enforced as
/// `admin` and the daemon requires it in an admin node's own bundle; `client`
/// because it is a member of the mesh; NO `exit_server`, because nothing exits
/// through it and it advertises no route.
pub const THREE_PARTY_RELAY_NODE_CAPABILITIES: [RoleCapability; 2] =
    [RoleCapability::Anchor, RoleCapability::Client];

/// Which topology the relay stage provisions.
///
/// `Chain` is the original stage: the client exits THROUGH the relay and the
/// relay exits through the final exit. It stays exactly as it was because
/// `failback_roaming` and `controller_switch` compose it as their relay
/// baseline and are not restated yet. `ThreeParty` is the honest relay claim:
/// the client exits through the EXIT and the relay is a third node that only
/// relays WireGuard datagrams (dossier natproof-vxlan section 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RelayShape {
    Chain,
    ThreeParty,
}

impl RelayShape {
    /// The capabilities the relay is signed with.
    fn relay_capabilities(self) -> &'static [RoleCapability] {
        match self {
            Self::Chain => &CHAIN_RELAY_NODE_CAPABILITIES,
            Self::ThreeParty => &THREE_PARTY_RELAY_NODE_CAPABILITIES,
        }
    }

    /// The exit each node is assigned, in the order exit, relay, client.
    fn upstreams<'a>(self, exit: &'a str, relay: &'a str) -> [Option<&'a str>; 3] {
        match self {
            Self::Chain => [None, Some(exit), Some(relay)],
            Self::ThreeParty => [None, None, Some(exit)],
        }
    }

    /// Whether the relay advertises a default route.
    fn relay_advertises_default_route(self) -> bool {
        self == Self::Chain
    }

    /// The DIRECTED allow pairs of the signed topology (`from|to`, joined by
    /// `;`): the assignment, traversal, dns-zone and relay-token issuers and
    /// every node's refresh env read this one text.
    ///
    /// `Chain`: every pair, in both directions. The client↔exit pair is present
    /// even though traffic goes via the relay: the shell allowed it and
    /// removing it here would change what the topology permits.
    ///
    /// `ThreeParty`: the client and the exit allow each other and NOTHING
    /// allows the relay as a peer of either. A daemon opens a relay session
    /// toward every managed peer whose traversal bundle carries a relay
    /// candidate, and it only calls the path `relay_active` / `live_proven`
    /// when EVERY programmed peer is live (`rustynetd` `daemon.rs`, the
    /// `live_mode` / `live_proven` computation). The relay node's own daemon
    /// has no relay client (`relay_session_state=disabled`), so a session from
    /// the client to the relay node can never pair: with the relay allowed as a
    /// peer the client stayed `mixed_active` / `partial_live_proof` with one of
    /// two peers live, whatever the timing (katana-xnet-1570).
    ///
    /// The relay keeps its OWN two outgoing pairs (`relay|client`,
    /// `relay|exit`) and not zero: a node that is the source of no pair is
    /// refused by `ops refresh-assignment` ("does not authorize traversal
    /// sources for local node") and, under enforced traversal authority, a
    /// daemon with no verified endpoint-hint bundle is refused too. The relay
    /// is therefore a managed peer of nobody and manages the other two, as
    /// before; the pair bundles sourced at it carry no relay candidate, so
    /// nothing changes on its side.
    fn allow_spec(self, client: &str, exit: &str, relay: &str) -> Result<String, String> {
        let spec = AllowSpec::new();
        match self {
            Self::Chain => spec
                .allow(client, relay)?
                .allow(relay, client)?
                .allow(client, exit)?
                .allow(exit, client)?
                .allow(relay, exit)?
                .allow(exit, relay)?
                .render(),
            Self::ThreeParty => spec
                .allow(client, exit)?
                .allow(exit, client)?
                .allow(relay, client)?
                .allow(relay, exit)?
                .render(),
        }
    }

    /// The relay-token pairs of this shape, in pair-index order. See
    /// [`relay_token_pairs_spec`].
    fn relay_token_pairs(self) -> &'static [RelayTokenPair] {
        match self {
            Self::Chain => &CHAIN_RELAY_TOKEN_PAIRS,
            Self::ThreeParty => &THREE_PARTY_RELAY_TOKEN_PAIRS,
        }
    }

    /// `RELAY_TOKENS_PER_PAIR` (the product allows 1..=8). The chain mints 2
    /// for each of its four pairs. A three-party holder has ONE pair that can
    /// pair, so it gets the 4 tokens it got in total before (two pairs of 2):
    /// a session re-establishment spends a one-use token, and katana-xnet-1570
    /// showed each node re-hello five times in three minutes. Unused tokens
    /// expire with the generation.
    fn relay_tokens_per_pair(self) -> &'static str {
        match self {
            Self::Chain => "2",
            Self::ThreeParty => "4",
        }
    }

    /// What a failure after the first guest mutation turns into. The chain
    /// restores the direct baseline itself. The three-party stage runs inside
    /// the NAT bracket, which resets both sites and then restores the
    /// baseline with the management addresses; restoring here would re-enforce
    /// the roles while the sites are still behind their routers, so the
    /// failure is returned as it is.
    fn after_failure(
        self,
        inputs: &ScenarioInputs<'_>,
        lab: &LabContext,
        failure: String,
    ) -> String {
        match self {
            Self::Chain => restore_direct_baseline_after_relay_failure(inputs, lab, failure),
            Self::ThreeParty => failure,
        }
    }
}

/// Remote path of the assignment issuance env file.
const ISSUE_ENV_PATH: &str = "/tmp/rn_issue_cross_network_relay.env";
/// Remote path of the traversal issuance env file.
const TRAVERSAL_ENV_PATH: &str = "/tmp/rn_issue_cross_network_relay_traversal.env";

/// Artifact basename of the server-IP bypass validator's report.
pub(crate) const BYPASS_REPORT_FILE: &str =
    "cross_network_relay_remote_exit_server_ip_bypass_report.json";
/// Artifact basename of the server-IP bypass validator's log.
pub(super) const BYPASS_LOG_FILE: &str = "cross_network_relay_remote_exit_server_ip_bypass.log";
/// Artifact basename of the ssh trust summary.
pub(super) const TRUST_SUMMARY_FILE: &str = "cross_network_relay_remote_exit_ssh_trust_summary.txt";

/// Run the relay remote-exit scenario.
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
            // Review note L2: a failure before the steady-state capture must
            // say so explicitly in the report, not leave the entry_status
            // block's absence ambiguous.
            ScenarioOutcome::failed(checks, summary).with_entry_status_uncaptured_reason(
                "entry status was not captured: the scenario failed before the steady-state capture",
            ),
            path_status_line,
            entry_status_line,
            artifacts,
        ),
    }
}

#[derive(Default)]
pub(super) struct Artifacts {
    pub(super) source: Vec<String>,
    pub(super) logs: Vec<String>,
    pub(super) evidence: Vec<String>,
}

pub(super) fn finish(
    mut outcome: ScenarioOutcome,
    path_status_line: Option<String>,
    entry_status_line: Option<String>,
    artifacts: Artifacts,
) -> ScenarioOutcome {
    if let Some(line) = path_status_line {
        outcome = outcome.with_path_status_line(line);
    }
    // katana-xnet-1280 follow-up: the entry's own status line rides along as
    // additive report evidence. Additive only — it never consults or changes
    // the verdict.
    if let Some(line) = entry_status_line {
        outcome = outcome.with_entry_status_line(line);
    }
    outcome.source_artifacts = artifacts.source;
    outcome.log_artifacts = artifacts.logs;
    // Review note M5: a best-effort capture that could not write its
    // artifact must still reach the report.
    for note in artifacts.evidence {
        outcome = outcome.with_evidence_note(note);
    }
    outcome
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
    let client = &inputs.client;
    let exit = &inputs.exit;
    let relay = inputs.require_relay(SUITE)?;
    let relay_ssh_target = lab.require_relay_ssh_target(SUITE)?;
    let relay_src_dir = lab.relay_src_dir.as_deref().ok_or_else(|| {
        format!("{SUITE} requires a relay source directory but none was resolved")
    })?;

    // Declared before they exist, as the shell did, so a report written from a
    // failure path still names its evidence.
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

    let (nodes, allow, transport_endpoint) = provision(
        host,
        inputs,
        lab,
        relay,
        relay_src_dir,
        &mut artifacts.evidence,
    )?;

    // Relay session tokens live at most 120 s, so a generation minted during
    // provisioning may be near expiry by the time evidence is captured. Mint a
    // fresh generation (superseding the previous one) before the steady-state
    // captures. The standing ~90 s top-up loop is the wait-loop stage's job,
    // not this scenario's.
    // Mutating (issues on the exit, installs spools on client+exit), so the
    // same direct-baseline restore wraps it as provisioning.
    during(
        "refreshing relay session tokens",
        reissue_relay_token_spools(RelayShape::Chain, exit, client, relay, &nodes, &allow),
    )
    .map_err(|failure| restore_direct_baseline_after_relay_failure(inputs, lab, failure))?;

    // ── steady-state evidence ──
    let phase = "capturing relay remote-exit steady-state evidence";
    let client_status = during(phase, status(client.runner))?;
    let client_netcheck = during(phase, netcheck(client.runner))?;
    *path_status_line = Some(client_netcheck.clone());
    let relay_status = during(phase, status(relay.runner))?;
    let exit_status = during(phase, status(exit.runner))?;
    // katana-xnet-1280 follow-up: carry the ENTRY node's own status line out
    // to the report. The stage previously captured it only for its checks and
    // dropped it, so a passing stage left no trace of a FailClosed entry.
    *entry_status_line = Some(relay_status.clone());

    let client_route = during(
        phase,
        provisioning::capture_allow_failure(
            client.runner,
            &["ip", "-4", "route", "get", "1.1.1.1"],
        ),
    )?;
    let relay_endpoints = during(phase, capture_peer_endpoints(relay.runner))?;
    let client_plaintext_ok = during(phase, no_plaintext_passphrase_check(client.runner))?;
    let relay_plaintext_ok = during(phase, no_plaintext_passphrase_check(relay.runner))?;
    let exit_plaintext_ok = during(phase, no_plaintext_passphrase_check(exit.runner))?;

    let signed_state_ok = signed_state_healthy(&client_netcheck);

    // The client's own view: a LIVE relayed path, and the relay named as its
    // exit. All three netcheck clauses are required — `relay_session_state=live`
    // is what separates a relay session that exists from one carrying traffic.
    checks.record_bool(
        "client_exit_is_relay",
        path_proven_relay(&client_netcheck)
            && relay_session_live(&client_netcheck)
            && super::client_exit_selected(&client_status, &relay.node_id),
    );
    // The relay's own view: it routes onward to the FINAL exit. The shell
    // checked only `exit_node=`, not `state=ExitActive`, on this hop; that is
    // preserved rather than tightened, because tightening it here would be an
    // unreviewed behaviour change in a port.
    checks.record_bool(
        "relay_exit_is_final",
        relay_status.contains(&format!("exit_node={}", exit.node_id)),
    );
    checks.record_bool("relay_serves_exit", exit_serving_route(&relay_status));
    checks.record_bool("final_exit_serves", exit_serving_route(&exit_status));
    checks.record_bool(
        "client_route_via_rustynet0",
        route_via_rustynet(&client_route),
    );
    // Both endpoints, not either: a relay that can see only one end is a
    // half-built chain that every per-node status check would still accept.
    checks.record_bool(
        "relay_peer_visibility",
        relay_endpoints.contains(&client.wireguard_endpoint())
            && relay_endpoints.contains(&exit.wireguard_endpoint()),
    );
    checks.record_bool(
        "no_plaintext_passphrase_files",
        client_plaintext_ok && relay_plaintext_ok && exit_plaintext_ok,
    );

    // The topology heuristic compares the client against the FINAL exit, not
    // the relay: the claim being made is that traffic crossed networks
    // end-to-end, which a client and relay on one prefix would not establish.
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
                "client and final-exit underlay addresses share the same local prefix; \
                        refusing to claim cross-network relay remote exit on same-subnet \
                        topology"
                    .to_owned(),
            );
        }
        // katana-xnet-1471: this is where the relay stage failed (the client
        // daemon FailClosed after the enforce step had passed), and nothing
        // was captured here: the evidence came from a LATER stage, after the
        // nodes had gone silent. Capture it now, before anything touches the
        // nodes again. Best-effort and read-only: it never changes the
        // verdict or the error below, and its own failure only adds a note.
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
        return Err("relay remote-exit steady-state checks did not all pass".to_owned());
    }
    if !checks.passed("remote_exit_no_underlay_leak") {
        return Err("relay remote-exit path leaked or could not prove leak resistance".to_owned());
    }
    if !checks.passed("remote_exit_server_ip_bypass_is_narrow") {
        return Err(
            "server-IP bypass on the relay remote-exit path was broader than allowed".to_owned(),
        );
    }
    Ok(())
}

/// Issue, distribute and enforce the signed state for the three-node chain,
/// then bring both advertised default routes up. Returns the `NODES_SPEC` and
/// `ALLOW_SPEC` strings so the caller can mint further relay-token generations
/// against the same signed topology, and the relay transport endpoint it
/// resolved, which the steady-state failure evidence names.
fn provision(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    relay: &ScenarioNode<'_>,
    relay_src_dir: &str,
    evidence: &mut Vec<String>,
) -> Result<(String, String, String), String> {
    provision_shape(
        RelayShape::Chain,
        host,
        inputs,
        lab,
        relay,
        relay_src_dir,
        evidence,
    )
}

/// [`provision`] for either [`RelayShape`]. Everything that differs between
/// the shapes is read from the shape; the order of the steps is one.
pub(super) fn provision_shape(
    shape: RelayShape,
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    relay: &ScenarioNode<'_>,
    relay_src_dir: &str,
    evidence: &mut Vec<String>,
) -> Result<(String, String, String), String> {
    let client = &inputs.client;
    let exit = &inputs.exit;

    let phase = "collecting WireGuard public keys";
    let exit_pub_hex = during(phase, provisioning::collect_pubkey_hex(exit.runner))?;
    let relay_pub_hex = during(phase, provisioning::collect_pubkey_hex(relay.runner))?;
    let client_pub_hex = during(phase, provisioning::collect_pubkey_hex(client.runner))?;

    let phase = "building signed assignment specs";
    // Exit, then relay, then client — the shell's order, preserved because the
    // spec is positional text the issuer parses.
    let nodes = during(
        phase,
        provisioning::nodes_spec(&[
            NodeSpec::new(
                exit.node_id.as_str(),
                &exit.address,
                WIREGUARD_PORT,
                exit_pub_hex,
            )?
            .with_capabilities(&CHAIN_EXIT_NODE_CAPABILITIES),
            NodeSpec::new(
                relay.node_id.as_str(),
                &relay.address,
                WIREGUARD_PORT,
                relay_pub_hex,
            )?
            .with_capabilities(shape.relay_capabilities()),
            NodeSpec::new(
                client.node_id.as_str(),
                &client.address,
                WIREGUARD_PORT,
                client_pub_hex,
            )?,
        ]),
    )?;
    // Which pairs the topology allows is the shape's: see
    // `RelayShape::allow_spec` (the chain allows all six; the three-party
    // shape does not allow the relay as a peer of the client or the exit).
    let allow = during(
        phase,
        shape.allow_spec(&client.node_id, &exit.node_id, &relay.node_id),
    )?;
    // The chain: the client exits via the relay, the relay via the final
    // exit, and the final exit has none of its own. The three-party shape:
    // the client exits via the exit; the relay and the exit have none.
    let [exit_upstream, relay_upstream, client_upstream] =
        shape.upstreams(&exit.node_id, &relay.node_id);
    let assignments = during(
        phase,
        AssignmentsSpec::new()
            .assign(&exit.node_id, exit_upstream)?
            .assign(&relay.node_id, relay_upstream)?
            .assign(&client.node_id, client_upstream)?
            .render(),
    )?;

    // The relay transport address must be resolved BEFORE any guest is
    // mutated (D2): a relay guest missing its 198.18/15 transit alias then
    // fails the stage while every node still holds its previous signed
    // state, instead of after half of the chain was already installed.
    // RELAY_SPEC (DESIGN-XNET-RELAY S2) is baked into every peer's traversal
    // bundle so the daemon accepts `type=relay` candidates pointing at the
    // relay's 198.18/15 transport address.
    let phase = "resolving the relay transport endpoint";
    let transport_endpoint = during(phase, provisioning::relay_transport_endpoint(relay.runner))?;
    let relay_spec = format!(
        "{}|{}|{}",
        relay.node_id, RELAY_ID_LABEL, transport_endpoint
    );

    // Every step from here on mutates guests. A failure at ANY of them must
    // leave the lab on the direct remote-exit baseline the composing
    // scenarios (failback_roaming, controller_switch) and the following
    // stages expect (D3): restore by re-running the direct scenario's own
    // provisioning — the same helper remote_exit_dns composes — never a
    // second restore path.
    let topology = RelayTopology {
        nodes: &nodes,
        allow: &allow,
        assignments: &assignments,
        relay_spec: &relay_spec,
        transport_endpoint: &transport_endpoint,
    };
    if let Err(failure) = apply_signed_topology_shape(
        shape,
        host,
        inputs,
        lab,
        relay,
        relay_src_dir,
        &topology,
        evidence,
    ) {
        // BEFORE the restore: it restarts the daemons and reinstalls signed
        // state, which is the evidence of why the relay bootstrap failed.
        if let Some(note) = super::capture_relay_session_failure_evidence(
            host,
            lab,
            &[("exit", exit), ("client", client)],
            relay,
            exit,
            &transport_endpoint,
        ) {
            evidence.push(note);
        }
        return Err(shape.after_failure(inputs, lab, failure));
    }

    Ok((nodes, allow, transport_endpoint))
}

/// The pure-built signed-state inputs `apply_signed_topology` installs.
struct RelayTopology<'a> {
    nodes: &'a str,
    allow: &'a str,
    assignments: &'a str,
    relay_spec: &'a str,
    transport_endpoint: &'a str,
}

/// The mutating half of relay provisioning: issue, distribute and enforce
/// the signed state for the three-node chain, deploy the relay service, then
/// bring both advertised default routes up. Every step in here runs after
/// the first guest mutation, so the caller wraps the whole function in the
/// direct-baseline restore.
fn apply_signed_topology(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    relay: &ScenarioNode<'_>,
    relay_src_dir: &str,
    topology: &RelayTopology<'_>,
    evidence: &mut Vec<String>,
) -> Result<(), String> {
    apply_signed_topology_shape(
        RelayShape::Chain,
        host,
        inputs,
        lab,
        relay,
        relay_src_dir,
        topology,
        evidence,
    )
}

/// [`apply_signed_topology`] for either [`RelayShape`].
#[expect(
    clippy::too_many_arguments,
    reason = "the shape joins the arguments the chain version already took"
)]
fn apply_signed_topology_shape(
    shape: RelayShape,
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    relay: &ScenarioNode<'_>,
    relay_src_dir: &str,
    topology: &RelayTopology<'_>,
    evidence: &mut Vec<String>,
) -> Result<(), String> {
    let client = &inputs.client;
    let exit = &inputs.exit;

    let phase = "issuing signed relay remote-exit assignments";
    let issue_env = during(
        phase,
        provisioning::assignment_issue_env(topology.nodes, topology.allow, topology.assignments),
    )?;
    during(
        phase,
        provisioning::issue_assignment_bundles_from_env(exit.runner, &issue_env, ISSUE_ENV_PATH),
    )?;

    let phase = "distributing signed assignments";
    let assignment_pub = during(
        phase,
        provisioning::read_remote_base64(exit.runner, &provisioning::issued_assignment_pub_path()),
    )?;
    for node in [exit, relay, client] {
        let bundle = during(
            phase,
            provisioning::read_remote_base64(
                exit.runner,
                &provisioning::issued_assignment_path(&node.node_id)?,
            ),
        )?;
        during(
            phase,
            provisioning::install_assignment_bundle(
                node.runner,
                &node.node_id,
                &assignment_pub,
                &bundle,
            ),
        )?;
    }

    let [exit_upstream, relay_upstream, client_upstream] =
        shape.upstreams(&exit.node_id, &relay.node_id);
    for (node, upstream) in [
        (exit, exit_upstream),
        (relay, relay_upstream),
        (client, client_upstream),
    ] {
        let refresh = during(
            phase,
            provisioning::assignment_refresh_env(
                &node.node_id,
                topology.nodes,
                topology.allow,
                upstream,
            ),
        )?;
        during(
            phase,
            provisioning::install_assignment_refresh_env(node.runner, &node.node_id, &refresh),
        )?;
    }

    let phase = "issuing signed traversal bundles for relay remote-exit topology";
    let traversal_env = during(
        phase,
        EnvFile::new()
            .set("NODES_SPEC", topology.nodes)?
            .set("ALLOW_SPEC", topology.allow)?
            .set("TRAVERSAL_TTL_SECS", "86400")?
            .set("RELAY_SPEC", topology.relay_spec),
    )?;
    during(
        phase,
        provisioning::issue_traversal_bundles_from_env(
            exit.runner,
            &traversal_env,
            TRAVERSAL_ENV_PATH,
        ),
    )?;

    let phase = "distributing signed traversal bundles";
    let traversal_pub = during(
        phase,
        provisioning::read_remote_base64(exit.runner, &provisioning::issued_traversal_pub_path()),
    )?;
    for node in [exit, relay, client] {
        let bundle = during(
            phase,
            provisioning::read_remote_base64(
                exit.runner,
                &provisioning::issued_traversal_path(&node.node_id)?,
            ),
        )?;
        during(
            phase,
            provisioning::install_traversal_bundle(node.runner, &traversal_pub, &bundle),
        )?;
    }

    // katana-xnet-1280 follow-up: snapshot the ENTRY node's posture while the
    // freshly installed traversal state is still the newest thing that
    // happened to it. Best-effort by contract — see the capture helper.
    if let Some(note) = super::capture_entry_posture_evidence(
        host,
        lab,
        relay,
        topology.transport_endpoint,
        "minted_relay_spec",
        super::ENTRY_POSTURE_CAPTURE_TRAVERSAL_INSTALLED,
    ) {
        evidence.push(note);
    }

    // The relay guest now holds /etc/rustynet/traversal.pub (installed with
    // its traversal bundle), which is the token verifier key the relay service
    // requires. Deploy the service bound to the transport endpoint minted into
    // RELAY_SPEC so in-guest candidates and the actual listener agree.
    let phase = "deploying the relay service";
    during(
        phase,
        deploy_relay_service(
            relay.runner,
            relay_src_dir,
            topology.transport_endpoint,
            RELAY_ID_LABEL,
        ),
    )?;

    let phase = "re-issuing signed dns-zone bundles";
    during(
        phase,
        provisioning::reissue_dns_zone(
            exit.runner,
            topology.nodes,
            topology.allow,
            &[
                (exit.runner, &exit.node_id),
                (relay.runner, &relay.node_id),
                (client.runner, &client.node_id),
            ],
        ),
    )?;

    // The spool drop-in must be in place BEFORE `enforce_host` (re)starts the
    // daemon: a daemon that starts without RUSTYNET_RELAY_SESSION_TOKEN_SPOOL_DIR
    // set will never read the spool, and the relay session then has no local
    // token source (DESIGN-XNET-RELAY S3).
    let phase = "preparing relay token spools on client and final exit";
    during(phase, prepare_relay_token_spool(client.runner))?;
    during(phase, prepare_relay_token_spool(exit.runner))?;
    during(
        phase,
        reissue_relay_token_spools(shape, exit, client, relay, topology.nodes, topology.allow),
    )?;

    // katana-xnet-1471: the relay hellos happen in the seconds after the
    // enforce step restarts the daemons, so a packet view for them has to be
    // running BEFORE it (and after the token spools above, so it also never
    // delays them). One detached, bounded, passive, header-only capture of the
    // relay control port per node: it changes no rule and no route, and it is
    // best-effort. A node where it cannot be started costs the stage one
    // report note, never a failure: the failure evidence says where it is
    // missing.
    let relay_port = super::relay_endpoint_port(topology.transport_endpoint);
    for (label, node) in [("exit", exit), ("relay", relay), ("client", client)] {
        if let Err(reason) = super::start_relay_hello_view(node.runner, relay_port) {
            evidence.push(format!(
                "relay hello-time packet view not started on the {label} ({}): {reason}",
                node.node_id
            ));
        }
    }

    // The relay runs as `admin`, not a distinct relay role: the shell enforced
    // `admin` on both the relay and the final exit, and only the client as
    // `client`.
    let phase = "enforcing runtime roles";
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

    // Second entry-posture snapshot: AFTER enforcement and the daemon
    // restarts it triggers — the moment katana-xnet-1280's entry was already
    // FailClosed while the stage carried on. Same best-effort contract.
    if let Some(note) = super::capture_entry_posture_evidence(
        host,
        lab,
        relay,
        topology.transport_endpoint,
        "minted_relay_spec",
        super::ENTRY_POSTURE_CAPTURE_ENFORCED,
    ) {
        evidence.push(note);
    }

    // Both intermediate hops advertise a default route: the final exit for the
    // relay, and the relay for the client. Advertising on only one leaves the
    // chain half-formed.
    let phase = if shape.relay_advertises_default_route() {
        "advertising default route on relay and final exit"
    } else {
        "advertising default route on the exit"
    };
    during(
        phase,
        super::advertise_default_route(exit.runner, lab.pace(super::ROUTE_ADVERTISE_SLEEP)),
    )?;
    if shape.relay_advertises_default_route() {
        during(
            phase,
            super::advertise_default_route(relay.runner, lab.pace(super::ROUTE_ADVERTISE_SLEEP)),
        )?;
    } else {
        // A third-party relay advertises nothing, and must not serve anything
        // either. The relay node was the chain hop of earlier stages of the
        // same run (the two-hop stage advertises a default route on it), the
        // daemon restores that advertisement on every start, and the enforce
        // step above never retracts it (katana-xnet-1563: the relay came out
        // of the enforce still `serving_exit_node=true`). The retract has to
        // come after that restart, and before the claim is measured.
        let phase = "withdrawing a leftover default-route advertisement from the relay";
        if during(phase, super::withdraw_default_route(relay.runner))?
            == super::DefaultRouteWithdrawal::Retracted
        {
            evidence.push(format!(
                "the relay ({}) still served an exit route left by an earlier stage of the run: \
                 it was retracted with `rustynet role set admin` before the measured window",
                relay.node_id
            ));
        }
    }
    lab.sleep(POST_ADVERTISE_SETTLE);
    Ok(())
}

/// Restore the direct remote-exit baseline after a relay-stage failure that
/// already mutated guests, appending the restore outcome to the failure text
/// (a restore failure must never be swallowed). Reuses the direct scenario's
/// own provisioning — the same helper `remote_exit_dns` composes — so there
/// is exactly one restore path, not a second one.
///
/// Also the D2 restore for the scenarios that compose this one as their relay
/// baseline (`failback_roaming`, `controller_switch`): when that baseline
/// fails they stop and call this same helper, so the lab is left on the
/// direct baseline and the original failure is always the one reported.
pub(super) fn restore_direct_baseline_after_relay_failure(
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    failure: String,
) -> String {
    match super::direct_remote_exit::restore_direct_baseline(inputs, lab) {
        Ok(()) => {
            format!("{failure}; direct remote-exit baseline restored after the relay-stage failure")
        }
        Err(restore_failure) => format!(
            "{failure}; restoring the direct remote-exit baseline ALSO failed: {restore_failure}"
        ),
    }
}

/// Which node's spool a minted relay token goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayTokenHolder {
    Client,
    Exit,
}

/// The node a relay token is bound to as its PEER. Never the relay LABEL; see
/// [`relay_token_pairs_spec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayTokenPeer {
    Client,
    Exit,
    /// The relay NODE (its node id). A peer of a spool holder in the chain
    /// only.
    Relay,
}

/// One DIRECTED `RELAY_TOKEN_PAIRS` entry: whose spool holds the tokens and
/// which peer node they are bound to.
///
/// The holder and the peer of a pair are ONE entry of ONE table per shape, so
/// the spec text handed to the mint ([`relay_token_pairs_spec`]) and the spool
/// each minted file is routed to ([`relay_token_holder`]) cannot drift apart:
/// the mint writes the pair index into every token file name, and that index
/// is the only routing key the install step has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RelayTokenPair {
    holder: RelayTokenHolder,
    peer: RelayTokenPeer,
}

/// The chain: the client and the final exit each have two managed peers with
/// a relay candidate, the relay NODE and each other. Four pairs, the client's
/// two first.
const CHAIN_RELAY_TOKEN_PAIRS: [RelayTokenPair; 4] = [
    RelayTokenPair {
        holder: RelayTokenHolder::Client,
        peer: RelayTokenPeer::Relay,
    },
    RelayTokenPair {
        holder: RelayTokenHolder::Client,
        peer: RelayTokenPeer::Exit,
    },
    RelayTokenPair {
        holder: RelayTokenHolder::Exit,
        peer: RelayTokenPeer::Relay,
    },
    RelayTokenPair {
        holder: RelayTokenHolder::Exit,
        peer: RelayTokenPeer::Client,
    },
];

/// The three-party shape: the client and the exit manage only each other (the
/// relay is not allowed as a peer, see `RelayShape::allow_spec`), so each has
/// ONE session that can pair. The control plane refuses a pair the allow spec
/// does not carry, so a pair added here without its allow pair fails the mint.
const THREE_PARTY_RELAY_TOKEN_PAIRS: [RelayTokenPair; 2] = [
    RelayTokenPair {
        holder: RelayTokenHolder::Client,
        peer: RelayTokenPeer::Exit,
    },
    RelayTokenPair {
        holder: RelayTokenHolder::Exit,
        peer: RelayTokenPeer::Client,
    },
];

/// The `RELAY_TOKEN_PAIRS` value for the relay remote-exit topology: one
/// DIRECTED (holder, peer) pair for every peer a spool-holding node reaches.
///
/// A relay session token is bound to (`node_id`, `peer_node_id`, `relay_id`):
/// the holder, the PEER NODE, and the relay. The relay is named once, by
/// `RELAY_ID`; it is never the peer of a pair by its LABEL:
///
/// * the control plane refuses a peer that is not a node of the topology
///   (`issue_relay_session_token`: "relay token peer node does not exist");
/// * the control plane refuses a pair the allow spec does not carry
///   (`policy_allows_node_pair`, directed);
/// * a daemon with a relay client opens a relay session for EVERY managed peer
///   whose traversal bundle carries a relay candidate (`rustynetd` `daemon.rs`,
///   `resolve_relay_client_endpoint`), and each needs a spooled token whose
///   `peer_node_id` is that peer (`relay_client.rs`: "no matching preissued
///   relay session token available" fails the whole traversal sync).
///
/// So the pairs follow the managed peers of the two spool holders, which the
/// shape's allow spec decides: in the chain each has the relay NODE and the
/// other node (four pairs); in the three-party shape each has only the other
/// node (two pairs).
///
/// Until katana-xnet-1461 this wrote `client|relay-local;exit|relay-local`
/// (the relay LABEL in the peer position), which the mint refuses; no lab had
/// reached this step before, so it had never run.
fn relay_token_pairs_spec(
    shape: RelayShape,
    client_node_id: &str,
    exit_node_id: &str,
    relay_node_id: &str,
) -> String {
    shape
        .relay_token_pairs()
        .iter()
        .map(|pair| {
            let holder = match pair.holder {
                RelayTokenHolder::Client => client_node_id,
                RelayTokenHolder::Exit => exit_node_id,
            };
            let peer = match pair.peer {
                RelayTokenPeer::Client => client_node_id,
                RelayTokenPeer::Exit => exit_node_id,
                RelayTokenPeer::Relay => relay_node_id,
            };
            format!("{holder}|{peer}")
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// The env file the relay-token mint (`ops
/// e2e-issue-relay-session-tokens-from-env`) is run with. Split out so a test
/// can hand exactly this text to the real mint.
fn relay_token_mint_env(
    shape: RelayShape,
    client_node_id: &str,
    exit_node_id: &str,
    relay_node_id: &str,
    nodes: &str,
    allow: &str,
) -> Result<EnvFile, String> {
    EnvFile::new()
        .set("NODES_SPEC", nodes)?
        .set("ALLOW_SPEC", allow)?
        .set("RELAY_ID", RELAY_ID_LABEL)?
        .set(
            "RELAY_TOKEN_PAIRS",
            &relay_token_pairs_spec(shape, client_node_id, exit_node_id, relay_node_id),
        )?
        .set("RELAY_TOKENS_PER_PAIR", shape.relay_tokens_per_pair())?
        .set("RELAY_TOKEN_TTL_SECS", "120")
}

/// Mint one generation of relay session tokens on the final exit and install
/// it into the per-peer spools on the client and the exit.
///
/// The pairs come from [`relay_token_pairs_spec`]; each minted file is routed
/// to its holder's spool by [`relay_token_holder`]. Each install supersedes
/// the previous generation (≤128 files, expired files purged before the new
/// batch lands).
pub(super) fn reissue_relay_token_spools(
    shape: RelayShape,
    exit: &ScenarioNode<'_>,
    client: &ScenarioNode<'_>,
    relay: &ScenarioNode<'_>,
    nodes: &str,
    allow: &str,
) -> Result<(), String> {
    let phase = "minting relay session tokens";
    let mint_env = during(
        phase,
        relay_token_mint_env(
            shape,
            client.node_id.as_str(),
            exit.node_id.as_str(),
            relay.node_id.as_str(),
            nodes,
            allow,
        ),
    )?;
    during(
        phase,
        issue_relay_session_tokens_from_env(exit.runner, &mint_env, RELAY_TOKEN_ISSUE_ENV_PATH),
    )?;
    let issued = during(phase, read_issued_relay_token_files(exit.runner))?;

    let phase = "installing relay session tokens into peer spools";
    let mut client_batch = Vec::new();
    let mut exit_batch = Vec::new();
    for file in issued {
        match relay_token_holder(shape, &file.name) {
            Some(RelayTokenHolder::Client) => client_batch.push(file),
            Some(RelayTokenHolder::Exit) => exit_batch.push(file),
            None => {
                return Err(format!(
                    "relay token {} does not route to a known peer pair",
                    file.name
                ));
            }
        }
    }
    during(
        phase,
        install_relay_token_spool(client.runner, &client_batch),
    )?;
    during(phase, install_relay_token_spool(exit.runner, &exit_batch))?;
    Ok(())
}

/// The spool a minted token file belongs to, from the pair index in its name.
/// `None` for a name the mint does not produce or an index outside the shape's
/// table: the caller refuses the file rather than guess a spool.
fn relay_token_holder(shape: RelayShape, file_name: &str) -> Option<RelayTokenHolder> {
    let (_, pair, _) = parse_relay_token_name(file_name)?;
    shape
        .relay_token_pairs()
        .get(usize::try_from(pair).ok()?)
        .map(|entry| entry.holder)
}

/// Run the server-IP bypass validator and fold its verdicts in.
pub(super) fn record_bypass_verdicts(
    host: &dyn ScenarioHost,
    lab: &LabContext,
    checks: &mut Checks,
) -> Result<(), String> {
    let report_path = lab.artifact(BYPASS_REPORT_FILE);
    let log_path = lab.artifact(BYPASS_LOG_FILE);
    let verdicts = run_bypass_validator(
        host,
        lab,
        &BypassRun {
            report_path: &report_path,
            log_path: &log_path,
            // The FINAL exit is the probe, not the relay: the question is
            // whether the client can reach the far end of the chain without
            // traversing it.
            probe_ssh_target: lab.exit_ssh_target.as_str(),
            probe_bind_ip: None,
            missing_evidence_summary: "server-IP bypass validator failed before emitting relay evidence",
            phase: "validating narrow server-IP bypass and leak resistance on relay \
                    remote-exit path",
        },
    )?;
    checks.record_bool("remote_exit_no_underlay_leak", verdicts.no_underlay_leak);
    checks.record_bool(
        "remote_exit_server_ip_bypass_is_narrow",
        verdicts.bypass_is_narrow,
    );
    Ok(())
}

#[cfg(test)]
mod provision_order_tests {
    use super::*;
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::NatProfileId;
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    /// Substrings that appear in argv ONLY when a guest is being mutated. The
    /// read-only phases (`collect_pubkey_hex`, `relay_transport_endpoint`) use
    /// none of them, so a transcript free of these proves the failure happened
    /// BEFORE the first mutation — which is the whole point of G1/D2.
    const MUTATION_MARKERS: &[&str] = &[
        "e2e-issue",
        "e2e-enforce-host",
        "e2e-install",
        "install ",
        "groupadd",
        "sh -c",
        "rm -f",
        "systemctl",
        "test -S",
        "route advertise",
        "rn_issue_",
    ];

    /// `ip -o -4 addr show` output in the real line format the run 1271 relay
    /// guest produced — with NO 198.18.0.0/15 address anywhere.
    const ADDR_SHOW_WITHOUT_TRANSIT_ALIAS: &str = concat!(
        "1: lo    inet 127.0.0.1/8 scope host lo\n",
        "2: ens3    inet 192.168.122.57/24 brd 192.168.122.255 scope global ens3\n",
        "646: rustynet-vx0    inet 172.20.10.4/16 brd 172.20.255.255 scope global rustynet-vx0\n",
        "647: rustynet0    inet 100.95.194.56/32 scope global rustynet0\n",
    );

    /// The same guest AFTER G3: exactly one 198.18.0.0/15 secondary alias on
    /// rustynet-vx0.
    const ADDR_SHOW_WITH_TRANSIT_ALIAS: &str = concat!(
        "1: lo    inet 127.0.0.1/8 scope host lo\n",
        "2: ens3    inet 192.168.122.57/24 brd 192.168.122.255 scope global ens3\n",
        "646: rustynet-vx0    inet 172.20.10.4/16 brd 172.20.255.255 scope global rustynet-vx0\n",
        "646: rustynet-vx0    inet 198.18.10.4/16 brd 198.18.255.255 scope global secondary rustynet-vx0\n",
        "647: rustynet0    inet 100.95.194.56/32 scope global rustynet0\n",
    );

    /// Two DIFFERENT 198.18.0.0/15 addresses — the ambiguity
    /// `unique_ipv4_in_benchmark_prefix` must refuse.
    const ADDR_SHOW_WITH_TWO_TRANSIT_ALIASES: &str = concat!(
        "646: rustynet-vx0    inet 198.18.10.4/16 brd 198.18.255.255 scope global secondary rustynet-vx0\n",
        "647: rustynet-vx0    inet 198.18.10.5/16 brd 198.18.255.255 scope global secondary rustynet-vx0\n",
    );

    /// A stdout that `collect_pubkey_hex` accepts: standard base64 decoding to
    /// exactly 32 bytes.
    fn pubkey_stdout() -> String {
        format!("{}=", "A".repeat(43))
    }

    /// A runner whose only scripted answer is its WireGuard public key, plus
    /// the systemd spool-environment answer `prepare_relay_token_spool`
    /// verifies after installing its drop-in.
    fn pubkey_runner() -> MockLeafRunner {
        MockLeafRunner {
            stdout_by_match: vec![
                (provisioning::WG_PUB_KEY_PATH.to_owned(), pubkey_stdout()),
                spool_environment_stdout(),
                node_clock_stdout(),
            ],
            ..MockLeafRunner::default()
        }
    }

    /// In-memory [`ScenarioHost`] for the provision flows, so the
    /// entry-posture evidence captures have somewhere to write.
    fn recording_host()
    -> crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::RecordingHost
    {
        crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::RecordingHost::default()
    }

    /// The issuer (exit) runner for the fail-injection tests: public key plus
    /// a base64 blob for every `base64 -w 0` bundle read, failing at the
    /// scripted call indexes.
    fn issuer_runner(fail_on: Vec<usize>, failure_stderr: &str) -> MockLeafRunner {
        MockLeafRunner {
            fail_on,
            failure_stderr: failure_stderr.to_owned(),
            stdout_by_match: vec![
                (provisioning::WG_PUB_KEY_PATH.to_owned(), pubkey_stdout()),
                ("base64 -w 0".to_owned(), "QUFB".to_owned()),
                spool_environment_stdout(),
                (
                    "ls -1".to_owned(),
                    "1794137386-00-00.relay-token\n1794137386-00-01.relay-token\n1794137386-01-00.relay-token\n1794137386-01-01.relay-token\n1794137386-02-00.relay-token\n1794137386-02-01.relay-token\n1794137386-03-00.relay-token\n1794137386-03-01.relay-token".to_owned(),
                ),
                node_clock_stdout(),
            ],
            ..MockLeafRunner::default()
        }
    }

    /// The `systemctl show -p Environment` answer that proves the relay token
    /// spool drop-in resolved for the daemon unit.
    fn spool_environment_stdout() -> (String, String) {
        (
            "systemctl show".to_owned(),
            format!(
                "Environment={}={}",
                crate::vm_lab::orchestrator::adapter::linux_relay_tokens::SPOOL_ENV_KEY,
                crate::vm_lab::orchestrator::adapter::linux_relay_tokens::RELAY_TOKEN_SPOOL_DIR
            ),
        )
    }

    /// The `date -u --rfc-3339=seconds` answer the token spool install clocks
    /// its purge decision on.
    fn node_clock_stdout() -> (String, String) {
        ("date -u".to_owned(), "2026-11-08 10:00:00+00:00".to_owned())
    }

    /// The relay runner: public key, the scripted `addr show` output, and the
    /// traversal.pub verifier text `deploy_relay_service` reads back as hex.
    fn relay_runner(addr_show: &str, transport_error_on: Vec<usize>) -> MockLeafRunner {
        MockLeafRunner {
            transport_error_on,
            stdout_by_match: vec![
                (provisioning::WG_PUB_KEY_PATH.to_owned(), pubkey_stdout()),
                ("addr show".to_owned(), addr_show.to_owned()),
                (
                    format!("{}/traversal.pub", provisioning::CONFIG_DIR),
                    "a".repeat(64),
                ),
                ("is-active".to_owned(), "active".to_owned()),
            ],
            ..MockLeafRunner::default()
        }
    }

    fn lab_context() -> LabContext {
        LabContext {
            ssh_identity_file: std::path::PathBuf::from("/tmp/rn-test-id_ed25519"),
            ssh_allow_cidrs: "192.168.122.0/24".to_owned(),
            artifact_dir: std::path::PathBuf::from("/tmp/rn-test-artifacts"),
            client_ssh_target: "user@client".to_owned(),
            exit_ssh_target: "user@exit".to_owned(),
            relay_ssh_target: Some("user@relay".to_owned()),
            probe_ssh_target: None,
            client_network_id: "net-client".to_owned(),
            exit_network_id: "net-exit".to_owned(),
            relay_network_id: Some("net-relay".to_owned()),
            client_src_dir: "/srv/rustynet-client".to_owned(),
            exit_src_dir: "/srv/rustynet-exit".to_owned(),
            relay_src_dir: Some("/srv/rustynet-relay".to_owned()),
            time_scale: provisioning::TimeScale::Collapsed,
        }
    }

    fn inputs_for<'a>(
        client: &'a MockLeafRunner,
        exit: &'a MockLeafRunner,
        relay: &'a MockLeafRunner,
    ) -> ScenarioInputs<'a> {
        ScenarioInputs {
            client: ScenarioNode::new(client, "katana-client-1", "192.168.64.10"),
            exit: ScenarioNode::new(exit, "katana-exit-1", "192.168.122.57"),
            relay: Some(ScenarioNode::new(relay, "katana-relay-1", "192.168.122.99")),
            probe: None,
            nat_profile: NatProfileId::parse("baseline_lan").expect("known profile"),
            impairment_profile: String::new(),
        }
    }

    /// Assert a runner's transcript holds only read-only argv.
    fn assert_no_mutations(runner: &MockLeafRunner, label: &str) {
        for call in runner.recorded() {
            let joined = call.join(" ");
            for marker in MUTATION_MARKERS {
                assert!(
                    !joined.contains(marker),
                    "{label} transcript holds a mutation ({marker}): {joined}"
                );
            }
        }
    }

    /// Assert some recorded argv contains every one of `needles`.
    fn assert_recorded_once_containing(runner: &MockLeafRunner, needles: &[&str], label: &str) {
        let hits = runner
            .recorded()
            .iter()
            .filter(|call| {
                let joined = call.join(" ");
                needles.iter().all(|needle| joined.contains(needle))
            })
            .count();
        assert!(
            hits >= 1,
            "{label} transcript holds no argv containing {needles:?}"
        );
    }

    /// D2, red-first: a relay guest with no 198.18.0.0/15 address fails the
    /// stage at endpoint resolution, and NO guest was mutated — the failure
    /// the run 1271 transcript paid for only AFTER installing half the chain.
    #[test]
    fn missing_transit_alias_fails_at_endpoint_resolution_before_any_mutation() {
        let client = pubkey_runner();
        let exit = pubkey_runner();
        let relay = relay_runner(ADDR_SHOW_WITHOUT_TRANSIT_ALIAS, Vec::new());
        let inputs = inputs_for(&client, &exit, &relay);
        let relay_node = inputs.require_relay(SUITE).expect("relay present");

        let err = provision(
            &recording_host(),
            &inputs,
            &lab_context(),
            relay_node,
            "/srv/rustynet-relay",
            &mut Vec::new(),
        )
        .expect_err("provision must fail without a 198.18/15 alias");

        assert!(
            err.contains("resolving the relay transport endpoint"),
            "phase missing: {err}"
        );
        assert!(
            err.contains("no 198.18.0.0/15 address found on the relay guest"),
            "cause missing: {err}"
        );
        // The relay was asked for its keys and its addresses — nothing else.
        assert_eq!(relay.recorded().len(), 2, "{:?}", relay.recorded());
        assert_no_mutations(&client, "client");
        assert_no_mutations(&exit, "exit");
        assert_no_mutations(&relay, "relay");
    }

    /// A transport failure while READING the addresses also fails closed
    /// before any mutation: not being able to ask is not an empty answer.
    #[test]
    fn addr_show_transport_failure_fails_closed_before_any_mutation() {
        let client = pubkey_runner();
        let exit = pubkey_runner();
        // call 0 = `cat` public key, call 1 = `ip -o -4 addr show`.
        let relay = relay_runner(ADDR_SHOW_WITHOUT_TRANSIT_ALIAS, vec![1]);
        let inputs = inputs_for(&client, &exit, &relay);
        let relay_node = inputs.require_relay(SUITE).expect("relay present");

        let err = provision(
            &recording_host(),
            &inputs,
            &lab_context(),
            relay_node,
            "/srv/rustynet-relay",
            &mut Vec::new(),
        )
        .expect_err("transport failure must fail closed");

        assert!(
            err.contains("resolving the relay transport endpoint"),
            "phase missing: {err}"
        );
        assert!(err.contains("transport failure"), "cause missing: {err}");
        assert_no_mutations(&client, "client");
        assert_no_mutations(&exit, "exit");
        assert_no_mutations(&relay, "relay");
    }

    /// Two distinct 198.18.0.0/15 addresses are refused — deploying the relay
    /// on a guessed address would mint bundles no peer can use — and again
    /// BEFORE any mutation.
    #[test]
    fn ambiguous_transit_alias_fails_closed_before_any_mutation() {
        let client = pubkey_runner();
        let exit = pubkey_runner();
        let relay = relay_runner(ADDR_SHOW_WITH_TWO_TRANSIT_ALIASES, Vec::new());
        let inputs = inputs_for(&client, &exit, &relay);
        let relay_node = inputs.require_relay(SUITE).expect("relay present");

        let err = provision(
            &recording_host(),
            &inputs,
            &lab_context(),
            relay_node,
            "/srv/rustynet-relay",
            &mut Vec::new(),
        )
        .expect_err("two aliases must be refused");

        assert!(
            err.contains("multiple 198.18.0.0/15 addresses on the relay guest"),
            "cause missing: {err}"
        );
        assert_no_mutations(&client, "client");
        assert_no_mutations(&exit, "exit");
        assert_no_mutations(&relay, "relay");
    }

    /// D3 fail-injection: the issuer refusing the RELAY assignment issuance
    /// (the first guest mutation) reports the original failure AND restores
    /// the direct remote-exit baseline — the direct issuance argv appears on
    /// the exit runner, the client is re-enforced, and the relay/entry node
    /// is restored onto the direct baseline too: its bundles are installed
    /// and it is re-enforced with the plain `client` role against its own
    /// source dir (E2; katana-xnet-1280's stale-relay restore is the
    /// regression this now pins AGAINST).
    #[test]
    fn relay_issuance_failure_restores_the_direct_baseline() {
        let client = pubkey_runner();
        // exit calls: 0 = cat pubkey, 1 = sh -c env write (relay env),
        // 2 = rustynet ops e2e-issue-assignment-bundles-from-env → FAIL,
        // 3 = rm -f env cleanup, then the restore runs to completion.
        let exit = issuer_runner(vec![2], "issuer refused: signing quota exceeded");
        let relay = relay_runner(ADDR_SHOW_WITH_TRANSIT_ALIAS, Vec::new());
        let inputs = inputs_for(&client, &exit, &relay);
        let relay_node = inputs.require_relay(SUITE).expect("relay present");

        let err = provision(
            &recording_host(),
            &inputs,
            &lab_context(),
            relay_node,
            "/srv/rustynet-relay",
            &mut Vec::new(),
        )
        .expect_err("issuer refusal must fail the stage");

        assert!(
            err.contains("issuing signed relay remote-exit assignments"),
            "phase missing: {err}"
        );
        assert!(
            err.contains("issuer refused: signing quota exceeded"),
            "cause missing: {err}"
        );
        assert!(
            err.contains("direct remote-exit baseline restored after the relay-stage failure"),
            "restore outcome missing: {err}"
        );
        // The restore re-ran the DIRECT provisioning: the direct env file's
        // issuance argv is on the exit runner, and the client guest was
        // re-enforced by it.
        assert_recorded_once_containing(
            &exit,
            &[
                "e2e-issue-assignment-bundles-from-env",
                "/tmp/rn_issue_cross_network_direct.env",
            ],
            "exit",
        );
        assert_recorded_once_containing(&client, &["e2e-enforce-host"], "client");
        // The failure evidence captured BEFORE the restore asked the exit for
        // its own address listing (its transit alias).
        assert_recorded_once_containing(&exit, &["ip -o -4 addr show"], "exit");
        // The relay/entry node took part in the restore (E2): its direct
        // assignment and traversal bundles were installed on the relay guest
        // and the guest was re-enforced with the plain `client` role against
        // its OWN resolved source dir — never another node's tree.
        assert_recorded_once_containing(
            &relay,
            &["rn-assignment-katana-relay-1", "0600"],
            "relay assignment bundle",
        );
        // Traversal bundles are staged under the shared rn-traversal.* name
        // (no node id in the staging path), which on THIS runner only the
        // restore writes: the relay provisioning failed before its own
        // traversal install.
        assert_recorded_once_containing(
            &relay,
            &["rn-traversal.bundle", "0600"],
            "relay traversal bundle",
        );
        let relay_client_enforce_hits = relay
            .recorded()
            .iter()
            .filter(|call| {
                let joined = call.join(" ");
                joined.contains("e2e-enforce-host")
                    && joined.contains("client")
                    && joined.contains("/srv/rustynet-relay")
            })
            .count();
        assert!(
            relay_client_enforce_hits >= 1,
            "relay guest must be re-enforced as plain client against its own src dir: {:?}",
            relay.recorded()
        );
    }

    /// A restore that itself fails must never be swallowed: the error names
    /// BOTH the relay failure and the direct-baseline restore failure.
    #[test]
    fn restore_failure_is_surfaced_not_swallowed() {
        let client = pubkey_runner();
        // 2 = relay issuance fails; 17 = the RESTORE's direct issuance fails.
        // Between them on the exit: 3..=12 are the ten read-only probes of
        // the relay-session failure evidence (status, daemon journal, daemon
        // log, journal tail, UDP listeners, unit state, ip rules, route to the
        // relay control address, packet view, spool listing), 13 = the read of
        // its own address listing (for the exit's transit alias), then
        // 14 = cat and 15, 16 = env write.
        let exit = issuer_runner(vec![2, 17], "issuer refused: signing quota exceeded");
        let relay = relay_runner(ADDR_SHOW_WITH_TRANSIT_ALIAS, Vec::new());
        let inputs = inputs_for(&client, &exit, &relay);
        let relay_node = inputs.require_relay(SUITE).expect("relay present");

        let err = provision(
            &recording_host(),
            &inputs,
            &lab_context(),
            relay_node,
            "/srv/rustynet-relay",
            &mut Vec::new(),
        )
        .expect_err("double issuance failure must fail the stage");

        assert!(
            err.contains("issuing signed relay remote-exit assignments"),
            "relay phase missing: {err}"
        );
        assert!(
            err.contains("; restoring the direct remote-exit baseline ALSO failed:"),
            "restore failure missing: {err}"
        );
        assert!(
            err.contains("issuing signed direct remote-exit assignments"),
            "restore phase missing: {err}"
        );
    }

    /// E3 wiring (M10): on a happy-path `apply_signed_topology`, the entry
    /// node's posture is snapshotted at BOTH capture points — once while the
    /// freshly installed traversal state is newest, once after enforcement
    /// restarted the daemon. Dropping either capture call must fail this
    /// test; the captures are the evidence katana-xnet-1280's stage log
    /// could not provide.
    #[test]
    fn a_failed_run_marks_the_entry_status_uncaptured() {
        // Review note L2: when the scenario fails before the steady-state
        // capture, the outcome must carry an explicit uncaptured reason so
        // the report can say `captured: false` instead of leaving the block
        // ambiguously absent.
        let client = pubkey_runner();
        let exit = issuer_runner(Vec::new(), "unused");
        // No transit alias: provision fails at endpoint resolution, well
        // before any steady-state capture.
        let relay = relay_runner(ADDR_SHOW_WITHOUT_TRANSIT_ALIAS, Vec::new());
        let inputs = inputs_for(&client, &exit, &relay);
        let host = recording_host();

        let outcome = super::run(&host, &inputs, &lab_context());

        assert!(!outcome.is_pass(), "the run must fail");
        assert!(
            outcome.entry_status_line.is_none(),
            "no steady-state capture happened: {:?}",
            outcome.entry_status_line
        );
        assert_eq!(
            outcome.entry_status_uncaptured_reason.as_deref(),
            Some(
                "entry status was not captured: the scenario failed before the steady-state capture"
            ),
            "failure summary: {}",
            outcome.failure_summary
        );
    }

    /// The evidence artifact the relay-session failure capture writes.
    const FAILURE_EVIDENCE_FILE: &str =
        crate::vm_lab::orchestrator::stage::cross_network::scenario::RELAY_SESSION_FAILURE_EVIDENCE_FILE;

    /// The client `netcheck` of a relay path that carries traffic.
    const NETCHECK_RELAY_LIVE: &str = "path_mode=relay_active path_live_proven=true relay_session_state=live traversal_error=none traversal_alarm_state=ok dns_alarm_state=ok";
    /// The client `netcheck` of katana-xnet-1471: no live relay session.
    const NETCHECK_RELAY_DEAD: &str = "path_mode=direct_active path_live_proven=false relay_session_state=none traversal_error=none traversal_alarm_state=ok dns_alarm_state=ok";

    /// Three runners that answer a whole `run`: every provisioning step, then
    /// the steady-state reads. `client_netcheck` decides whether the steady
    /// state passes (all other answers are the healthy ones).
    fn steady_state_runners(
        client_netcheck: &str,
    ) -> (MockLeafRunner, MockLeafRunner, MockLeafRunner) {
        let mut client = pubkey_runner();
        client.stdout_by_match.extend([
            ("rustynet netcheck".to_owned(), client_netcheck.to_owned()),
            (
                "rustynet status".to_owned(),
                "node_id=katana-client-1 state=ExitActive exit_node=katana-relay-1".to_owned(),
            ),
            (
                "ip -4 route get 1.1.1.1".to_owned(),
                "1.1.1.1 dev rustynet0 src 100.64.0.9".to_owned(),
            ),
        ]);
        let mut exit = issuer_runner(Vec::new(), "unused");
        exit.stdout_by_match.push((
            "rustynet status".to_owned(),
            "node_id=katana-exit-1 state=ExitActive serving_exit_node=true".to_owned(),
        ));
        let mut relay = relay_runner(ADDR_SHOW_WITH_TRANSIT_ALIAS, Vec::new());
        relay.stdout_by_match.extend([
            (
                "rustynet status".to_owned(),
                "node_id=katana-relay-1 state=ExitActive exit_node=katana-exit-1 serving_exit_node=true"
                    .to_owned(),
            ),
            (
                "wg show rustynet0 endpoints".to_owned(),
                "KEY1\t192.168.64.10:51820\nKEY2\t192.168.122.57:51820".to_owned(),
            ),
        ]);
        (client, exit, relay)
    }

    /// A host whose bypass validator report says every check passed.
    fn passing_bypass_host()
    -> crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::RecordingHost
    {
        let report = lab_context().artifact(BYPASS_REPORT_FILE);
        let mut host = recording_host();
        host.existing_reports.push(report.clone());
        host.report_checks
            .insert(report, vec!["pass".to_owned(); 4]);
        host
    }

    /// The evidence artifacts a host was asked to write, in order, with the
    /// position of each call among ALL the host's calls.
    fn failure_evidence_writes(
        host: &crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::RecordingHost,
    ) -> Vec<(usize, String)> {
        use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::HostCall;
        host.recorded()
            .into_iter()
            .enumerate()
            .filter_map(|(position, call)| match call {
                HostCall::WriteArtifact { path, contents }
                    if path.to_string_lossy().ends_with(FAILURE_EVIDENCE_FILE) =>
                {
                    Some((position, contents))
                }
                _ => None,
            })
            .collect()
    }

    /// katana-xnet-1563, through the real stage entry: the chain stage's
    /// assignments are issued with a lifetime that outlives the refresh unit's
    /// gate, so the first refresh run on the exit leaves the traversal bundle
    /// the stage installed alone.
    /// MUTANTS: the key dropped from the helper, the call site back on an
    /// inline env without it.
    #[test]
    fn the_chain_stage_issues_assignments_that_outlive_the_refresh_gate() {
        let (client, exit, relay) = steady_state_runners(NETCHECK_RELAY_LIVE);
        let inputs = inputs_for(&client, &exit, &relay);
        let host = passing_bypass_host();

        let outcome = super::run(&host, &inputs, &lab_context());

        assert!(
            outcome.is_pass(),
            "the healthy mocks must pass: {} / {:?}",
            outcome.failure_summary,
            outcome.checks
        );
        provisioning::test_support::assert_assignment_issue_outlives_refresh_gate(
            &exit,
            "relay chain stage, exit guest",
        );
    }

    /// katana-xnet-1471: the relay stage failed in its steady-state checks
    /// (the client daemon FailClosed), where nothing was captured. The failure
    /// now writes the relay-session failure evidence, and ONLY adds evidence:
    /// the error text is the unchanged one, the verdict is a failure, and the
    /// capture ran after the steady-state verdicts and the bypass validator
    /// (so it shows the nodes as the checks saw them), exactly once.
    /// MUTANTS: the capture dropped from this path, run twice, or run before
    /// the checks; the error text changed.
    #[test]
    fn a_steady_state_failure_captures_the_relay_session_evidence_and_keeps_the_error() {
        use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::HostCall;
        let (client, exit, relay) = steady_state_runners(NETCHECK_RELAY_DEAD);
        let inputs = inputs_for(&client, &exit, &relay);
        let host = passing_bypass_host();

        let outcome = super::run(&host, &inputs, &lab_context());

        assert!(!outcome.is_pass(), "the stage must fail");
        assert_eq!(
            outcome.failure_summary,
            "relay remote-exit steady-state checks did not all pass"
        );
        let writes = failure_evidence_writes(&host);
        assert_eq!(writes.len(), 1, "exactly one failure evidence artifact");
        let (position, contents) = &writes[0];
        assert!(
            contents.contains("relay_transport_endpoint=198.18.10.4:4500"),
            "{contents}"
        );
        assert!(
            contents.contains("## client route to the relay control address"),
            "{contents}"
        );
        // After the bypass validator's report was read (the last steady-state
        // step), never before it.
        let bypass_read = host
            .recorded()
            .iter()
            .position(|call| matches!(call, HostCall::ReadReport { .. }))
            .expect("the bypass report was read");
        assert!(
            *position > bypass_read,
            "the capture runs after the steady-state checks: capture at {position}, bypass read at {bypass_read}"
        );
        // The probes ran on all three nodes.
        for (label, runner) in [("client", &client), ("exit", &exit), ("relay", &relay)] {
            assert!(
                runner
                    .recorded()
                    .iter()
                    .any(|call| call.join(" ").contains("ip rule show")),
                "{label} was probed by the capture"
            );
        }
        // The EXIT was asked for its own address listing (its transit alias),
        // once, by the capture: nothing else in the stage reads it there.
        assert_eq!(
            exit.recorded()
                .iter()
                .filter(|call| call.join(" ").contains("ip -o -4 addr show"))
                .count(),
            1,
            "exit calls: {:?}",
            exit.recorded()
        );
    }

    /// The capture is best-effort: an artifact that cannot be written adds a
    /// note to the report and changes neither the error text nor the verdict.
    /// MUTANT: the note is dropped, or the write failure replaces the error.
    #[test]
    fn a_failed_evidence_write_at_the_steady_state_failure_only_adds_a_note() {
        let (client, exit, relay) = steady_state_runners(NETCHECK_RELAY_DEAD);
        let inputs = inputs_for(&client, &exit, &relay);
        let mut host = passing_bypass_host();
        host.artifact_write_errors
            .push(lab_context().artifact(FAILURE_EVIDENCE_FILE));

        let outcome = super::run(&host, &inputs, &lab_context());

        assert!(!outcome.is_pass(), "the stage must fail");
        assert_eq!(
            outcome.failure_summary,
            "relay remote-exit steady-state checks did not all pass"
        );
        assert_eq!(
            outcome.evidence_notes.len(),
            1,
            "notes: {:?}",
            outcome.evidence_notes
        );
        assert!(
            outcome.evidence_notes[0].contains("relay-session failure evidence write failed"),
            "{:?}",
            outcome.evidence_notes
        );
    }

    /// A passing steady state captures nothing: the evidence is for failures.
    /// MUTANT: the capture moved out of the failing branch.
    #[test]
    fn a_passing_steady_state_writes_no_failure_evidence() {
        let (client, exit, relay) = steady_state_runners(NETCHECK_RELAY_LIVE);
        let inputs = inputs_for(&client, &exit, &relay);
        let host = passing_bypass_host();

        let outcome = super::run(&host, &inputs, &lab_context());

        assert!(
            outcome.is_pass(),
            "the healthy mocks must pass: {} / {:?}",
            outcome.failure_summary,
            outcome.checks
        );
        assert!(failure_evidence_writes(&host).is_empty());
        assert!(
            !relay
                .recorded()
                .iter()
                .any(|call| call.join(" ").contains("journalctl -u rustynet-relay")),
            "no failure probe ran on the relay"
        );
    }

    use crate::vm_lab::orchestrator::stage::cross_network::substrate::{LeafOutput, NetLeafRunner};

    /// The exact script the hello-time packet view is started with.
    const HELLO_VIEW_START_SCRIPT_GOLDEN: &str = r#"umask 077; set -C; rm -f -- "$1"; if ! command -v tcpdump >/dev/null 2>&1; then echo "tcpdump is not installed on this node" > "$1"; exit 0; fi; nohup timeout "$3" tcpdump -i any -p -nn -q -l -s 42 -c "$4" udp port "$2" > "$1" 2>&1 < /dev/null &"#;

    /// One node's runner for the ordering tests: every argv goes into a log
    /// shared by the three nodes, in the order the stage issued it, and is
    /// then answered by the scripted mock; a call containing `fail_containing`
    /// fails instead (`true` = transport failure, `false` = non-zero exit).
    struct OrderedRunner<'a> {
        label: &'static str,
        inner: MockLeafRunner,
        log: &'a std::sync::Mutex<Vec<String>>,
        fail_containing: Option<(&'static str, bool)>,
    }

    impl NetLeafRunner for OrderedRunner<'_> {
        fn run(&self, argv: &[&str]) -> Result<LeafOutput, String> {
            let joined = argv.join(" ");
            self.log
                .lock()
                .expect("order log")
                .push(format!("{}: {joined}", self.label));
            if let Some((_, transport)) = self
                .fail_containing
                .filter(|(needle, _)| joined.contains(needle))
            {
                return if transport {
                    Err("mock transport failure".to_owned())
                } else {
                    Ok(LeafOutput {
                        success: false,
                        stdout: String::new(),
                        stderr: "mock start failure".to_owned(),
                    })
                };
            }
            self.inner.run(argv)
        }
    }

    /// `NODES_SPEC`, `ALLOW_SPEC` and `ASSIGNMENTS_SPEC` of the three-node chain
    /// the mocks stand for (the same specs the entry-posture test builds).
    fn chain_specs(inputs: &ScenarioInputs<'_>) -> (String, String, String) {
        let relay = inputs.require_relay(SUITE).expect("relay present");
        let (exit, client) = (&inputs.exit, &inputs.client);
        let node = |node: &ScenarioNode<'_>| {
            super::NodeSpec::new(
                node.node_id.as_str(),
                &node.address,
                super::WIREGUARD_PORT,
                "QUFB",
            )
            .expect("node spec")
        };
        let nodes = super::provisioning::nodes_spec(&[node(exit), node(relay), node(client)])
            .expect("nodes spec");
        let allow = super::AllowSpec::new()
            .allow(&client.node_id, &relay.node_id)
            .and_then(|a| a.allow(&relay.node_id, &client.node_id))
            .and_then(|a| a.allow(&client.node_id, &exit.node_id))
            .and_then(|a| a.allow(&exit.node_id, &client.node_id))
            .and_then(|a| a.allow(&relay.node_id, &exit.node_id))
            .and_then(|a| a.allow(&exit.node_id, &relay.node_id))
            .and_then(|a| a.render())
            .expect("allow spec");
        let assignments = super::AssignmentsSpec::new()
            .assign(&exit.node_id, None)
            .and_then(|a| a.assign(&relay.node_id, Some(&exit.node_id)))
            .and_then(|a| a.assign(&client.node_id, Some(&relay.node_id)))
            .and_then(|a| a.render())
            .expect("assignments spec");
        (nodes, allow, assignments)
    }

    /// Run `apply_signed_topology` against three [`OrderedRunner`]s and return
    /// the shared log and the evidence notes it produced.
    fn apply_with_ordered_runners(
        fail_containing: [Option<(&'static str, bool)>; 3],
    ) -> (Vec<String>, Vec<String>) {
        let log = std::sync::Mutex::new(Vec::new());
        let [client_fail, exit_fail, relay_fail] = fail_containing;
        let client = OrderedRunner {
            label: "client",
            inner: pubkey_runner(),
            log: &log,
            fail_containing: client_fail,
        };
        let exit = OrderedRunner {
            label: "exit",
            inner: issuer_runner(Vec::new(), "unused"),
            log: &log,
            fail_containing: exit_fail,
        };
        let relay = OrderedRunner {
            label: "relay",
            inner: relay_runner(ADDR_SHOW_WITH_TRANSIT_ALIAS, Vec::new()),
            log: &log,
            fail_containing: relay_fail,
        };
        let inputs = ScenarioInputs {
            client: ScenarioNode::new(&client, "katana-client-1", "192.168.64.10"),
            exit: ScenarioNode::new(&exit, "katana-exit-1", "192.168.122.57"),
            relay: Some(ScenarioNode::new(
                &relay,
                "katana-relay-1",
                "192.168.122.99",
            )),
            probe: None,
            nat_profile: NatProfileId::parse("baseline_lan").expect("known profile"),
            impairment_profile: String::new(),
        };
        let relay_node = inputs.require_relay(SUITE).expect("relay present");
        let (nodes, allow, assignments) = chain_specs(&inputs);
        let topology = RelayTopology {
            nodes: nodes.as_str(),
            allow: allow.as_str(),
            assignments: assignments.as_str(),
            relay_spec: "katana-relay-1|relay|198.18.10.4:4500",
            transport_endpoint: "198.18.10.4:4500",
        };
        let mut evidence = Vec::new();
        apply_signed_topology(
            &recording_host(),
            &inputs,
            &lab_context(),
            relay_node,
            "/srv/rustynet-relay",
            &topology,
            &mut evidence,
        )
        .expect("a failed hello-time packet view must not fail the topology apply");
        let log = log.lock().expect("order log").clone();
        (log, evidence)
    }

    /// katana-xnet-1471: the hello-time packet view is started on ALL THREE
    /// nodes, once each with the exact command, AFTER the last relay-token
    /// spool step and BEFORE the first enforce call (the enforce step restarts
    /// the daemons whose hellos it is for). MUTANTS: the start dropped on a
    /// node, run twice, moved before the token spools or behind the enforce
    /// step, another command.
    #[test]
    fn the_hello_view_starts_on_all_three_nodes_after_the_token_spool_and_before_the_first_enforce()
    {
        let (log, evidence) = apply_with_ordered_runners([None, None, None]);
        let command = format!(
            "sudo -n sh -c {HELLO_VIEW_START_SCRIPT_GOLDEN} sh /tmp/rn_relay_hello_view.txt 4500 150 600"
        );
        let first_enforce = log
            .iter()
            .position(|line| line.contains("e2e-enforce-host"))
            .expect("the enforce step ran");
        let last_spool_step = log
            .iter()
            .rposition(|line| line.contains("rn_relay_tok_stage_"))
            .expect("the token spools were installed");
        for label in ["exit", "relay", "client"] {
            let wanted = format!("{label}: {command}");
            let positions: Vec<usize> = log
                .iter()
                .enumerate()
                .filter(|(_, line)| **line == wanted)
                .map(|(position, _)| position)
                .collect();
            assert_eq!(positions.len(), 1, "{label}: one start, got {positions:?}");
            assert!(
                last_spool_step < positions[0],
                "{label}: the start is after the token spool step ({last_spool_step}): {positions:?}"
            );
            assert!(
                positions[0] < first_enforce,
                "{label}: the start is before the first enforce call ({first_enforce}): {positions:?}"
            );
        }
        assert_eq!(
            log.iter().filter(|line| line.contains("tcpdump")).count(),
            3,
            "tcpdump is started three times and nowhere else"
        );
        assert!(
            !evidence
                .iter()
                .any(|note| note.contains("hello-time packet view not started")),
            "{evidence:?}"
        );
    }

    /// A start that fails (transport failure on two nodes, a non-zero exit on
    /// the third) costs one report note each and nothing else: the apply
    /// still succeeds and the enforce step still runs on every node.
    /// MUTANTS: the start made fatal (`?`), the note dropped.
    #[test]
    fn a_failed_hello_view_start_does_not_fail_the_stage() {
        let (log, evidence) = apply_with_ordered_runners([
            Some(("tcpdump", true)),
            Some(("tcpdump", true)),
            Some(("tcpdump", false)),
        ]);
        for (label, node_id) in [
            ("exit", "katana-exit-1"),
            ("relay", "katana-relay-1"),
            ("client", "katana-client-1"),
        ] {
            let prefix =
                format!("relay hello-time packet view not started on the {label} ({node_id}): ");
            assert_eq!(
                evidence
                    .iter()
                    .filter(|note| note.starts_with(&prefix))
                    .count(),
                1,
                "{label}: {evidence:?}"
            );
        }
        assert_eq!(
            log.iter()
                .filter(|line| line.contains("e2e-enforce-host"))
                .count(),
            3,
            "the enforce step still ran on every node"
        );
    }

    #[test]
    fn apply_signed_topology_snapshots_entry_posture_at_both_capture_points() {
        let client = pubkey_runner();
        let exit = issuer_runner(Vec::new(), "unused");
        let relay = relay_runner(ADDR_SHOW_WITH_TRANSIT_ALIAS, Vec::new());
        let inputs = inputs_for(&client, &exit, &relay);
        let relay_node = inputs.require_relay(SUITE).expect("relay present");
        let host = recording_host();
        let exit_node = &inputs.exit;
        let client_node = &inputs.client;
        let nodes = super::provisioning::nodes_spec(&[
            super::NodeSpec::new(
                exit_node.node_id.as_str(),
                &exit_node.address,
                super::WIREGUARD_PORT,
                "QUFB",
            )
            .expect("exit spec"),
            super::NodeSpec::new(
                relay_node.node_id.as_str(),
                &relay_node.address,
                super::WIREGUARD_PORT,
                "QUFB",
            )
            .expect("relay spec"),
            super::NodeSpec::new(
                client_node.node_id.as_str(),
                &client_node.address,
                super::WIREGUARD_PORT,
                "QUFB",
            )
            .expect("client spec"),
        ])
        .expect("nodes spec");
        let allow = super::AllowSpec::new()
            .allow(&client_node.node_id, &relay_node.node_id)
            .expect("allow client-relay")
            .allow(&relay_node.node_id, &client_node.node_id)
            .expect("allow relay-client")
            .allow(&client_node.node_id, &exit_node.node_id)
            .expect("allow client-exit")
            .allow(&exit_node.node_id, &client_node.node_id)
            .expect("allow exit-client")
            .allow(&relay_node.node_id, &exit_node.node_id)
            .expect("allow relay-exit")
            .allow(&exit_node.node_id, &relay_node.node_id)
            .expect("allow exit-relay")
            .render()
            .expect("allow render");
        let assignments = super::AssignmentsSpec::new()
            .assign(&exit_node.node_id, None)
            .expect("assign exit")
            .assign(&relay_node.node_id, Some(&exit_node.node_id))
            .expect("assign relay")
            .assign(&client_node.node_id, Some(&relay_node.node_id))
            .expect("assign client")
            .render()
            .expect("assignments render");
        let topology = RelayTopology {
            nodes: nodes.as_str(),
            allow: allow.as_str(),
            assignments: assignments.as_str(),
            relay_spec: "katana-relay-1|relay|198.18.64.5:51820",
            transport_endpoint: "198.18.64.5:51820",
        };

        apply_signed_topology(
            &host,
            &inputs,
            &lab_context(),
            relay_node,
            "/srv/rustynet-relay",
            &topology,
            &mut Vec::new(),
        )
        .expect("happy-path topology apply must succeed");

        let capture_paths: Vec<String> = host
            .recorded()
            .iter()
            .filter_map(|call| match call {
                crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::HostCall::WriteArtifact { path, .. } => {
                    Some(path.display().to_string())
                }
                _ => None,
            })
            .collect();
        for point in [
            crate::vm_lab::orchestrator::stage::cross_network::scenario::ENTRY_POSTURE_CAPTURE_TRAVERSAL_INSTALLED,
            crate::vm_lab::orchestrator::stage::cross_network::scenario::ENTRY_POSTURE_CAPTURE_ENFORCED,
        ] {
            let expected = format!(
                "{PREFIX}{point}.txt",
                PREFIX = crate::vm_lab::orchestrator::stage::cross_network::scenario::ENTRY_POSTURE_EVIDENCE_FILE_PREFIX
            );
            assert!(
                capture_paths
                    .iter()
                    .any(|path| path.ends_with(expected.as_str())),
                "capture point {point} must produce an artifact, got: {capture_paths:?}"
            );
        }
        // The artifact basename prefix is a pinned contract (operators grep
        // for it in run evidence), not an incidental string.
        assert!(
            capture_paths.iter().any(|path| path
                .ends_with("cross_network_entry_posture_evidence_relay_stage_enforced.txt")),
            "the pinned evidence basename is missing, got: {capture_paths:?}"
        );
    }

    const MINT_TEST_NODES: &str = "lab-client|192.168.122.11:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f|client;\
lab-exit|192.168.123.12:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100|client;\
lab-relay|192.168.123.13:51820|0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020100|client";
    const MINT_TEST_ALLOW: &str = "lab-client|lab-exit;lab-exit|lab-client;lab-client|lab-relay;lab-relay|lab-client;lab-exit|lab-relay;lab-relay|lab-exit";

    /// katana-xnet-1461: the first lab run to reach "minting relay session
    /// tokens" failed there, because the harness named the relay LABEL as the
    /// peer of each pair. This hands the env file the harness really writes to
    /// the REAL env parser, request parser and control-plane mint, and checks
    /// that every spool-holding node gets a token for every peer its daemon
    /// will open a relay session to.
    #[test]
    fn the_relay_token_env_the_harness_writes_is_accepted_by_the_real_mint() {
        let env = super::relay_token_mint_env(
            RelayShape::Chain,
            "lab-client",
            "lab-exit",
            "lab-relay",
            MINT_TEST_NODES,
            MINT_TEST_ALLOW,
        )
        .expect("env builds");
        let minted =
            crate::ops_e2e::mint_relay_tokens_from_env_text_for_test(&env.render(), 1_791_000_000)
                .expect("the real mint must accept the pairs the harness writes");
        assert_eq!(minted.len(), 8, "4 directed pairs x 2 tokens");
        let mut client_peers = std::collections::BTreeSet::new();
        let mut exit_peers = std::collections::BTreeSet::new();
        for (file_name, node, peer) in &minted {
            // Each file must land in the spool of the node that HOLDS it.
            match super::relay_token_holder(RelayShape::Chain, file_name)
                .expect("minted names route to a spool")
            {
                super::RelayTokenHolder::Client => {
                    assert_eq!(node, "lab-client", "{file_name}");
                    client_peers.insert(peer.as_str());
                }
                super::RelayTokenHolder::Exit => {
                    assert_eq!(node, "lab-exit", "{file_name}");
                    exit_peers.insert(peer.as_str());
                }
            }
        }
        // The client and the exit each reach the relay node and each other.
        assert_eq!(
            client_peers.into_iter().collect::<Vec<_>>(),
            ["lab-exit", "lab-relay"]
        );
        assert_eq!(
            exit_peers.into_iter().collect::<Vec<_>>(),
            ["lab-client", "lab-relay"]
        );
    }

    /// The shape that failed live: the relay label in the peer position is not
    /// a node, and the mint says so. Kept as a test so the reason the old
    /// shape was wrong stays executable.
    #[test]
    fn a_relay_label_in_the_peer_position_is_refused_by_the_real_mint() {
        let env = EnvFile::new()
            .set("NODES_SPEC", MINT_TEST_NODES)
            .and_then(|env| env.set("ALLOW_SPEC", MINT_TEST_ALLOW))
            .and_then(|env| env.set("RELAY_ID", RELAY_ID_LABEL))
            .and_then(|env| {
                env.set(
                    "RELAY_TOKEN_PAIRS",
                    &format!("lab-client|{RELAY_ID_LABEL};lab-exit|{RELAY_ID_LABEL}"),
                )
            })
            .and_then(|env| env.set("RELAY_TOKENS_PER_PAIR", "2"))
            .and_then(|env| env.set("RELAY_TOKEN_TTL_SECS", "120"))
            .expect("env builds");
        let err =
            crate::ops_e2e::mint_relay_tokens_from_env_text_for_test(&env.render(), 1_791_000_000)
                .expect_err("a relay label is not a peer node");
        assert!(
            err.contains("relay token peer node does not exist"),
            "unexpected refusal: {err}"
        );
    }

    #[test]
    fn relay_token_pairs_name_nodes_never_the_relay_label_and_match_the_holder_table() {
        let spec = super::relay_token_pairs_spec(RelayShape::Chain, "c-1", "e-1", "r-1");
        assert_eq!(spec, "c-1|r-1;c-1|e-1;e-1|r-1;e-1|c-1");
        assert!(!spec.contains(RELAY_ID_LABEL));
        let holders: Vec<&str> = spec
            .split(';')
            .map(|pair| pair.split_once('|').expect("pair").0)
            .collect();
        assert_eq!(holders.len(), RelayShape::Chain.relay_token_pairs().len());
        for (holder, expected) in holders.iter().zip(RelayShape::Chain.relay_token_pairs()) {
            let expected = match expected.holder {
                super::RelayTokenHolder::Client => "c-1",
                super::RelayTokenHolder::Exit => "e-1",
            };
            assert_eq!(*holder, expected);
        }
        // A name outside the table, or not a mint name, routes nowhere.
        assert_eq!(
            super::relay_token_holder(RelayShape::Chain, "1700000000-04-00.relay-token"),
            None
        );
        assert_eq!(
            super::relay_token_holder(RelayShape::Chain, "not-a-token"),
            None
        );
    }

    /// The three-party shape has TWO pairs, and the pair index in a file name
    /// routes to the holder of THAT shape's table: index 0 to the client,
    /// index 1 to the exit, and the chain's third and fourth index to nobody.
    /// MUTANTS: the chain table used for the three-party shape, the two pairs
    /// swapped, the relay named as a peer.
    #[test]
    fn three_party_token_pairs_are_the_client_and_exit_only_and_route_by_their_own_table() {
        let spec = super::relay_token_pairs_spec(RelayShape::ThreeParty, "c-1", "e-1", "r-1");
        assert_eq!(spec, "c-1|e-1;e-1|c-1");
        assert!(!spec.contains("r-1") && !spec.contains(RELAY_ID_LABEL));
        let holder = |name: &str| super::relay_token_holder(RelayShape::ThreeParty, name);
        assert_eq!(
            holder("1700000000-00-00.relay-token"),
            Some(super::RelayTokenHolder::Client)
        );
        assert_eq!(
            holder("1700000000-00-03.relay-token"),
            Some(super::RelayTokenHolder::Client)
        );
        assert_eq!(
            holder("1700000000-01-00.relay-token"),
            Some(super::RelayTokenHolder::Exit)
        );
        // The chain's third pair does not exist here: refused, never guessed.
        assert_eq!(holder("1700000000-02-00.relay-token"), None);
        assert_eq!(holder("1700000000-03-01.relay-token"), None);
        assert_eq!(
            super::relay_token_holder(RelayShape::Chain, "1700000000-02-00.relay-token"),
            Some(super::RelayTokenHolder::Exit),
            "the chain keeps its four pairs"
        );
    }

    /// The allow spec is the SHAPE'S. The chain keeps its six pairs byte for
    /// byte (`failback_roaming` and `controller_switch` compose it). The
    /// three-party shape allows the client and the exit each other and gives
    /// the relay only its own two outgoing pairs: nothing allows the relay as
    /// a peer of the client or the exit, because that peer can never pair a
    /// relay session (katana-xnet-1570: `mixed_active`, one of two peers
    /// live, whatever the timing).
    /// MUTANTS: the chain list changed, a pair INTO the relay in the
    /// three-party list, the relay's outgoing pairs dropped, the client-exit
    /// pair dropped in either direction.
    #[test]
    fn the_allow_spec_is_the_shapes_and_nothing_allows_the_three_party_relay_as_a_peer() {
        assert_eq!(
            RelayShape::Chain
                .allow_spec("c-1", "e-1", "r-1")
                .expect("chain"),
            "c-1|r-1;r-1|c-1;c-1|e-1;e-1|c-1;r-1|e-1;e-1|r-1"
        );
        let three = RelayShape::ThreeParty
            .allow_spec("c-1", "e-1", "r-1")
            .expect("three-party");
        assert_eq!(three, "c-1|e-1;e-1|c-1;r-1|c-1;r-1|e-1");
        for pair in three.split(';') {
            let (_, to) = pair.split_once('|').expect("pair");
            assert_ne!(to, "r-1", "{pair}: nothing is allowed INTO the relay");
        }
        // What `ops refresh-assignment` demands of EVERY node (main.rs
        // `local_traversal_refresh_env_body`): an allow entry sourced at it.
        for node in ["c-1", "e-1", "r-1"] {
            assert!(
                three
                    .split(';')
                    .any(|entry| entry.starts_with(&format!("{node}|"))),
                "{node} is the source of no allow pair"
            );
        }
    }

    /// NODES_SPEC for the three nodes of a shape, built with the stage's own
    /// helpers and distinct key bytes, so the REAL issuers accept it.
    fn shape_nodes_spec(shape: RelayShape) -> String {
        super::provisioning::nodes_spec(&[
            super::NodeSpec::new(
                "lab-exit",
                "192.168.123.12",
                super::WIREGUARD_PORT,
                "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
            )
            .expect("exit spec")
            .with_capabilities(&super::CHAIN_EXIT_NODE_CAPABILITIES),
            super::NodeSpec::new(
                "lab-relay",
                "192.168.123.13",
                super::WIREGUARD_PORT,
                "0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020100",
            )
            .expect("relay spec")
            .with_capabilities(shape.relay_capabilities()),
            super::NodeSpec::new(
                "lab-client",
                "192.168.122.11",
                super::WIREGUARD_PORT,
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            )
            .expect("client spec"),
        ])
        .expect("nodes spec")
    }

    /// The peers each node's daemon manages, from the REAL assignment issuer
    /// fed the env the stage writes for `shape`: `peer.N.node_id` of every
    /// issued bundle.
    fn issued_assignment_peers(
        shape: RelayShape,
    ) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
        let nodes = shape_nodes_spec(shape);
        let allow = shape
            .allow_spec("lab-client", "lab-exit", "lab-relay")
            .expect("allow spec");
        let [exit_upstream, relay_upstream, client_upstream] =
            shape.upstreams("lab-exit", "lab-relay");
        let assignments = super::AssignmentsSpec::new()
            .assign("lab-exit", exit_upstream)
            .and_then(|a| a.assign("lab-relay", relay_upstream))
            .and_then(|a| a.assign("lab-client", client_upstream))
            .and_then(|a| a.render())
            .expect("assignments spec");
        let env = super::provisioning::assignment_issue_env(&nodes, &allow, &assignments)
            .expect("issue env");
        let dir = tempfile::tempdir().expect("temp dir");
        crate::ops_e2e::issue_assignment_bundles_locally(&env.render(), dir.path())
            .expect("the real assignment issuer must accept the topology the stage writes");
        ["lab-client", "lab-exit", "lab-relay"]
            .into_iter()
            .map(|node| {
                let wire = std::fs::read_to_string(
                    dir.path().join(format!("rn-assignment-{node}.assignment")),
                )
                .expect("the issuer writes a bundle for every node");
                let peers = wire
                    .lines()
                    .filter_map(|line| {
                        let (key, value) = line.split_once('=')?;
                        (key.starts_with("peer.") && key.ends_with(".node_id"))
                            .then(|| value.to_owned())
                    })
                    .collect::<std::collections::BTreeSet<_>>();
                (node.to_owned(), peers)
            })
            .collect()
    }

    fn peer_set(peers: &[&str]) -> std::collections::BTreeSet<String> {
        peers.iter().map(|peer| (*peer).to_owned()).collect()
    }

    /// THE bug of katana-xnet-1570, through the real assignment issuer: in the
    /// three-party shape the client and the exit manage only each other, so
    /// every peer the client's daemon programs is one a relay session can pair
    /// with; the relay keeps the two it always had. The chain is unchanged.
    /// MUTANTS: the relay allowed as a peer of the client or the exit; the
    /// relay's outgoing pairs dropped.
    #[test]
    fn the_real_assignment_issuer_gives_the_three_party_client_and_exit_only_each_other() {
        let three = issued_assignment_peers(RelayShape::ThreeParty);
        assert_eq!(three["lab-client"], peer_set(&["lab-exit"]));
        assert_eq!(three["lab-exit"], peer_set(&["lab-client"]));
        assert_eq!(three["lab-relay"], peer_set(&["lab-client", "lab-exit"]));
        let chain = issued_assignment_peers(RelayShape::Chain);
        assert_eq!(chain["lab-client"], peer_set(&["lab-exit", "lab-relay"]));
        assert_eq!(chain["lab-exit"], peer_set(&["lab-client", "lab-relay"]));
        assert_eq!(chain["lab-relay"], peer_set(&["lab-client", "lab-exit"]));
    }

    /// The pairs the stage mints tokens for are exactly the peers its two
    /// spool holders manage, for BOTH shapes: a managed peer without a token
    /// fails the whole traversal sync (`relay_client.rs`: "no matching
    /// preissued relay session token available"), and a token for a peer that
    /// is not managed is dead weight on the spool. Both sides are the REAL
    /// issuers' output for the specs the stage writes.
    /// MUTANTS: a pair added to or dropped from either shape's table, the
    /// allow spec changed without the table.
    #[test]
    fn the_tokens_minted_for_each_spool_holder_name_exactly_its_managed_peers() {
        for shape in [RelayShape::Chain, RelayShape::ThreeParty] {
            let peers = issued_assignment_peers(shape);
            let allow = shape
                .allow_spec("lab-client", "lab-exit", "lab-relay")
                .expect("allow spec");
            let env = super::relay_token_mint_env(
                shape,
                "lab-client",
                "lab-exit",
                "lab-relay",
                &shape_nodes_spec(shape),
                &allow,
            )
            .expect("mint env");
            let minted = crate::ops_e2e::mint_relay_tokens_from_env_text_for_test(
                &env.render(),
                1_791_000_000,
            )
            .unwrap_or_else(|err| panic!("{shape:?}: the real mint refused the pairs: {err}"));
            let mut token_peers = std::collections::BTreeMap::<String, _>::new();
            for (_, node, peer) in &minted {
                token_peers
                    .entry(node.clone())
                    .or_insert_with(std::collections::BTreeSet::new)
                    .insert(peer.clone());
            }
            assert_eq!(
                token_peers.keys().map(String::as_str).collect::<Vec<_>>(),
                ["lab-client", "lab-exit"],
                "{shape:?}: only the client and the exit hold spools"
            );
            for holder in ["lab-client", "lab-exit"] {
                assert_eq!(
                    token_peers[holder], peers[holder],
                    "{shape:?}: {holder}'s tokens must name exactly its managed peers"
                );
            }
        }
    }

    /// The three-party mint through the real control-plane mint, file by file:
    /// 2 pairs x 4 tokens, each file routed to the spool of the node it is
    /// minted FOR, and the relay is nowhere in a pair.
    /// MUTANTS: the token count, the table, the routing.
    #[test]
    fn the_three_party_relay_token_env_is_accepted_by_the_real_mint() {
        let allow = RelayShape::ThreeParty
            .allow_spec("lab-client", "lab-exit", "lab-relay")
            .expect("allow spec");
        let env = super::relay_token_mint_env(
            RelayShape::ThreeParty,
            "lab-client",
            "lab-exit",
            "lab-relay",
            MINT_TEST_NODES,
            &allow,
        )
        .expect("env builds");
        let minted =
            crate::ops_e2e::mint_relay_tokens_from_env_text_for_test(&env.render(), 1_791_000_000)
                .expect("the real mint must accept the pairs the harness writes");
        assert_eq!(minted.len(), 8, "2 directed pairs x 4 tokens");
        let (mut for_client, mut for_exit) = (0, 0);
        for (file_name, node, peer) in &minted {
            match super::relay_token_holder(RelayShape::ThreeParty, file_name)
                .expect("minted names route to a spool")
            {
                super::RelayTokenHolder::Client => {
                    assert_eq!((node.as_str(), peer.as_str()), ("lab-client", "lab-exit"));
                    for_client += 1;
                }
                super::RelayTokenHolder::Exit => {
                    assert_eq!((node.as_str(), peer.as_str()), ("lab-exit", "lab-client"));
                    for_exit += 1;
                }
            }
        }
        assert_eq!((for_client, for_exit), (4, 4));
    }

    /// The real traversal issuer, for the three-party specs: the pair bundles
    /// are exactly the four directed allow pairs; the pairs sourced at the
    /// client and at the exit carry the relay candidate (the relay candidate
    /// does NOT depend on an allow pair with the relay); the pairs sourced at
    /// the relay carry none (katana-xnet-1280).
    /// MUTANTS: a relay-sourced bundle with a candidate, a client or exit
    /// bundle without one, a pair toward the relay.
    #[test]
    fn the_real_traversal_issuer_keeps_the_relay_candidate_on_the_client_and_exit_bundles() {
        let nodes = shape_nodes_spec(RelayShape::ThreeParty);
        let allow = RelayShape::ThreeParty
            .allow_spec("lab-client", "lab-exit", "lab-relay")
            .expect("allow spec");
        let relay = crate::ops_e2e::RelayCandidateEmission {
            node_id: "lab-relay".to_owned(),
            relay_label: RELAY_ID_LABEL.to_owned(),
            endpoint: "198.18.30.13:4500".to_owned(),
        };
        let bundles = crate::ops_e2e::issue_traversal_pairs_from_specs_for_tests(
            &[22u8; 32],
            &nodes,
            &allow,
            120,
            Some(&relay),
        )
        .expect("the real traversal issuer must accept the topology the stage writes");
        let mut pairs = bundles
            .iter()
            .map(|(source, target, _)| (source.as_str(), target.as_str()))
            .collect::<Vec<_>>();
        pairs.sort_unstable();
        assert_eq!(
            pairs,
            [
                ("lab-client", "lab-exit"),
                ("lab-exit", "lab-client"),
                ("lab-relay", "lab-client"),
                ("lab-relay", "lab-exit"),
            ]
        );
        for (source, target, wire) in &bundles {
            assert_eq!(
                wire.contains("type=relay"),
                source != "lab-relay",
                "{source} -> {target}: the relay candidate is on every bundle not sourced at the relay"
            );
        }
    }

    /// This lane's own peer-set printer (review glm-xrev-relayshape-20261118):
    /// the managed peers of all three nodes for BOTH shapes, through the real
    /// assignment issuer, PRINTED so a reviewer reads the sets directly.
    #[test]
    fn printed_peer_sets_of_the_three_nodes_for_both_shapes() {
        for shape in [RelayShape::Chain, RelayShape::ThreeParty] {
            let peers = issued_assignment_peers(shape);
            for node in ["lab-client", "lab-exit", "lab-relay"] {
                println!("PEERSET {shape:?} {node}: {:?}", peers[node]);
            }
        }
        assert_eq!(
            issued_assignment_peers(RelayShape::ThreeParty)["lab-relay"],
            peer_set(&["lab-client", "lab-exit"])
        );
    }

    // ───────────── the three-party relay stage, end to end over mocks ─────────────

    /// [`relay_three_party`](super::super::relay_three_party) against scripted
    /// guests: the whole stage, so the order of its steps, the commands it
    /// sends and the checks it records are held together. The assertions
    /// themselves are unit-tested in that module.
    mod three_party {
        use super::*;
        use crate::vm_lab::orchestrator::stage::cross_network::scenario::relay_three_party as tp;

        const CLIENT_OVERLAY: &str = "172.20.10.11";
        const EXIT_OVERLAY: &str = "172.20.20.12";
        const RELAY_OVERLAY: &str = "172.20.30.13";

        const RELAY_ADDR_SHOW: &str = concat!(
            "1: lo    inet 127.0.0.1/8 scope host lo\n",
            "646: rustynet-vx0    inet 172.20.30.13/16 brd 172.20.255.255 scope global rustynet-vx0\n",
            "646: rustynet-vx0    inet 198.18.30.13/16 brd 198.18.255.255 scope global secondary rustynet-vx0\n",
        );
        const RELAY_UNIT_ENVIRONMENT: &str = "Environment=RUSTYNET_RELAY_ID=relay-local RUSTYNET_RELAY_BIND=127.0.0.1:4500 RUSTYNET_RELAY_PORT_RANGE=40000-49999 RUSTYNET_RELAY_MAX_SESSIONS_PER_NODE=8";
        const RELAYED_JOURNAL: &str = "Nov 18 10:00:01 relay rustynet-relay[11]: session established: [aa, bb, cc, dd] -> port 41234 from 198.18.10.11:50001\nNov 18 10:00:02 relay rustynet-relay[11]: session established: [11, 22, 33, 44] -> port 41235 from 198.18.20.12:50002";
        const CLIENT_RELAYED_STATUS: &str = "node_id=katana-client-1 state=ExitActive exit_node=katana-exit-1 managed_peer_endpoints=katana-exit-1/198.18.30.13:41234+katana-relay-1/198.18.30.13:4500";
        const NETCHECK_DIRECT_FRESH: &str = "path_mode=direct_active path_live_proven=true relay_session_state=none traversal_error=none traversal_alarm_state=ok dns_alarm_state=ok";
        /// The client's netcheck as katana-xnet-1570's stage read it (MEASURED
        /// fields, as reported): the relay is programmed, no handshake yet.
        const NETCHECK_RELAY_UNPROVEN: &str = "path_mode=relay_programmed path_reason=relay_handshake_unproven path_live_proven=false path_programmed_relay_peers=2 path_live_peer_count=0 path_latest_live_handshake_unix=none relay_session_state=established_unproven traversal_error=none traversal_alarm_state=ok dns_alarm_state=ok";
        /// A few seconds later, as 1570's failure evidence showed (fields as
        /// reported): one of two programmed peers live. The unpairable peer
        /// was the relay node itself.
        const NETCHECK_RELAY_MIXED: &str = "path_mode=mixed_active path_reason=partial_live_proof path_live_proven=false path_programmed_relay_peers=2 path_live_relay_peers=1 path_live_peer_count=1 path_latest_live_handshake_unix=1794993163 relay_session_state=live traversal_error=none traversal_alarm_state=ok dns_alarm_state=ok";
        /// What `ls -1` of the exit's token issue directory answers after a
        /// THREE-PARTY mint: 2 pairs x 4 tokens (the shared issuer runner's
        /// default is the chain's 4 pairs x 2, which a test that provisions
        /// the chain keeps by leaving `World::token_listing` at `None`).
        const THREE_PARTY_TOKEN_LISTING: &str = "1794137386-00-00.relay-token\n1794137386-00-01.relay-token\n1794137386-00-02.relay-token\n1794137386-00-03.relay-token\n1794137386-01-00.relay-token\n1794137386-01-01.relay-token\n1794137386-01-02.relay-token\n1794137386-01-03.relay-token";
        /// The relay as katana-xnet-1563 found it after the enforce step: an
        /// `admin` that restored an exit advertisement an earlier stage left.
        const RELAY_SERVING_STATUS: &str = "node_id=katana-relay-1 node_role=admin state=ExitActive generation=1 exit_node=none serving_exit_node=true";
        /// The relay as the three-party claim wants it.
        const RELAY_PLAIN_STATUS: &str = "node_id=katana-relay-1 node_role=admin state=ExitActive generation=1 exit_node=none serving_exit_node=false";

        fn counter_json(name: &str, packets: u64) -> String {
            format!(
                r#"{{"nftables":[{{"metainfo":{{"version":"1.0.9"}}}},{{"counter":{{"family":"ip","name":"{name}","table":"rustynet_vxnat","handle":7,"packets":{packets},"bytes":1}}}}]}}"#
            )
        }

        /// What the scripted guests say; the defaults are a healthy relayed run.
        struct World {
            client_netcheck: &'static str,
            /// When not empty: the nth client `rustynet netcheck` answers
            /// `seq[n]` (clamped to the last), instead of `client_netcheck`.
            /// The stage reads the client's netcheck only while it waits for
            /// the relayed path, so the nth answer is the nth reading.
            client_netcheck_seq: Vec<&'static str>,
            client_status: &'static str,
            relay_status: &'static str,
            /// `(after, status)`: once a call containing `after` has run on the
            /// relay, its `rustynet status` answers `status` instead of
            /// `relay_status`: a guest whose daemon state changes with what is
            /// done to it.
            relay_status_after: Vec<(&'static str, &'static str)>,
            journal: &'static str,
            direct: (u64, u64),
            relayed: (u64, u64),
            relay_addr_show: &'static str,
            relay_env_file: &'static str,
            unit_environment: &'static str,
            /// `Some(listing)`: what `ls -1` of the exit's token issue
            /// directory answers instead of the shared issuer runner's
            /// default (the chain's 4 pairs x 2 tokens); the stage under test
            /// mints the three-party table, so the default world names it.
            token_listing: Option<&'static str>,
        }

        impl Default for World {
            fn default() -> Self {
                Self {
                    client_netcheck: NETCHECK_RELAY_LIVE,
                    client_netcheck_seq: Vec::new(),
                    client_status: CLIENT_RELAYED_STATUS,
                    relay_status: "node_id=katana-relay-1 state=Active",
                    relay_status_after: Vec::new(),
                    journal: RELAYED_JOURNAL,
                    direct: (0, 0),
                    relayed: (10, 40),
                    relay_addr_show: RELAY_ADDR_SHOW,
                    relay_env_file: "RUSTYNET_RELAY_ID=relay-local\nRUSTYNET_RELAY_BIND=198.18.30.13:4500\n",
                    unit_environment: RELAY_UNIT_ENVIRONMENT,
                    token_listing: Some(THREE_PARTY_TOKEN_LISTING),
                }
            }
        }

        fn runners(world: &World) -> (MockLeafRunner, MockLeafRunner, MockLeafRunner) {
            let mut client = pubkey_runner();
            client.stdout_by_match.extend([
                (
                    "rustynet netcheck".to_owned(),
                    world.client_netcheck.to_owned(),
                ),
                ("rustynet status".to_owned(), world.client_status.to_owned()),
                (
                    "ip -4 route get 1.1.1.1".to_owned(),
                    "1.1.1.1 dev rustynet0 src 100.64.0.9".to_owned(),
                ),
            ]);
            if !world.client_netcheck_seq.is_empty() {
                client.stdout_seq_by_match.push((
                    "rustynet netcheck".to_owned(),
                    world
                        .client_netcheck_seq
                        .iter()
                        .map(|text| (*text).to_owned())
                        .collect(),
                ));
            }
            let mut exit = issuer_runner(Vec::new(), "unused");
            // The directory listing of the mint the test provisions for (the
            // three-party table by default, not the chain's).
            if let Some(listing) = world.token_listing {
                exit.stdout_by_match.retain(|(needle, _)| needle != "ls -1");
                exit.stdout_by_match
                    .push(("ls -1".to_owned(), listing.to_owned()));
            }
            exit.stdout_by_match.push((
                "rustynet status".to_owned(),
                "node_id=katana-exit-1 state=ExitActive serving_exit_node=true".to_owned(),
            ));
            exit.stdout_seq_by_match.extend([
                (
                    "list counter ip rustynet_vxnat direct_from_peer".to_owned(),
                    vec![
                        counter_json("direct_from_peer", world.direct.0),
                        counter_json("direct_from_peer", world.direct.1),
                    ],
                ),
                (
                    "list counter ip rustynet_vxnat relay_forwarded".to_owned(),
                    vec![
                        counter_json("relay_forwarded", world.relayed.0),
                        counter_json("relay_forwarded", world.relayed.1),
                    ],
                ),
            ]);
            let mut relay = relay_runner(world.relay_addr_show, Vec::new());
            relay.stdout_by_match.extend([
                ("date +%s".to_owned(), "1795000000".to_owned()),
                (
                    "cat /etc/default/rustynet-relay".to_owned(),
                    world.relay_env_file.to_owned(),
                ),
                (
                    "systemctl show -p Environment rustynet-relay".to_owned(),
                    world.unit_environment.to_owned(),
                ),
                (
                    "journalctl -u rustynet-relay --since".to_owned(),
                    world.journal.to_owned(),
                ),
                ("rustynet status".to_owned(), world.relay_status.to_owned()),
            ]);
            relay
                .stdout_after
                .extend(world.relay_status_after.iter().map(|(after, status)| {
                    (
                        (*after).to_owned(),
                        "rustynet status".to_owned(),
                        (*status).to_owned(),
                    )
                }));
            (client, exit, relay)
        }

        /// Positions, among a runner's calls, of every `role set` command.
        fn role_set_positions(runner: &MockLeafRunner) -> Vec<usize> {
            runner
                .recorded()
                .iter()
                .enumerate()
                .filter(|(_, call)| call.join(" ").contains("role set"))
                .map(|(at, _)| at)
                .collect()
        }

        fn inputs<'a>(
            client: &'a MockLeafRunner,
            exit: &'a MockLeafRunner,
            relay: &'a MockLeafRunner,
            profile: &str,
        ) -> ScenarioInputs<'a> {
            ScenarioInputs {
                client: ScenarioNode::new(client, "katana-client-1", CLIENT_OVERLAY),
                exit: ScenarioNode::new(exit, "katana-exit-1", EXIT_OVERLAY),
                relay: Some(ScenarioNode::new(relay, "katana-relay-1", RELAY_OVERLAY)),
                probe: None,
                nat_profile: NatProfileId::parse(profile).expect("known profile"),
                impairment_profile: String::new(),
            }
        }

        fn run_world(world: &World) -> (super::super::ScenarioOutcome, [MockLeafRunner; 3]) {
            let (client, exit, relay) = runners(world);
            let outcome = {
                let inputs = inputs(&client, &exit, &relay, "symmetric");
                tp::run(&passing_bypass_host(), &inputs, &lab_context())
            };
            (outcome, [client, exit, relay])
        }

        fn count(runner: &MockLeafRunner, needle: &str) -> usize {
            runner
                .recorded()
                .iter()
                .filter(|call| call.join(" ").contains(needle))
                .count()
        }

        /// As [`count`], over each call's text AND the decoded text of its
        /// long base64 arguments: env files cross to a guest as base64
        /// (`provisioning::write_remote_text`), so their content is not in
        /// the argv as such.
        fn count_decoded(runner: &MockLeafRunner, needle: &str) -> usize {
            use base64::Engine as _;
            runner
                .recorded()
                .iter()
                .filter(|call| {
                    let mut text = call.join(" ");
                    for arg in call.iter().filter(|arg| arg.len() > 16) {
                        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(arg) {
                            if let Ok(decoded) = String::from_utf8(bytes) {
                                text.push(' ');
                                text.push_str(&decoded);
                            }
                        }
                    }
                    text.contains(needle)
                })
                .count()
        }

        /// katana-xnet-1563, through the real three-party stage entry: the
        /// exit (the assignment authority) is sent assignments that outlive the
        /// refresh unit's gate. The failing run's exit was re-signed with a
        /// 120 s traversal bundle by its first refresh run and went stale
        /// mid-window.
        /// MUTANTS: the key dropped from the helper, the call site back on an
        /// inline env without it.
        #[test]
        fn the_three_party_stage_issues_assignments_that_outlive_the_refresh_gate() {
            let (outcome, [_, exit, _]) = run_world(&World::default());
            assert!(
                outcome.is_pass(),
                "{} / {:?}",
                outcome.failure_summary,
                outcome.checks
            );
            provisioning::test_support::assert_assignment_issue_outlives_refresh_gate(
                &exit,
                "three-party stage, exit guest",
            );
        }

        #[test]
        fn a_relayed_run_passes_every_check_the_report_declares() {
            let (outcome, _) = run_world(&World::default());
            assert!(
                outcome.is_pass(),
                "{} / {:?}",
                outcome.failure_summary,
                outcome.checks
            );
            for name in tp::CHECKS {
                assert!(outcome.checks.passed(name), "{name}");
            }
        }

        /// katana-xnet-1570, through the real three-party stage entry: the
        /// client's relayed path is not live at the first reading after the
        /// window (relay programmed, no handshake yet) and is a few seconds
        /// later. The stage waits for it, on the same predicate, instead of
        /// judging the first reading, and says in the report that it waited.
        /// MUTANTS: the wait removed (one reading), the wait ending on a
        /// reading that is not relayed, the note dropped.
        #[test]
        fn the_stage_waits_for_a_relayed_path_that_comes_up_after_the_window() {
            let world = World {
                client_netcheck_seq: vec![
                    NETCHECK_RELAY_UNPROVEN,
                    NETCHECK_RELAY_MIXED,
                    NETCHECK_RELAY_LIVE,
                ],
                ..World::default()
            };
            let (outcome, [client, _, _]) = run_world(&world);
            assert!(
                outcome.is_pass(),
                "{} / {:?}",
                outcome.failure_summary,
                outcome.checks
            );
            assert!(outcome.checks.passed("client_path_is_relayed"));
            assert_eq!(count(&client, "rustynet netcheck"), 3, "three readings");
            assert_eq!(
                count(&client, "ping -n -c 1 -W 1"),
                2,
                "one nudge between two readings"
            );
            assert!(
                outcome
                    .evidence_notes
                    .iter()
                    .any(|note| note.contains("live on reading 3 of at most")),
                "{:?}",
                outcome.evidence_notes
            );
        }

        /// A path that is relayed on the first reading costs nothing: one
        /// reading, no nudge, no note about a wait.
        /// MUTANT: a pause or a nudge before the first reading.
        #[test]
        fn a_path_that_is_relayed_on_the_first_reading_costs_no_wait() {
            let (outcome, [client, _, _]) = run_world(&World::default());
            assert!(
                outcome.is_pass(),
                "{} / {:?}",
                outcome.failure_summary,
                outcome.checks
            );
            assert_eq!(count(&client, "rustynet netcheck"), 1);
            assert_eq!(count(&client, "ping -n -c 1 -W 1"), 0);
            assert!(
                !outcome
                    .evidence_notes
                    .iter()
                    .any(|note| note.contains("relayed path was")),
                "{:?}",
                outcome.evidence_notes
            );
        }

        /// A relayed path that never arrives fails (a) CLOSED after a BOUNDED
        /// wait, with the last reading in the report: the wait is a deadline,
        /// not a weaker check. The shape is the reading 1570's failure
        /// evidence showed (one of two programmed peers live).
        /// MUTANTS: an unbounded wait, a wait that passes when its readings
        /// run out, the last reading missing from the note.
        #[test]
        fn a_relayed_path_that_never_arrives_fails_a_after_the_bounded_wait_and_says_why() {
            let world = World {
                client_netcheck: NETCHECK_RELAY_MIXED,
                ..World::default()
            };
            let (outcome, [client, _, _]) = run_world(&world);
            assert!(!outcome.is_pass());
            assert!(!outcome.checks.passed("client_path_is_relayed"));
            assert!(!outcome.checks.passed("relay_remote_exit_success"));
            assert_eq!(
                outcome.failure_summary,
                "relayed remote-exit steady-state checks did not all pass"
            );
            let readings = usize::try_from(tp::RELAYED_PATH_READS).expect("small");
            assert_eq!(
                count(&client, "ping -n -c 1 -W 1"),
                readings - 1,
                "one nudge between each two readings, none after the last"
            );
            let note = outcome
                .evidence_notes
                .iter()
                .find(|note| note.contains("was NOT live on any of"))
                .unwrap_or_else(|| panic!("no wait note: {:?}", outcome.evidence_notes));
            assert!(
                note.contains(&format!("any of {readings} readings")),
                "{note}"
            );
            assert!(note.contains("path_reason=partial_live_proof"), "{note}");
            assert!(note.contains("path_live_relay_peers=1"), "{note}");
        }

        /// (glm-xrev-relayshape-20261118) A client `rustynet status` read that
        /// TRANSPORT-fails inside the wait must stay an ERROR (the read helper
        /// tolerates a non-zero exit, never a transport failure): the stage
        /// must stop with that error, not loop on an empty reading.
        /// MUTANT: `status(client.runner)?` swallowed with unwrap_or_default.
        #[test]
        fn a_transport_failing_wait_status_read_is_an_error_not_an_empty_reading() {
            let world = World {
                client_netcheck: NETCHECK_RELAY_MIXED,
                ..World::default()
            };
            // Discovery: the wait's first status read is two calls before the
            // first nudge ping (`-c 1`; the window pings use `-c 20`).
            let (probe_client, probe_exit, probe_relay) = runners(&world);
            {
                let inputs = inputs(&probe_client, &probe_exit, &probe_relay, "symmetric");
                let _ = tp::run(&passing_bypass_host(), &inputs, &lab_context());
            }
            let nudge = probe_client
                .recorded()
                .iter()
                .position(|call| {
                    call.len() > 3 && call[0] == "ping" && call[2] == "-c" && call[3] == "1"
                })
                .expect("the wait nudges between readings");
            let status_at = nudge - 2;
            let (mut client, exit, relay) = runners(&world);
            client.transport_error_on = vec![status_at];
            let inputs = inputs(&client, &exit, &relay, "symmetric");
            let outcome = tp::run(&passing_bypass_host(), &inputs, &lab_context());
            assert!(!outcome.is_pass(), "{:?}", outcome.failure_summary);
            assert!(
                outcome.failure_summary.contains("transport failure"),
                "the transport failure must surface as the stage's error, got: {:?}",
                outcome.failure_summary
            );
        }

        /// (glm-xrev-relayshape-20261118) Every minted token file must be
        /// INSTALLED into the spool of its holder: pair index 00 (client-held)
        /// only on the client guest, index 01 (exit-held) only on the exit
        /// guest, in the three-party stage end to end.
        /// MUTANT: the client batch pushed onto the exit spool.
        #[test]
        fn each_minted_token_is_installed_into_its_holders_spool() {
            let (outcome, [client, exit, _relay]) = run_world(&World::default());
            assert!(
                outcome.is_pass(),
                "{} / {:?}",
                outcome.failure_summary,
                outcome.checks
            );
            // Only SPOOL operations count: the exit also legitimately lists
            // the ISSUE directory (both pairs live there before routing), so
            // count publish-into-`incoming` commands only.
            let spool_ops = |runner: &MockLeafRunner, name_part: &str| -> usize {
                use base64::Engine as _;
                runner
                    .recorded()
                    .iter()
                    .filter(|call| {
                        let mut text = call.join(" ");
                        for arg in call.iter().filter(|arg| arg.len() > 16) {
                            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(arg)
                            {
                                if let Ok(decoded) = String::from_utf8(bytes) {
                                    text.push(' ');
                                    text.push_str(&decoded);
                                }
                            }
                        }
                        text.contains("incoming") && text.contains(name_part)
                    })
                    .count()
            };
            for (runner, held, other, who) in [
                (&client, "-00-", "-01-", "client"),
                (&exit, "-01-", "-00-", "exit"),
            ] {
                assert!(
                    spool_ops(runner, held) > 0,
                    "{who}: no {held} spool publish recorded"
                );
                assert_eq!(
                    spool_ops(runner, other),
                    0,
                    "{who}: a {other} token reached the wrong spool"
                );
            }
        }

        /// The signed topology the stage installs is the THREE-PARTY one, end
        /// to end through the real stage entry: the allow spec every issuer
        /// and every node's refresh env gets does not allow the relay as a
        /// peer of the client or the exit, and the relay tokens are minted
        /// for the client|exit pair and the exit|client pair only, 4 each,
        /// twice (provisioning, and the refresh before the window).
        /// MUTANTS: the chain's allow spec or token pairs used by this shape.
        #[test]
        fn the_three_party_stage_installs_the_three_party_topology() {
            let (outcome, [client, exit, relay]) = run_world(&World::default());
            assert!(
                outcome.is_pass(),
                "{} / {:?}",
                outcome.failure_summary,
                outcome.checks
            );
            let allow = "katana-client-1|katana-exit-1;katana-exit-1|katana-client-1;katana-relay-1|katana-client-1;katana-relay-1|katana-exit-1";
            // Every env that carries a key must carry the three-party value,
            // and the exit (the issuer) must have written at least the
            // assignment, traversal, dns-zone and two token-mint envs.
            let every_value_is = |runner: &MockLeafRunner, key: &str, value: &str, at_least| {
                let with_any = count_decoded(runner, &format!("{key}=\""));
                let with_value = count_decoded(runner, &format!("{key}=\"{value}\""));
                assert!(with_any >= at_least, "{key}: {with_any} writes");
                assert_eq!(with_any, with_value, "{key}: a write with another value");
            };
            every_value_is(&exit, "ALLOW_SPEC", allow, 5);
            // Every node's refresh env.
            for runner in [&client, &exit, &relay] {
                every_value_is(runner, "RUSTYNET_ASSIGNMENT_ALLOW", allow, 1);
            }
            for pair in [
                "katana-client-1|katana-relay-1",
                "katana-exit-1|katana-relay-1",
            ] {
                assert_eq!(count_decoded(&exit, pair), 0, "{pair} is allowed nowhere");
            }
            // The tokens: the client|exit and exit|client pairs, 4 each, minted
            // twice (provisioning, and the refresh before the window).
            every_value_is(
                &exit,
                "RELAY_TOKEN_PAIRS",
                "katana-client-1|katana-exit-1;katana-exit-1|katana-client-1",
                2,
            );
            every_value_is(&exit, "RELAY_TOKENS_PER_PAIR", "4", 2);
        }

        /// A client that went direct (a fresh handshake, no relay session)
        /// fails the relay claim in (a) and (c), and the stage fails.
        /// MUTANTS: (a) accepting a direct path, (c) ignoring the direct delta.
        #[test]
        fn a_direct_active_client_with_a_fresh_handshake_fails_a_and_c() {
            let world = World {
                client_netcheck: NETCHECK_DIRECT_FRESH,
                client_status: "node_id=katana-client-1 state=ExitActive exit_node=katana-exit-1 managed_peer_endpoints=katana-exit-1/172.20.20.12:51820+katana-relay-1/198.18.30.13:4500",
                direct: (0, 25),
                relayed: (3, 3),
                journal: "",
                ..World::default()
            };
            let (outcome, _) = run_world(&world);
            assert!(!outcome.is_pass());
            assert!(!outcome.checks.passed("client_path_is_relayed"));
            assert!(
                !outcome
                    .checks
                    .passed("exit_datagrams_arrive_through_the_relay")
            );
            assert!(!outcome.checks.passed("client_exit_endpoint_is_the_relay"));
            assert!(!outcome.checks.passed("relay_sessions_come_from_the_sites"));
            assert!(!outcome.checks.passed("relay_remote_exit_success"));
            assert_eq!(
                outcome.failure_summary,
                "relayed remote-exit steady-state checks did not all pass"
            );
        }

        /// The A.6 shape: the exit's endpoint on the client is the relay's
        /// CONTROL address. Everything else looks relayed. MUTANT: (b) dropped
        /// or the control port accepted.
        #[test]
        fn the_relay_control_address_as_the_exit_endpoint_fails_b_alone() {
            let world = World {
                client_status: "node_id=katana-client-1 state=ExitActive exit_node=katana-exit-1 managed_peer_endpoints=katana-exit-1/198.18.30.13:4500+katana-relay-1/198.18.30.13:4500",
                ..World::default()
            };
            let (outcome, _) = run_world(&world);
            assert!(!outcome.is_pass());
            assert!(!outcome.checks.passed("client_exit_endpoint_is_the_relay"));
            assert!(outcome.checks.passed("client_path_is_relayed"));
            assert!(
                outcome
                    .checks
                    .passed("exit_datagrams_arrive_through_the_relay")
            );
            assert!(
                outcome
                    .evidence_notes
                    .iter()
                    .any(|note| note.contains("CONTROL address")),
                "{:?}",
                outcome.evidence_notes
            );
        }

        #[test]
        fn a_session_from_a_foreign_address_fails_d() {
            let world = World {
                journal: "x rustynet-relay[1]: session established: [aa, bb, cc, dd] -> port 41234 from 198.18.10.11:50001\nx rustynet-relay[1]: session established: [11, 22, 33, 44] -> port 41235 from 198.18.20.12:50002\nx rustynet-relay[1]: session established: [55, 66, 77, 88] -> port 41236 from 10.10.2.2:50003",
                ..World::default()
            };
            let (outcome, _) = run_world(&world);
            assert!(!outcome.is_pass());
            assert!(!outcome.checks.passed("relay_sessions_come_from_the_sites"));
        }

        /// The claim is read from the relay's OWN status after the window, not
        /// settled by provisioning: a relay that is clean when provisioning
        /// looks and serves an exit when the claim is read (an advertisement
        /// that came back) fails `relay_is_not_an_exit`, and nothing else.
        /// MUTANTS: the check dropped or inverted, the check read from the
        /// provisioning-time status.
        #[test]
        fn a_relay_that_serves_an_exit_route_fails_the_third_party_check() {
            let world = World {
                relay_status: RELAY_PLAIN_STATUS,
                relay_status_after: vec![(
                    "systemctl show -p Environment rustynet-relay",
                    RELAY_SERVING_STATUS,
                )],
                ..World::default()
            };
            let (outcome, [_, _, relay]) = run_world(&world);
            assert!(!outcome.is_pass());
            assert!(!outcome.checks.passed("relay_is_not_an_exit"));
            assert!(outcome.checks.passed("final_exit_serves"));
            assert!(outcome.checks.passed("client_path_is_relayed"));
            assert_eq!(
                outcome.failure_summary,
                "relayed remote-exit steady-state checks did not all pass"
            );
            // The relay was clean when provisioning looked: nothing was retracted.
            assert!(role_set_positions(&relay).is_empty());
        }

        /// katana-xnet-1563 (H1), through the real three-party stage entry. The
        /// relay node was an exit in an earlier stage of the run and its daemon
        /// restores that advertisement on every start, so it came out of
        /// `e2e-enforce-host` still serving an exit and `relay_is_not_an_exit`
        /// failed. A relay that serves when provisioning has restarted its
        /// daemon is retracted exactly once, on the relay only, AFTER the
        /// enforce restart that would restore it and BEFORE the status read the
        /// claim is judged on; the report says it happened.
        /// MUTANTS: the withdraw dropped, aimed at another node, run before the
        /// enforce, run for a relay that does not serve, the post-retract read
        /// judged on the first status, another role.
        #[test]
        fn a_relay_left_serving_an_exit_is_retracted_after_the_enforce_and_before_the_claim() {
            let world = World {
                relay_status: RELAY_SERVING_STATUS,
                relay_status_after: vec![("role set admin", RELAY_PLAIN_STATUS)],
                ..World::default()
            };
            let (outcome, [client, exit, relay]) = run_world(&world);
            assert!(
                outcome.is_pass(),
                "{} / {:?}",
                outcome.failure_summary,
                outcome.checks
            );
            assert!(outcome.checks.passed("relay_is_not_an_exit"));
            let retracts = role_set_positions(&relay);
            assert_eq!(retracts.len(), 1, "{:?}", relay.recorded());
            assert!(
                role_set_positions(&exit).is_empty(),
                "{:?}",
                exit.recorded()
            );
            assert!(
                role_set_positions(&client).is_empty(),
                "{:?}",
                client.recorded()
            );
            let calls = relay.recorded();
            let retract = calls[retracts[0]].join(" ");
            assert!(retract.ends_with("rustynet role set admin"), "{retract}");
            let enforce = calls
                .iter()
                .position(|call| call.join(" ").contains("e2e-enforce-host"))
                .expect("the relay was enforced");
            let last_status = calls
                .iter()
                .rposition(|call| call.join(" ").contains("rustynet status"))
                .expect("the relay status was read");
            assert!(
                enforce < retracts[0],
                "the retract ({}) comes after the enforce restart ({enforce})",
                retracts[0]
            );
            assert!(
                retracts[0] < last_status,
                "the claim is read ({last_status}) after the retract ({})",
                retracts[0]
            );
            assert!(
                outcome
                    .evidence_notes
                    .iter()
                    .any(|note| note.contains("katana-relay-1") && note.contains("role set admin")),
                "{:?}",
                outcome.evidence_notes
            );
        }

        /// A relay that serves nothing is not touched: no role command on any
        /// node and no note. MUTANT: the retract run unconditionally.
        #[test]
        fn a_relay_that_serves_nothing_is_not_touched() {
            let (outcome, [client, exit, relay]) = run_world(&World::default());
            assert!(
                outcome.is_pass(),
                "{} / {:?}",
                outcome.failure_summary,
                outcome.checks
            );
            for (label, runner) in [("client", &client), ("exit", &exit), ("relay", &relay)] {
                assert!(
                    role_set_positions(runner).is_empty(),
                    "{label}: {:?}",
                    runner.recorded()
                );
            }
            assert!(
                !outcome
                    .evidence_notes
                    .iter()
                    .any(|note| note.contains("role set admin")),
                "{:?}",
                outcome.evidence_notes
            );
        }

        /// A relay that still serves after the retract stops the stage in
        /// provisioning with the reason, before any forced traffic or counter
        /// read: the claim cannot be measured on a relay known to be an exit.
        /// MUTANTS: the post-retract status read dropped or never judged.
        #[test]
        fn a_relay_that_still_serves_after_the_retract_stops_the_stage_before_the_window() {
            let world = World {
                relay_status: RELAY_SERVING_STATUS,
                ..World::default()
            };
            let (outcome, [client, exit, relay]) = run_world(&world);
            assert!(!outcome.is_pass());
            assert!(
                outcome
                    .failure_summary
                    .contains("withdrawing a leftover default-route advertisement from the relay"),
                "{}",
                outcome.failure_summary
            );
            assert!(
                outcome
                    .failure_summary
                    .contains("still reports serving_exit_node=true"),
                "{}",
                outcome.failure_summary
            );
            assert_eq!(role_set_positions(&relay).len(), 1);
            assert_eq!(count(&client, "ping"), 0, "no forced traffic");
            assert_eq!(count(&exit, "list counter"), 0, "no counter read");
            assert!(!outcome.checks.passed("relay_is_not_an_exit"));
        }

        /// A retract command that fails stops the stage, naming the command.
        /// MUTANT: the failure ignored.
        #[test]
        fn a_failed_retract_command_stops_the_stage() {
            // The relay reports clean once the retract has been attempted, so
            // the command's own failure is the only thing that can stop the
            // stage.
            let world = World {
                relay_status: RELAY_SERVING_STATUS,
                relay_status_after: vec![("role set admin", RELAY_PLAIN_STATUS)],
                ..World::default()
            };
            // The first run shows which call the retract is.
            let (_, [_, _, probe]) = run_world(&world);
            let at = role_set_positions(&probe)[0];
            let (client, exit, mut relay) = runners(&world);
            relay.fail_on.push(at);
            relay.failure_stderr = "role transition refused".to_owned();
            let outcome = {
                let inputs = inputs(&client, &exit, &relay, "symmetric");
                tp::run(&passing_bypass_host(), &inputs, &lab_context())
            };
            assert!(!outcome.is_pass());
            assert!(
                outcome
                    .failure_summary
                    .contains("`rustynet role set admin` (retract the default route) failed"),
                "{}",
                outcome.failure_summary
            );
            assert_eq!(count(&client, "ping"), 0, "no forced traffic");
        }

        /// The chain shape keeps its relay advertising: the relay is a hop and
        /// serves the exit route by design, so nothing is ever retracted in it.
        /// MUTANTS: the withdraw run for the chain too, or only for the chain.
        #[test]
        fn the_chain_shape_keeps_the_relay_advertising_and_retracts_nothing() {
            let world = World {
                relay_status: RELAY_SERVING_STATUS,
                // The chain mints 4 pairs x 2 tokens: the issuer runner's own
                // listing, not the three-party one.
                token_listing: None,
                ..World::default()
            };
            let (client, exit, relay) = runners(&world);
            let inputs = inputs(&client, &exit, &relay, "baseline_lan");
            let relay_node = inputs.require_relay(SUITE).expect("relay present");
            provision_shape(
                RelayShape::Chain,
                &passing_bypass_host(),
                &inputs,
                &lab_context(),
                relay_node,
                "/srv/rustynet-relay",
                &mut Vec::new(),
            )
            .expect("the chain provisioning completes");
            assert_eq!(count(&exit, "route advertise"), 1);
            assert_eq!(count(&relay, "route advertise"), 1);
            for (label, runner) in [("client", &client), ("exit", &exit), ("relay", &relay)] {
                assert!(
                    role_set_positions(runner).is_empty(),
                    "{label}: {:?}",
                    runner.recorded()
                );
            }
        }

        /// Under every profile but `symmetric` the stage refuses before the
        /// first command to any guest and before the first host call.
        /// MUTANT: the refusal removed or moved after the first command.
        #[test]
        fn baseline_lan_and_the_cone_profiles_send_zero_commands() {
            for profile in ["baseline_lan", "full_cone", "port_restricted_cone"] {
                let (client, exit, relay) = runners(&World::default());
                let host = passing_bypass_host();
                let inputs = inputs(&client, &exit, &relay, profile);
                let outcome = tp::run(&host, &inputs, &lab_context());
                assert!(!outcome.is_pass(), "{profile}");
                assert!(
                    outcome.failure_summary.contains(profile),
                    "{profile}: {}",
                    outcome.failure_summary
                );
                for (label, runner) in [("client", &client), ("exit", &exit), ("relay", &relay)] {
                    assert!(
                        runner.recorded().is_empty(),
                        "{profile}: {label} got {:?}",
                        runner.recorded()
                    );
                }
                assert!(host.recorded().is_empty(), "{profile}: host calls");
            }
        }

        /// The relay is a third party: the exit is the client's exit, the relay
        /// and the exit have none; only the exit advertises a route.
        /// MUTANTS: the chain upstreams or the relay's advertise in this shape.
        #[test]
        fn the_shape_assigns_only_the_client_and_advertises_only_on_the_exit() {
            let (_, [client, exit, relay]) = run_world(&World::default());
            assert!(
                count_decoded(
                    &exit,
                    "katana-exit-1|-;katana-relay-1|-;katana-client-1|katana-exit-1"
                ) >= 1,
                "the signed assignments name the exit for the client only: {:?}",
                exit.recorded()
            );
            assert_eq!(
                count_decoded(&client, "RUSTYNET_ASSIGNMENT_EXIT_NODE_ID"),
                1
            );
            assert_eq!(count_decoded(&exit, "RUSTYNET_ASSIGNMENT_EXIT_NODE_ID"), 0);
            assert_eq!(count_decoded(&relay, "RUSTYNET_ASSIGNMENT_EXIT_NODE_ID"), 0);
            assert_eq!(count(&exit, "route advertise"), 1);
            assert_eq!(count(&relay, "route advertise"), 0);
            assert_eq!(count(&client, "route advertise"), 0);
        }

        /// The two counters are read twice each, around the forced traffic, on
        /// the exit only. MUTANT: the second read dropped or moved before the
        /// traffic.
        #[test]
        fn the_counters_are_read_before_and_after_the_traffic_on_the_exit_only() {
            let (_, [client, exit, relay]) = run_world(&World::default());
            assert_eq!(
                count(&exit, "list counter ip rustynet_vxnat direct_from_peer"),
                2
            );
            assert_eq!(
                count(&exit, "list counter ip rustynet_vxnat relay_forwarded"),
                2
            );
            assert_eq!(count(&client, "list counter"), 0);
            assert_eq!(count(&relay, "list counter"), 0);
            let pings = count(&client, "ping -n -c 20 -i 3");
            assert_eq!(pings, 1, "{:?}", client.recorded());
            // Order on the exit: both reads before the traffic window ends.
            let exit_calls = exit.recorded();
            let reads: Vec<usize> = exit_calls
                .iter()
                .enumerate()
                .filter(|(_, call)| call.join(" ").contains("list counter"))
                .map(|(index, _)| index)
                .collect();
            assert_eq!(reads.len(), 4);
            assert!(
                reads[1] < reads[2],
                "before-reads precede after-reads: {reads:?}"
            );
        }

        /// An unreadable counter is an error that fails the stage, never a
        /// zero. MUTANT: a parse failure read as 0.
        #[test]
        fn an_unreadable_counter_fails_the_stage_with_the_reason() {
            let (client, mut exit, relay) = runners(&World::default());
            exit.stdout_seq_by_match.clear();
            exit.stdout_by_match.insert(
                0,
                (
                    "list counter ip rustynet_vxnat".to_owned(),
                    "not json".to_owned(),
                ),
            );
            let inputs = inputs(&client, &exit, &relay, "symmetric");
            let outcome = tp::run(&passing_bypass_host(), &inputs, &lab_context());
            assert!(!outcome.is_pass());
            assert!(
                outcome.failure_summary.contains("not JSON"),
                "{}",
                outcome.failure_summary
            );
        }

        /// A relay whose env file sets the port range has a range the unit
        /// does not carry; the stage refuses to assert against the unit's.
        #[test]
        fn a_range_set_in_the_relay_env_file_is_refused() {
            let world = World {
                relay_env_file: "RUSTYNET_RELAY_PORT_RANGE=50000-59999\n",
                ..World::default()
            };
            let (outcome, _) = run_world(&world);
            assert!(!outcome.is_pass());
            assert!(
                outcome
                    .failure_summary
                    .contains("RUSTYNET_RELAY_PORT_RANGE"),
                "{}",
                outcome.failure_summary
            );
        }

        /// The exit's counters watch the relay's transit alias; a relay whose
        /// transport alias is another address would make them watch the wrong
        /// one, so the stage refuses before the measured window.
        #[test]
        fn a_relay_transport_alias_that_is_not_the_overlay_aliass_is_refused() {
            let world = World {
                relay_addr_show: ADDR_SHOW_WITH_TRANSIT_ALIAS,
                ..World::default()
            };
            let (outcome, [_, exit, _]) = run_world(&world);
            assert!(!outcome.is_pass());
            assert!(
                outcome.failure_summary.contains("transit alias"),
                "{}",
                outcome.failure_summary
            );
            assert_eq!(count(&exit, "list counter"), 0, "no measurement was taken");
        }

        /// A provisioning failure in this shape returns the failure as it is:
        /// the NAT bracket restores the baseline after it has reset the sites.
        /// MUTANT: the chain's in-stage restore applied to this shape.
        #[test]
        fn a_provisioning_failure_does_not_restore_the_baseline_inside_the_stage() {
            let client = pubkey_runner();
            let exit = issuer_runner(vec![2], "issuer refused: signing quota exceeded");
            let relay = relay_runner(RELAY_ADDR_SHOW, Vec::new());
            let inputs = inputs(&client, &exit, &relay, "symmetric");
            let relay_node = inputs.require_relay(SUITE).expect("relay present");
            let err = provision_shape(
                RelayShape::ThreeParty,
                &recording_host(),
                &inputs,
                &lab_context(),
                relay_node,
                "/srv/rustynet-relay",
                &mut Vec::new(),
            )
            .expect_err("issuer refusal must fail the stage");
            assert!(
                err.contains("issuer refused: signing quota exceeded"),
                "{err}"
            );
            assert!(!err.contains("baseline restored"), "{err}");
            assert!(!err.contains("ALSO failed"), "{err}");
            assert_eq!(
                count(&exit, "/tmp/rn_issue_cross_network_direct.env"),
                0,
                "the direct baseline was not re-provisioned"
            );
        }

        // ── the negative control ──

        fn control_world(direct: bool) -> (MockLeafRunner, MockLeafRunner, MockLeafRunner) {
            let (mut client, mut exit, relay) = runners(&World::default());
            if direct {
                client.stdout_by_match.insert(
                    0,
                    (
                        "rustynet netcheck".to_owned(),
                        NETCHECK_DIRECT_FRESH.to_owned(),
                    ),
                );
                client.stdout_by_match.insert(
                    0,
                    (
                        "rustynet status".to_owned(),
                        "node_id=katana-client-1 state=ExitActive exit_node=katana-exit-1 managed_peer_endpoints=katana-exit-1/172.20.20.12:51820".to_owned(),
                    ),
                );
                exit.stdout_by_match.insert(
                    0,
                    (
                        "wg show rustynet0 endpoints".to_owned(),
                        "KEY1\t172.20.10.11:51820".to_owned(),
                    ),
                );
            } else {
                exit.stdout_by_match.insert(
                    0,
                    (
                        "wg show rustynet0 endpoints".to_owned(),
                        "KEY1\t198.18.30.13:41235".to_owned(),
                    ),
                );
            }
            (client, exit, relay)
        }

        #[test]
        fn the_control_re_enforces_the_roles_then_accepts_a_direct_pair() {
            let (client, exit, relay) = control_world(true);
            let inputs = inputs(&client, &exit, &relay, "symmetric");
            tp::negative_control(&inputs, &lab_context()).expect("a direct pair passes");
            for (label, runner) in [("client", &client), ("exit", &exit), ("relay", &relay)] {
                assert_eq!(count(runner, "e2e-enforce-host"), 1, "{label}");
            }
            assert_eq!(count(&exit, "route advertise"), 1);
            assert_eq!(count(&relay, "route advertise"), 0);
        }

        /// A pair that stays relayed after the NAT is gone is a broken lab:
        /// the control fails with the last reason, after the bounded polls.
        /// MUTANT: the control accepting a relayed pair.
        #[test]
        fn a_pair_that_stays_relayed_without_the_nat_fails_the_control() {
            let (client, exit, relay) = control_world(false);
            let inputs = inputs(&client, &exit, &relay, "symmetric");
            let err = tp::negative_control(&inputs, &lab_context())
                .expect_err("a relayed pair must fail the control");
            assert!(err.contains("not attributable to the NAT"), "{err}");
            assert!(
                count(&client, "rustynet netcheck") > 1,
                "the control polled"
            );
        }
    }
}
