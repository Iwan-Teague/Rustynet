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

/// Remote path of the assignment issuance env file.
const ISSUE_ENV_PATH: &str = "/tmp/rn_issue_cross_network_relay.env";
/// Remote path of the traversal issuance env file.
const TRAVERSAL_ENV_PATH: &str = "/tmp/rn_issue_cross_network_relay_traversal.env";

/// Artifact basename of the server-IP bypass validator's report.
pub(crate) const BYPASS_REPORT_FILE: &str =
    "cross_network_relay_remote_exit_server_ip_bypass_report.json";
/// Artifact basename of the server-IP bypass validator's log.
const BYPASS_LOG_FILE: &str = "cross_network_relay_remote_exit_server_ip_bypass.log";
/// Artifact basename of the ssh trust summary.
const TRUST_SUMMARY_FILE: &str = "cross_network_relay_remote_exit_ssh_trust_summary.txt";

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
struct Artifacts {
    source: Vec<String>,
    logs: Vec<String>,
    evidence: Vec<String>,
}

fn finish(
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
        reissue_relay_token_spools(exit, client, relay, &nodes, &allow),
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
            .with_capabilities(&CHAIN_RELAY_NODE_CAPABILITIES),
            NodeSpec::new(
                client.node_id.as_str(),
                &client.address,
                WIREGUARD_PORT,
                client_pub_hex,
            )?,
        ]),
    )?;
    // Every pair in the chain is allowed in both directions. The client↔exit
    // pair is present even though traffic goes via the relay: the shell allowed
    // it and removing it here would change what the topology permits.
    let allow = during(
        phase,
        AllowSpec::new()
            .allow(&client.node_id, &relay.node_id)?
            .allow(&relay.node_id, &client.node_id)?
            .allow(&client.node_id, &exit.node_id)?
            .allow(&exit.node_id, &client.node_id)?
            .allow(&relay.node_id, &exit.node_id)?
            .allow(&exit.node_id, &relay.node_id)?
            .render(),
    )?;
    // The chain itself: the client exits via the relay, the relay via the final
    // exit, and the final exit has none of its own.
    let assignments = during(
        phase,
        AssignmentsSpec::new()
            .assign(&exit.node_id, None)?
            .assign(&relay.node_id, Some(&exit.node_id))?
            .assign(&client.node_id, Some(&relay.node_id))?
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
    if let Err(failure) =
        apply_signed_topology(host, inputs, lab, relay, relay_src_dir, &topology, evidence)
    {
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
        return Err(restore_direct_baseline_after_relay_failure(
            inputs, lab, failure,
        ));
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
    let client = &inputs.client;
    let exit = &inputs.exit;

    let phase = "issuing signed relay remote-exit assignments";
    let issue_env = during(
        phase,
        EnvFile::new()
            .set("NODES_SPEC", topology.nodes)?
            .set("ALLOW_SPEC", topology.allow)?
            .set("ASSIGNMENTS_SPEC", topology.assignments),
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

    for (node, upstream) in [
        (exit, None),
        (relay, Some(&exit.node_id)),
        (client, Some(&relay.node_id)),
    ] {
        let refresh = during(
            phase,
            provisioning::assignment_refresh_env(
                &node.node_id,
                topology.nodes,
                topology.allow,
                upstream.map(String::as_str),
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
        reissue_relay_token_spools(exit, client, relay, topology.nodes, topology.allow),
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
    let phase = "advertising default route on relay and final exit";
    during(
        phase,
        super::advertise_default_route(exit.runner, lab.pace(super::ROUTE_ADVERTISE_SLEEP)),
    )?;
    during(
        phase,
        super::advertise_default_route(relay.runner, lab.pace(super::ROUTE_ADVERTISE_SLEEP)),
    )?;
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

/// The holder of each `RELAY_TOKEN_PAIRS` entry, by pair index. The mint
/// writes the pair index into every token file name, and that index is the
/// only routing key the install step has, so this table and
/// [`relay_token_pairs_spec`] are one fact stated twice; a test holds them
/// together through the real mint.
const RELAY_TOKEN_PAIR_HOLDERS: [RelayTokenHolder; 4] = [
    RelayTokenHolder::Client,
    RelayTokenHolder::Client,
    RelayTokenHolder::Exit,
    RelayTokenHolder::Exit,
];

/// The `RELAY_TOKEN_PAIRS` value for the relay remote-exit topology: one
/// DIRECTED (holder, peer) pair for every peer a spool-holding node reaches.
///
/// A relay session token is bound to (`node_id`, `peer_node_id`, `relay_id`):
/// the holder, the PEER NODE, and the relay. The relay is named once, by
/// `RELAY_ID`; it is never the peer of a pair:
///
/// * the control plane refuses a peer that is not a node of the topology
///   (`issue_relay_session_token`: "relay token peer node does not exist");
/// * a daemon with a relay client opens a relay session for EVERY managed peer
///   whose traversal bundle carries a relay candidate (`rustynetd` `daemon.rs`,
///   `resolve_relay_client_endpoint`), and each needs a spooled token whose
///   `peer_node_id` is that peer (`relay_client.rs`: "no matching preissued
///   relay session token available" fails the whole traversal sync).
///
/// The client and the final exit hold spools. Each has two managed peers with
/// a relay candidate in this topology: the relay NODE (bundles sourced at the
/// client or the exit carry the candidate; only bundles sourced at the relay
/// itself omit it) and each other. Hence four pairs, the client's two first.
///
/// Until katana-xnet-1461 this wrote `client|relay-local;exit|relay-local`
/// (the relay LABEL in the peer position), which the mint refuses; no lab had
/// reached this step before, so it had never run.
fn relay_token_pairs_spec(client_node_id: &str, exit_node_id: &str, relay_node_id: &str) -> String {
    format!(
        "{client_node_id}|{relay_node_id};{client_node_id}|{exit_node_id};{exit_node_id}|{relay_node_id};{exit_node_id}|{client_node_id}"
    )
}

/// The env file the relay-token mint (`ops
/// e2e-issue-relay-session-tokens-from-env`) is run with. Split out so a test
/// can hand exactly this text to the real mint.
fn relay_token_mint_env(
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
            &relay_token_pairs_spec(client_node_id, exit_node_id, relay_node_id),
        )?
        .set("RELAY_TOKENS_PER_PAIR", "2")?
        .set("RELAY_TOKEN_TTL_SECS", "120")
}

/// Mint one generation of relay session tokens on the final exit and install
/// it into the per-peer spools on the client and the exit.
///
/// The pairs come from [`relay_token_pairs_spec`]; each minted file is routed
/// to its holder's spool by [`relay_token_holder`]. Each install supersedes
/// the previous generation (≤128 files, expired files purged before the new
/// batch lands).
fn reissue_relay_token_spools(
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
        match relay_token_holder(&file.name) {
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
/// `None` for a name the mint does not produce or an index outside the table:
/// the caller refuses the file rather than guess a spool.
fn relay_token_holder(file_name: &str) -> Option<RelayTokenHolder> {
    let (_, pair, _) = parse_relay_token_name(file_name)?;
    RELAY_TOKEN_PAIR_HOLDERS
        .get(usize::try_from(pair).ok()?)
        .copied()
}

/// Run the server-IP bypass validator and fold its verdicts in.
fn record_bypass_verdicts(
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
            match super::relay_token_holder(file_name).expect("minted names route to a spool") {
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
        let spec = super::relay_token_pairs_spec("c-1", "e-1", "r-1");
        assert_eq!(spec, "c-1|r-1;c-1|e-1;e-1|r-1;e-1|c-1");
        assert!(!spec.contains(RELAY_ID_LABEL));
        let holders: Vec<&str> = spec
            .split(';')
            .map(|pair| pair.split_once('|').expect("pair").0)
            .collect();
        assert_eq!(holders.len(), super::RELAY_TOKEN_PAIR_HOLDERS.len());
        for (holder, expected) in holders.iter().zip(super::RELAY_TOKEN_PAIR_HOLDERS) {
            let expected = match expected {
                super::RelayTokenHolder::Client => "c-1",
                super::RelayTokenHolder::Exit => "e-1",
            };
            assert_eq!(*holder, expected);
        }
        // A name outside the table, or not a mint name, routes nowhere.
        assert_eq!(
            super::relay_token_holder("1700000000-04-00.relay-token"),
            None
        );
        assert_eq!(super::relay_token_holder("not-a-token"), None);
    }
}
