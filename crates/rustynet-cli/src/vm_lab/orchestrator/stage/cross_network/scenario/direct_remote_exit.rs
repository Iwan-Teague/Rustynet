//! `cross_network_direct_remote_exit`, ported from
//! `scripts/e2e/live_linux_cross_network_direct_remote_exit_test.sh`.
//!
//! # What this proves
//!
//! A client on one underlay prefix reaches the internet through an exit node on
//! a *different* prefix, over a path the daemon proved live and direct — and
//! the underlay does not leak around the tunnel while it does. The proof is
//! four independent observations that have to agree: the client's own view
//! (`exit_node=…`, `state=ExitActive`, `path_mode=direct_active`,
//! `path_live_proven=true`), the exit's view (`serving_exit_node=true`), the
//! kernel's view on both ends (`ip route get` leaves via `rustynet0`; the exit's
//! nftables ruleset carries a masquerade rule; `wg show … endpoints` names the
//! exit's real underlay endpoint), and a separate leak-resistance validator.
//!
//! Any one of those alone is cheap to satisfy without a working tunnel, which
//! is why the aggregate `direct_remote_exit_success` requires all of them plus
//! `signed_state_healthy` — the daemon may have selected an exit while its
//! signed traversal state was already degraded, and that is not a pass.
//!
//! # Checks the shell performed that are now structural
//!
//! Beyond the four common to every scenario (see the module docs), this one
//! drops:
//!
//! * **`live_lab_init` / `live_lab_push_sudo_password`.** Establishing the ssh
//!   identity, pinned host keys and passwordless sudo is the transport's job:
//!   commands reach the guest through a [`NetLeafRunner`] composed with
//!   [`SudoRunner`](super::super::netns::SudoRunner), which emits `sudo -n` and
//!   fails closed if it is not available. There is no separate priming step
//!   that could succeed while the transport is unusable.
//! * **`live_lab_resolved_target_address`.** The caller resolved each node's
//!   underlay address (applying any `--*-underlay-ip` override) before building
//!   [`ScenarioNode`], so there is no second resolution that could disagree
//!   with the first.
//!
//! One artifact is deliberately not reproduced: `live_lab_write_ssh_trust_summary`
//! wrote a text summary of the pinned host keys into the report's source
//! artifacts. It described the shell's own ad-hoc ssh setup, which no longer
//! exists here; the orchestrator owns host-key pinning for every stage.

use std::time::Duration;

use super::host::ScenarioHost;
use super::provisioning::{
    self, AllowSpec, AssignmentsSpec, EXIT_NODE_CAPABILITIES, EnvFile, LabContext, NodeSpec, during,
};
use super::remote_exit_common::{BypassRun, run_bypass_validator, write_trust_summary};
use super::{
    Checks, ScenarioInputs, ScenarioOutcome, WIREGUARD_PORT, capture_peer_endpoints,
    capture_root_allow_failure, client_exit_selected, exit_masquerade_present, exit_serving_route,
    netcheck, no_plaintext_passphrase_check, path_proven_direct, route_via_rustynet,
    signed_state_healthy, status, wait_for_daemon_socket,
};

/// The scenario name used in fail-closed errors and the report suite field.
pub const SUITE: &str = "cross_network_direct_remote_exit";

/// The report's check names, in the shell's emission order.
pub const CHECKS: &[&str] = &[
    "direct_remote_exit_success",
    "remote_exit_no_underlay_leak",
    "remote_exit_server_ip_bypass_is_narrow",
    "cross_network_topology_heuristic",
    "client_exit_selected",
    "exit_serving_route",
    "client_route_via_rustynet0",
    "exit_endpoint_visible",
    "exit_masquerade_present",
    "no_plaintext_passphrase_files",
];

/// The steady-state checks `direct_remote_exit_success` aggregates. Named once
/// so the aggregate cannot drift from the list the shell spelled inline.
const STEADY_STATE_CHECKS: &[&str] = &[
    "client_exit_selected",
    "exit_serving_route",
    "client_route_via_rustynet0",
    "exit_endpoint_visible",
    "exit_masquerade_present",
    "no_plaintext_passphrase_files",
    "cross_network_topology_heuristic",
];

/// The `sleep 5` that lets the advertised route converge before evidence is
/// captured. Sampling before it turns a slow convergence into a false failure.
pub(crate) const POST_ADVERTISE_SETTLE: Duration = Duration::from_secs(5);

/// Remote path of the assignment issuance env file.
const ISSUE_ENV_PATH: &str = "/tmp/rn_issue_cross_network_direct.env";
/// Remote path of the traversal issuance env file.
const TRAVERSAL_ENV_PATH: &str = "/tmp/rn_issue_cross_network_direct_traversal.env";

/// Artifact basename of the server-IP bypass validator's report.
const BYPASS_REPORT_FILE: &str = "cross_network_direct_remote_exit_server_ip_bypass_report.json";
/// Artifact basename of the server-IP bypass validator's log.
const BYPASS_LOG_FILE: &str = "cross_network_direct_remote_exit_server_ip_bypass.log";
/// Artifact basename of the ssh trust summary.
const TRUST_SUMMARY_FILE: &str = "cross_network_direct_remote_exit_ssh_trust_summary.txt";

/// Run the direct remote-exit scenario.
///
/// Four other scenarios compose this one; they call it directly and read the
/// returned [`ScenarioOutcome`], rather than round-tripping through a report
/// file as the shell had to.
pub fn run(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
) -> ScenarioOutcome {
    let mut checks = Checks::new();
    checks.declare(CHECKS);
    let mut path_status_line = None;
    let mut artifacts = Artifacts::default();

    match execute(
        host,
        inputs,
        lab,
        &mut checks,
        &mut path_status_line,
        &mut artifacts,
    ) {
        Ok(()) => finish(ScenarioOutcome::passed(checks), path_status_line, artifacts),
        Err(summary) => finish(
            ScenarioOutcome::failed(checks, summary),
            path_status_line,
            artifacts,
        ),
    }
}

#[derive(Default)]
struct Artifacts {
    source: Vec<String>,
    logs: Vec<String>,
}

fn finish(
    mut outcome: ScenarioOutcome,
    path_status_line: Option<String>,
    artifacts: Artifacts,
) -> ScenarioOutcome {
    if let Some(line) = path_status_line {
        outcome = outcome.with_path_status_line(line);
    }
    outcome.source_artifacts = artifacts.source;
    outcome.log_artifacts = artifacts.logs;
    outcome
}

fn execute(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    checks: &mut Checks,
    path_status_line: &mut Option<String>,
    artifacts: &mut Artifacts,
) -> Result<(), String> {
    let client = &inputs.client;
    let exit = &inputs.exit;

    // The shell declared both source artifacts and the log artifact at the top
    // of `main`, before any of them existed, so a report written from a failure
    // path still named them. Declaring them here has the same effect, and doing
    // it once fixes their order.
    artifacts
        .source
        .push(provisioning::path_arg(&lab.artifact(BYPASS_REPORT_FILE)));
    artifacts
        .source
        .push(provisioning::path_arg(&lab.artifact(TRUST_SUMMARY_FILE)));
    artifacts
        .logs
        .push(provisioning::path_arg(&lab.artifact(BYPASS_LOG_FILE)));

    // The shell wrote its trust summary before doing any work, and the report
    // spec requires that artifact to exist for a pass, so it is written first
    // here too: a scenario that cannot write its own evidence must fail before
    // it starts making claims, not after.
    write_trust_summary(
        host,
        &lab.artifact(TRUST_SUMMARY_FILE),
        SUITE,
        &[
            ("client-host", lab.client_ssh_target.as_str()),
            ("exit-host", lab.exit_ssh_target.as_str()),
        ],
    )?;

    provision(inputs, lab)?;

    // ── steady-state evidence ──
    let phase = "capturing direct remote-exit steady-state evidence";
    let client_status = during(phase, status(client.runner))?;
    let client_netcheck = during(phase, netcheck(client.runner))?;
    let exit_status = during(phase, status(exit.runner))?;
    *path_status_line = Some(client_netcheck.clone());

    // `ip -4 route get 1.1.1.1 || true` — no output is itself the evidence that
    // there is no route, so a non-zero exit is not an error here.
    let client_internet_route = during(
        phase,
        provisioning::capture_allow_failure(
            client.runner,
            &["ip", "-4", "route", "get", "1.1.1.1"],
        ),
    )?;
    let client_endpoints = during(phase, capture_peer_endpoints(client.runner))?;
    let exit_nft = during(
        phase,
        capture_root_allow_failure(exit.runner, &["nft", "list", "ruleset"]),
    )?;
    let client_plaintext_ok = during(phase, no_plaintext_passphrase_check(client.runner))?;
    let exit_plaintext_ok = during(phase, no_plaintext_passphrase_check(exit.runner))?;

    let signed_state_ok = signed_state_healthy(&client_netcheck);

    checks.record_bool(
        "client_exit_selected",
        path_proven_direct(&client_netcheck) && client_exit_selected(&client_status, &exit.node_id),
    );
    checks.record_bool("exit_serving_route", exit_serving_route(&exit_status));
    checks.record_bool(
        "client_route_via_rustynet0",
        route_via_rustynet(&client_internet_route),
    );
    checks.record_bool(
        "exit_endpoint_visible",
        client_endpoints.contains(&exit.wireguard_endpoint()),
    );
    checks.record_bool(
        "exit_masquerade_present",
        exit_masquerade_present(&exit_nft),
    );
    checks.record_bool(
        "no_plaintext_passphrase_files",
        client_plaintext_ok && exit_plaintext_ok,
    );

    let topology_distinct = during(
        phase,
        provisioning::classify_cross_network_topology(&client.address, &exit.address),
    )?;
    checks.record_bool("cross_network_topology_heuristic", topology_distinct);

    checks.record_bool(
        "direct_remote_exit_success",
        checks.all_passed(STEADY_STATE_CHECKS) && signed_state_ok,
    );

    // ── leak resistance and bypass narrowness ──
    record_bypass_verdicts(host, lab, checks)?;

    if !checks.passed("direct_remote_exit_success") {
        if !checks.passed("cross_network_topology_heuristic") {
            return Err(
                "client and exit underlay addresses share the same local prefix; \
                        refusing to claim cross-network direct remote exit on same-subnet \
                        topology"
                    .to_owned(),
            );
        }
        return Err("direct remote-exit steady-state checks did not all pass".to_owned());
    }
    if !checks.passed("remote_exit_no_underlay_leak") {
        return Err("direct remote-exit path leaked or could not prove leak resistance".to_owned());
    }
    if !checks.passed("remote_exit_server_ip_bypass_is_narrow") {
        return Err(
            "server-IP bypass on the direct remote-exit path was broader than \
                    allowed"
                .to_owned(),
        );
    }
    Ok(())
}

/// Restore path for the relay scenarios (D3): re-run the direct provisioning
/// UNCHANGED so a failed relay attempt leaves client+exit on the exact
/// baseline `remote_exit_dns` and this scenario themselves install. This is
/// the only restore primitive — the relay scenarios reuse it instead of
/// carrying a second one.
///
/// When the topology HAS a relay/entry node, the direct provisioning now
/// restores that node too (see [`direct_baseline_specs`]): katana-xnet-1280's
/// failed relay run otherwise left the relay host in stale relay posture
/// while the scenario reported the direct baseline as live. A failure while
/// restoring the relay propagates — it is never swallowed into the scenario's
/// pass.
pub(crate) fn restore_direct_baseline(
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
) -> Result<(), String> {
    provision(inputs, lab)
}

/// Issue, distribute and enforce the signed state the scenario measures
/// against, then bring the exit's default route up.
///
/// Per-node steps follow the exit -> relay (when present) -> client order the
/// shell used, so the relay node lands on the direct baseline in the same
/// pass and cannot be left in its previous posture.
fn provision(inputs: &ScenarioInputs<'_>, lab: &LabContext) -> Result<(), String> {
    let client = &inputs.client;
    let exit = &inputs.exit;
    let relay = inputs.relay.as_ref();

    let phase = "collecting WireGuard public keys";
    let exit_pub_hex = during(phase, provisioning::collect_pubkey_hex(exit.runner))?;
    let relay_pub_hex = match relay {
        Some(relay) => Some(during(
            phase,
            provisioning::collect_pubkey_hex(relay.runner),
        )?),
        None => None,
    };
    let client_pub_hex = during(phase, provisioning::collect_pubkey_hex(client.runner))?;

    let phase = "building signed assignment specs";
    let relay_spec =
        relay
            .zip(relay_pub_hex.as_deref())
            .map(|(relay, pubkey)| DirectBaselineNode {
                node_id: relay.node_id.as_str(),
                address: relay.address.as_str(),
                pubkey_hex: pubkey,
            });
    let (nodes, allow, assignments) = during(
        phase,
        direct_baseline_specs(
            &DirectBaselineNode {
                node_id: exit.node_id.as_str(),
                address: exit.address.as_str(),
                pubkey_hex: &exit_pub_hex,
            },
            relay_spec,
            &DirectBaselineNode {
                node_id: client.node_id.as_str(),
                address: client.address.as_str(),
                pubkey_hex: &client_pub_hex,
            },
        ),
    )?;

    let phase = "issuing signed direct remote-exit assignments";
    let issue_env = during(
        phase,
        provisioning::assignment_issue_env(&nodes, &allow, &assignments),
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
    let exit_assignment = during(
        phase,
        provisioning::read_remote_base64(
            exit.runner,
            &provisioning::issued_assignment_path(&exit.node_id)?,
        ),
    )?;
    let relay_assignment = match relay {
        Some(relay) => Some(during(
            phase,
            provisioning::read_remote_base64(
                exit.runner,
                &provisioning::issued_assignment_path(&relay.node_id)?,
            ),
        )?),
        None => None,
    };
    let client_assignment = during(
        phase,
        provisioning::read_remote_base64(
            exit.runner,
            &provisioning::issued_assignment_path(&client.node_id)?,
        ),
    )?;
    during(
        phase,
        provisioning::install_assignment_bundle(
            exit.runner,
            &exit.node_id,
            &assignment_pub,
            &exit_assignment,
        ),
    )?;
    if let (Some(relay), Some(relay_assignment)) = (relay, relay_assignment.as_deref()) {
        during(
            phase,
            provisioning::install_assignment_bundle(
                relay.runner,
                &relay.node_id,
                &assignment_pub,
                relay_assignment,
            ),
        )?;
    }
    during(
        phase,
        provisioning::install_assignment_bundle(
            client.runner,
            &client.node_id,
            &assignment_pub,
            &client_assignment,
        ),
    )?;

    let exit_refresh = during(
        phase,
        provisioning::assignment_refresh_env(&exit.node_id, &nodes, &allow, None),
    )?;
    let relay_refresh = match relay {
        Some(relay) => Some(during(
            phase,
            provisioning::assignment_refresh_env(
                &relay.node_id,
                &nodes,
                &allow,
                Some(&exit.node_id),
            ),
        )?),
        None => None,
    };
    let client_refresh = during(
        phase,
        provisioning::assignment_refresh_env(&client.node_id, &nodes, &allow, Some(&exit.node_id)),
    )?;
    during(
        phase,
        provisioning::install_assignment_refresh_env(exit.runner, &exit.node_id, &exit_refresh),
    )?;
    if let (Some(relay), Some(relay_refresh)) = (relay, relay_refresh.as_ref()) {
        during(
            phase,
            provisioning::install_assignment_refresh_env(
                relay.runner,
                &relay.node_id,
                relay_refresh,
            ),
        )?;
    }
    during(
        phase,
        provisioning::install_assignment_refresh_env(
            client.runner,
            &client.node_id,
            &client_refresh,
        ),
    )?;

    let phase = "issuing signed traversal bundles for direct remote-exit topology";
    let traversal_env = during(
        phase,
        EnvFile::new()
            .set("NODES_SPEC", &nodes)?
            .set("ALLOW_SPEC", &allow)?
            .set("TRAVERSAL_TTL_SECS", "86400"),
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
    let exit_traversal = during(
        phase,
        provisioning::read_remote_base64(
            exit.runner,
            &provisioning::issued_traversal_path(&exit.node_id)?,
        ),
    )?;
    let relay_traversal = match relay {
        Some(relay) => Some(during(
            phase,
            provisioning::read_remote_base64(
                exit.runner,
                &provisioning::issued_traversal_path(&relay.node_id)?,
            ),
        )?),
        None => None,
    };
    let client_traversal = during(
        phase,
        provisioning::read_remote_base64(
            exit.runner,
            &provisioning::issued_traversal_path(&client.node_id)?,
        ),
    )?;
    during(
        phase,
        provisioning::install_traversal_bundle(exit.runner, &traversal_pub, &exit_traversal),
    )?;
    if let (Some(relay), Some(relay_traversal)) = (relay, relay_traversal.as_deref()) {
        during(
            phase,
            provisioning::install_traversal_bundle(relay.runner, &traversal_pub, relay_traversal),
        )?;
    }
    during(
        phase,
        provisioning::install_traversal_bundle(client.runner, &traversal_pub, &client_traversal),
    )?;

    let phase = "re-issuing signed dns-zone bundles";
    during(
        phase,
        provisioning::reissue_dns_zone(
            exit.runner,
            &nodes,
            &allow,
            &dns_zone_targets(relay, exit, client),
        ),
    )?;

    let phase = "enforcing runtime roles";
    during(
        phase,
        provisioning::enforce_host(
            exit.runner,
            "admin",
            &exit.node_id,
            &lab.exit_src_dir,
            &lab.ssh_allow_cidrs,
        ),
    )?;
    if let Some(relay) = relay {
        let phase = format!("enforcing runtime roles on relay node {}", relay.node_id);
        during(
            &phase,
            provisioning::enforce_host(
                relay.runner,
                "client",
                &relay.node_id,
                relay_src_dir_for_restore(lab, relay.node_id.as_str())?,
                &lab.ssh_allow_cidrs,
            ),
        )?;
    }
    during(
        phase,
        provisioning::enforce_host(
            client.runner,
            "client",
            &client.node_id,
            &lab.client_src_dir,
            &lab.ssh_allow_cidrs,
        ),
    )?;
    during(phase, wait_for_daemon_socket(exit.runner))?;
    if let Some(relay) = relay {
        during(phase, wait_for_daemon_socket(relay.runner))?;
    }
    during(phase, wait_for_daemon_socket(client.runner))?;

    let phase = "advertising default route on remote exit";
    during(
        phase,
        super::advertise_default_route(exit.runner, lab.pace(super::ROUTE_ADVERTISE_SLEEP)),
    )?;
    lab.sleep(POST_ADVERTISE_SETTLE);
    Ok(())
}

/// One direct-baseline participant: the identity the signed specs need.
/// Resolved before any mutation, so a missing piece refuses up front.
struct DirectBaselineNode<'a> {
    node_id: &'a str,
    address: &'a str,
    pubkey_hex: &'a str,
}

/// NODES_SPEC / ALLOW_SPEC / ASSIGNMENTS_SPEC of the direct remote-exit
/// baseline.
///
/// Node order is exit, then -- when the topology has a relay/entry node --
/// that node, then the client. The relay joins the baseline as a PLAIN
/// CLIENT: default capabilities (no `with_capabilities`), assigned to the
/// exit, and later enforced with the `client` daemon role. A Relay-role node
/// already derives the client daemon role and plain client capabilities
/// (`daemon_node_role_for_platform` / `product_capabilities_for_platform`),
/// so the plain-client specs are the honest direct-baseline posture for the
/// entry node -- katana-xnet-1280 went FailClosed Permanent partly because
/// the restore left the relay host in its previous relay posture while the
/// scenario claimed the direct baseline was live.
///
/// Topologies without a relay produce byte-identical specs to the pre-E2
/// form: the exit/client entries and the client<->exit allow pairs keep
/// their exact legacy order (pinned by test), so the signed bundle bytes on
/// a two-node topology cannot drift from this refactor.
fn direct_baseline_specs(
    exit: &DirectBaselineNode<'_>,
    relay: Option<DirectBaselineNode<'_>>,
    client: &DirectBaselineNode<'_>,
) -> Result<(String, String, String), String> {
    let mut node_specs = vec![
        NodeSpec::new(exit.node_id, exit.address, WIREGUARD_PORT, exit.pubkey_hex)?
            .with_capabilities(&EXIT_NODE_CAPABILITIES),
    ];
    if let Some(relay) = &relay {
        node_specs.push(NodeSpec::new(
            relay.node_id,
            relay.address,
            WIREGUARD_PORT,
            relay.pubkey_hex,
        )?);
    }
    node_specs.push(NodeSpec::new(
        client.node_id,
        client.address,
        WIREGUARD_PORT,
        client.pubkey_hex,
    )?);
    let nodes_spec = provisioning::nodes_spec(&node_specs)?;

    // The client<->exit pairs come first in the legacy order, then the relay
    // pairs -- a full mesh over the present nodes, without disturbing the
    // bytes a no-relay topology signs.
    let mut allow = AllowSpec::new()
        .allow(client.node_id, exit.node_id)?
        .allow(exit.node_id, client.node_id)?;
    if let Some(relay) = &relay {
        allow = allow
            .allow(client.node_id, relay.node_id)?
            .allow(relay.node_id, client.node_id)?
            .allow(exit.node_id, relay.node_id)?
            .allow(relay.node_id, exit.node_id)?;
    }

    let mut assignments = AssignmentsSpec::new().assign(exit.node_id, None)?;
    if let Some(relay) = &relay {
        assignments = assignments.assign(relay.node_id, Some(exit.node_id))?;
    }
    assignments = assignments.assign(client.node_id, Some(exit.node_id))?;

    Ok((nodes_spec, allow.render()?, assignments.render()?))
}

/// The relay's remote source dir, or a fail-closed error naming the node.
/// Restoring the relay onto the direct baseline must never fall back to
/// another node's source tree -- enforcing the wrong tree would point the
/// restored daemon at the wrong checkout and strand the evidence.
fn relay_src_dir_for_restore<'a>(
    lab: &'a LabContext,
    relay_node_id: &str,
) -> Result<&'a str, String> {
    lab.relay_src_dir.as_deref().ok_or_else(|| {
        format!(
            "direct-baseline restore of relay node {relay_node_id} requires its resolved \
             remote source dir, but none was resolved for this topology"
        )
    })
}

/// The dns-zone distribution targets of the direct baseline: exit, then the
/// relay when present, then the client.
fn dns_zone_targets<'a>(
    relay: Option<&'a super::ScenarioNode<'a>>,
    exit: &'a super::ScenarioNode<'a>,
    client: &'a super::ScenarioNode<'a>,
) -> Vec<(&'a dyn super::NetLeafRunner, &'a str)> {
    let mut targets = vec![(exit.runner, exit.node_id.as_str())];
    if let Some(relay) = relay {
        targets.push((relay.runner, relay.node_id.as_str()));
    }
    targets.push((client.runner, client.node_id.as_str()));
    targets
}

/// Run the server-IP bypass validator and fold its verdicts in.
///
/// Reproduces the shell's two-step conclusion exactly. `no_underlay_leak`
/// requires the client's internet route to run through `rustynet0` *and* the
/// probe's service to be unreachable from the client; `bypass_is_narrow`
/// requires that same service block plus the endpoint's own route staying
/// direct and no unexpected bypass routes existing. The overlap on
/// `probe_service_blocked_from_client` is intentional: it is the observation
/// that separates "the tunnel carries traffic" from "the tunnel is the only
/// thing that carries traffic".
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
            // The exit node is the bypass validator's *probe*: the scenario asks
            // whether the client can still reach a service on the exit's
            // underlay address without going through the tunnel.
            probe_ssh_target: lab.exit_ssh_target.as_str(),
            probe_bind_ip: None,
            missing_evidence_summary: "server-IP bypass validator failed before emitting evidence",
            phase: "validating narrow server-IP bypass and leak resistance on direct \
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
mod tests {
    use super::*;
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;
    use std::path::PathBuf;

    #[allow(unused_imports)]
    use super::super::{ScenarioInputs, ScenarioNode};

    fn baseline_node<'a>(
        node_id: &'a str,
        address: &'a str,
        pubkey_hex: &'a str,
    ) -> DirectBaselineNode<'a> {
        DirectBaselineNode {
            node_id,
            address,
            pubkey_hex,
        }
    }

    fn spec_inputs() -> (String, String, String) {
        ("a".repeat(64), "b".repeat(64), "c".repeat(64))
    }

    /// Golden: a topology WITHOUT a relay produces byte-identical specs to
    /// the pre-E2 two-node form, so the signed bundle bytes on such
    /// topologies cannot drift from this refactor.
    #[test]
    fn direct_baseline_specs_without_a_relay_are_byte_identical_to_legacy() {
        let (exit_pub, client_pub, _unused) = spec_inputs();
        let (nodes, allow, assignments) = direct_baseline_specs(
            &baseline_node("exit-1", "10.0.0.1", &exit_pub),
            None,
            &baseline_node("client-1", "10.0.0.2", &client_pub),
        )
        .expect("two-node specs should build");
        assert_eq!(
            nodes,
            format!(
                "exit-1|10.0.0.1:{WIREGUARD_PORT}|{exit_pub}|anchor,exit_server;\
                 client-1|10.0.0.2:{WIREGUARD_PORT}|{client_pub}"
            ),
            "exit keeps its capabilities; client stays capability-less"
        );
        assert_eq!(allow, "client-1|exit-1;exit-1|client-1");
        assert_eq!(assignments, "exit-1|-;client-1|exit-1");
    }

    /// The relay/entry node joins the direct baseline in the middle: exit,
    /// relay, client node order, a full-mesh ALLOW_SPEC and the relay
    /// ASSIGNED to the exit -- as a PLAIN CLIENT (no capabilities field, the
    /// posture the daemon derives for a Relay-role node on the direct
    /// baseline anyway). katana-xnet-1280's stale-relay restore bug is the
    /// regression this pins.
    #[test]
    fn direct_baseline_specs_include_the_relay_node_in_order_when_present() {
        let (exit_pub, client_pub, relay_pub) = spec_inputs();
        let (nodes, allow, assignments) = direct_baseline_specs(
            &baseline_node("exit-1", "10.0.0.1", &exit_pub),
            Some(baseline_node("relay-1", "10.0.0.3", &relay_pub)),
            &baseline_node("client-1", "10.0.0.2", &client_pub),
        )
        .expect("three-node specs should build");
        assert_eq!(
            nodes,
            format!(
                "exit-1|10.0.0.1:{WIREGUARD_PORT}|{exit_pub}|anchor,exit_server;\
                 relay-1|10.0.0.3:{WIREGUARD_PORT}|{relay_pub};\
                 client-1|10.0.0.2:{WIREGUARD_PORT}|{client_pub}"
            ),
            "the relay entry must sit between exit and client with NO capabilities field"
        );
        assert_eq!(
            allow,
            "client-1|exit-1;exit-1|client-1;\
             client-1|relay-1;relay-1|client-1;\
             exit-1|relay-1;relay-1|exit-1",
            "the legacy client<->exit prefix keeps its order, then the relay pairs complete the mesh"
        );
        assert_eq!(
            assignments, "exit-1|-;relay-1|exit-1;client-1|exit-1",
            "the relay is assigned to the exit like any client, in exit->relay->client order"
        );
    }

    fn lab_for_restore(relay_src_dir: Option<&str>) -> LabContext {
        LabContext {
            ssh_identity_file: PathBuf::from("/tmp/rn-test-identity"),
            ssh_allow_cidrs: "127.0.0.0/8".to_owned(),
            artifact_dir: PathBuf::from("/tmp/rn-test-artifacts"),
            client_ssh_target: "client@host".to_owned(),
            exit_ssh_target: "exit@host".to_owned(),
            relay_ssh_target: Some("relay@host".to_owned()),
            probe_ssh_target: None,
            client_network_id: "client-net".to_owned(),
            exit_network_id: "exit-net".to_owned(),
            relay_network_id: Some("relay-net".to_owned()),
            client_src_dir: "/root/Rustynet".to_owned(),
            exit_src_dir: "/root/Rustynet".to_owned(),
            relay_src_dir: relay_src_dir.map(str::to_owned),
            time_scale: provisioning::TimeScale::Real,
        }
    }

    /// Fail-loud: restoring the relay node without its resolved remote source
    /// dir refuses naming the node, and never falls back to another node's
    /// tree.
    #[test]
    fn relay_restore_without_a_src_dir_fails_closed_naming_the_node() {
        let lab = lab_for_restore(None);
        let err = relay_src_dir_for_restore(&lab, "katana-entry-1-bootstrap")
            .expect_err("a missing relay src dir must fail closed");
        assert!(
            err.contains("katana-entry-1-bootstrap"),
            "the error must name the relay node alias, got: {err}"
        );

        let lab = lab_for_restore(Some("/home/relay/Rustynet"));
        assert_eq!(
            relay_src_dir_for_restore(&lab, "katana-entry-1-bootstrap").expect("present"),
            "/home/relay/Rustynet"
        );
    }

    // ── provision-level pins for the relay-bearing direct baseline ──
    //
    // The spec goldens above pin the SIGNED BYTES; these pin what provision
    // actually DOES to the relay guest: bundles installed, enforced as a
    // PLAIN CLIENT against its OWN source dir, in the exit -> relay -> client
    // order (katana-xnet-1280's stale-relay restore is the regression).

    fn pubkey_stdout() -> String {
        format!("{}=", "A".repeat(43))
    }

    fn direct_provision_runner(extra: Vec<(String, String)>) -> MockLeafRunner {
        let mut stdout_by_match = vec![
            (provisioning::WG_PUB_KEY_PATH.to_owned(), pubkey_stdout()),
            ("is-active".to_owned(), "active".to_owned()),
        ];
        stdout_by_match.extend(extra);
        MockLeafRunner {
            stdout_by_match,
            ..MockLeafRunner::default()
        }
    }

    fn provision_lab(relay_src_dir: Option<&str>) -> LabContext {
        LabContext {
            time_scale: provisioning::TimeScale::Collapsed,
            ..lab_for_restore(relay_src_dir)
        }
    }

    fn provision_inputs<'a>(
        exit: &'a MockLeafRunner,
        relay: &'a MockLeafRunner,
        client: &'a MockLeafRunner,
    ) -> ScenarioInputs<'a> {
        use crate::vm_lab::orchestrator::stage::cross_network::substrate::NatProfileId;
        ScenarioInputs {
            client: ScenarioNode::new(client, "client-1", "10.0.0.2"),
            exit: ScenarioNode::new(exit, "exit-1", "10.0.0.1"),
            relay: Some(ScenarioNode::new(relay, "relay-1", "10.0.0.3")),
            probe: None,
            nat_profile: NatProfileId::parse("baseline_lan").expect("known profile"),
            impairment_profile: String::new(),
        }
    }

    fn enforce_call_index(runner: &MockLeafRunner, node_id: &str) -> Option<usize> {
        runner.recorded().iter().position(|call| {
            let joined = call.join(" ");
            joined.contains("e2e-enforce-host") && joined.contains(&format!("--node-id {node_id}"))
        })
    }

    #[test]
    fn direct_provision_installs_and_enforces_the_relay_as_a_plain_client() {
        // ONE shared transcript for all three nodes: enforce ORDER across
        // nodes (exit -> relay -> client) is only observable this way.
        let shared = direct_provision_runner(vec![("base64 -w 0".to_owned(), "QUFB".to_owned())]);
        let inputs = provision_inputs(&shared, &shared, &shared);
        let lab = provision_lab(Some("/home/relay/Rustynet"));

        provision(&inputs, &lab).expect("a three-node direct provision must succeed");

        let calls: Vec<String> = shared
            .recorded()
            .iter()
            .map(|call| call.join(" "))
            .collect();
        // The relay guest received the baseline's signed state: the
        // assignment bundle AND the traversal bundle.
        for needle in [
            provisioning::ASSIGNMENT_BUNDLE_PATH,
            provisioning::TRAVERSAL_BUNDLE_PATH,
        ] {
            assert!(
                calls.iter().any(|call| call.contains(needle)),
                "the relay guest must receive {needle}: {calls:?}"
            );
        }
        // The relay was enforced as a PLAIN CLIENT against its OWN source
        // dir — never a relay role, never another node's tree.
        let relay_enforce = calls
            .iter()
            .find(|call| call.contains("e2e-enforce-host") && call.contains("--node-id relay-1"))
            .expect("the relay must be enforced");
        assert!(
            relay_enforce.contains("--role client"),
            "the direct baseline enforces the relay as a plain client: {relay_enforce}"
        );
        assert!(
            relay_enforce.contains("--node-id relay-1 --src-dir /home/relay/Rustynet"),
            "the relay enforcement must use the relay's own node id and src dir: {relay_enforce}"
        );
        // Order: exit, then relay, then client (the shell's order — the
        // relay lands on the baseline in the same pass, and a stale-relay
        // restore cannot hide behind a later client-only re-run).
        let exit_at = enforce_call_index(&shared, "exit-1").expect("exit enforced");
        let relay_at = enforce_call_index(&shared, "relay-1").expect("relay enforced");
        let client_at = enforce_call_index(&shared, "client-1").expect("client enforced");
        assert!(
            exit_at < relay_at && relay_at < client_at,
            "enforcement order must be exit, relay, client \
             (exit {exit_at}, relay {relay_at}, client {client_at})"
        );
    }

    /// Each spec must land under its OWN key: NODES_SPEC carries the node
    /// rows (roles included), ASSIGNMENTS_SPEC only `node|exit` pairs.
    /// MUTANT: a call site passes the three specs in the wrong order.
    #[test]
    fn direct_provision_lands_each_spec_under_its_own_key() {
        let shared = direct_provision_runner(vec![("base64 -w 0".to_owned(), "QUFB".to_owned())]);
        let inputs = provision_inputs(&shared, &shared, &shared);
        let lab = provision_lab(Some("/home/relay/Rustynet"));

        provision(&inputs, &lab).expect("a three-node direct provision must succeed");

        let issued: Vec<String> = provisioning::test_support::decoded_writes(&shared)
            .into_iter()
            .filter(|text| text.contains("ASSIGNMENTS_SPEC="))
            .collect();
        assert!(!issued.is_empty(), "no assignment issuance env was written");
        for env in &issued {
            let nodes = env
                .lines()
                .find_map(|l| l.strip_prefix("NODES_SPEC=\""))
                .expect("NODES_SPEC stated");
            let assignments = env
                .lines()
                .find_map(|l| l.strip_prefix("ASSIGNMENTS_SPEC=\""))
                .expect("ASSIGNMENTS_SPEC stated");
            assert!(
                nodes.contains("exit_server"),
                "NODES_SPEC must carry the node rows with roles: {env}"
            );
            assert!(
                !assignments.contains("exit_server") && assignments.contains('|'),
                "ASSIGNMENTS_SPEC must carry only node|exit pairs: {env}"
            );
        }
    }

    /// katana-xnet-1563: the direct baseline (the stage's own provisioning and
    /// the bracket's restore) issues assignments that outlive the refresh
    /// unit's gate. The direct stages finished inside the 120 s the replaced
    /// traversal bundle lived; the stage that restores through here must not
    /// depend on that.
    /// MUTANTS: the key dropped from the helper, the call site back on an
    /// inline env without it.
    #[test]
    fn direct_provision_issues_assignments_that_outlive_the_refresh_gate() {
        let shared = direct_provision_runner(vec![("base64 -w 0".to_owned(), "QUFB".to_owned())]);
        let inputs = provision_inputs(&shared, &shared, &shared);
        let lab = provision_lab(Some("/home/relay/Rustynet"));

        provision(&inputs, &lab).expect("a three-node direct provision must succeed");

        provisioning::test_support::assert_assignment_issue_outlives_refresh_gate(
            &shared,
            "direct baseline provision",
        );
    }

    #[test]
    fn direct_provision_with_a_relay_but_no_src_dir_fails_closed_before_enforcement() {
        let exit = direct_provision_runner(vec![("base64 -w 0".to_owned(), "QUFB".to_owned())]);
        let relay = direct_provision_runner(Vec::new());
        let client = direct_provision_runner(Vec::new());
        let inputs = provision_inputs(&exit, &relay, &client);
        let lab = provision_lab(None);

        let err = provision(&inputs, &lab)
            .expect_err("a relay without its resolved src dir must fail closed");
        assert!(
            err.contains("resolved remote source dir") && err.contains("relay-1"),
            "the error must name the relay and the missing precondition: {err}"
        );
        let relay_calls: Vec<String> = relay.recorded().iter().map(|call| call.join(" ")).collect();
        assert!(
            !relay_calls
                .iter()
                .any(|call| call.contains("e2e-enforce-host")),
            "the relay must never be enforced without its src dir: {relay_calls:?}"
        );
    }
}
