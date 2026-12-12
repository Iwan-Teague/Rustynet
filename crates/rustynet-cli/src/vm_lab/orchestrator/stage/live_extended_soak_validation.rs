#![allow(dead_code)]
use crate::vm_lab::VmGuestPlatform;
use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::StageOutcome;
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::stage::live_lan_toggle_validation::FleetRestorer;
use crate::vm_lab::orchestrator::stage::{
    OrchestrationStage, StageFanout, StageId, desktop_platform_tag,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub struct LiveExtendedSoakValidationStage;

impl OrchestrationStage for LiveExtendedSoakValidationStage {
    fn id(&self) -> StageId {
        StageId::LiveExtendedSoakValidation
    }

    fn name(&self) -> &str {
        "extended_soak"
    }

    fn dependencies(&self) -> &[StageId] {
        &[StageId::LiveMixedTopologyValidation]
    }

    fn applies_to_roles(&self) -> &[NodeRole] {
        &[]
    }

    fn fanout(&self) -> StageFanout {
        StageFanout::Once
    }

    fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
        // The extended soak drives exit + client + entry + aux plus a second
        // client, and the second client is the `extra` node if there is one,
        // else the aux node: four nodes suffice (katana-xnet-1460 passed with
        // exactly client, exit, entry, aux). A smaller topology cannot exercise
        // it — skip rather than fail-closed, matching the two_hop /
        // enrollment-restart incomplete-topology skips. With all roles
        // present, any error below remains a hard fail.
        // Name EVERY missing label in the skip reason (the two_hop per-label
        // rule): the old single text ("lacks the second client") fired for
        // ANY missing role and sent readers hunting for a node the topology
        // never declared. Roles resolve through the shared original-role
        // resolver, so the lan-toggle promotion (aux -> blind_exit,
        // katana-1287/1288) no longer reads as a missing role.
        let mut missing: Vec<String> = ["exit", "client", "entry", "aux"]
            .iter()
            .filter(|label| ssh_params_for_role(ctx, label).is_err())
            .map(|label| format!("no node carries the `{label}` role this soak drives"))
            .collect();
        let second_client_missing = ssh_params_for_second_client(ctx).is_err();
        if second_client_missing {
            missing.push(
                "no node carries the `extra` or `aux` role for the soak's second client".to_owned(),
            );
        }
        let complete = missing.is_empty();
        if !complete {
            return StageOutcome::Skipped(format!(
                "the extended soak needs exit, client, entry and aux nodes (the aux node \
                 doubles as the second client unless an extra node is present) and this run \
                 is missing: {}",
                missing.join("; ")
            ));
        }
        // AQ-256 design D (typed, non-blocking): the soak's lan-toggle substep
        // promotes the aux node to the blind_exit daemon role, which rustynetd
        // refuses while the vxlan substrate's transit attestation is on that
        // node. Without this guard the soak would run its two-hop and
        // exit-handoff substeps (many minutes) and only then fail on the
        // doomed substep, leaving the exit and client fail-closed. The whole
        // stage skips, never just the substep: a soak that silently dropped
        // one of its substeps and still reported Passed would claim coverage
        // it did not run. Decided from the run's substrate record alone,
        // before any ssh/cargo.
        if let Ok(aux) = ssh_params_for_role(ctx, "aux")
            && let Some(skip) =
                crate::vm_lab::orchestrator::stage::substrate_blind_exit_conflict_skip(
                    ctx.substrate_record.as_ref(),
                    &aux.alias,
                    "the extended soak's lan-toggle substep",
                )
        {
            return skip;
        }
        // AUX-RESTORE (katana-xnet-1575): every completed soak ran its
        // lan_toggle substep, whose binary issues NARROWED signed
        // assignment/traversal/dns-zone bundles, and its reboot_recovery
        // substep re-applies narrowed bundles by re-running the two-hop check
        // at boot. Nothing else restores the fleet, so the next fleet-wide
        // consumer (the chaos stage's zone refresh) fails closed against the
        // narrowed state. The restore therefore runs here, AFTER the whole
        // soak chain (a restore inside or before the chain would be narrowed
        // again by the later substeps), through
        // `chain_then_restore`: only a PASSING soak restores (a restore is
        // never run against a mid-scenario fleet — its live roles there are
        // unknown, and minting against them is the xnet-186 brick class), and
        // a failed restore fails this stage — never a pass.
        //
        // The role snapshot is NOT trusted as the mint source: the LAN-toggle
        // VALIDATION stage reconciles its candidate's snapshot role to
        // BlindExit, but the soak then drives that same node as its second
        // client (four-guest shape) and its last operation leaves the daemon
        // holding role `client`. The live-role wrapper
        // (`restore_fleet_signed_state_from_live_roles`) probes the LIVE
        // daemon role of every reachable blind-exit candidate before the
        // restore and applies the needed role overrides TEMPORARILY, only
        // around the restore call: later stages keep seeing exactly the
        // pre-soak snapshot.
        chain_then_restore(
            ctx,
            self.name(),
            &|ctx| {
                clear_stale_soak_substep_reports(&ctx.report_dir)
                    .and_then(|()| run_extended_soak(ctx))
                    .and_then(|()| write_soak_report(&ctx.report_dir))
                    .and_then(|()| verify_report_artifact(&ctx.report_dir))
            },
            &crate::vm_lab::orchestrator::stage::live_lan_toggle_validation::
                restore_fleet_signed_state_from_live_roles,
        )
    }
}

/// AUX-RESTORE (katana-xnet-1575): run the soak chain, restore the fleet's
/// signed state ONLY when the whole chain passed, and compose both with the
/// pure [`soak_outcome_after_restore`]. A seam so every wiring property
/// below is pinned by behaviour (the tests pass doubles) instead of by
/// reading this file's text:
/// - the restore is never evaluated for a failed chain, and the chain's own
///   error survives verbatim;
/// - a failed restore after a passing chain fails the stage with the
///   reviewed prefix plus the restore's own text — never dropped, never a
///   pass, never a skip.
fn chain_then_restore(
    ctx: &mut OrchestrationContext,
    stage_name: &str,
    chain: &dyn Fn(&OrchestrationContext) -> Result<(), String>,
    restore: FleetRestorer<'_>,
) -> StageOutcome {
    match chain(ctx) {
        Err(err) => StageOutcome::Failed(err),
        Ok(()) => {
            let restore_result = restore(ctx, stage_name);
            soak_outcome_after_restore(Ok(()), restore_result)
        }
    }
}

/// AUX-RESTORE (katana-xnet-1575): compose the soak result with the mandatory
/// post-soak fleet signed-state restore. Fail-closed in both directions: a
/// failed soak keeps its own error verbatim (the restore is skipped, never
/// run, so it cannot mask or replace the soak failure), and a failed restore
/// fails the stage even when the soak itself passed.
fn soak_outcome_after_restore(
    soak: Result<(), String>,
    restore: Result<(), String>,
) -> StageOutcome {
    match soak {
        Err(err) => StageOutcome::Failed(err),
        Ok(()) => match restore {
            Ok(()) => StageOutcome::Passed,
            Err(err) => StageOutcome::Failed(format!(
                "soak passed but the fleet-wide signed-state restore failed: {err}"
            )),
        },
    }
}

/// QH-83: the soak's pass witness is the soak's OWN report, a manifest naming
/// every substep and the report each one wrote.
///
/// It used to be `live_linux_reboot_recovery_report.json`, the report of the
/// soak's FINAL substep, checked for presence only. That witness says "the
/// last binary wrote a file"; it does not name the soak, says nothing about
/// the three substeps before it, and a file of that name left in the report
/// directory by an earlier invocation satisfied it. The manifest is written
/// only after every substep returned success AND every substep report exists
/// and is non-empty, and the substep reports are cleared before the first
/// substep runs so none can be inherited.
const SOAK_REPORT_RELATIVE: &str = "extended_soak_report.json";

/// The soak's substeps in execution order: manifest name and the report file
/// (relative to the report dir) the substep binary writes via `--report-path`.
const SOAK_SUBSTEPS: [(&str, &str); 4] = [
    (
        "pre_reboot_two_hop",
        "live_linux_two_hop_soak_pre_reboot_report.json",
    ),
    ("exit_handoff", "live_linux_exit_handoff_soak_report.json"),
    ("lan_toggle", "live_linux_lan_toggle_soak_report.json"),
    ("reboot_recovery", "live_linux_reboot_recovery_report.json"),
];

/// Remove every substep report a previous invocation may have left in this
/// report directory. A report that cannot be removed fails the stage: the
/// manifest could otherwise list a file this run did not write.
fn clear_stale_soak_substep_reports(report_dir: &Path) -> Result<(), String> {
    for (name, relative) in SOAK_SUBSTEPS {
        let path = report_dir.join(relative);
        if let Err(err) = std::fs::remove_file(&path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!(
                "extended soak: stale {name} report {} could not be cleared before the soak: {err}",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Size of one substep's report, or why it is not evidence.
fn soak_substep_report_len(report_dir: &Path, name: &str, relative: &str) -> Result<u64, String> {
    let path = report_dir.join(relative);
    match std::fs::metadata(&path) {
        Ok(meta) if meta.is_file() && meta.len() > 0 => Ok(meta.len()),
        Ok(_) => Err(format!(
            "extended soak substep {name}: report {relative} is not a non-empty regular file"
        )),
        Err(err) => Err(format!(
            "extended soak substep {name}: report {relative} missing or unreadable: {err}"
        )),
    }
}

/// Write the soak manifest. Called only after every substep binary returned
/// success; refuses when any substep's own report is absent or empty.
fn write_soak_report(report_dir: &Path) -> Result<(), String> {
    let mut substeps = Vec::new();
    for (name, relative) in SOAK_SUBSTEPS {
        let bytes = soak_substep_report_len(report_dir, name, relative)?;
        substeps.push(serde_json::json!({
            "name": name,
            "status": "pass",
            "report": relative,
            "report_bytes": bytes,
        }));
    }
    let payload = serde_json::json!({
        "schema_version": 1,
        "mode": "extended_soak",
        "status": "pass",
        "substeps": substeps,
    });
    let body = serde_json::to_string_pretty(&payload)
        .map_err(|err| format!("serialise extended soak report failed: {err}"))?;
    let path = report_dir.join(SOAK_REPORT_RELATIVE);
    std::fs::write(&path, body)
        .map_err(|err| format!("write extended soak report {}: {err}", path.display()))
}

/// Content check behind the soak's PASS: the manifest must be the soak's
/// report (`mode`), say `pass`, list exactly [`SOAK_SUBSTEPS`] in order each
/// with status `pass`, and every listed substep report must still be a
/// non-empty file. Presence of the manifest alone proves nothing.
fn verify_report_artifact(report_dir: &Path) -> Result<(), String> {
    let path = report_dir.join(SOAK_REPORT_RELATIVE);
    let raw = std::fs::read_to_string(&path).map_err(|err| {
        format!(
            "extended soak witness artifact {SOAK_REPORT_RELATIVE} missing or unreadable: {err}"
        )
    })?;
    let value: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
        format!("extended soak witness artifact {SOAK_REPORT_RELATIVE} is not valid JSON: {err}")
    })?;
    let field = |key: &str| value.get(key).and_then(|v| v.as_str()).unwrap_or_default();
    if field("mode") != "extended_soak" || field("status") != "pass" {
        return Err(format!(
            "extended soak witness artifact {SOAK_REPORT_RELATIVE} is not a passing extended_soak report (mode={:?}, status={:?})",
            field("mode"),
            field("status")
        ));
    }
    let listed: Vec<(String, String, String)> = value
        .get("substeps")
        .and_then(|v| v.as_array())
        .map(|entries| {
            entries
                .iter()
                .map(|entry| {
                    let text = |key: &str| {
                        entry
                            .get(key)
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_owned()
                    };
                    (text("name"), text("status"), text("report"))
                })
                .collect()
        })
        .unwrap_or_default();
    let expected: Vec<(String, String, String)> = SOAK_SUBSTEPS
        .iter()
        .map(|(name, relative)| {
            (
                (*name).to_owned(),
                "pass".to_owned(),
                (*relative).to_owned(),
            )
        })
        .collect();
    if listed != expected {
        return Err(format!(
            "extended soak witness artifact {SOAK_REPORT_RELATIVE} does not list every substep as passed, in order: got {listed:?}"
        ));
    }
    for (name, relative) in SOAK_SUBSTEPS {
        soak_substep_report_len(report_dir, name, relative)?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ResolvedParams {
    alias: String,
    host: String,
    user: String,
    identity_file: PathBuf,
    known_hosts: PathBuf,
}

fn run_extended_soak(ctx: &OrchestrationContext) -> Result<(), String> {
    let exit = ssh_params_for_role(ctx, "exit")?;
    let client = ssh_params_for_role(ctx, "client")?;
    let entry = ssh_params_for_role(ctx, "entry")?;
    let aux = ssh_params_for_role(ctx, "aux")?;
    let second_client = ssh_params_for_second_client(ctx)?;

    let identity_file = exit.identity_file.to_string_lossy().into_owned();
    let known_hosts = exit.known_hosts.to_string_lossy().into_owned();
    // QH-57: refuse the 0.0.0.0/0 substitute this fallback used to inject.
    // The soak spawns two_hop / exit-handoff / lan-toggle / reboot subchecks
    // that ENFORCE this value onto nodes, and a default-route management
    // CIDR is exactly the wedge class QH-57 documents. Fail closed instead.
    let ssh_allow_cidrs = soak_ssh_allow_cidrs(&ctx.ssh_allow_cidrs)?;

    // QH-09: each substep's binary writes its own complete log via --log-path;
    // thread that path into the failure formatter so a clipped summary names
    // the unclipped sidecar instead of reading as evidence loss.
    let two_hop_pre_log = ctx
        .report_dir
        .join("live_linux_two_hop_soak_pre_reboot.log")
        .to_string_lossy()
        .into_owned();
    let exit_handoff_log = ctx
        .report_dir
        .join("live_linux_exit_handoff_soak.log")
        .to_string_lossy()
        .into_owned();
    let lan_toggle_log = ctx
        .report_dir
        .join("live_linux_lan_toggle_soak.log")
        .to_string_lossy()
        .into_owned();
    let reboot_recovery_log = ctx
        .report_dir
        .join("live_linux_reboot_recovery.log")
        .to_string_lossy()
        .into_owned();

    run_substep(
        "extended_soak pre-reboot two-hop",
        cargo_bin_command(
            "live_linux_two_hop_test",
            vec![
                "--ssh-identity-file".to_owned(),
                identity_file.clone(),
                "--known-hosts".to_owned(),
                known_hosts.clone(),
                "--final-exit-host".to_owned(),
                target(&exit),
                "--final-exit-node-id".to_owned(),
                node_id_for_alias(ctx, &exit.alias)?,
                "--client-host".to_owned(),
                target(&client),
                "--client-node-id".to_owned(),
                node_id_for_alias(ctx, &client.alias)?,
                "--entry-host".to_owned(),
                target(&entry),
                "--entry-node-id".to_owned(),
                node_id_for_alias(ctx, &entry.alias)?,
                "--second-client-host".to_owned(),
                target(&second_client),
                "--second-client-node-id".to_owned(),
                node_id_for_alias(ctx, &second_client.alias)?,
                "--ssh-allow-cidrs".to_owned(),
                ssh_allow_cidrs.clone(),
                "--report-path".to_owned(),
                ctx.report_dir
                    .join("live_linux_two_hop_soak_pre_reboot_report.json")
                    .to_string_lossy()
                    .into_owned(),
                "--log-path".to_owned(),
                two_hop_pre_log.clone(),
            ],
        ),
        &two_hop_pre_log,
    )?;

    run_substep(
        "extended_soak exit handoff",
        cargo_bin_command(
            "live_linux_exit_handoff_test",
            vec![
                "--platform".to_owned(),
                platform_for_node(ctx, &exit.alias)?.to_owned(),
                "--ssh-identity-file".to_owned(),
                identity_file.clone(),
                "--known-hosts".to_owned(),
                known_hosts.clone(),
                "--exit-a-host".to_owned(),
                target(&exit),
                "--exit-a-node-id".to_owned(),
                node_id_for_alias(ctx, &exit.alias)?,
                "--client-host".to_owned(),
                target(&client),
                "--client-node-id".to_owned(),
                node_id_for_alias(ctx, &client.alias)?,
                "--exit-b-host".to_owned(),
                target(&entry),
                "--exit-b-node-id".to_owned(),
                node_id_for_alias(ctx, &entry.alias)?,
                "--ssh-allow-cidrs".to_owned(),
                ssh_allow_cidrs.clone(),
                "--switch-iteration".to_owned(),
                "60".to_owned(),
                "--monitor-iterations".to_owned(),
                "180".to_owned(),
                "--report-path".to_owned(),
                ctx.report_dir
                    .join("live_linux_exit_handoff_soak_report.json")
                    .to_string_lossy()
                    .into_owned(),
                "--log-path".to_owned(),
                exit_handoff_log.clone(),
                "--monitor-log".to_owned(),
                ctx.report_dir
                    .join("live_linux_exit_handoff_soak_monitor.log")
                    .to_string_lossy()
                    .into_owned(),
            ],
        ),
        &exit_handoff_log,
    )?;

    run_substep(
        "extended_soak lan toggle",
        cargo_bin_command(
            "live_linux_lan_toggle_test",
            vec![
                "--platform".to_owned(),
                platform_for_node(ctx, &exit.alias)?.to_owned(),
                "--ssh-identity-file".to_owned(),
                identity_file.clone(),
                "--exit-host".to_owned(),
                target(&exit),
                "--exit-node-id".to_owned(),
                node_id_for_alias(ctx, &exit.alias)?,
                "--client-host".to_owned(),
                target(&client),
                "--client-node-id".to_owned(),
                node_id_for_alias(ctx, &client.alias)?,
                "--blind-exit-host".to_owned(),
                target(&aux),
                "--blind-exit-node-id".to_owned(),
                node_id_for_alias(ctx, &aux.alias)?,
                "--ssh-allow-cidrs".to_owned(),
                ssh_allow_cidrs.clone(),
                "--report-path".to_owned(),
                ctx.report_dir
                    .join("live_linux_lan_toggle_soak_report.json")
                    .to_string_lossy()
                    .into_owned(),
                "--log-path".to_owned(),
                lan_toggle_log.clone(),
            ],
        ),
        &lan_toggle_log,
    )?;

    run_substep(
        "extended_soak reboot recovery",
        cargo_bin_command(
            "live_linux_reboot_recovery_test",
            vec![
                "--ssh-identity-file".to_owned(),
                identity_file,
                "--known-hosts".to_owned(),
                known_hosts,
                "--exit-host".to_owned(),
                target(&exit),
                "--exit-node-id".to_owned(),
                node_id_for_alias(ctx, &exit.alias)?,
                "--client-host".to_owned(),
                target(&client),
                "--client-node-id".to_owned(),
                node_id_for_alias(ctx, &client.alias)?,
                "--entry-host".to_owned(),
                target(&entry),
                "--entry-node-id".to_owned(),
                node_id_for_alias(ctx, &entry.alias)?,
                "--second-client-host".to_owned(),
                target(&second_client),
                "--second-client-node-id".to_owned(),
                node_id_for_alias(ctx, &second_client.alias)?,
                "--ssh-allow-cidrs".to_owned(),
                ssh_allow_cidrs,
                SOAK_REBOOT_TWO_HOP_ARGS[0].to_owned(),
                SOAK_REBOOT_TWO_HOP_ARGS[1].to_owned(),
                "--report-path".to_owned(),
                ctx.report_dir
                    .join("live_linux_reboot_recovery_report.json")
                    .to_string_lossy()
                    .into_owned(),
                "--log-path".to_owned(),
                reboot_recovery_log.clone(),
            ],
        ),
        &reboot_recovery_log,
    )
}

/// The soak always drives its full topology (four or five nodes), so its reboot-recovery
/// substep REQUIRES the nested two-hop sub-checks: the binary then refuses an
/// incomplete two-hop topology up front and can only report them `pass` or
/// `fail`. Without the declaration a dropped entry / second-client argument
/// would silently turn both sub-checks into `skipped` inside a passing soak.
const SOAK_REBOOT_TWO_HOP_ARGS: [&str; 2] = ["--two-hop", "required"];

fn cargo_bin_command(bin: &str, extra_args: Vec<String>) -> Command {
    let mut command = Command::new("cargo");
    // `--features vm-lab` for the same two reasons as every sibling stage
    // launcher: a stage bin carrying `required-features = ["vm-lab"]` is
    // otherwise REFUSED outright (`error: target … requires the features`,
    // exit 101), and the orchestrator itself is a `vm-lab` build, so shelling
    // out with a different feature set makes cargo rebuild the crate in that
    // second configuration mid-run instead of reusing what is already built.
    command.args([
        "run",
        "--quiet",
        "-p",
        "rustynet-cli",
        "--features",
        "vm-lab",
        "--bin",
        bin,
        "--",
    ]);
    command.args(extra_args);
    command
}

fn run_substep(label: &str, mut command: Command, full_log: &str) -> Result<(), String> {
    match command.output() {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => Err(format_substep_failure(label, &output, Some(full_log))),
        Err(err) => Err(format!("{label}: invocation failed: {err}")),
    }
}

fn format_substep_failure(label: &str, output: &Output, full_log: Option<&str>) -> String {
    // Was: stdout only when stderr is empty. That is not enough — the guest's
    // cause arrives on stdout while the wrapper's terse message goes to
    // stderr, so a non-empty stderr (the common case) hid the cause. Surface
    // both; see `format_stage_binary_failure`. QH-09: the substep binary's own
    // complete log (--log-path) is named when the summary is clipped, so the
    // disclosure never reads as evidence loss.
    crate::vm_lab::orchestrator::stage::format_stage_binary_failure_with_log(
        label,
        output.status,
        &output.stdout,
        &output.stderr,
        full_log,
    )
}

fn target(params: &ResolvedParams) -> String {
    format!("{}@{}", params.user, params.host)
}

fn node_id_for_alias(ctx: &OrchestrationContext, alias: &str) -> Result<String, String> {
    ctx.node_ids
        .get(alias)
        .cloned()
        .ok_or_else(|| format!("{alias}: node_id not found"))
}

/// The platform label fed to the soak substep binaries' `--platform` argv
/// (audit I3): desktop platforms tag through the shared exhaustive
/// [`desktop_platform_tag`]; a missing adapter or a never-hosted platform is
/// an `Err` propagated into the substep failure — never a silent `linux`
/// stamp.
fn platform_for_node(ctx: &OrchestrationContext, alias: &str) -> Result<&'static str, String> {
    let adapter = ctx
        .adapters
        .get(alias)
        .ok_or_else(|| format!("{alias}: no adapter for platform labelling"))?;
    desktop_platform_tag(adapter.platform(), "extended-soak validation")
}

fn ssh_params_for_role(ctx: &OrchestrationContext, label: &str) -> Result<ResolvedParams, String> {
    // Shared original-role resolver (katana-1287/1288): when the lan-toggle
    // stage promoted the aux/extra node to `blind_exit`, the original label
    // still resolves to that node, so the soak runs instead of skipping.
    let alias = crate::vm_lab::orchestrator::context::resolve_role_alias(
        &ctx.assignments,
        &ctx.role_rewrites,
        label,
    )
    .map_err(|reason| format!("extended_soak: {reason}"))?;
    let adapter = ctx
        .adapters
        .get(alias.as_str())
        .ok_or_else(|| format!("no adapter for {alias} (role '{label}')"))?;
    let params = adapter
        .ssh_connection_params()
        .ok_or_else(|| format!("{alias} ({label}): no SSH connection params available"))?;
    let user = params.user.unwrap_or_else(|| {
        match adapter.platform() {
            VmGuestPlatform::Linux => "root",
            VmGuestPlatform::Macos => "admin",
            VmGuestPlatform::Windows => "administrator",
            _ => "root",
        }
        .to_owned()
    });
    Ok(ResolvedParams {
        alias,
        host: params.host,
        user,
        identity_file: params.identity_file,
        known_hosts: params.known_hosts,
    })
}

fn ssh_params_for_second_client(ctx: &OrchestrationContext) -> Result<ResolvedParams, String> {
    for label in ["extra", "aux"] {
        if let Ok(params) = ssh_params_for_role(ctx, label) {
            return Ok(params);
        }
    }
    Err("extended_soak requires an aux or extra node for second-client checks".to_owned())
}

/// QH-57: the soak's subchecks enforce this value onto live nodes, so an
/// empty run context must fail the stage rather than degrade to 0.0.0.0/0.
/// Unit-testable on purpose - deleting the rejection must fail a test.
fn soak_ssh_allow_cidrs(ctx_value: &str) -> Result<String, String> {
    let value = ctx_value.trim();
    if value.is_empty() {
        return Err("extended soak requires the run's management CIDRs \
             (ctx.ssh_allow_cidrs is empty); refusing the 0.0.0.0/0 \
             substitute that wedges full-tunnel nodes (QH-57)"
            .to_owned());
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn soak_ssh_allow_cidrs_refuses_the_default_route_substitute() {
        // Deleting the rejection and restoring the old 0.0.0.0/0 fallback
        // must fail this test: the soak's subchecks enforce the value onto
        // live nodes (QH-57).
        let err = super::soak_ssh_allow_cidrs("").expect_err("empty ctx must fail closed");
        assert!(err.contains("0.0.0.0/0"));
        assert_eq!(
            super::soak_ssh_allow_cidrs("192.168.64.0/24").as_deref(),
            Ok("192.168.64.0/24")
        );
    }

    /// AUX-RESTORE (katana-xnet-1575) witness: a restore failure after a
    /// PASSING soak must fail the stage — never a pass that leaves the
    /// fleet's signed assignment state narrowed to the lan-toggle trio
    /// while the next fleet-wide consumer names the fourth node.
    #[test]
    fn a_failed_restore_fails_a_passed_soak() {
        let outcome = super::soak_outcome_after_restore(
            Ok(()),
            Err(
                "signed-state restore (assignment+traversal pair): exit alias mint failed"
                    .to_owned(),
            ),
        );
        match &outcome {
            StageOutcome::Failed(reason) => {
                assert!(
                    reason.contains("soak passed but the fleet-wide signed-state restore failed")
                        && reason.contains("assignment+traversal pair"),
                    "the failure must name both the restore and the step: {reason}"
                );
            }
            other => panic!("a failed restore after a pass must fail the stage: {other:?}"),
        }
        assert!(outcome.is_blocking(), "the restore failure must block");
    }

    /// The restore must never mask a soak failure, and it must not run after
    /// one: a restore against a mid-scenario fleet would mint from a snapshot
    /// the soak's binaries may still be mutating. The soak's own error
    /// survives verbatim.
    #[test]
    fn a_failed_soak_keeps_its_own_error_and_skips_the_restore() {
        let outcome = super::soak_outcome_after_restore(
            Err("extended soak lan toggle: live_linux_lan_toggle_test exited 1".to_owned()),
            Err("restore must never be consulted".to_owned()),
        );
        match &outcome {
            StageOutcome::Failed(reason) => assert_eq!(
                reason, "extended soak lan toggle: live_linux_lan_toggle_test exited 1",
                "the soak's own error must survive verbatim, restore dropped: {reason}"
            ),
            other => panic!("a failed soak must fail with its own error: {other:?}"),
        }
    }

    /// Both green is the only pass.
    #[test]
    fn a_passed_soak_with_a_passed_restore_passes() {
        assert_eq!(
            super::soak_outcome_after_restore(Ok(()), Ok(())),
            StageOutcome::Passed
        );
    }

    /// Source witness (v2): execute() must route the whole soak chain through
    /// `chain_then_restore` with the LIVE-ROLE restore wrapper — never the
    /// snapshot-trusting bare restorer. Routed through
    /// `implementation_source_slice` so this test module cannot match its own
    /// text; the needles live in production code only. The paren needle
    /// (`restore_fleet_signed_state(`) distinguishes the bare v1 restorer
    /// from the `_from_live_roles` wrapper this fix wires in.
    #[test]
    fn the_restore_is_wired_after_the_whole_soak_chain() {
        let source = crate::vm_lab::implementation_source_slice(include_str!(
            "live_extended_soak_validation.rs"
        ))
        .expect("the soak stage's implementation source must slice");
        let chain_call = source
            .find("chain_then_restore(")
            .expect("execute must route the soak chain through chain_then_restore");
        let restore_needle = "restore_fleet_signed_state_from_live_roles";
        let live_restore = source[chain_call..]
            .find(restore_needle)
            .map(|offset| chain_call + offset)
            .expect("the live-role restore wrapper must stay wired in execute");
        assert!(
            live_restore > chain_call,
            "the restore argument must be part of the chain_then_restore call"
        );
        // The bare snapshot-trusting restorer must be gone from this stage's
        // production source entirely.
        assert!(
            !source.contains("restore_fleet_signed_state("),
            "the soak stage must never call the bare restore_fleet_signed_state directly"
        );
        // The wiring window must name THIS stage's restorer argument with the
        // stage's own name reaching the call (the dns-zone distribution
        // evidence names the calling stage).
        let call_window = &source[chain_call..(chain_call + 700).min(source.len())];
        assert!(
            call_window.contains("self.name()"),
            "the restore must be labelled with this stage's own name: {call_window:?}"
        );
        assert!(
            call_window.contains("verify_report_artifact(&ctx.report_dir))"),
            "the whole soak chain (clear, run, write, verify) must stay inside the seam"
        );
    }

    use crate::vm_lab::orchestrator::context::OrchestrationContext as ChainTestContext;
    use crate::vm_lab::orchestrator::error::StageOutcome as ChainTestOutcome;

    /// Behaviour pin: a passing chain restores exactly once, with THIS
    /// stage's name, and both green is a pass.
    #[test]
    fn chain_then_restore_restores_once_after_a_passing_chain() {
        let mut ctx = ChainTestContext::new(
            std::vec::Vec::new(),
            std::path::PathBuf::from("chain-then-restore-test"),
            "net".to_owned(),
        );
        let calls = std::cell::Cell::new(0usize);
        let stage_seen = std::cell::RefCell::new(String::new());
        let outcome = super::chain_then_restore(
            &mut ctx,
            "extended_soak",
            &|_ctx| Ok(()),
            &|_ctx: &mut ChainTestContext, stage: &str| {
                calls.set(calls.get() + 1);
                *stage_seen.borrow_mut() = stage.to_owned();
                Ok(())
            },
        );
        assert_eq!(outcome, ChainTestOutcome::Passed);
        assert_eq!(calls.get(), 1);
        assert_eq!(&*stage_seen.borrow(), "extended_soak");
    }

    /// Reviewer extra: the stage name reaching the restore is whatever the
    /// CALLER passes, not a literal that happens to equal another test's
    /// value, and the chain runs exactly once before the restore.
    #[test]
    fn chain_then_restore_forwards_a_distinct_caller_stage_name_after_one_chain_run() {
        let mut ctx = ChainTestContext::new(
            std::vec::Vec::new(),
            std::path::PathBuf::from("chain-then-restore-test"),
            "net".to_owned(),
        );
        let order = std::cell::RefCell::new(Vec::<String>::new());
        let outcome = super::chain_then_restore(
            &mut ctx,
            "a_distinct_stage_name_for_the_seam",
            &|_ctx| {
                order.borrow_mut().push("chain".to_owned());
                Ok(())
            },
            &|_ctx: &mut ChainTestContext, stage: &str| {
                order.borrow_mut().push(format!("restore:{stage}"));
                Ok(())
            },
        );
        assert_eq!(outcome, ChainTestOutcome::Passed);
        assert_eq!(
            *order.borrow(),
            vec![
                "chain".to_owned(),
                "restore:a_distinct_stage_name_for_the_seam".to_owned()
            ]
        );
    }

    /// Behaviour pin: a failing chain fails with its own error VERBATIM and
    /// the restore is never consulted (a restore against a mid-scenario
    /// fleet would mint from a snapshot the soak's binaries may still be
    /// mutating).
    #[test]
    fn chain_then_restore_never_restores_after_a_failing_chain() {
        let mut ctx = ChainTestContext::new(
            std::vec::Vec::new(),
            std::path::PathBuf::from("chain-then-restore-test"),
            "net".to_owned(),
        );
        let calls = std::cell::Cell::new(0usize);
        let outcome = super::chain_then_restore(
            &mut ctx,
            "extended_soak",
            &|_ctx| Err("extended soak lan toggle: exited 1".to_owned()),
            &|_ctx: &mut ChainTestContext, _stage: &str| {
                calls.set(calls.get() + 1);
                Ok(())
            },
        );
        match &outcome {
            ChainTestOutcome::Failed(reason) => assert_eq!(
                reason, "extended soak lan toggle: exited 1",
                "the chain's own error must survive verbatim: {reason}"
            ),
            other => panic!("a failed chain must fail the stage: {other:?}"),
        }
        assert_eq!(calls.get(), 0, "a failed chain must never restore");
    }

    /// Behaviour pin: a restore that fails after a passing chain fails the
    /// stage with the reviewed prefix plus the restore's own text.
    #[test]
    fn chain_then_restore_fails_a_passing_chain_when_the_restore_fails() {
        let mut ctx = ChainTestContext::new(
            std::vec::Vec::new(),
            std::path::PathBuf::from("chain-then-restore-test"),
            "net".to_owned(),
        );
        let outcome = super::chain_then_restore(
            &mut ctx,
            "extended_soak",
            &|_ctx| Ok(()),
            &|_ctx: &mut ChainTestContext, _stage: &str| Err("verifier key mismatch".to_owned()),
        );
        match &outcome {
            ChainTestOutcome::Failed(reason) => {
                assert!(
                    reason.contains("soak passed but the fleet-wide signed-state restore failed")
                        && reason.contains("verifier key mismatch"),
                    "the failure must name the restore and its own text: {reason}"
                );
            }
            other => panic!("a failed restore must fail the stage: {other:?}"),
        }
        assert!(outcome.is_blocking());
    }

    use super::*;

    #[test]
    fn stage_id_is_extended_soak() {
        assert_eq!(
            LiveExtendedSoakValidationStage.id(),
            StageId::LiveExtendedSoakValidation
        );
    }

    #[test]
    fn stage_name_matches_legacy_logical_stage() {
        assert_eq!(LiveExtendedSoakValidationStage.name(), "extended_soak");
    }

    #[test]
    fn depends_on_mixed_topology() {
        assert_eq!(
            LiveExtendedSoakValidationStage.dependencies(),
            &[StageId::LiveMixedTopologyValidation]
        );
    }

    #[test]
    fn fanout_is_once() {
        assert_eq!(LiveExtendedSoakValidationStage.fanout(), StageFanout::Once);
    }

    #[test]
    fn live_extended_soak_declared_witness_matches_its_artifact_path() {
        // QH-83: the catalog row must declare exactly the artifact the pass
        // verdict is verified against, so the runner's witness check and the
        // stage's own fatality cannot drift apart.
        use crate::vm_lab::orchestrator::stage::StageEvidence;
        assert_eq!(
            StageId::LiveExtendedSoakValidation.evidence(),
            StageEvidence::File(SOAK_REPORT_RELATIVE)
        );
        // The soak's witness is its own report, never a substep's and never
        // another stage's (the reboot-recovery stage declares its own file).
        assert_eq!(SOAK_REPORT_RELATIVE, "extended_soak_report.json");
        assert!(
            SOAK_SUBSTEPS
                .iter()
                .all(|(_, relative)| *relative != SOAK_REPORT_RELATIVE)
        );
        assert_ne!(
            StageId::LiveExtendedSoakValidation.evidence(),
            StageId::LiveRebootRecoveryValidation.evidence()
        );
    }

    fn soak_witness_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "soak_witness_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// The old witness was the FINAL substep's report, presence only. With
    /// just that file in the directory the soak must not be able to pass.
    /// MUTANT: restore the presence check on
    /// `live_linux_reboot_recovery_report.json` and this test fails.
    #[test]
    fn the_final_substep_report_alone_is_not_a_soak_witness() {
        let dir = soak_witness_dir("final_only");
        std::fs::write(
            dir.join("live_linux_reboot_recovery_report.json"),
            b"{\"status\":\"pass\"}",
        )
        .expect("write reboot report");
        let err = super::write_soak_report(&dir)
            .expect_err("three substep reports are missing: no manifest");
        assert!(err.contains("pre_reboot_two_hop"), "{err}");
        assert!(!dir.join(SOAK_REPORT_RELATIVE).exists());
        let err = super::verify_report_artifact(&dir).expect_err("no manifest, no pass");
        assert!(err.contains(SOAK_REPORT_RELATIVE), "{err}");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// The real PASS path, and what breaks it: every substep report present
    /// gives a manifest that verifies; an empty or later-removed substep
    /// report, a manifest that drops, reorders or fails a substep, or one that
    /// is not the soak's report, do not.
    #[test]
    fn the_soak_manifest_passes_only_with_every_substep_report() {
        let dir = soak_witness_dir("manifest");
        for (_, relative) in SOAK_SUBSTEPS {
            std::fs::write(dir.join(relative), b"{\"status\":\"pass\"}").expect("substep report");
        }
        super::write_soak_report(&dir).expect("all four substep reports present");
        super::verify_report_artifact(&dir).expect("a complete manifest is a pass witness");
        let manifest = std::fs::read_to_string(dir.join(SOAK_REPORT_RELATIVE)).expect("manifest");
        for (name, relative) in SOAK_SUBSTEPS {
            assert!(
                manifest.contains(name) && manifest.contains(relative),
                "{manifest}"
            );
        }

        // A substep report that vanished or was truncated after the manifest.
        std::fs::write(dir.join(SOAK_SUBSTEPS[1].1), b"").expect("truncate");
        let err = super::verify_report_artifact(&dir).expect_err("empty substep report");
        assert!(err.contains("exit_handoff"), "{err}");
        assert!(
            super::write_soak_report(&dir).is_err(),
            "an empty report is not evidence"
        );
        std::fs::write(dir.join(SOAK_SUBSTEPS[1].1), b"{}").expect("restore");

        // Tampered manifests.
        let good: serde_json::Value = serde_json::from_str(&manifest).expect("json");
        let mut dropped = good.clone();
        dropped["substeps"].as_array_mut().expect("array").remove(2);
        let mut failed = good.clone();
        failed["substeps"][0]["status"] = serde_json::json!("fail");
        let mut skipped = good.clone();
        skipped["substeps"][3]["status"] = serde_json::json!("skipped");
        let mut reordered = good.clone();
        reordered["substeps"]
            .as_array_mut()
            .expect("array")
            .swap(0, 1);
        let mut wrong_mode = good.clone();
        wrong_mode["mode"] = serde_json::json!("live_linux_reboot_recovery");
        let mut not_pass = good.clone();
        not_pass["status"] = serde_json::json!("fail");
        for (label, tampered) in [
            ("dropped substep", dropped),
            ("failed substep", failed),
            ("skipped substep", skipped),
            ("reordered substeps", reordered),
            ("another stage's report", wrong_mode),
            ("failing soak", not_pass),
        ] {
            std::fs::write(dir.join(SOAK_REPORT_RELATIVE), tampered.to_string()).expect("write");
            assert!(
                super::verify_report_artifact(&dir).is_err(),
                "{label} must not verify"
            );
        }
        std::fs::write(dir.join(SOAK_REPORT_RELATIVE), b"not json").expect("write");
        assert!(super::verify_report_artifact(&dir).is_err());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// Substep reports left by an earlier invocation in the same report
    /// directory are removed before the soak runs, so the manifest can only
    /// list reports this run wrote.
    #[test]
    fn stale_substep_reports_are_cleared_before_the_soak() {
        let dir = soak_witness_dir("stale");
        for (_, relative) in SOAK_SUBSTEPS {
            std::fs::write(dir.join(relative), b"{\"status\":\"pass\"}").expect("stale report");
        }
        super::clear_stale_soak_substep_reports(&dir).expect("clear");
        for (_, relative) in SOAK_SUBSTEPS {
            assert!(!dir.join(relative).exists(), "{relative} must be gone");
        }
        // Nothing to clear is fine; a report that cannot be removed is not.
        super::clear_stale_soak_substep_reports(&dir).expect("idempotent");
        std::fs::create_dir(dir.join(SOAK_SUBSTEPS[0].1)).expect("a directory in the way");
        let err = super::clear_stale_soak_substep_reports(&dir)
            .expect_err("an unremovable stale report fails the stage");
        assert!(err.contains("pre_reboot_two_hop"), "{err}");
        assert!(super::write_soak_report(&dir).is_err());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// The soak's reboot substep declares its two-hop sub-checks required.
    /// MUTANT: drop the two argv entries and this test fails.
    #[test]
    fn the_soak_reboot_substep_requires_its_two_hop_sub_checks() {
        assert_eq!(SOAK_REBOOT_TWO_HOP_ARGS, ["--two-hop", "required"]);
        let production = crate::vm_lab::implementation_source_slice(include_str!(
            "live_extended_soak_validation.rs"
        ))
        .expect("live_extended_soak_validation.rs implementation slice must parse");
        let reboot_substep = &production[production
            .find("\"extended_soak reboot recovery\"")
            .expect("the reboot substep exists")..];
        let report_arg = reboot_substep
            .find("\"--report-path\".to_owned()")
            .expect("the reboot substep passes a report path");
        let declared = reboot_substep
            .find("SOAK_REBOOT_TWO_HOP_ARGS[0].to_owned(),\n                SOAK_REBOOT_TWO_HOP_ARGS[1].to_owned(),")
            .expect("the reboot substep passes the two-hop declaration");
        assert!(
            declared < report_arg,
            "the declaration is part of the reboot substep argv"
        );
    }

    /// Source pin on the order the stage enforces (it spawns cargo, so the
    /// sequence itself is not unit-reachable): clear, run, write, verify.
    #[test]
    fn the_stage_clears_runs_writes_and_verifies_in_that_order() {
        let production = crate::vm_lab::implementation_source_slice(include_str!(
            "live_extended_soak_validation.rs"
        ))
        .expect("live_extended_soak_validation.rs implementation slice must parse");
        let position = |needle: &str| {
            production
                .find(needle)
                .unwrap_or_else(|| panic!("`{needle}` must be in the stage"))
        };
        let clear = position("clear_stale_soak_substep_reports(&ctx.report_dir)");
        let run = position(".and_then(|()| run_extended_soak(ctx))");
        let write = position(".and_then(|()| write_soak_report(&ctx.report_dir))");
        let verify = position(".and_then(|()| verify_report_artifact(&ctx.report_dir))");
        assert!(clear < run && run < write && write < verify);
    }

    #[test]
    fn live_extended_soak_pass_without_report_artifact_is_fatal() {
        // QH-83: a `Passed` verdict with no soak report must be impossible —
        // the verifier fails closed and names the artifact.
        let dir = std::env::temp_dir().join(format!(
            "soak_witness_missing_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let err = super::verify_report_artifact(&dir).expect_err("missing artifact must fail");
        assert!(err.contains(SOAK_REPORT_RELATIVE), "{err}");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn substep_failure_surfaces_stderr() {
        let output = Command::new("sh")
            .args(["-c", "printf problem >&2; exit 7"])
            .output()
            .expect("shell output");
        let msg = format_substep_failure("label", &output, Some("soak.log"));
        assert!(msg.contains("label"));
        assert!(msg.contains("problem"));
        assert!(msg.contains("exit status: 7"));
    }

    #[test]
    fn a_clipped_substep_failure_names_the_sidecar_log() {
        // QH-09: when the summary is clipped, the disclosure must point at the
        // complete unclipped log instead of reading as evidence loss.
        let mut noisy = vec![b'y'; 6000];
        noisy.extend_from_slice(b"THE SOAK ERROR");
        let output = Command::new("sh")
            .args(["-c", "cat; exit 9"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write as _;
                child.stdin.as_mut().expect("stdin").write_all(&noisy)?;
                child.wait_with_output()
            })
            .expect("shell output");
        let msg = format_substep_failure("soak substep", &output, Some("live_two_hop_soak.log"));
        assert!(msg.contains("clipped"), "{msg}");
        assert!(
            msg.contains("complete unclipped output: live_two_hop_soak.log"),
            "the clipped summary must name the sidecar: {msg}"
        );
    }

    // ── AQ-256 design D: the lan-toggle substep must not promote an attested aux ──

    use crate::vm_lab::orchestrator::stage::SubstrateBlindExitConflict;
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::SubstrateRecord;

    fn soak_substrate_record(provisioned: bool, participants: &[&str]) -> SubstrateRecord {
        SubstrateRecord {
            substrate_id: "vxlan".to_owned(),
            topology_digest: "digest".to_owned(),
            provisioned,
            participants: participants
                .iter()
                .map(|alias| (*alias).to_owned())
                .collect(),
        }
    }

    /// exit + client + entry + aux over offline SSH connections (nothing is
    /// dialled, no file is read), so the topology is `complete` for the soak.
    /// The run's management CIDRs are deliberately left EMPTY: a soak that
    /// gets past its guards then fails closed at the QH-57 check inside
    /// `run_extended_soak`, BEFORE any substep (cargo) is spawned, which is
    /// what lets these tests run `execute` for real.
    fn soak_ctx(substrate_record: Option<SubstrateRecord>) -> OrchestrationContext {
        let nodes = [
            ("exit-1", NodeRole::Exit, "192.0.2.10"),
            ("client-1", NodeRole::Client, "192.0.2.11"),
            ("entry-1", NodeRole::Entry, "192.0.2.12"),
            ("aux-1", NodeRole::Aux, "192.0.2.13"),
        ];
        soak_ctx_with_nodes(&nodes, substrate_record)
    }

    /// Parametrised topology for the per-label skip tests: the same offline
    /// Linux wiring as [`soak_ctx`], over any role subset.
    fn soak_ctx_with_nodes(
        nodes: &[(&str, NodeRole, &str)],
        substrate_record: Option<SubstrateRecord>,
    ) -> OrchestrationContext {
        use crate::vm_lab::orchestrator::adapter::linux::LinuxNodeAdapter;
        use crate::vm_lab::orchestrator::connection::NodeConnection;
        use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
        let assignments = nodes
            .iter()
            .map(|(alias, role, _)| NodeRoleAssignment {
                alias: (*alias).to_owned(),
                role: role.clone(),
            })
            .collect();
        let mut ctx = OrchestrationContext::new(
            assignments,
            PathBuf::from("soak-substrate-guard-report"),
            "net".to_owned(),
        );
        for (alias, _, host) in nodes {
            ctx.adapters.insert(
                (*alias).to_owned(),
                Box::new(LinuxNodeAdapter::new(
                    *alias,
                    NodeConnection::Ssh {
                        host: (*host).to_owned(),
                        port: 22,
                        user: Some("debian".to_owned()),
                        identity_file: PathBuf::from("/nonexistent/soak_guard_id"),
                        known_hosts: PathBuf::from("/nonexistent/soak_guard_known_hosts"),
                        ssh_password: None,
                    },
                )),
            );
        }
        ctx.substrate_record = substrate_record;
        ctx
    }

    /// The soak's lan-toggle substep promotes `aux` to blind_exit. On a vxlan
    /// run that attested aux the whole stage must skip up front (typed,
    /// non-blocking, never a pass) instead of running two-hop and exit-handoff
    /// for minutes and then failing on the doomed substep. With the guard
    /// removed `execute` runs on and returns `Failed` (QH-57 CIDR check here).
    #[test]
    fn soak_skips_when_the_lan_toggle_aux_is_a_substrate_participant() {
        let mut ctx = soak_ctx(Some(soak_substrate_record(
            true,
            &["exit-1", "client-1", "entry-1", "aux-1"],
        )));
        let outcome = LiveExtendedSoakValidationStage.execute(&mut ctx);
        match &outcome {
            StageOutcome::Skipped(reason) => {
                assert!(
                    SubstrateBlindExitConflict::is_skip_reason(reason)
                        && reason.contains("aux-1")
                        && reason.contains("blind_exit")
                        && reason.contains("lan-toggle substep"),
                    "the skip must be typed and name the aux node and the conflict: {reason}"
                );
            }
            other => panic!("a substrate-attested aux must skip the soak, not run it: {other:?}"),
        }
        assert!(!outcome.is_blocking(), "the typed skip must not block");
    }

    /// Negative twins: an unprovisioned substrate, a non-participant aux and no
    /// substrate at all all leave the soak running (it reaches its own QH-57
    /// check, which proves execution went past the substrate guard), and the
    /// failure there still fails and blocks.
    #[test]
    fn soak_runs_when_the_substrate_does_not_cover_aux() {
        for record in [
            Some(soak_substrate_record(false, &[])),
            Some(soak_substrate_record(
                true,
                &["exit-1", "client-1", "entry-1"],
            )),
            None,
        ] {
            let mut ctx = soak_ctx(record.clone());
            let outcome = LiveExtendedSoakValidationStage.execute(&mut ctx);
            match &outcome {
                StageOutcome::Failed(reason) => assert!(
                    reason.contains("management CIDRs"),
                    "the soak must run on to its own pre-check for {record:?}: {reason}"
                ),
                other => panic!("the soak must not skip for {record:?}: {other:?}"),
            }
            assert!(outcome.is_blocking(), "{record:?}: a failure must block");
        }
    }

    /// Pin: the guard sits after the topology-completeness skip and BEFORE
    /// `run_extended_soak` (which spawns every substep), and it returns the
    /// typed non-blocking skip for the whole stage.
    #[test]
    fn soak_substrate_guard_precedes_the_substeps() {
        let source = crate::vm_lab::implementation_source_slice(include_str!(
            "live_extended_soak_validation.rs"
        ))
        .expect("live_extended_soak_validation.rs implementation slice must parse");
        let execute_start = source
            .find("fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {")
            .expect("execute() must exist");
        let execute_body = &source[execute_start..];
        let complete = execute_body
            .find("if !complete {")
            .expect("the incomplete-topology skip must exist");
        let guard = execute_body
            .find("substrate_blind_exit_conflict_skip(")
            .expect("the substrate guard must exist");
        // The soak sequence starts by clearing stale substep reports, then
        // runs the substeps: the guard must precede both, so a typed skip
        // neither deletes earlier evidence nor spawns a substep.
        let run = execute_body
            .find("clear_stale_soak_substep_reports(&ctx.report_dir)")
            .expect("the soak sequence must exist");
        assert!(
            execute_body[run..].contains(".and_then(|()| run_extended_soak(ctx))"),
            "the soak run must follow the stale-report clear"
        );
        assert!(
            complete < guard && guard < run,
            "the substrate guard ({guard}) must follow the topology skip ({complete}) and \
             precede the soak run ({run})"
        );
        let skip_return = execute_body[guard..]
            .find("return skip;")
            .map(|offset| guard + offset)
            .expect("the guard must return the typed skip");
        assert!(
            skip_return < run,
            "the guard's skip return ({skip_return}) must precede the soak run ({run})"
        );
    }

    // ── C4: the skip reason names the missing label ──────────────────────

    /// Run `execute` over an incomplete offline topology and return its skip
    /// reason (panics if the stage does anything else — the incomplete
    /// topologies here can never get past the completeness skip).
    fn skip_reason_for_topology(nodes: &[(&str, NodeRole, &str)]) -> String {
        let mut ctx = soak_ctx_with_nodes(nodes, None);
        match LiveExtendedSoakValidationStage.execute(&mut ctx) {
            StageOutcome::Skipped(reason) => reason,
            other => panic!("an incomplete topology must skip, not {other:?}"),
        }
    }

    fn full_topology() -> Vec<(&'static str, NodeRole, &'static str)> {
        vec![
            ("exit-1", NodeRole::Exit, "192.0.2.10"),
            ("client-1", NodeRole::Client, "192.0.2.11"),
            ("entry-1", NodeRole::Entry, "192.0.2.12"),
            ("aux-1", NodeRole::Aux, "192.0.2.13"),
        ]
    }

    #[test]
    fn soak_skip_names_a_missing_exit() {
        let nodes: Vec<_> = full_topology()
            .into_iter()
            .filter(|(alias, _, _)| *alias != "exit-1")
            .collect();
        let reason = skip_reason_for_topology(&nodes);
        assert!(reason.contains("`exit`"), "{reason}");
        assert!(
            !reason.contains("the topology lacks the second client"),
            "the old generic text must be gone: {reason}"
        );
        // Four nodes suffice (aux doubles as the second client): the skip
        // must not send an operator looking for a fifth guest.
        assert!(!reason.contains("five-node"), "{reason}");
        assert!(reason.contains("doubles as the second client"), "{reason}");
    }

    #[test]
    fn soak_skip_names_a_missing_client() {
        let nodes: Vec<_> = full_topology()
            .into_iter()
            .filter(|(alias, _, _)| *alias != "client-1")
            .collect();
        let reason = skip_reason_for_topology(&nodes);
        assert!(reason.contains("`client`"), "{reason}");
    }

    #[test]
    fn soak_skip_names_a_missing_entry() {
        let nodes: Vec<_> = full_topology()
            .into_iter()
            .filter(|(alias, _, _)| *alias != "entry-1")
            .collect();
        let reason = skip_reason_for_topology(&nodes);
        assert!(reason.contains("`entry`"), "{reason}");
    }

    #[test]
    fn soak_skip_names_a_missing_aux_and_the_second_client() {
        let nodes: Vec<_> = full_topology()
            .into_iter()
            .filter(|(alias, _, _)| *alias != "aux-1")
            .collect();
        let reason = skip_reason_for_topology(&nodes);
        assert!(reason.contains("`aux`"), "{reason}");
        assert!(
            reason.contains("second client"),
            "an aux-less topology also lacks the second-client slot: {reason}"
        );
    }

    #[test]
    fn soak_skip_names_every_missing_role_at_once() {
        let nodes: Vec<_> = full_topology()
            .into_iter()
            .filter(|(alias, _, _)| *alias != "exit-1" && *alias != "client-1")
            .collect();
        let reason = skip_reason_for_topology(&nodes);
        assert!(reason.contains("`exit`"), "{reason}");
        assert!(reason.contains("`client`"), "{reason}");
    }

    // ── C5: the katana-1288 shape after the lan_toggle promotion ─────────

    /// katana-1288 ran roles client, exit, entry, aux and the soak still
    /// skipped with the old "second client" text: the orchestrator's
    /// lan_toggle stage had already reconciled the aux snapshot to
    /// blind_exit, so the exact-label aux lookup found nothing. After the
    /// fix, the EXACT 1288 assignment list with the promotion applied (via
    /// the real `reconcile_promoted_role_snapshot` + the recorded original
    /// role) must run on past the topology skip — reaching the soak's own
    /// QH-57 management-CIDR failure here, which proves every node resolved.
    #[test]
    fn the_katana_1288_topology_after_the_lan_toggle_promotion_still_runs() {
        use super::super::live_lan_toggle_validation::reconcile_promoted_role_snapshot;
        let mut ctx = soak_ctx(None);
        let previous = reconcile_promoted_role_snapshot(&mut ctx.assignments, "aux-1")
            .expect("an aux snapshot promotes");
        assert_eq!(previous, "aux");
        ctx.record_role_rewrite("aux-1", &previous);
        let outcome = LiveExtendedSoakValidationStage.execute(&mut ctx);
        match &outcome {
            StageOutcome::Failed(reason) => assert!(
                reason.contains("management CIDRs"),
                "the promoted-1288 topology must reach the soak's own QH-57 check: {reason}"
            ),
            other => panic!("the katana-1288 topology after the promotion must run, not {other:?}"),
        }
        assert!(outcome.is_blocking(), "the QH-57 failure must block");
    }
}
