#![allow(dead_code)]
use crate::vm_lab::VmGuestPlatform;
use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::{BundleKind, StageOutcome};
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy)]
enum ChaosTargets {
    Offline,
    /// An offline bin with one live slice against the exit guest. The exit
    /// target is passed ONLY when the exit is a Linux guest; on any other
    /// topology the bin gets no target, runs its offline slice and reports
    /// the live slice as skipped with the reason. The stage is never skipped
    /// as a whole for a non-Linux exit (the offline slice has no guest).
    OfflineAndLinuxExit,
    Exit,
    ExitAndClient,
}

struct ChaosBinSpec {
    id: StageId,
    name: &'static str,
    bin: &'static str,
    targets: ChaosTargets,
    extra_args: &'static [(&'static str, &'static str)],
}

macro_rules! chaos_stage {
    ($type_name:ident, $id:ident, $name:literal, $bin:literal, $targets:ident $(, $flag:literal => $value:literal)* $(,)?) => {
        pub struct $type_name;

        impl $type_name {
            const SPEC: ChaosBinSpec = ChaosBinSpec {
                id: StageId::$id,
                name: $name,
                bin: $bin,
                targets: ChaosTargets::$targets,
                extra_args: &[$(($flag, $value)),*],
            };
        }

        impl OrchestrationStage for $type_name {
            fn id(&self) -> StageId {
                Self::SPEC.id.clone()
            }

            fn name(&self) -> &str {
                Self::SPEC.name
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
                run_chaos_bin(ctx, &Self::SPEC)
            }
        }
    };
}

// C1: the clock bin runs ONE stage per invocation unless told otherwise, and
// with no `--stage` that stage is jump-forward. `--stage all` makes it sweep
// jump-forward, jump-backward and slow-drift in one invocation; the report is
// then held to `CLOCK_ATTACK_REQUIRED_SUBSTAGES` below, so a bin that quietly
// ran fewer cannot pass.
chaos_stage!(
    ChaosClockAttackStage,
    ChaosClockAttack,
    "chaos_clock_attack",
    "live_chaos_clock_attack_test",
    Exit,
    "--stage" => "all",
);
chaos_stage!(
    ChaosCrashRecoveryStage,
    ChaosCrashRecovery,
    "chaos_crash_recovery",
    "live_chaos_crash_recovery_test",
    Exit,
);
chaos_stage!(
    ChaosDaemonFaultStage,
    ChaosDaemonFault,
    "chaos_daemon_fault",
    "live_chaos_daemon_fault_test",
    ExitAndClient,
);
chaos_stage!(
    ChaosDaemonSigstopSigcontStage,
    ChaosDaemonSigstopSigcont,
    "chaos_daemon_sigstop_sigcont",
    "live_chaos_daemon_fault_test",
    ExitAndClient,
    "--fault-mode" => "sigstop-cont",
);
chaos_stage!(
    ChaosMembershipAdversarialStage,
    ChaosMembershipAdversarial,
    "chaos_membership_adversarial",
    "live_chaos_membership_adversarial_test",
    Offline,
);
chaos_stage!(
    ChaosNetworkImpairmentStage,
    ChaosNetworkImpairment,
    "chaos_network_impairment",
    "live_chaos_network_impairment_test",
    ExitAndClient,
);
chaos_stage!(
    ChaosPrivilegedBoundaryStage,
    ChaosPrivilegedBoundary,
    "chaos_privileged_boundary",
    "live_chaos_privileged_boundary_test",
    OfflineAndLinuxExit,
);
chaos_stage!(
    ChaosResourceExhaustionStage,
    ChaosResourceExhaustion,
    "chaos_resource_exhaustion",
    "live_chaos_resource_exhaustion_test",
    Exit,
);
chaos_stage!(
    ChaosSignedStateAdversarialStage,
    ChaosSignedStateAdversarial,
    "chaos_signed_state_adversarial",
    "live_chaos_signed_state_adversarial_test",
    Offline,
    "--scenario" => "all",
);

/// Chaos stages whose bin consumes the signed dns-zone bundle and therefore
/// get a fresh one minted immediately before they run. The network
/// impairment bin's `dns` profile queries the managed zone as its baseline;
/// the zone's lifetime is capped at 300 s by the signed dns-zone builder, and
/// in lenovo-lab-1003 the profile ran ~20 minutes after the last zone was
/// minted, so the daemon (correctly) answered nothing.
fn refreshes_dns_zone_before_run(spec: &ChaosBinSpec) -> bool {
    matches!(spec.id, StageId::ChaosNetworkImpairment)
}

/// Mint and install a fresh signed dns-zone generation for `spec`'s run:
/// first prove the zone can be minted at all (no cargo, no guest touched),
/// then compile the bin so its build time is not spent inside the fresh
/// zone's lifetime, then re-mint through the setup seam.
fn refresh_dns_zone_before_chaos_run(
    ctx: &mut OrchestrationContext,
    spec: &ChaosBinSpec,
) -> Result<(), String> {
    use crate::vm_lab::orchestrator::stage::distribute_assignments::{
        DNS_ZONE_BUNDLE_FILE_EXT, DNS_ZONE_BUNDLE_FILE_PREFIX, build_bundle_env,
        distribute_bundle_kind_before_stage,
    };
    build_bundle_env(ctx, &BundleKind::DnsZone)?;
    let mut build = Command::new("cargo");
    build.args([
        "build",
        "--quiet",
        "-p",
        "rustynet-cli",
        "--features",
        "vm-lab",
        "--bin",
        spec.bin,
    ]);
    match build.output() {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            return Err(format!(
                "cargo build of {} exited with {}: {}",
                spec.bin,
                output.status,
                stderr_snippet(&output.stderr)
            ));
        }
        Err(err) => return Err(format!("failed to run cargo build of {}: {err}", spec.bin)),
    }
    match distribute_bundle_kind_before_stage(
        ctx,
        BundleKind::DnsZone,
        DNS_ZONE_BUNDLE_FILE_PREFIX,
        DNS_ZONE_BUNDLE_FILE_EXT,
        spec.name,
    ) {
        StageOutcome::Passed => Ok(()),
        StageOutcome::Failed(err) => Err(err),
        other => Err(format!("unexpected refresh outcome {other:?}")),
    }
}

fn run_chaos_bin(ctx: &mut OrchestrationContext, spec: &ChaosBinSpec) -> StageOutcome {
    // Role cells run `exit + <role>` with no client: a client-dependent chaos
    // bin cannot run there, and the answer is the same declared skip the live
    // stages report (review B, 2026-09-11), never a stage failure.
    if matches!(spec.targets, ChaosTargets::ExitAndClient)
        && let Some(skip) =
            crate::vm_lab::orchestrator::stage::exit_only_topology_skip(ctx, spec.name)
    {
        return skip;
    }
    // The chaos bins drive systemd, nft, tc and libfaketime on the guest:
    // Linux-only by construction. A mac/win target is a platform gap to
    // report (review F, 2026-09-11), not a failure.
    if !matches!(
        spec.targets,
        ChaosTargets::Offline | ChaosTargets::OfflineAndLinuxExit
    ) {
        let non_linux: Vec<String> = ctx
            .assignments
            .iter()
            .filter(|a| matches!(a.role, NodeRole::Exit | NodeRole::Client))
            .filter(|a| {
                ctx.adapters
                    .get(a.alias.as_str())
                    .is_some_and(|adapter| adapter.platform() != VmGuestPlatform::Linux)
            })
            .map(|a| a.alias.clone())
            .collect();
        if !non_linux.is_empty() {
            return StageOutcome::Skipped(format!(
                "{} targets a non-Linux guest ({}); the chaos bins are Linux-only",
                spec.name,
                non_linux.join(",")
            ));
        }
    }
    // After the skips above (a skipped stage must not touch the guests),
    // before the bin: a stale zone would make the bin measure an expiry.
    if refreshes_dns_zone_before_run(spec)
        && let Err(err) = refresh_dns_zone_before_chaos_run(ctx, spec)
    {
        return StageOutcome::Failed(format!(
            "{}: refreshing the signed dns-zone bundle before the run failed: {err}",
            spec.name
        ));
    }
    let report_path = ctx.report_dir.join(format!("{}_report.json", spec.name));
    let log_path = ctx.report_dir.join(format!("{}.log", spec.name));

    let mut cmd = Command::new("cargo");
    cmd.args([
        "run",
        "--quiet",
        "-p",
        "rustynet-cli",
        "--features",
        "vm-lab",
        "--bin",
        spec.bin,
        "--",
        "--report-path",
    ])
    .arg(&report_path)
    .arg("--log-path")
    .arg(&log_path);

    match spec.targets {
        ChaosTargets::Offline => {}
        ChaosTargets::OfflineAndLinuxExit => {
            if exit_guest_is_linux(ctx) {
                // A Linux exit whose ssh parameters cannot be resolved is a
                // harness failure, not a reason to quietly drop the live
                // slice: fail closed.
                let exit = match ssh_params_for_role(ctx, "exit") {
                    Ok(params) => params,
                    Err(err) => return StageOutcome::Failed(err),
                };
                add_single_target_args(&mut cmd, &exit);
            }
        }
        ChaosTargets::Exit => {
            let exit = match ssh_params_for_role(ctx, "exit") {
                Ok(params) => params,
                Err(err) => return StageOutcome::Failed(err),
            };
            add_single_target_args(&mut cmd, &exit);
        }
        ChaosTargets::ExitAndClient => {
            let exit = match ssh_params_for_role(ctx, "exit") {
                Ok(params) => params,
                Err(err) => return StageOutcome::Failed(err),
            };
            let client = match ssh_params_for_role(ctx, "client") {
                Ok(params) => params,
                Err(err) => return StageOutcome::Failed(err),
            };
            add_single_target_args(&mut cmd, &exit);
            cmd.arg("--client-host").arg(&client.target);
        }
    }

    for (flag, value) in spec.extra_args {
        cmd.arg(flag).arg(value);
    }

    match cmd.output() {
        Ok(output) if output.status.success() => {
            // b30: a chaos bin may exit 0 with a declared PRECONDITION skip
            // report (chaos_clock_attack on an EL lab guest whose bootstrap
            // treats libfaketime as optional). That is the same contract as
            // the declared topology skips above — a recorded reason, never
            // a stage failure and never an unevidenced pass.
            if let Some(reason) = std::fs::read_to_string(&report_path)
                .ok()
                .as_deref()
                .and_then(chaos_report_precondition_skip)
            {
                return StageOutcome::Skipped(format!("{}: {}", spec.bin, reason));
            }
            match verify_chaos_report_artifact(&ctx.report_dir, spec.name) {
                Ok(()) => StageOutcome::Passed,
                Err(err) => StageOutcome::Failed(format!("{}: {err}", spec.bin)),
            }
        }
        Ok(output) => StageOutcome::Failed(format!(
            "{} exited with {}: {}",
            spec.bin,
            output.status,
            stderr_snippet(&output.stderr)
        )),
        Err(err) => StageOutcome::Failed(format!("failed to run {}: {err}", spec.bin)),
    }
}

/// QH-83: the on-disk witness behind a chaos PASS verdict. Every chaos bin
/// writes `<stage>_report.json` (a non-empty pretty JSON document) into the
/// run's report dir before it exits, so an exit-0 run with no artifact means
/// the bin never actually produced evidence — fail the stage instead of
/// passing on the runner's post-hoc demotion alone.
fn chaos_report_relative_path(stage_name: &str) -> String {
    format!("{stage_name}_report.json")
}

fn verify_chaos_report_artifact(report_dir: &Path, stage_name: &str) -> Result<(), String> {
    let path = report_dir.join(chaos_report_relative_path(stage_name));
    let metadata = std::fs::metadata(&path)
        .map_err(|err| format!("chaos report witness {}: {err}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "chaos report witness {} is not a regular file",
            path.display()
        ));
    }
    if metadata.len() == 0 {
        return Err(format!("chaos report witness {} is empty", path.display()));
    }
    // The witness must be the bin's scenario report, not merely bytes: a
    // JSON object carrying the verdict field (review NIT, 2026-09-10).
    let raw = std::fs::read_to_string(&path)
        .map_err(|err| format!("chaos report witness {}: {err}", path.display()))?;
    verify_chaos_report_shape(&raw)
        .map_err(|err| format!("chaos report witness {}: {err}", path.display()))?;
    verify_required_substages(&raw, required_substages(stage_name))
        .map_err(|err| format!("chaos report witness {}: {err}", path.display()))
}

/// The sub-stages `chaos_clock_attack` claims: every one must be reported
/// `pass` for the stage to pass. These are the bin's canonical stage names
/// (`live_chaos_clock_attack_test::clock_attack_stages`).
const CLOCK_ATTACK_REQUIRED_SUBSTAGES: &[&str] = &[
    "chaos_clock_jump_forward_past_max_age",
    "chaos_clock_jump_backward_past_replay_window",
    "chaos_clock_skew_slow_drift",
];

/// The sub-stages a chaos stage must show as individually `pass` in its
/// report. Empty for a stage that makes no per-sub-stage claim yet (its bin
/// still declares unimplemented slices `skipped`; that is finding C6 and is
/// reported as vacuity, it is not silently required here).
fn required_substages(stage_name: &str) -> &'static [&'static str] {
    match stage_name {
        "chaos_clock_attack" => CLOCK_ATTACK_REQUIRED_SUBSTAGES,
        _ => &[],
    }
}

/// Content check behind a chaos PASS: each `required` sub-stage must appear in
/// the report's `stages` array with `status` exactly `"pass"`. `overall_status
/// == "pass"` alone is the bin's own summary; a report that says `pass` while
/// a claimed sub-stage is `skipped`, `fail`, duplicated with a non-pass entry,
/// or absent is not evidence that the sub-stage's defence was exercised. Pure
/// so it is unit-testable.
fn verify_required_substages(raw: &str, required: &[&str]) -> Result<(), String> {
    if required.is_empty() {
        return Ok(());
    }
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|err| format!("not valid JSON: {err}"))?;
    let stages = value
        .get("stages")
        .and_then(|stages| stages.as_array())
        .ok_or_else(|| "report has no `stages` array to check the claimed sub-stages".to_owned())?;
    for name in required {
        let statuses: Vec<&str> = stages
            .iter()
            .filter(|stage| stage.get("name").and_then(|v| v.as_str()) == Some(name))
            .map(|stage| {
                stage
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("<no status>")
            })
            .collect();
        if statuses.is_empty() {
            return Err(format!(
                "claimed sub-stage `{name}` is absent from the report; it was not exercised"
            ));
        }
        if let Some(not_pass) = statuses.iter().find(|status| **status != "pass") {
            return Err(format!(
                "claimed sub-stage `{name}` is {not_pass:?}, not \"pass\"; an unexercised or failed sub-stage is not evidence"
            ));
        }
    }
    Ok(())
}

/// Pure shape check on a chaos report: JSON object whose `overall_status` is
/// exactly `"pass"`. Any other verdict (including `"fail"` or `"skipped"`),
/// a missing field, or a non-string value is not evidence of a pass — the
/// stage must fail even when the bin exited 0, because the report is the
/// witness the exit code is checked against.
fn verify_chaos_report_shape(raw: &str) -> Result<(), String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|err| format!("not valid JSON: {err}"))?;
    match value.get("overall_status").and_then(|v| v.as_str()) {
        Some("pass") => Ok(()),
        Some(other) => Err(format!(
            "chaos report overall_status is {other:?}, not \"pass\"; a failing report is not evidence"
        )),
        _ => Err("JSON has no `overall_status` string; not a chaos scenario report".to_owned()),
    }
}

/// b30: the ONLY report shape that counts as a declared precondition skip —
/// `overall_status` exactly `"skipped"` AND a non-empty, non-whitespace
/// `skip_reason` string. Everything else (a bare skip, an empty reason, a
/// pass, a fail, non-JSON) is not a skip, so the stage verdict stays
/// fail-closed. Pure so it is unit-testable.
fn chaos_report_precondition_skip(raw: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    if value.get("overall_status")?.as_str()? != "skipped" {
        return None;
    }
    let reason = value.get("skip_reason")?.as_str()?.trim().to_owned();
    if reason.is_empty() {
        None
    } else {
        Some(reason)
    }
}

/// Whether the node assigned the exit role is a Linux guest.
fn exit_guest_is_linux(ctx: &OrchestrationContext) -> bool {
    ctx.assignments
        .iter()
        .find(|assignment| matches!(assignment.role, NodeRole::Exit))
        .and_then(|assignment| ctx.adapters.get(assignment.alias.as_str()))
        .is_some_and(|adapter| adapter.platform() == VmGuestPlatform::Linux)
}

fn add_single_target_args(cmd: &mut Command, params: &ResolvedParams) {
    cmd.arg("--target-host")
        .arg(&params.target)
        .arg("--ssh-identity-file")
        .arg(&params.identity_file)
        .arg("--known-hosts-file")
        .arg(&params.known_hosts);
}

struct ResolvedParams {
    target: String,
    identity_file: PathBuf,
    known_hosts: PathBuf,
}

fn ssh_params_for_role(ctx: &OrchestrationContext, label: &str) -> Result<ResolvedParams, String> {
    let assignment = ctx
        .assignments
        .iter()
        .find(|assignment| assignment.role.as_str() == label)
        .ok_or_else(|| format!("no node assigned to role {label}"))?;
    let adapter = ctx
        .adapters
        .get(assignment.alias.as_str())
        .ok_or_else(|| format!("no adapter for {}", assignment.alias))?;
    let params = adapter
        .ssh_connection_params()
        .ok_or_else(|| format!("{} ({label}): no SSH params available", assignment.alias))?;
    let user = params
        .user
        .unwrap_or_else(|| default_ssh_user(adapter.platform()).to_owned());
    Ok(ResolvedParams {
        target: format!("{user}@{}", params.host),
        identity_file: params.identity_file,
        known_hosts: params.known_hosts,
    })
}

fn default_ssh_user(platform: VmGuestPlatform) -> &'static str {
    match platform {
        VmGuestPlatform::Windows => "administrator",
        VmGuestPlatform::Macos => "admin",
        _ => "debian",
    }
}

fn stderr_snippet(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .chars()
        .take(500)
        .collect::<String>()
        .replace('\n', " ")
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Review B (2026-09-11): the three client-dependent chaos bins must
    // report the topology gap on an exit-only cell, not fail.
    #[test]
    fn client_dependent_chaos_bin_skips_on_an_exit_only_topology() {
        use crate::vm_lab::orchestrator::role::NodeRole;
        use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
        use std::collections::HashMap;
        let mut ctx = OrchestrationContext {
            role_rewrites: std::collections::BTreeMap::new(),
            assignments: vec![NodeRoleAssignment {
                alias: "exit-1".to_owned(),
                role: NodeRole::Exit,
            }],
            adapters: HashMap::new(),
            source_archive: None,
            report_dir: std::env::temp_dir(),
            stage_outcomes: HashMap::new(),
            collected_pubkeys: HashMap::new(),
            collected_gossip_identities: HashMap::new(),
            network_id: "net".to_owned(),
            node_ids: HashMap::new(),
            ssh_allow_cidrs: String::new(),
            membership_snapshot: None,
            mesh_ips: HashMap::new(),
            endpoints: HashMap::new(),
            reflexive_endpoints: HashMap::new(),
            lab_stun_servers: Vec::new(),
            linux_backend: None,
            orchestrator_dialect: None,
            substrate: None,
            substrate_record: None,
            inventory_path: None,
            macos_anchor_validators_elected: false,
            macos_role_transition_elected: false,
            macos_reboot_recovery_elected: false,
            relay_forwarding_validation_elected: false,
            relay_forward_candidate_endpoint: None,
        };
        let outcome = ChaosDaemonFaultStage.execute(&mut ctx);
        assert!(
            matches!(&outcome, StageOutcome::Skipped(reason) if reason.contains("no client node")),
            "{outcome:?}"
        );
    }

    /// lenovo-lab-1003: the dns profile of chaos_network_impairment queried a
    /// zone minted ~20 minutes earlier (300 s lifetime). The stage must mint a
    /// fresh zone before its bin runs, and a zone it cannot mint must fail the
    /// stage closed BEFORE the bin (or cargo) runs. With no adapter or node id
    /// registered the mint cannot even build its env: the stage must say so
    /// rather than run the bin against whatever zone the guests hold.
    #[test]
    fn network_impairment_mints_a_fresh_dns_zone_before_its_bin_runs() {
        use crate::vm_lab::orchestrator::role::NodeRole;
        use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
        use std::collections::HashMap;
        let mut ctx = OrchestrationContext {
            role_rewrites: std::collections::BTreeMap::new(),
            assignments: vec![
                NodeRoleAssignment {
                    alias: "exit-1".to_owned(),
                    role: NodeRole::Exit,
                },
                NodeRoleAssignment {
                    alias: "client-1".to_owned(),
                    role: NodeRole::Client,
                },
            ],
            adapters: HashMap::new(),
            source_archive: None,
            report_dir: std::env::temp_dir(),
            stage_outcomes: HashMap::new(),
            collected_pubkeys: HashMap::new(),
            collected_gossip_identities: HashMap::new(),
            network_id: "net".to_owned(),
            node_ids: HashMap::new(),
            ssh_allow_cidrs: String::new(),
            membership_snapshot: None,
            mesh_ips: HashMap::new(),
            endpoints: HashMap::new(),
            reflexive_endpoints: HashMap::new(),
            lab_stun_servers: Vec::new(),
            linux_backend: None,
            orchestrator_dialect: None,
            substrate: None,
            substrate_record: None,
            inventory_path: None,
            macos_anchor_validators_elected: false,
            macos_role_transition_elected: false,
            macos_reboot_recovery_elected: false,
            relay_forwarding_validation_elected: false,
            relay_forward_candidate_endpoint: None,
        };
        let outcome = ChaosNetworkImpairmentStage.execute(&mut ctx);
        assert!(
            matches!(
                &outcome,
                StageOutcome::Failed(reason)
                    if reason.starts_with("chaos_network_impairment: refreshing the signed dns-zone bundle before the run failed:")
            ),
            "{outcome:?}"
        );
    }

    #[test]
    fn only_the_dns_consuming_chaos_stage_refreshes_the_zone() {
        assert!(refreshes_dns_zone_before_run(
            &ChaosNetworkImpairmentStage::SPEC
        ));
        for spec in [
            &ChaosClockAttackStage::SPEC,
            &ChaosCrashRecoveryStage::SPEC,
            &ChaosDaemonFaultStage::SPEC,
            &ChaosDaemonSigstopSigcontStage::SPEC,
            &ChaosMembershipAdversarialStage::SPEC,
            &ChaosPrivilegedBoundaryStage::SPEC,
            &ChaosResourceExhaustionStage::SPEC,
            &ChaosSignedStateAdversarialStage::SPEC,
        ] {
            assert!(!refreshes_dns_zone_before_run(spec), "{}", spec.name);
        }
    }

    #[test]
    fn chaos_report_shape_requires_overall_status_pass() {
        assert!(verify_chaos_report_shape(r#"{"overall_status":"pass","stages":[]}"#).is_ok());
        assert!(verify_chaos_report_shape("not json").is_err());
        assert!(verify_chaos_report_shape(r#"{"stages":[]}"#).is_err());
        assert!(verify_chaos_report_shape(r#"{"overall_status":""}"#).is_err());
        assert!(verify_chaos_report_shape("[]").is_err());
        // A failing report is not evidence, no matter the bin's exit code.
        let err = verify_chaos_report_shape(r#"{"overall_status":"fail","stages":[]}"#)
            .expect_err("overall_status \"fail\" must be rejected");
        assert!(err.contains("\"fail\""), "{err}");
        // Any non-pass verdict is rejected, naming the value.
        for status in ["fail", "skipped", "PASS", "pass "] {
            let raw = format!(r#"{{"overall_status":"{status}"}}"#);
            let err =
                verify_chaos_report_shape(&raw).expect_err("a non-pass verdict must be rejected");
            assert!(err.contains(status.trim()), "{err}");
        }
        // Non-string values are rejected too.
        assert!(verify_chaos_report_shape(r#"{"overall_status":1}"#).is_err());
        assert!(verify_chaos_report_shape(r#"{"overall_status":null}"#).is_err());
    }

    /// C1: the clock stage asks the bin for the whole sweep. MUTANT: drop the
    /// `"--stage" => "all"` argument and this test fails.
    #[test]
    fn chaos_clock_attack_asks_the_bin_for_every_clock_stage() {
        assert_eq!(
            ChaosClockAttackStage::SPEC.extra_args,
            &[("--stage", "all")]
        );
        assert_eq!(
            required_substages(ChaosClockAttackStage::SPEC.name),
            &[
                "chaos_clock_jump_forward_past_max_age",
                "chaos_clock_jump_backward_past_replay_window",
                "chaos_clock_skew_slow_drift",
            ]
        );
        // Stages with no per-sub-stage claim are unaffected.
        assert!(required_substages("chaos_crash_recovery").is_empty());
    }

    fn clock_report(statuses: [&str; 3]) -> String {
        format!(
            r#"{{"overall_status":"pass","stages":[
                {{"name":"chaos_clock_jump_forward_past_max_age","status":"{}"}},
                {{"name":"chaos_clock_jump_backward_past_replay_window","status":"{}"}},
                {{"name":"chaos_clock_skew_slow_drift","status":"{}"}}]}}"#,
            statuses[0], statuses[1], statuses[2]
        )
    }

    /// The pre-fix live report: `overall_status: pass` with jump-backward and
    /// slow-drift `skipped`. It must no longer be a pass witness. MUTANT:
    /// remove the `verify_required_substages` call and the artifact check
    /// accepts it again.
    #[test]
    fn a_clock_report_with_an_unexercised_sub_stage_is_not_a_pass_witness() {
        let dir = chaos_witness_temp_dir("clock-substages");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chaos_clock_attack_report.json");

        std::fs::write(&path, clock_report(["pass", "skipped", "skipped"])).unwrap();
        let err = verify_chaos_report_artifact(&dir, "chaos_clock_attack")
            .expect_err("jump-forward alone must not pass the clock stage");
        assert!(
            err.contains("chaos_clock_jump_backward_past_replay_window")
                && err.contains("\"skipped\""),
            "{err}"
        );

        // The real PASS path: all three exercised and passed.
        std::fs::write(&path, clock_report(["pass", "pass", "pass"])).unwrap();
        verify_chaos_report_artifact(&dir, "chaos_clock_attack")
            .expect("a complete sweep is a pass witness");

        // The same partially-skipped shape is still accepted for a stage that
        // makes no per-sub-stage claim (C6 is reported as vacuity, not here).
        std::fs::write(
            dir.join("chaos_crash_recovery_report.json"),
            clock_report(["pass", "skipped", "skipped"]),
        )
        .unwrap();
        verify_chaos_report_artifact(&dir, "chaos_crash_recovery")
            .expect("stages without a sub-stage claim keep their overall_status rule");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn required_substages_must_each_be_present_and_pass() {
        let required = CLOCK_ATTACK_REQUIRED_SUBSTAGES;
        assert!(
            verify_required_substages(&clock_report(["pass", "pass", "pass"]), required).is_ok()
        );
        for statuses in [
            ["fail", "pass", "pass"],
            ["pass", "fail", "pass"],
            ["pass", "pass", "skipped"],
            ["pass", "pass", "PASS"],
            ["pass", "pass", ""],
        ] {
            assert!(
                verify_required_substages(&clock_report(statuses), required).is_err(),
                "{statuses:?}"
            );
        }
        // absent sub-stage, missing/odd `stages`, non-JSON
        let absent = r#"{"overall_status":"pass","stages":[
            {"name":"chaos_clock_jump_forward_past_max_age","status":"pass"}]}"#;
        let err = verify_required_substages(absent, required).expect_err("absent sub-stage");
        assert!(err.contains("absent"), "{err}");
        assert!(verify_required_substages(r#"{"overall_status":"pass"}"#, required).is_err());
        assert!(
            verify_required_substages(r#"{"overall_status":"pass","stages":{}}"#, required)
                .is_err()
        );
        assert!(verify_required_substages("not json", required).is_err());
        // a duplicate entry that is not pass cannot hide behind a passing one
        let duplicate = r#"{"overall_status":"pass","stages":[
            {"name":"chaos_clock_jump_forward_past_max_age","status":"pass"},
            {"name":"chaos_clock_jump_forward_past_max_age","status":"skipped"},
            {"name":"chaos_clock_jump_backward_past_replay_window","status":"pass"},
            {"name":"chaos_clock_skew_slow_drift","status":"pass"}]}"#;
        assert!(verify_required_substages(duplicate, required).is_err());
        // a status that is not a string
        let non_string = r#"{"overall_status":"pass","stages":[
            {"name":"chaos_clock_jump_forward_past_max_age","status":true},
            {"name":"chaos_clock_jump_backward_past_replay_window","status":"pass"},
            {"name":"chaos_clock_skew_slow_drift","status":"pass"}]}"#;
        assert!(verify_required_substages(non_string, required).is_err());
        // No claim, no requirement (and no parse of the body).
        assert!(verify_required_substages("not json", &[]).is_ok());
    }

    #[test]
    fn privileged_boundary_gets_the_exit_guest_for_its_setuid_inspection() {
        // The setuid inspection is the stage's one live slice. With the
        // target back at `Offline` the bin is never given a guest and the
        // slice is skipped on every run.
        assert!(matches!(
            ChaosPrivilegedBoundaryStage::SPEC.targets,
            ChaosTargets::OfflineAndLinuxExit
        ));
        // The offline stages stay offline.
        assert!(matches!(
            ChaosSignedStateAdversarialStage::SPEC.targets,
            ChaosTargets::Offline
        ));
        assert!(matches!(
            ChaosMembershipAdversarialStage::SPEC.targets,
            ChaosTargets::Offline
        ));
    }

    #[test]
    fn chaos_sigstop_reuses_daemon_fault_binary_with_sigstop_mode() {
        assert_eq!(
            ChaosDaemonSigstopSigcontStage.id(),
            StageId::ChaosDaemonSigstopSigcont
        );
        assert_eq!(
            ChaosDaemonSigstopSigcontStage.name(),
            "chaos_daemon_sigstop_sigcont"
        );
        assert_eq!(
            ChaosDaemonSigstopSigcontStage.dependencies(),
            &[StageId::LiveMixedTopologyValidation]
        );
        assert_eq!(ChaosDaemonSigstopSigcontStage.fanout(), StageFanout::Once);
        assert_eq!(
            ChaosDaemonSigstopSigcontStage::SPEC.bin,
            "live_chaos_daemon_fault_test"
        );
        assert_eq!(
            ChaosDaemonSigstopSigcontStage::SPEC.extra_args,
            &[("--fault-mode", "sigstop-cont")]
        );
    }

    #[test]
    fn offline_chaos_stages_do_not_require_ssh_targets() {
        assert!(matches!(
            ChaosSignedStateAdversarialStage::SPEC.targets,
            ChaosTargets::Offline
        ));
        assert_eq!(
            ChaosSignedStateAdversarialStage::SPEC.extra_args,
            &[("--scenario", "all")]
        );
    }

    fn chaos_witness_temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "chaos_witness_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ))
    }

    #[test]
    fn chaos_report_witness_missing_artifact_is_rejected() {
        let dir = chaos_witness_temp_dir("missing");
        std::fs::create_dir_all(&dir).unwrap();
        let err = verify_chaos_report_artifact(&dir, "chaos_clock_attack")
            .expect_err("a pass with no report artifact must be rejected");
        assert!(err.contains("chaos_clock_attack_report.json"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chaos_report_witness_empty_artifact_is_rejected() {
        let dir = chaos_witness_temp_dir("empty");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("chaos_clock_attack_report.json"), b"").unwrap();
        let err = verify_chaos_report_artifact(&dir, "chaos_clock_attack")
            .expect_err("an empty report artifact must be rejected");
        assert!(err.contains("is empty"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chaos_report_witness_present_artifact_passes() {
        let dir = chaos_witness_temp_dir("present");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("chaos_signed_state_adversarial_report.json"),
            b"{\"overall_status\":\"pass\"}\n",
        )
        .unwrap();
        verify_chaos_report_artifact(&dir, "chaos_signed_state_adversarial")
            .expect("a passing report artifact must verify");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// b30: only an explicit `overall_status: "skipped"` report WITH a
    /// non-empty `skip_reason` is a declared precondition skip; anything
    /// else (bare skip, empty reason, pass, fail, garbage) is not — the
    /// stage verdict must stay fail-closed.
    #[test]
    fn chaos_report_precondition_skip_detected_only_with_a_precise_reason() {
        let skip = r#"{"overall_status":"skipped","skip_reason":"libfaketime shared object not readable; chaos clock-attack stage cannot inject a clock fault"}"#;
        assert!(
            chaos_report_precondition_skip(skip)
                .expect("a reasoned skip report must be detected")
                .contains("faketime"),
            "the detected reason must be the report's own reason string"
        );
        assert!(
            chaos_report_precondition_skip(r#"{"overall_status":"skipped"}"#).is_none(),
            "a bare skipped verdict without a reason is never a skip"
        );
        assert!(
            chaos_report_precondition_skip(r#"{"overall_status":"skipped","skip_reason":"  "}"#)
                .is_none(),
            "an empty (whitespace-only) reason is not a precise reason"
        );
        assert!(
            chaos_report_precondition_skip(r#"{"overall_status":"pass"}"#).is_none(),
            "a pass is never a skip"
        );
        assert!(
            chaos_report_precondition_skip(r#"{"overall_status":"fail"}"#).is_none(),
            "a fail is never a skip — it must fail the stage"
        );
        assert!(
            chaos_report_precondition_skip("garbage").is_none(),
            "non-JSON is never a skip"
        );
    }

    // Audit I2 (2026-09-11) finding 3: a bin that writes overall_status "fail"
    // and exits 0 must fail the stage — the report is the verdict, the exit
    // code alone is not.
    #[test]
    fn chaos_report_witness_failing_report_fails_stage_on_zero_exit() {
        let dir = chaos_witness_temp_dir("failing-report");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("chaos_signed_state_adversarial_report.json"),
            b"{\"overall_status\":\"fail\"}\n",
        )
        .unwrap();
        let err = verify_chaos_report_artifact(&dir, "chaos_signed_state_adversarial")
            .expect_err("a failing report must fail the stage even on a zero bin exit");
        assert!(err.contains("\"fail\""), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chaos_report_witness_declared_per_stage_and_unique() {
        use crate::vm_lab::orchestrator::stage::StageEvidence;
        use std::collections::HashSet;

        let stages: [&dyn OrchestrationStage; 9] = [
            &ChaosClockAttackStage,
            &ChaosCrashRecoveryStage,
            &ChaosDaemonFaultStage,
            &ChaosDaemonSigstopSigcontStage,
            &ChaosMembershipAdversarialStage,
            &ChaosNetworkImpairmentStage,
            &ChaosPrivilegedBoundaryStage,
            &ChaosResourceExhaustionStage,
            &ChaosSignedStateAdversarialStage,
        ];
        let mut declared: HashSet<String> = HashSet::new();
        for stage in stages {
            let id = stage.id();
            let name = id.as_str();
            match id.evidence() {
                StageEvidence::File(relative) => {
                    assert_eq!(relative, chaos_report_relative_path(name));
                    assert!(declared.insert(relative.to_owned()));
                }
                other => panic!("stage {name} must declare its report File witness, got {other:?}"),
            }
        }
        assert_eq!(
            declared.len(),
            9,
            "each chaos stage needs its own report file"
        );
    }
}
