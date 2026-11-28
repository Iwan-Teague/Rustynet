#![allow(dead_code)]
use crate::vm_lab::VmGuestPlatform;
use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::StageOutcome;
use crate::vm_lab::orchestrator::evidence::append_stage_evidence_line;
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::role_validation::exit_demotion_residue::{
    exit_demotion_residue_runtime_implemented, validate_linux_exit_demotion_residue,
};
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};

const REPORTED_SKIPS_FILENAME: &str = "exit_demotion_residue_validation.reported_skips.json";

/// Prove the Linux exit node's demotion to client leaves no residue —
/// NAT table torn down, forwarding restored, daemon still running —
/// folding the formerly bash-only two-phase capture + evaluation into a
/// first-class OrchestrationStage.
///
/// Runs after `active_exit` (all exit lifecycle stages must complete
/// before demotion). Applies ONLY to the assigned exit node; a macOS / Windows
/// node is reported-skipped (named, never a silent pass) via
/// [`exit_demotion_residue_runtime_implemented`].
///
/// Side-effect: demotes the Linux exit to client through the public CLI
/// surface (`rustynet role set client`), then restores the node before
/// returning — a restore failure fails the stage, since an exit left
/// demoted poisons every later admin-only stage. The demotion outlives the
/// stage in two places, so BOTH are recorded before any demotion command and
/// BOTH are restored and verified: the daemon's LIVE primary role (public
/// CLI + the bounded `node_role=` poll) and the PERSISTED role line in
/// `/etc/default/rustynetd` (argv-only `sudo -n sed` rewrite, read back
/// through the same `grep` as the record). `role set` alone cannot restore
/// the persisted line: it plans from the live preset, and a daemon that
/// still reports `admin` plans a no-op (katana-xnet-146). An unrecordable
/// persisted line (absent / several / garbled) fails the stage BEFORE the
/// demotion. The restore re-establishes the primary role only, not the
/// exit-serving posture (advertise / NAT are deliberately not re-run; later
/// exit stages re-assert serving). The two-phase capture (before + after
/// snapshot) provides the anti-vacuous "was serving exit" guard.
pub struct ExitDemotionResidueValidationStage;

impl OrchestrationStage for ExitDemotionResidueValidationStage {
    fn id(&self) -> StageId {
        StageId::ExitDemotionResidueValidation
    }
    fn name(&self) -> &str {
        "exit_demotion_residue_validation"
    }
    fn dependencies(&self) -> &[StageId] {
        &[StageId::ExitNatLifecycleValidation]
    }
    fn applies_to_roles(&self) -> &[NodeRole] {
        &[NodeRole::Exit]
    }
    fn fanout(&self) -> StageFanout {
        StageFanout::Once
    }

    fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
        let alias = match ctx.assignments.iter().find(|a| a.role == NodeRole::Exit) {
            Some(assignment) => assignment.alias.clone(),
            None => {
                return StageOutcome::Failed(
                    "exit-demotion-residue: no Exit node in assignments".to_owned(),
                );
            }
        };
        let adapter = match ctx.adapters.get(alias.as_str()) {
            Some(adapter) => adapter,
            None => {
                return StageOutcome::Failed(format!(
                    "{alias}: no adapter for exit-demotion-residue node"
                ));
            }
        };
        let platform = adapter.platform();
        if !exit_demotion_residue_runtime_implemented(platform) {
            let reported_skips = vec![(alias, format!("{platform:?}"))];
            write_reported_skips_note(ctx, &reported_skips);
            return StageOutcome::Skipped(format!(
                "exit-demotion residue validation is not implemented for {platform:?}"
            ));
        }
        let shell = match adapter.shell_host() {
            Ok(shell) => shell,
            Err(e) => {
                return StageOutcome::Failed(format!("{alias}: shell host unavailable: {e}"));
            }
        };
        let daemon_path = match platform.lab_daemon_path() {
            Some(path) => path,
            None => {
                return StageOutcome::Failed(format!(
                    "{alias}: no rustynetd daemon path for platform {platform:?} \
                     (gate/dispatch desync: the runtime gate accepted a platform \
                     the adapter path table cannot serve)"
                ));
            }
        };
        let validation = match validation_kind_for(platform) {
            Some(kind) => kind,
            None => {
                return StageOutcome::Failed(format!(
                    "{alias}: exit demotion residue gate accepted {platform:?} but \
                     no validator dispatches it (gate/dispatch desync)"
                ));
            }
        };
        let failures = match validation {
            ExitDemotionResidueValidationKind::Linux => {
                match validate_linux_exit_demotion_residue(&*shell, daemon_path, &alias) {
                    Ok(()) => Vec::new(),
                    Err(e) => vec![format!("{alias}: {e}")],
                }
            }
        };
        let reported_skips = Vec::new();

        // QH-83: the witness is written on the single pass path and a write
        // failure fails the stage — an unwitnessed demotion-residue pass must
        // never be recorded (the runner would demote it).
        match outcome_for(&failures, &reported_skips) {
            StageOutcome::Passed => {
                match write_exit_demotion_residue_witness(&ctx.report_dir, &alias) {
                    Ok(()) => StageOutcome::Passed,
                    Err(e) => StageOutcome::Failed(format!(
                        "exit demotion residue witness write failed: {e}"
                    )),
                }
            }
            other => other,
        }
    }
}

/// Writes the QH-83 witness line for an exit-demotion-residue PASS: the exit
/// alias whose demotion residue (NAT + firewall rules) was actually proven
/// clean, so a bare PASS can never be recorded without the on-disk evidence
/// behind it. An unwritable witness fails the stage — fail closed.
fn write_exit_demotion_residue_witness(
    report_dir: &std::path::Path,
    exit_alias: &str,
) -> Result<(), String> {
    append_stage_evidence_line(
        report_dir,
        StageId::ExitDemotionResidueValidation.as_str(),
        &format!("exit_demotion_residue=clean exit={exit_alias}"),
    )
}

/// The validator the exit demotion residue proof dispatches. Extracted from
/// `execute` so the dispatch table is unit-testable: the former
/// `_ => unreachable!("runtime implementation gate accepts desktop platforms
/// only")` arm panicked the stage thread whenever the runtime gate and this
/// table drifted (audit I1). An uncovered platform now maps to `None` and
/// the stage fails closed naming the desync instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitDemotionResidueValidationKind {
    Linux,
}

fn validation_kind_for(platform: VmGuestPlatform) -> Option<ExitDemotionResidueValidationKind> {
    match platform {
        VmGuestPlatform::Linux => Some(ExitDemotionResidueValidationKind::Linux),
        VmGuestPlatform::Macos
        | VmGuestPlatform::Windows
        | VmGuestPlatform::Ios
        | VmGuestPlatform::Android => None,
    }
}

fn outcome_for(failures: &[String], reported_skips: &[(String, String)]) -> StageOutcome {
    if !failures.is_empty() {
        StageOutcome::Failed(failures.join("; "))
    } else if !reported_skips.is_empty() {
        StageOutcome::Skipped(format!(
            "no node executed this validation; {} node(s) reported a runtime skip",
            reported_skips.len()
        ))
    } else {
        StageOutcome::Passed
    }
}

fn reported_skips_json_bytes(reported_skips: &[(String, String)]) -> Vec<u8> {
    let skipped: Vec<serde_json::Value> = reported_skips
        .iter()
        .map(|(alias, platform)| serde_json::json!({ "alias": alias, "platform": platform }))
        .collect();
    let body = serde_json::json!({
        "stage": "exit_demotion_residue_validation",
        "reported_skipped_exit_demotion_residue": skipped,
        "reason": "Exit-demotion-residue validation runs live on Linux through the \
                   Rust engine; non-Linux nodes are reported-skipped (named, never \
                   a silent pass)",
    });
    serde_json::to_vec_pretty(&body).unwrap_or_default()
}

fn write_reported_skips_note(ctx: &OrchestrationContext, reported_skips: &[(String, String)]) {
    let path = ctx.report_dir.join(REPORTED_SKIPS_FILENAME);
    let _ = std::fs::write(&path, reported_skips_json_bytes(reported_skips));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn stage_evidence_is_scoped_to_assigned_exit() {
        assert_eq!(
            ExitDemotionResidueValidationStage.applies_to_roles(),
            &[NodeRole::Exit]
        );
    }

    #[test]
    fn outcome_no_failures_no_skips_is_passed() {
        assert_eq!(outcome_for(&[], &[]), StageOutcome::Passed);
    }

    #[test]
    fn outcome_reported_skip_only_is_skipped() {
        assert!(
            matches!(
                outcome_for(&[], &[("mac-1".into(), "Macos".into())]),
                StageOutcome::Skipped(_)
            ),
            "expected a skip; got {:?}",
            outcome_for(&[], &[("mac-1".into(), "Macos".into())])
        );
    }

    #[test]
    fn outcome_failure_is_failed_even_with_skips() {
        assert!(matches!(
            outcome_for(
                &["deb-1: residual open relay".into()],
                &[("mac-1".into(), "Macos".into())]
            ),
            StageOutcome::Failed(_)
        ));
    }

    #[test]
    fn reported_skip_note_names_every_skipped_node() {
        let bytes = reported_skips_json_bytes(&[
            ("mac-1".into(), "Macos".into()),
            ("win-1".into(), "Windows".into()),
        ]);
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("mac-1") && s.contains("win-1"));
        assert!(s.contains("exit_demotion_residue_validation"));
    }

    #[test]
    fn no_exit_assignment_fails_closed() {
        let mut ctx = OrchestrationContext {
            role_rewrites: std::collections::BTreeMap::new(),
            assignments: vec![],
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
        let outcome = ExitDemotionResidueValidationStage.execute(&mut ctx);
        assert!(matches!(outcome, StageOutcome::Failed(message) if message.contains("no Exit")));
    }

    /// Mutation caught: restoring the `_ => unreachable!("runtime
    /// implementation gate accepts desktop platforms only")` dispatch arm
    /// (in `validation_kind_for` or the `lab_daemon_path` call site) makes
    /// this test panic on an uncovered platform instead of observing the
    /// fail-closed `None` mapping (audit I1).
    #[test]
    fn validation_kind_never_panics_on_ungated_platforms() {
        assert_eq!(
            validation_kind_for(VmGuestPlatform::Linux),
            Some(ExitDemotionResidueValidationKind::Linux)
        );
        for uncovered in [
            VmGuestPlatform::Macos,
            VmGuestPlatform::Windows,
            VmGuestPlatform::Ios,
            VmGuestPlatform::Android,
        ] {
            assert_eq!(
                validation_kind_for(uncovered),
                None,
                "platform {uncovered:?} must map to None, never a panic"
            );
        }
    }

    // QH-83: the pass witness must name the exit alias and the clean verdict
    // — a bare "pass" line would be appeasement, not evidence. Mutation
    // caught: dropping the witness write or demoting it to best-effort.
    #[test]
    fn exit_demotion_residue_witness_line_names_the_exit_alias() {
        let dir = std::env::temp_dir().join(format!(
            "exdemo_witness_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_exit_demotion_residue_witness(&dir, "exit-a").expect("witness write");
        let log = std::fs::read_to_string(
            crate::vm_lab::orchestrator::evidence::rust_native_stage_log_path(
                &dir,
                StageId::ExitDemotionResidueValidation.as_str(),
            ),
        )
        .expect("stage log");
        assert!(log.contains("exit_demotion_residue=clean"), "{log}");
        assert!(log.contains("exit=exit-a"), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fail-closed check: a witness write that cannot land must surface as an
    /// error the execute path turns into `Failed` — never a silent pass.
    #[test]
    fn exit_demotion_residue_witness_write_failure_is_propagated() {
        let dir = std::env::temp_dir().join(format!(
            "exdemo_witness_blocker_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("test dir");
        std::fs::write(dir.join("logs"), b"not a directory").expect("blocker file");
        let err = write_exit_demotion_residue_witness(&dir, "exit-a")
            .expect_err("witness write must fail when the logs path is a regular file");
        assert!(!err.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
