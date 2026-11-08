#![allow(dead_code)]
use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::StageOutcome;
use crate::vm_lab::orchestrator::evidence::append_stage_evidence_line;
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::role_validation::blind_exit::{
    blind_exit_runtime_implemented, validate_blind_exit_runtime,
};
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};

const REPORTED_SKIPS_FILENAME: &str = "blind_exit.reported_skips.json";

/// Writes the per-validated-node witness line for a blind_exit PASS verdict.
///
/// Fail-closed: the caller turns any error into a stage failure, so a PASS
/// without a durable witness line can never be recorded (the runner demotes
/// a declared StageLog stage whose log is missing or empty to NotProven).
fn write_blind_exit_witness(report_dir: &std::path::Path, alias: &str) -> Result<(), String> {
    append_stage_evidence_line(
        report_dir,
        StageId::BlindExit.as_str(),
        &format!("{alias}: blind_exit role confirmed; forward rules judged; masquerade=none"),
    )
}

pub struct BlindExitStage;

impl OrchestrationStage for BlindExitStage {
    fn id(&self) -> StageId {
        StageId::BlindExit
    }
    fn name(&self) -> &str {
        "blind_exit"
    }
    fn dependencies(&self) -> &[StageId] {
        &[StageId::EnforceBaselineRuntime]
    }
    fn applies_to_roles(&self) -> &[NodeRole] {
        &[NodeRole::BlindExit]
    }
    fn fanout(&self) -> StageFanout {
        StageFanout::PerNode
    }

    fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
        let blind_exit_aliases: Vec<String> = ctx
            .assignments
            .iter()
            .filter(|a| a.role == NodeRole::BlindExit)
            .map(|a| a.alias.clone())
            .collect();

        if blind_exit_aliases.is_empty() {
            return StageOutcome::Skipped(
                "no node in this topology is assigned the blind_exit role".to_owned(),
            );
        }

        let mut failures: Vec<String> = Vec::new();
        let mut reported_skips: Vec<(String, String)> = Vec::new();
        for alias in &blind_exit_aliases {
            let adapter = match ctx.adapters.get(alias.as_str()) {
                Some(adapter) => adapter,
                None => {
                    failures.push(format!("{alias}: no adapter for blind_exit node"));
                    continue;
                }
            };
            let platform = adapter.platform();
            if !blind_exit_runtime_implemented(platform) {
                reported_skips.push((alias.clone(), format!("{platform:?}")));
                continue;
            }
            let shell = match adapter.shell_host() {
                Ok(shell) => shell,
                Err(e) => {
                    failures.push(format!("{alias}: shell host unavailable: {e}"));
                    continue;
                }
            };
            if let Err(e) = validate_blind_exit_runtime(&*shell, platform, alias) {
                failures.push(format!("{alias}: {e}"));
                continue;
            }
            if let Err(e) = write_blind_exit_witness(&ctx.report_dir, alias) {
                failures.push(format!("{alias}: evidence write failed: {e}"));
            }
        }

        if !reported_skips.is_empty() {
            let skips_json = serde_json::json!({
                "stage": "blind_exit",
                "reported_skips": reported_skips.iter().map(|(a, p)| {
                    serde_json::json!({"alias": a, "platform": p})
                }).collect::<Vec<_>>()
            });
            let path = ctx.report_dir.join(REPORTED_SKIPS_FILENAME);
            let _ = std::fs::write(
                &path,
                serde_json::to_string_pretty(&skips_json).unwrap_or_default(),
            );
        }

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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn empty_assignments_skips() {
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
        assert!(matches!(
            BlindExitStage.execute(&mut ctx),
            StageOutcome::Skipped(_)
        ));
    }

    // F4 witness proof: a validated node must leave a durable stage-log line,
    // because the catalog declares BlindExit as StageLog evidence (see
    // stage::mod BlindExit row) and the runner demotes an unwitnessed PASS.
    #[test]
    fn blind_exit_witness_line_is_written_per_validated_node() {
        let dir =
            std::env::temp_dir().join(format!("blind_exit_witness_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp report dir");

        write_blind_exit_witness(&dir, "blind-exit-a").expect("witness write");
        write_blind_exit_witness(&dir, "blind-exit-b").expect("witness write");

        let log = std::fs::read_to_string(
            crate::vm_lab::orchestrator::evidence::rust_native_stage_log_path(
                &dir,
                StageId::BlindExit.as_str(),
            ),
        )
        .expect("stage log readable");
        assert!(log.contains("blind-exit-a: blind_exit role confirmed"));
        assert!(log.contains("blind-exit-b: blind_exit role confirmed"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Fail-closed check: a witness write that cannot land must surface as an
    // error the stage turns into a failure (never swallowed into a bare PASS).
    #[test]
    fn blind_exit_witness_write_failure_is_propagated() {
        let blocker =
            std::env::temp_dir().join(format!("blind_exit_witness_blocker_{}", std::process::id()));
        let _ = std::fs::remove_file(&blocker);
        std::fs::write(&blocker, b"not a directory").expect("blocker file");

        let err = write_blind_exit_witness(&blocker, "blind-exit-a")
            .expect_err("write into a regular file path must fail");
        assert!(!err.is_empty());

        let _ = std::fs::remove_file(&blocker);
    }
}
