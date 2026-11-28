#![allow(dead_code)]
use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::StageOutcome;
use crate::vm_lab::orchestrator::evidence::append_stage_evidence_line;
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::stage::cloud_node_safety::guard_dataplane_nodes;
use crate::vm_lab::orchestrator::stage::node_diagnostics::{
    PHASE_POST_ENFORCE, capture_all_nodes_diagnostics,
};
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};

/// Writes the QH-83 witness line for an enforce_baseline_runtime PASS: the
/// enforced node count travels with the verdict so an empty scope could not
/// pass invisibly (and the F3 guard keeps it from passing at all).
fn write_enforce_witness(report_dir: &std::path::Path, aliases: &[String]) -> Result<(), String> {
    append_stage_evidence_line(
        report_dir,
        StageId::EnforceBaselineRuntime.as_str(),
        &format!(
            "enforced_nodes={} ({}) auto_tunnel_enforce=true",
            aliases.len(),
            aliases.join(",")
        ),
    )
}

pub struct EnforceBaselineRuntimeStage {
    max_parallel_node_workers: usize,
    shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Stage ids the plan elected; lets the cloud-node guard refuse plans that
    /// reboot a guarded node. Empty (the default) means nothing is planned.
    planned_stage_ids: Vec<StageId>,
}

impl EnforceBaselineRuntimeStage {
    pub fn new(
        max_parallel_node_workers: usize,
        shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            max_parallel_node_workers: max_parallel_node_workers.max(1),
            shutdown_flag,
            planned_stage_ids: Vec::new(),
        }
    }

    /// Supply the plan's stage ids (used by the cloud-node reboot refusal).
    #[must_use]
    pub fn with_planned_stage_ids(mut self, planned_stage_ids: Vec<StageId>) -> Self {
        self.planned_stage_ids = planned_stage_ids;
        self
    }
}

impl OrchestrationStage for EnforceBaselineRuntimeStage {
    fn id(&self) -> StageId {
        StageId::EnforceBaselineRuntime
    }
    fn name(&self) -> &str {
        "enforce_baseline_runtime"
    }
    fn dependencies(&self) -> &[StageId] {
        &[StageId::DistributeDnsZone]
    }
    fn applies_to_roles(&self) -> &[NodeRole] {
        &[]
    }
    fn fanout(&self) -> StageFanout {
        StageFanout::PerNode
    }

    fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
        // F3 fail-closed: an empty scope must not vacuously pass — enforce
        // is the stage that flips daemons to auto_tunnel_enforce=true, and
        // an empty assignments list here means a skip/reuse path bypassed
        // planning. Fail loudly instead.
        if ctx.assignments.is_empty() {
            return StageOutcome::Failed("no assignments in scope".to_owned());
        }
        // Cloud-node safety (dataplane_endpoint / tailnet-managed nodes only):
        // the tailscale path to the orchestrator must be direct and a node-side
        // dead-man must be armed BEFORE the killswitch engages (this re-arms
        // what verify_ssh_reachability armed, restarting the budget clock). Any
        // refusal aborts before any node is enforced. Other nodes are never
        // touched.
        if let Err(e) = guard_dataplane_nodes(
            ctx,
            &StageId::EnforceBaselineRuntime,
            &self.planned_stage_ids,
        ) {
            return StageOutcome::Failed(format!(
                "cloud-node safety guard refused to enforce: {e}"
            ));
        }
        let aliases: Vec<String> = ctx.assignments.iter().map(|a| a.alias.clone()).collect();
        let results = crate::vm_lab::orchestrator::parallel::bounded_parallel_map_cancellable(
            &aliases,
            self.max_parallel_node_workers,
            &self.shutdown_flag,
            |alias| {
                let r = match ctx.adapters.get(alias.as_str()) {
                    Some(adapter) => adapter.enforce_runtime(ctx).map_err(|e| {
                        // The adapter's enforce wait reports only the symptom
                        // (e.g. "WireGuard adapter did not get an IPv4 address
                        // within 90s"). Append the daemon's own fail-closed
                        // reason from its log so the failure digest names the
                        // cause (e.g. a membership role mismatch). Best-effort.
                        match adapter.collect_daemon_failure_reason() {
                            Ok(Some(reason)) => format!("{e} | daemon: {reason}"),
                            _ => e.to_string(),
                        }
                    }),
                    None => Err(format!("no adapter for '{alias}'")),
                };
                (alias.clone(), r)
            },
            |alias| {
                (
                    alias.clone(),
                    Err("cancelled before node work was admitted".to_owned()),
                )
            },
        );
        let errors: Vec<String> = results
            .into_iter()
            .filter_map(|(alias, r)| r.err().map(|e| format!("{alias}: {e}")))
            .collect();
        // Best-effort post-enforce network snapshot of every node (pass or
        // fail): it can never change the verdict below.
        capture_all_nodes_diagnostics(ctx, PHASE_POST_ENFORCE);
        if errors.is_empty() {
            // QH-83: the witness is written on EVERY pass path and a write
            // failure fails the stage — an unwitnessed enforce pass must
            // not stand.
            match write_enforce_witness(&ctx.report_dir, &aliases) {
                Ok(()) => StageOutcome::Passed,
                Err(e) => StageOutcome::Failed(format!("enforce witness write failed: {e}")),
            }
        } else {
            StageOutcome::Failed(errors.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    /// Setup provenance F3: an empty scope validated nothing, so the stage
    /// fails closed instead of passing vacuously. Mutation caught: reverting
    /// the guard to `return StageOutcome::Passed`.
    fn empty_assignments_fails_closed() {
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
            EnforceBaselineRuntimeStage::new(
                1,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            )
            .execute(&mut ctx),
            StageOutcome::Failed(_)
        ));
    }

    // QH-83: a PASS verdict must leave a durable stage-log line naming the
    // enforced node count. Mutation caught: dropping the witness write or
    // demoting it to best-effort.
    #[test]
    fn enforce_witness_line_names_the_enforced_node_count() {
        let dir = std::env::temp_dir().join(format!(
            "enforce_witness_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let aliases = vec!["exit-1".to_owned(), "client-1".to_owned()];
        write_enforce_witness(&dir, &aliases).expect("witness write");

        let log = std::fs::read_to_string(
            crate::vm_lab::orchestrator::evidence::rust_native_stage_log_path(
                &dir,
                StageId::EnforceBaselineRuntime.as_str(),
            ),
        )
        .expect("stage log readable");
        assert!(
            log.contains("enforced_nodes=2 (exit-1,client-1) auto_tunnel_enforce=true"),
            "{log}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fail-closed check: a witness write that cannot land must surface as
    /// an error the stage turns into a failure (never a silent pass).
    #[test]
    fn enforce_witness_write_failure_is_propagated() {
        let blocker =
            std::env::temp_dir().join(format!("enforce_witness_blocker_{}", std::process::id()));
        let _ = std::fs::remove_file(&blocker);
        std::fs::write(&blocker, b"not a directory").expect("blocker file");

        let err = write_enforce_witness(&blocker, &["exit-1".to_owned()])
            .expect_err("write into a regular file path must fail");
        assert!(!err.is_empty());

        let _ = std::fs::remove_file(&blocker);
    }
}
