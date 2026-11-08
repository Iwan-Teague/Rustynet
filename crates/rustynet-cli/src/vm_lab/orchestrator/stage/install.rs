#![allow(dead_code)]
use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::StageOutcome;
use crate::vm_lab::orchestrator::evidence::append_stage_evidence_line;
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};

/// Writes the QH-83 witness line for a bootstrap_hosts PASS: installed vs
/// reused-validated counts travel with the verdict, so a rebuild-only run
/// (or an empty scope) stays auditable instead of passing invisibly. `prebuilt`
/// is how many of the installed nodes took host-built binaries instead of a
/// guest build (`--prebuilt-node-binaries` / host-cross-binary).
fn write_bootstrap_witness(
    report_dir: &std::path::Path,
    installed: usize,
    reused_validated: usize,
    prebuilt: usize,
) -> Result<(), String> {
    append_stage_evidence_line(
        report_dir,
        StageId::BootstrapHosts.as_str(),
        &format!(
            "bootstrap_hosts installed={installed} reused_validated={reused_validated} total={} prebuilt={prebuilt}",
            installed + reused_validated
        ),
    )
}

/// Pure predicate: is `alias` part of this run's active build set?
///
/// `None` (no `--rebuild-nodes`) means every node is active — the default.
/// `Some` limits the active set to the listed aliases. A node NOT in the active
/// set is **left entirely intact**: both `cleanup_hosts` and `bootstrap_hosts`
/// skip it, so it keeps its already-installed, already-running daemon from a
/// prior run. (The two stages must agree — `cleanup_hosts` wipes runtime state,
/// so cleaning a node we then refuse to rebuild would strand it without a
/// daemon.) This lets a single-node daemon fix be retested without a full
/// multi-node rebuild.
pub fn node_in_rebuild_set(rebuild_only: Option<&[String]>, alias: &str) -> bool {
    match rebuild_only {
        None => true,
        Some(list) => list.iter().any(|a| a == alias),
    }
}

pub struct BootstrapHostsStage {
    /// When `Some`, only these aliases are (re)built; others reuse their
    /// existing daemon. `None` = rebuild every node (the default).
    rebuild_only: Option<Vec<String>>,
    max_parallel_node_workers: usize,
    shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl BootstrapHostsStage {
    pub fn new(
        rebuild_only: Option<Vec<String>>,
        max_parallel_node_workers: usize,
        shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        BootstrapHostsStage {
            rebuild_only,
            max_parallel_node_workers: max_parallel_node_workers.max(1),
            shutdown_flag,
        }
    }
}

impl OrchestrationStage for BootstrapHostsStage {
    fn id(&self) -> StageId {
        StageId::BootstrapHosts
    }
    fn name(&self) -> &str {
        "bootstrap_hosts"
    }
    fn dependencies(&self) -> &[StageId] {
        &[StageId::CleanupHosts]
    }
    fn applies_to_roles(&self) -> &[NodeRole] {
        &[]
    }
    fn fanout(&self) -> StageFanout {
        StageFanout::PerNode
    }

    fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
        let source = match ctx.source_archive.clone() {
            Some(s) => s,
            None => return StageOutcome::Failed("no source archive in context".to_owned()),
        };
        let rebuild_only = self.rebuild_only.as_deref();
        let aliases: Vec<String> = ctx.assignments.iter().map(|a| a.alias.clone()).collect();
        let results = crate::vm_lab::orchestrator::parallel::bounded_parallel_map_cancellable(
            &aliases,
            self.max_parallel_node_workers,
            &self.shutdown_flag,
            |alias| {
                if !node_in_rebuild_set(rebuild_only, alias) {
                    // Not in --rebuild-nodes: leave the node intact (cleanup_hosts
                    // skipped it too), reusing its existing daemon build.
                    // Downstream stages re-collect this node's identity from the
                    // live host over SSH, so no rebuild is required.
                    let r = match ctx.adapters.get(alias.as_str()) {
                        Some(adapter) => validate_reused_daemon(alias, adapter.as_ref()),
                        None => Err(format!(
                            "no adapter for reused node '{alias}'; cannot validate daemon readiness"
                        )),
                    };
                    return (alias.clone(), r);
                }
                let r = match ctx.adapters.get(alias.as_str()) {
                    Some(adapter) => adapter
                        .install_daemon(&source, ctx)
                        .map(|_| ())
                        .map_err(|e| e.to_string()),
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
        if errors.is_empty() {
            // QH-83: the witness is written on EVERY pass path and a write
            // failure fails the stage — an unwitnessed bootstrap pass must
            // not stand.
            let installed = aliases
                .iter()
                .filter(|alias| node_in_rebuild_set(rebuild_only, alias))
                .count();
            let reused_validated = aliases.len() - installed;
            let mut prebuilt = 0usize;
            for alias in aliases
                .iter()
                .filter(|alias| node_in_rebuild_set(rebuild_only, alias))
            {
                match crate::vm_lab::orchestrator::stage::host_cross_build::read_host_cross_binaries(
                    &ctx.report_dir,
                    alias,
                ) {
                    Ok(Some(_)) => prebuilt += 1,
                    Ok(None) => {}
                    Err(e) => {
                        return StageOutcome::Failed(format!(
                            "bootstrap witness: prebuilt manifest unreadable: {e}"
                        ));
                    }
                }
            }
            match write_bootstrap_witness(&ctx.report_dir, installed, reused_validated, prebuilt) {
                Ok(()) => StageOutcome::Passed,
                Err(e) => StageOutcome::Failed(format!("bootstrap witness write failed: {e}")),
            }
        } else {
            StageOutcome::Failed(errors.join("; "))
        }
    }
}

fn validate_reused_daemon(
    alias: &str,
    adapter: &dyn crate::vm_lab::orchestrator::adapter::node_adapter::NodeAdapter,
) -> Result<(), String> {
    adapter.collect_node_id().map_err(|err| {
        format!(
            "reused node excluded by --rebuild-nodes is not daemon-ready \
             (node_id probe failed); include '{alias}' in --rebuild-nodes or run without \
             --rebuild-nodes to rebuild all nodes: {err}"
        )
    })?;
    adapter.collect_wireguard_public_key().map_err(|err| {
        format!(
            "reused node excluded by --rebuild-nodes is not daemon-ready \
             (wireguard public-key probe failed); include '{alias}' in --rebuild-nodes or run \
             without --rebuild-nodes to rebuild all nodes: {err}"
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
    use crate::vm_lab::orchestrator::source_archive::SourceArchive;
    use std::collections::HashMap;

    fn ctx_with_assignment(alias: &str) -> OrchestrationContext {
        OrchestrationContext {
            role_rewrites: std::collections::BTreeMap::new(),
            assignments: vec![NodeRoleAssignment {
                alias: alias.to_owned(),
                role: NodeRole::Client,
            }],
            adapters: HashMap::new(),
            source_archive: Some(SourceArchive {
                path: std::env::temp_dir(),
            }),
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
        }
    }

    #[test]
    fn no_source_archive_fails() {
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
            BootstrapHostsStage::new(
                None,
                1,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            )
            .execute(&mut ctx),
            StageOutcome::Failed(_)
        ));
    }

    #[test]
    fn node_in_rebuild_set_none_includes_all() {
        // Default (no --rebuild-nodes): every node rebuilds.
        assert!(node_in_rebuild_set(None, "windows-utm-1"));
        assert!(node_in_rebuild_set(None, "debian-headless-1"));
    }

    #[test]
    fn node_in_rebuild_set_some_limits_to_listed() {
        let only = vec!["windows-utm-1".to_owned()];
        assert!(node_in_rebuild_set(Some(&only), "windows-utm-1"));
        assert!(!node_in_rebuild_set(Some(&only), "debian-headless-1"));
    }

    #[test]
    fn node_in_rebuild_set_empty_list_includes_nothing() {
        // An explicit empty set rebuilds no node (every node is reused as-is).
        let none: Vec<String> = vec![];
        assert!(!node_in_rebuild_set(Some(&none), "windows-utm-1"));
    }

    #[test]
    fn reused_node_without_adapter_fails_at_bootstrap_gate() {
        let mut ctx = ctx_with_assignment("reused-node");
        let stage = BootstrapHostsStage::new(
            Some(vec!["other-node".to_owned()]),
            1,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        let outcome = stage.execute(&mut ctx);
        assert!(matches!(outcome, StageOutcome::Failed(_)));
        let StageOutcome::Failed(message) = outcome else {
            unreachable!("checked above");
        };
        assert!(message.contains("cannot validate daemon readiness"));
    }

    // QH-83: a PASS verdict must leave a durable stage-log line naming the
    // installed vs reused counts (vacuity auditable). Mutation caught:
    // dropping the witness write or demoting it to best-effort.
    #[test]
    fn bootstrap_witness_line_names_installed_and_reused_counts() {
        let dir = std::env::temp_dir().join(format!(
            "bootstrap_witness_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);

        write_bootstrap_witness(&dir, 2, 1, 1).expect("witness write");

        let log = std::fs::read_to_string(
            crate::vm_lab::orchestrator::evidence::rust_native_stage_log_path(
                &dir,
                StageId::BootstrapHosts.as_str(),
            ),
        )
        .expect("stage log readable");
        assert!(
            log.contains("bootstrap_hosts installed=2 reused_validated=1 total=3 prebuilt=1"),
            "{log}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fail-closed check: a witness write that cannot land must surface as
    /// an error the stage turns into a failure (never a silent pass).
    #[test]
    fn bootstrap_witness_write_failure_is_propagated() {
        let blocker =
            std::env::temp_dir().join(format!("bootstrap_witness_blocker_{}", std::process::id()));
        let _ = std::fs::remove_file(&blocker);
        std::fs::write(&blocker, b"not a directory").expect("blocker file");

        let err = write_bootstrap_witness(&blocker, 1, 0, 0)
            .expect_err("write into a regular file path must fail");
        assert!(!err.is_empty());

        let _ = std::fs::remove_file(&blocker);
    }
}
