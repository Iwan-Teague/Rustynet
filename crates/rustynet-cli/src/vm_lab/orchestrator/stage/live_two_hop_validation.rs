#![allow(dead_code)]
use crate::vm_lab::VmGuestPlatform;
use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::StageOutcome;
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};

pub(crate) const TWO_HOP_REPORT_RELATIVE: &str = "live_two_hop_report.json";

// A pass verdict is only trustworthy when the binary's report artifact exists:
// the report carries the measured per-node two-hop outcomes, so a success exit
// without it is unwitnessed and must fail the stage (QH-83).
fn verify_report_artifact(report_dir: &std::path::Path) -> Result<(), String> {
    let path = report_dir.join(TWO_HOP_REPORT_RELATIVE);
    match std::fs::metadata(&path) {
        Ok(meta) if meta.len() > 0 => Ok(()),
        Ok(_) => Err(format!("pass witness artifact {path:?} is empty")),
        Err(err) => Err(format!("pass witness artifact {path:?} missing: {err}")),
    }
}

pub struct LiveTwoHopValidationStage;

impl OrchestrationStage for LiveTwoHopValidationStage {
    fn id(&self) -> StageId {
        StageId::LiveTwoHopValidation
    }
    fn name(&self) -> &str {
        "live_two_hop_validation"
    }
    fn dependencies(&self) -> &[StageId] {
        &[StageId::BlindExitDataplaneValidation]
    }
    fn applies_to_roles(&self) -> &[NodeRole] {
        &[]
    }
    fn fanout(&self) -> StageFanout {
        StageFanout::Once
    }

    fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
        if let Some(skip) =
            crate::vm_lab::orchestrator::stage::exit_only_topology_skip(ctx, "two-hop validation")
        {
            return skip;
        }
        // Two-hop routing requires a distinct entry/relay hop AND a second
        // client (client -> entry -> exit, with a second client). A minimal
        // topology (e.g. exit + single client) has neither and cannot exercise
        // two-hop — skip rather than fail-closed, matching the other role-gated
        // live-suite stages (which already skip when their role is absent). This
        // stage previously fail-closed on the missing 'entry' role; it only
        // surfaced once blind_exit_dataplane_validation (its dependency) began
        // reporting Skipped instead of Failed.
        // Report WHICH precondition is missing. An earlier version named only
        // the second-client half of this two-condition guard, so a topology that
        // simply lacked an `entry` node was told to add an `extra`/`aux` node —
        // sending the reader to the wrong remedy, which is the failure mode the
        // skip-reason work exists to remove.
        let missing_entry = alias_matching_label(ctx, "entry").is_none();
        let missing_second_client = ssh_params_for_second_client(ctx).is_err();
        if missing_entry || missing_second_client {
            let reason = match (missing_entry, missing_second_client) {
                (true, true) => {
                    "two-hop needs an `entry` hop and a second client, and this topology has \
                     neither: no node carries the `entry` role, and none carries `extra` or `aux`"
                }
                (true, false) => {
                    "two-hop needs an `entry` hop to route through: no node in this topology \
                     carries the `entry` role (a `relay` node does not satisfy it)"
                }
                (false, true) => {
                    "two-hop needs a second client: no node in this topology carries the \
                     `extra` or `aux` role"
                }
                (false, false) => unreachable!("guard only entered when one is missing"),
            };
            return StageOutcome::Skipped(reason.to_owned());
        }
        let exit_params = match ssh_params_for_role(ctx, "exit") {
            Ok(p) => p,
            Err(e) => return StageOutcome::Failed(e),
        };
        let client_params = match ssh_params_for_role(ctx, "client") {
            Ok(p) => p,
            Err(e) => return StageOutcome::Failed(e),
        };
        let entry_params = match ssh_params_for_role(ctx, "entry") {
            Ok(p) => p,
            Err(e) => return StageOutcome::Failed(e),
        };
        let second_client_params = match ssh_params_for_second_client(ctx) {
            Ok(p) => p,
            Err(e) => return StageOutcome::Failed(e),
        };

        let exit_node_id = match ctx.node_ids.get(&exit_params.alias) {
            Some(id) => id.clone(),
            None => return StageOutcome::Failed("exit node_id not found".into()),
        };
        let client_node_id = match ctx.node_ids.get(&client_params.alias) {
            Some(id) => id.clone(),
            None => return StageOutcome::Failed("client node_id not found".into()),
        };
        let entry_node_id = match ctx.node_ids.get(&entry_params.alias) {
            Some(id) => id.clone(),
            None => return StageOutcome::Failed("entry node_id not found".into()),
        };
        let second_client_node_id = match ctx.node_ids.get(&second_client_params.alias) {
            Some(id) => id.clone(),
            None => return StageOutcome::Failed("second_client node_id not found".into()),
        };

        let report_path = ctx.report_dir.join(TWO_HOP_REPORT_RELATIVE);
        let log_path = ctx.report_dir.join("live_two_hop.log");

        // Honour the run's `--ssh-allow-cidrs` rather than hardcoding a
        // default-route bypass.
        //
        // The management-SSH bypass installs one route per allow-CIDR into
        // table 51820 on the UNDERLAY interface
        // (`apply_fail_closed_management_bypass_routes`). With `0.0.0.0/0`
        // that route is `0.0.0.0/0 dev <underlay>` — the same destination the
        // exit's own policy routing installs as `0.0.0.0/0 dev rustynet0`, in
        // the same table. `ip route replace` is last-writer-wins, so the two
        // clobber each other and the killswitch then fails its own assertion
        // every reconcile:
        //
        //   missing owned bypass route in table 51820:
        //     expected=0.0.0.0/0 dev enp0s1 output=default dev rustynet0
        //
        // which restricts the daemon and makes `route advertise` impossible on
        // the very node this stage needs to advertise. The legacy bash
        // orchestrator always passed a real management CIDR
        // (SSH_ALLOW_CIDRS="192.168.18.0/24") and never hit this — which is a
        // large part of why two-hop passed there and never here.
        //
        // A /0 management bypass is not merely unlucky: it means "send
        // everything over the underlay", which is incoherent on a node that is
        // also serving a tunnel. Fail closed and say so rather than install a
        // route that fights the exit.
        let ssh_allow_cidrs = ctx.ssh_allow_cidrs.trim();
        if ssh_allow_cidrs.is_empty() {
            return StageOutcome::Failed(
                "two-hop needs --ssh-allow-cidrs set to the lab's management CIDR (e.g. \
                 192.168.64.0/24); it installs a management bypass route per CIDR and a \
                 default-route bypass collides with the exit's own 0.0.0.0/0 route in table \
                 51820"
                    .to_owned(),
            );
        }
        if ssh_allow_cidrs
            .split(',')
            .any(|cidr| matches!(cidr.trim(), "0.0.0.0/0" | "::/0"))
        {
            return StageOutcome::Failed(format!(
                "--ssh-allow-cidrs {ssh_allow_cidrs:?} contains a default route; the management \
                 bypass would collide with the exit's own 0.0.0.0/0 route in table 51820 and \
                 wedge the daemon in restricted-safe mode. Pass the management CIDR instead."
            ));
        }
        let ssh_allow_cidrs = ssh_allow_cidrs.to_owned();
        let ssh_allow_cidrs = ssh_allow_cidrs.as_str();

        let exit_target = format!("{}@{}", exit_params.user, exit_params.host);
        let client_target = format!("{}@{}", client_params.user, client_params.host);
        let entry_target = format!("{}@{}", entry_params.user, entry_params.host);
        let second_client_target = format!(
            "{}@{}",
            second_client_params.user, second_client_params.host
        );

        let report_path_str = match crate::vm_lab::orchestrator::stage::require_utf8_path(
            &report_path,
            "report path",
        ) {
            Ok(value) => value,

            Err(err) => return StageOutcome::Failed(err),
        };
        let log_path_str =
            match crate::vm_lab::orchestrator::stage::require_utf8_path(&log_path, "log path") {
                Ok(value) => value,
                Err(err) => return StageOutcome::Failed(err),
            };
        let identity_file = match crate::vm_lab::orchestrator::stage::require_utf8_path(
            &exit_params.identity_file,
            "identity file",
        ) {
            Ok(value) => value,
            Err(err) => return StageOutcome::Failed(err),
        };
        let known_hosts = match crate::vm_lab::orchestrator::stage::require_utf8_path(
            &exit_params.known_hosts,
            "known hosts",
        ) {
            Ok(value) => value,
            Err(err) => return StageOutcome::Failed(err),
        };

        let result = std::process::Command::new("cargo")
            .args([
                "run",
                "--quiet",
                "-p",
                "rustynet-cli",
                "--features",
                "vm-lab",
                "--bin",
                "live_linux_two_hop_test",
                "--",
                "--ssh-identity-file",
                identity_file,
                "--known-hosts",
                known_hosts,
                "--final-exit-host",
                &exit_target,
                "--final-exit-node-id",
                &exit_node_id,
                "--client-host",
                &client_target,
                "--client-node-id",
                &client_node_id,
                "--entry-host",
                &entry_target,
                "--entry-node-id",
                &entry_node_id,
                "--second-client-host",
                &second_client_target,
                "--second-client-node-id",
                &second_client_node_id,
                "--ssh-allow-cidrs",
                ssh_allow_cidrs,
                "--report-path",
                report_path_str,
                "--log-path",
                log_path_str,
            ])
            .output();

        match result {
            Ok(output) => {
                if output.status.success() {
                    match verify_report_artifact(&ctx.report_dir) {
                        Ok(()) => StageOutcome::Passed,
                        Err(e) => StageOutcome::Failed(e),
                    }
                } else {
                    StageOutcome::Failed(
                        // Name the binary's own complete log: the inline copy is
                        // clipped, and without this pointer that disclosure reads as
                        // evidence loss when a full unclipped log sits beside it.
                        crate::vm_lab::orchestrator::stage::format_stage_binary_failure_with_log(
                            "live_two_hop binary",
                            output.status,
                            &output.stdout,
                            &output.stderr,
                            Some(log_path_str),
                        ),
                    )
                }
            }
            Err(e) => StageOutcome::Failed(format!("live_two_hop binary invocation failed: {e}")),
        }
    }
}

struct ResolvedParams {
    alias: String,
    host: String,
    user: String,
    identity_file: std::path::PathBuf,
    known_hosts: std::path::PathBuf,
}

fn alias_matching_label(ctx: &OrchestrationContext, label: &str) -> Option<String> {
    ctx.assignments
        .iter()
        .find(|a| a.role.as_str() == label)
        .map(|a| a.alias.clone())
}

fn ssh_params_for_role(ctx: &OrchestrationContext, label: &str) -> Result<ResolvedParams, String> {
    let alias = alias_matching_label(ctx, label)
        .ok_or_else(|| format!("no node with role label '{label}' in assignments"))?;
    let adapter = ctx
        .adapters
        .get(alias.as_str())
        .ok_or_else(|| format!("no adapter for {alias} (label '{label}')"))?;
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
    for label in &["extra", "aux"] {
        if let Ok(params) = ssh_params_for_role(ctx, label) {
            return Ok(params);
        }
    }
    Err("no second client found: neither 'extra' nor 'aux' role label in assignments".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_lab::orchestrator::stage::StageEvidence;

    #[test]
    fn stage_id_is_live_two_hop() {
        let stage = LiveTwoHopValidationStage;
        assert_eq!(stage.id(), StageId::LiveTwoHopValidation);
    }

    #[test]
    fn stage_name_is_lowercase_kebab() {
        let stage = LiveTwoHopValidationStage;
        assert_eq!(stage.name(), "live_two_hop_validation");
    }

    #[test]
    fn depends_on_blind_exit_dataplane() {
        let stage = LiveTwoHopValidationStage;
        assert_eq!(
            stage.dependencies(),
            &[StageId::BlindExitDataplaneValidation]
        );
    }

    #[test]
    fn fanout_is_once() {
        let stage = LiveTwoHopValidationStage;
        assert_eq!(stage.fanout(), StageFanout::Once);
    }

    #[test]
    fn skips_when_topology_lacks_entry_and_second_client() {
        use crate::vm_lab::orchestrator::role::NodeRole;
        use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
        use std::collections::HashMap;
        // exit + single client: no 'entry' hop and no 'extra'/'aux' second
        // client -> two-hop is inapplicable -> Skipped (not Failed), returning
        // before any adapter/ssh resolution. Regression for the live-lab false
        // failure "no node with role label 'entry' in assignments".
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
        assert!(
            matches!(
                LiveTwoHopValidationStage.execute(&mut ctx),
                StageOutcome::Skipped(_)
            ),
            "expected a skip; got {:?}",
            LiveTwoHopValidationStage.execute(&mut ctx)
        );
    }

    #[test]
    fn live_two_hop_declared_witness_matches_its_artifact_path() {
        assert_eq!(
            StageId::LiveTwoHopValidation.evidence(),
            StageEvidence::File(TWO_HOP_REPORT_RELATIVE)
        );
    }

    #[test]
    fn live_two_hop_pass_without_report_artifact_is_fatal() {
        let dir = std::env::temp_dir().join(format!(
            "live_two_hop_witness_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let err = verify_report_artifact(&dir).expect_err("missing artifact must fail");
        assert!(err.contains(TWO_HOP_REPORT_RELATIVE));
        std::fs::remove_dir_all(&dir).ok();
    }
}
