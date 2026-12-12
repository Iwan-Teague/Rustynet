#![allow(dead_code)]
use rustynet_control::roles::role_capability_csv;

use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::{BundleKind, StageOutcome};
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};
use crate::vm_lab::{RELAY_FORWARD_TEST_RELAY_BIND_PORT, RELAY_FORWARD_TEST_RELAY_ID};

pub struct DistributeAssignmentsStage {
    max_parallel_node_workers: usize,
    shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl DistributeAssignmentsStage {
    pub fn new(
        max_parallel_node_workers: usize,
        shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            max_parallel_node_workers: max_parallel_node_workers.max(1),
            shutdown_flag,
        }
    }
}

impl OrchestrationStage for DistributeAssignmentsStage {
    fn id(&self) -> StageId {
        StageId::DistributeAssignments
    }
    fn name(&self) -> &str {
        "distribute_assignments"
    }
    fn dependencies(&self) -> &[StageId] {
        &[StageId::DistributeMembership]
    }
    fn applies_to_roles(&self) -> &[NodeRole] {
        &[]
    }
    fn fanout(&self) -> StageFanout {
        StageFanout::Once
    }

    fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
        distribute_bundle_kind(
            ctx,
            BundleKind::Assignment,
            "rn-assignment",
            "assignment",
            self.max_parallel_node_workers,
            &self.shutdown_flag,
        )
    }
}

/// Build the env file content for bundle issuance.
pub(crate) fn build_bundle_env(
    ctx: &OrchestrationContext,
    kind: &BundleKind,
) -> Result<String, String> {
    // NODES_SPEC: node_id|endpoint|public_key_hex|capabilities;...
    // Capabilities are derived from the node role + platform so the
    // e2e-assignment-issue command can validate exit_server on the exit node.
    let mut nodes_parts = Vec::new();
    for a in &ctx.assignments {
        let node_id = ctx
            .node_ids
            .get(&a.alias)
            .ok_or_else(|| format!("no node_id for '{}'", a.alias))?;
        let pubkey = ctx
            .collected_pubkeys
            .get(&a.alias)
            .ok_or_else(|| format!("no pubkey for '{}'", a.alias))?;
        let endpoint = ctx
            .endpoints
            .get(&a.alias)
            .cloned()
            .unwrap_or_else(|| "0.0.0.0:51820".to_owned());
        let platform = ctx
            .adapters
            .get(&a.alias)
            .map(|adapter| adapter.platform())
            .ok_or_else(|| {
                format!(
                    "'{}': no adapter registered; platform unknown; \
                     refusing to assume Linux",
                    a.alias
                )
            })?;
        let capabilities = a.role.product_capabilities_for_platform(&platform)?;
        let caps_csv = role_capability_csv(&capabilities);
        // WindowsTrafficTestMatrixLiveDiagnosis_2026-09-05.md §11.3: temporary
        // diagnostic, paired with the one in collect_pubkeys.rs, to compare
        // exactly what value this stage reads from ctx.collected_pubkeys
        // against what collect_pubkeys itself inserted. Remove once the
        // stale-key mechanism is confirmed and fixed.
        eprintln!(
            "distribute_assignments: {} ({node_id}) pubkey_hex={} kind={kind:?}",
            a.alias, pubkey.0
        );
        nodes_parts.push(format!("{node_id}|{endpoint}|{}|{caps_csv}", pubkey.0));
    }
    let nodes_spec = nodes_parts.join(";");

    // ALLOW_SPEC: full mesh (every pair bidirectionally)
    let mut allow_parts = Vec::new();
    for src in &ctx.assignments {
        let src_id = ctx
            .node_ids
            .get(&src.alias)
            .ok_or_else(|| format!("no node_id for '{}'", src.alias))?;
        for dst in &ctx.assignments {
            if dst.alias == src.alias {
                continue;
            }
            let dst_id = ctx
                .node_ids
                .get(&dst.alias)
                .ok_or_else(|| format!("no node_id for '{}'", dst.alias))?;
            allow_parts.push(format!("{src_id}|{dst_id}"));
        }
    }
    let allow_spec = allow_parts.join(";");

    let mut lines = vec![
        format!("NODES_SPEC={nodes_spec}"),
        format!("ALLOW_SPEC={allow_spec}"),
    ];

    if matches!(kind, BundleKind::Traversal) {
        // Lab pipeline: use a 24-hour TTL so the traversal bundle remains valid through
        // the full pipeline and the reconcile loop.  Production nodes receive fresh
        // traversal bundles from the assignment-refresh timer; the lab distributes once.
        lines.push("TRAVERSAL_TTL_SECS=86400".to_owned());

        // SRFLX_SPEC (cross-NAT, --lab-stun-servers): the server-reflexive
        // endpoint `collect_pubkeys` recorded per node becomes a second,
        // lower-priority candidate in the signed traversal bundle
        // (`ops_e2e.rs` parses `node_id|ip:port;...`). Emitted ONLY for the
        // traversal bundle, ONLY for nodes that reported one, and never when a
        // node's reflexive equals its host endpoint (the issuer drops such
        // duplicates; skipping them here keeps the spec honest). Absent
        // entirely when no node has a reflexive endpoint, so the flag-off path
        // is byte-identical to the pre-feature env.
        let mut srflx_parts = Vec::new();
        for a in &ctx.assignments {
            let Some(reflexive) = ctx.reflexive_endpoints.get(&a.alias) else {
                continue;
            };
            if ctx
                .endpoints
                .get(&a.alias)
                .is_some_and(|host_endpoint| host_endpoint == reflexive)
            {
                continue;
            }
            let node_id = ctx
                .node_ids
                .get(&a.alias)
                .ok_or_else(|| format!("no node_id for '{}'", a.alias))?;
            srflx_parts.push(format!("{node_id}|{reflexive}"));
        }
        if !srflx_parts.is_empty() {
            lines.push(format!("SRFLX_SPEC={}", srflx_parts.join(";")));
        }

        // RELAY_SPEC (HP-3, --relay-forward-candidate-endpoint): the elected
        // relay candidate becomes the lowest-priority `type=relay` candidate
        // in every signed traversal bundle (`ops_e2e.rs` parses
        // `node_id|relay_label|ip:port`). Emitted ONLY for the traversal
        // bundle, ONLY when the run elected relay-forwarding validation AND
        // supplied a candidate endpoint; absent entirely otherwise, so the
        // flag-off path is byte-identical to the pre-feature env. The
        // endpoint itself was already validated against the daemon's
        // relay-candidate classification at parse time; here we only pin
        // WHICH node the spec names — exactly one relay role assignment must
        // exist, and it must have a node_id.
        if ctx.relay_forwarding_validation_elected {
            if let Some(endpoint) = ctx.relay_forward_candidate_endpoint.as_deref() {
                let relay_node_id = relay_candidate_node_id(ctx)?;
                lines.push(format!(
                    "RELAY_SPEC={relay_node_id}|{RELAY_FORWARD_TEST_RELAY_ID}|{endpoint}:{RELAY_FORWARD_TEST_RELAY_BIND_PORT}"
                ));
            }
        } else if ctx.relay_forward_candidate_endpoint.is_some() {
            return Err(
                "relay_forward_candidate_endpoint is set but relay forwarding validation was \
                 not elected for this run; re-run with --enable-relay-forwarding-validation \
                 so bundles mint honestly"
                    .to_owned(),
            );
        }
    }

    if matches!(kind, BundleKind::Assignment) {
        // Lab pipeline: use a 24-hour TTL so the bundle remains valid through
        // enforce_baseline_runtime even when the pipeline takes several minutes.
        // Production nodes refresh assignments via the assignment-refresh timer and
        // never rely on a single long-lived bundle.
        lines.push("BUNDLE_TTL_SECS=86400".to_owned());
        let exit_node_id = ctx
            .assignments
            .iter()
            .find(|a| a.role == NodeRole::Exit)
            .and_then(|a| ctx.node_ids.get(&a.alias))
            .ok_or_else(|| "no exit node_id".to_owned())?
            .clone();
        let assignment_parts: Vec<String> = ctx
            .assignments
            .iter()
            .map(|a| {
                ctx.node_ids
                    .get(&a.alias)
                    .map(|nid| {
                        // The exit node itself gets `-` (no exit assignment);
                        // client nodes get assigned to the exit node. A
                        // blind_exit node is exit-family (it holds ExitServer
                        // itself), so like the plain exit it must not be
                        // assigned to consume the primary exit's traffic.
                        let exit_part = if matches!(a.role, NodeRole::Exit | NodeRole::BlindExit) {
                            "-"
                        } else {
                            exit_node_id.as_str()
                        };
                        format!("{nid}|{exit_part}")
                    })
                    .ok_or_else(|| format!("no node_id for '{}'", a.alias))
            })
            .collect::<Result<Vec<_>, _>>()?;
        lines.push(format!("ASSIGNMENTS_SPEC={}", assignment_parts.join(";")));
    }

    Ok(lines.join("\n") + "\n")
}

/// Resolve the node_id the RELAY_SPEC names: the run's exactly-one relay
/// role assignment. Zero relays (no candidate can ever be exercised) and two
/// or more (no honest way to pick one) both fail closed — the minter never
/// guesses.
fn relay_candidate_node_id(ctx: &OrchestrationContext) -> Result<String, String> {
    let relays: Vec<&crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment> = ctx
        .assignments
        .iter()
        .filter(|a| a.role == NodeRole::Relay)
        .collect();
    match relays.as_slice() {
        [] => Err(
            "relay forwarding validation elected a relay candidate endpoint but this run's \
             assignment set contains no relay role node; RELAY_SPEC cannot be minted"
                .to_owned(),
        ),
        [relay] => ctx
            .node_ids
            .get(&relay.alias)
            .cloned()
            .ok_or_else(|| format!("no node_id for relay alias '{}'", relay.alias)),
        _ => Err(
            "relay forwarding validation expects exactly one relay node in this run's \
             assignment set; refusing to guess which one RELAY_SPEC should name"
                .to_owned(),
        ),
    }
}

/// Shared bundle distribution logic used by Assignment, Traversal, and `DnsZone` stages.
/// Bundle file naming, shared by EVERY caller of [`distribute_bundle_kind`].
///
/// The minter writes `<prefix>-<node_id>.<ext>` into the issue directory and
/// the distributor looks the same name up, so a caller that spells either half
/// differently gets `bundle not found` for every node. That is not
/// hypothetical: `refresh_signed_bundles` shipped with `"dns_zone"` where the
/// setup stage uses `"dns-zone"`, and the whole stage failed the first time it
/// ran live (run `live-lab-linux-relay-fwd10-20260907-180632`), taking the
/// relay forwarding proof down with it as a dependency. Neither the stage's
/// own unit tests nor two reviews caught it, because each compared the code to
/// its intent rather than to the sibling caller. Constants remove the class:
/// there is now one spelling and the compiler enforces it.
pub(crate) const TRAVERSAL_BUNDLE_FILE_PREFIX: &str = "rn-traversal";
pub(crate) const TRAVERSAL_BUNDLE_FILE_EXT: &str = "traversal";
pub(crate) const DNS_ZONE_BUNDLE_FILE_PREFIX: &str = "rn-dns-zone";
pub(crate) const DNS_ZONE_BUNDLE_FILE_EXT: &str = "dns-zone";

pub(crate) fn distribute_bundle_kind(
    ctx: &mut OrchestrationContext,
    kind: BundleKind,
    file_prefix: &str,
    file_ext: &str,
    max_parallel_node_workers: usize,
    shutdown_flag: &std::sync::atomic::AtomicBool,
) -> StageOutcome {
    distribute_bundle_kind_inner(
        ctx,
        kind,
        file_prefix,
        file_ext,
        max_parallel_node_workers,
        shutdown_flag,
        None,
        super::bundle_evidence::BundleWitnessScope::Setup,
    )
}

/// `refresh_signed_bundles` variant of [`distribute_bundle_kind`]: the same
/// full-fleet distribution, but the witness lands under the refresh stage's
/// own path so the runner's clear-at-start of THIS stage's witness cannot
/// erase the Setup-phase `distribute_traversal` / `distribute_dns_zone`
/// records (and a failed refresh leaves those records intact and the run
/// sealable).
pub(crate) fn distribute_bundle_kind_for_refresh(
    ctx: &mut OrchestrationContext,
    kind: BundleKind,
    file_prefix: &str,
    file_ext: &str,
    max_parallel_node_workers: usize,
    shutdown_flag: &std::sync::atomic::AtomicBool,
) -> StageOutcome {
    distribute_bundle_kind_inner(
        ctx,
        kind,
        file_prefix,
        file_ext,
        max_parallel_node_workers,
        shutdown_flag,
        None,
        super::bundle_evidence::BundleWitnessScope::Refresh,
    )
}

/// Re-mint and install one bundle kind fleet-wide immediately before
/// `stage` runs: the exact issue + verifier-key barrier + digest-verified
/// install of the setup stages (the exit's signer, nothing new on any
/// guest), with the configured, never lengthened, TTL. For consumers that run
/// long after the setup generation, of a kind whose lifetime cannot be
/// raised (the signed dns-zone builder caps it at 300 s). The witness is
/// stage-qualified. One node worker: the callers are single-stage refreshes,
/// and the stage itself has no cancellation flag to honour.
pub(crate) fn distribute_bundle_kind_before_stage(
    ctx: &mut OrchestrationContext,
    kind: BundleKind,
    file_prefix: &str,
    file_ext: &str,
    stage: &str,
) -> StageOutcome {
    let not_cancelled = std::sync::atomic::AtomicBool::new(false);
    distribute_bundle_kind_inner(
        ctx,
        kind,
        file_prefix,
        file_ext,
        1,
        &not_cancelled,
        None,
        super::bundle_evidence::BundleWitnessScope::BeforeStage { stage },
    )
}

/// Scope-limited variant of [`distribute_bundle_kind`]: identical issue +
/// verifier-key barrier + signed-bundle install, but the verifier key and the
/// signed bundle are distributed ONLY to `scope_alias`. Used by the macOS
/// reboot-recovery cell, which must hand the rebooted node a FRESH traversal
/// and dns_zone generation after the daemon comes back live (the M1 startup
/// guard restores the pre-protection DNS baseline by design, so the loopback
/// pins only return once the daemon re-applies its generation from valid,
/// non-expired signed state) — the other nodes already hold the setup-stage
/// bundles and must not be disturbed mid-run.
pub(crate) fn distribute_bundle_kind_scoped(
    ctx: &mut OrchestrationContext,
    kind: BundleKind,
    file_prefix: &str,
    file_ext: &str,
    max_parallel_node_workers: usize,
    shutdown_flag: &std::sync::atomic::AtomicBool,
    scope_alias: &str,
) -> StageOutcome {
    distribute_bundle_kind_inner(
        ctx,
        kind,
        file_prefix,
        file_ext,
        max_parallel_node_workers,
        shutdown_flag,
        Some(scope_alias),
        super::bundle_evidence::BundleWitnessScope::Scoped { alias: scope_alias },
    )
}

/// Create this issuance's private bundle staging directory under `$TMPDIR`.
/// Unique per call: parallel issuances of one kind — lab runs re-issue a kind
/// mid-run, and the test harness runs many issuances as threads of ONE
/// process — used to share `$TMPDIR/rn_bundles_<pid>_<kind>` and clobber each
/// other's in-flight verifier key (observed on a 16-thread lab host as
/// "verifier key ... is empty"). tempfile's random suffix separates them and
/// its dir mode is 0700 (owner-only). The caller removes the directory on
/// every path, exactly as before.
fn create_bundle_staging_dir(kind: &BundleKind) -> std::io::Result<std::path::PathBuf> {
    let dir = tempfile::Builder::new()
        .prefix(&format!("rn_bundles_{kind}_"))
        .tempdir()?;
    // tempfile honours the process umask (0775 under 0022), so pin the
    // owner-only mode explicitly. TempDir::keep is infallible (unlike
    // TempFile::keep); the caller removes the directory on every path.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir.keep())
}

#[allow(clippy::too_many_arguments)]
fn distribute_bundle_kind_inner(
    ctx: &mut OrchestrationContext,
    kind: BundleKind,
    file_prefix: &str,
    file_ext: &str,
    max_parallel_node_workers: usize,
    shutdown_flag: &std::sync::atomic::AtomicBool,
    scope_alias: Option<&str>,
    witness_scope: super::bundle_evidence::BundleWitnessScope<'_>,
) -> StageOutcome {
    let exit_alias = match ctx.assignments.iter().find(|a| a.role == NodeRole::Exit) {
        Some(a) => a.alias.clone(),
        None => return StageOutcome::Failed("no Exit node in assignments".to_owned()),
    };

    let env_content = match build_bundle_env(ctx, &kind) {
        Ok(c) => c,
        Err(e) => return StageOutcome::Failed(format!("build env: {e}")),
    };

    let tmp_dir = match create_bundle_staging_dir(&kind) {
        Ok(dir) => dir,
        Err(e) => return StageOutcome::Failed(format!("create tmp bundle dir: {e}")),
    };

    // Issue bundles (exit adapter only — no ctx mutation needed after)
    {
        let exit_adapter = match ctx.adapters.get(exit_alias.as_str()) {
            Some(a) => a,
            None => {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return StageOutcome::Failed(format!("no adapter for exit '{exit_alias}'"));
            }
        };
        if let Err(e) = exit_adapter.issue_bundles_to_dir(kind.clone(), &env_content, &tmp_dir) {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return StageOutcome::Failed(format!("issue {kind} bundles: {e}"));
        }
    }

    // Collect alias→node_id mapping (no mutation). When scoped, only the
    // target alias is distributed to — issuance still covers the full mesh
    // (the bundle content is mesh-wide), only the install is scoped.
    let aliases: Vec<(String, String)> = ctx
        .assignments
        .iter()
        .filter(|a| scope_alias.is_none_or(|scope| a.alias == scope))
        .filter_map(|a| {
            ctx.node_ids
                .get(&a.alias)
                .map(|nid| (a.alias.clone(), nid.clone()))
        })
        .collect();
    if let Some(scope) = scope_alias {
        if aliases.is_empty() {
            return StageOutcome::Failed(format!(
                "scoped bundle distribution found no node_id for scope alias '{scope}'"
            ));
        }
    }

    // Verify and distribute the verifier key to every in-scope node before
    // ANY signed bundle is installed (in scoped mode the scope is just the
    // scoped alias — e.g. the single rebooted node during a redistribution).
    // A daemon must never observe a new bundle without
    // its matching verifier. Missing/malformed issuer output fails closed.
    let pub_key_path = tmp_dir.join(format!("rn-{kind}.pub"));
    if let Err(err) =
        crate::vm_lab::orchestrator::adapter::verifier_key::validated_verifier_key_sha256(
            &pub_key_path,
        )
    {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return StageOutcome::Failed(format!("issued {kind} verifier key invalid: {err}"));
    }
    // QH-83 F1b: every successful per-alias install records its witness
    // entry (minted file name + host-side digest + remote install
    // destination) so the pass verdict carries a durable per-alias record.
    let witness: std::sync::Mutex<Vec<super::bundle_evidence::BundleWitnessEntry>> =
        std::sync::Mutex::new(Vec::new());
    let errors = run_verifier_barrier(
        &aliases,
        max_parallel_node_workers,
        shutdown_flag,
        |(alias, _)| {
            match ctx.adapters.get(alias.as_str()) {
                Some(adapter) => adapter
                    .distribute_verifier_key(kind.clone(), &pub_key_path)
                    .map_err(|e| e.to_string()),
                None => Err(format!("no adapter for '{alias}'")),
            }
            .map_err(|err| format!("{alias}: distribute verifier key: {err}"))
        },
        |(alias, node_id)| {
            let fname = format!("{file_prefix}-{node_id}.{file_ext}");
            let bundle_path = tmp_dir.join(&fname);
            let r = if !bundle_path.exists() {
                Err(format!("bundle not found: {fname}"))
            } else {
                match ctx.adapters.get(alias.as_str()) {
                    Some(adapter) => adapter
                        .distribute_signed_bundle(kind.clone(), &bundle_path)
                        .map_err(|e| e.to_string()),
                    None => Err(format!("no adapter for '{alias}'")),
                }
            };
            if let Err(err) = r {
                return Err(format!("{alias}: {err}"));
            }
            record_bundle_witness_entry(ctx, &kind, alias, node_id, &fname, &bundle_path, &witness)
        },
    );

    let witness_entries = match witness.into_inner() {
        Ok(entries) => entries,
        Err(_) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return StageOutcome::Failed(format!(
                "{kind} bundle witness collector poisoned; refusing to pass unwitnessed"
            ));
        }
    };
    let _ = std::fs::remove_dir_all(&tmp_dir);
    if errors.is_empty() {
        // QH-83 F1b: the pass witness is written on EVERY pass path and a
        // write failure fails the stage — an unwitnessed distribution pass
        // must not stand (the runner demotes it via the File declaration).
        match super::bundle_evidence::write_bundle_evidence(
            &ctx.report_dir,
            &kind,
            witness_scope,
            &witness_entries,
        ) {
            Ok(()) => StageOutcome::Passed,
            Err(err) => StageOutcome::Failed(format!("{kind} bundle evidence write failed: {err}")),
        }
    } else {
        StageOutcome::Failed(errors.join("; "))
    }
}

/// Build one per-alias witness record for a bundle that was just installed:
/// the host-side digest of the exact distributed bytes (the same digest the
/// adapter's install script re-verified on the guest) and the remote
/// install destination from the adapter's own path table. Any failure here
/// fails the distribution rather than passing unwitnessed.
fn record_bundle_witness_entry(
    ctx: &OrchestrationContext,
    kind: &BundleKind,
    alias: &str,
    node_id: &str,
    fname: &str,
    bundle_path: &std::path::Path,
    witness: &std::sync::Mutex<Vec<super::bundle_evidence::BundleWitnessEntry>>,
) -> Result<(), String> {
    let sha256 =
        crate::vm_lab::orchestrator::adapter::verifier_key::sha256_hex_of_file(bundle_path)
            .map_err(|err| format!("{alias}: bundle digest for witness: {err}"))?;
    let platform = match ctx.adapters.get(alias) {
        Some(adapter) => adapter.platform(),
        None => return Err(format!("no adapter for '{alias}'")),
    };
    let install_dst = super::bundle_evidence::bundle_install_dst_for_platform(platform, kind)
        .map_err(|err| format!("{alias}: {err}"))?;
    let mut entries = witness
        .lock()
        .map_err(|_| format!("{alias}: bundle witness collector poisoned"))?;
    entries.push(super::bundle_evidence::BundleWitnessEntry {
        alias: alias.to_owned(),
        node_id: node_id.to_owned(),
        file: fname.to_owned(),
        sha256,
        install_dst,
    });
    Ok(())
}

/// Execute a strict two-phase barrier: every verifier precondition must pass
/// before any signed bundle install is admitted.
fn run_verifier_barrier<T, V, D>(
    items: &[T],
    max_parallel_node_workers: usize,
    shutdown_flag: &std::sync::atomic::AtomicBool,
    verify: V,
    distribute: D,
) -> Vec<String>
where
    T: Sync,
    V: Fn(&T) -> Result<(), String> + Sync,
    D: Fn(&T) -> Result<(), String> + Sync,
{
    let verifier_errors: Vec<String> =
        crate::vm_lab::orchestrator::parallel::bounded_parallel_map_cancellable(
            items,
            max_parallel_node_workers,
            shutdown_flag,
            verify,
            |_| Err("cancelled before verifier work was admitted".to_owned()),
        )
        .into_iter()
        .filter_map(Result::err)
        .collect();
    if !verifier_errors.is_empty() {
        return verifier_errors;
    }
    crate::vm_lab::orchestrator::parallel::bounded_parallel_map_cancellable(
        items,
        max_parallel_node_workers,
        shutdown_flag,
        distribute,
        |_| Err("cancelled before bundle work was admitted".to_owned()),
    )
    .into_iter()
    .filter_map(Result::err)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_lab::VmGuestPlatform;
    use crate::vm_lab::orchestrator::adapter::node_adapter::NodeAdapter;
    use crate::vm_lab::orchestrator::error::{
        AdapterError, GossipIdentity, InstallReport, MembershipOwnerKey, MembershipSnapshot,
        NodeId, NodeMembershipPeer, TrafficTestResult, TunnelsList, ValidatorReport,
        WireguardPublicKey,
    };
    use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
    use crate::vm_lab::orchestrator::source_archive::SourceArchive;
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    /// Minimal adapter double (same pattern as `mesh_status_validation`):
    /// only `platform`/`alias` matter for `build_bundle_env`; everything
    /// else is `unimplemented!()` so an unexpected call fails loudly.
    #[derive(Debug)]
    struct FakePlatformAdapter {
        alias: &'static str,
        platform: VmGuestPlatform,
    }

    impl NodeAdapter for FakePlatformAdapter {
        fn platform(&self) -> VmGuestPlatform {
            self.platform
        }
        fn alias(&self) -> &str {
            self.alias
        }
        fn collect_artifacts(&self, _dst: &Path) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn start_daemon(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn stop_daemon(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn restart_daemon(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn uninstall_daemon(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn issue_membership_owner_key(&self) -> Result<MembershipOwnerKey, AdapterError> {
            unimplemented!()
        }
        fn collect_wireguard_public_key(&self) -> Result<WireguardPublicKey, AdapterError> {
            unimplemented!()
        }
        fn collect_gossip_identity(&self) -> Result<GossipIdentity, AdapterError> {
            unimplemented!()
        }
        fn collect_node_id(&self) -> Result<NodeId, AdapterError> {
            unimplemented!()
        }
        fn run_validator(
            &self,
            _op: crate::vm_lab::DaemonProbeOp,
            _extra_args: &[String],
        ) -> Result<ValidatorReport, AdapterError> {
            unimplemented!()
        }
        fn ping_mesh_peer(&self, _peer_mesh_ip: &str) -> Result<TrafficTestResult, AdapterError> {
            unimplemented!()
        }
        fn probe_denied_peer(&self, _denied_ip: &str) -> Result<TrafficTestResult, AdapterError> {
            unimplemented!()
        }
        fn collect_active_tunnels(&self) -> Result<TunnelsList, AdapterError> {
            unimplemented!()
        }
        fn cleanup_runtime_state(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn check_ssh_reachable(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn endpoint(&self) -> String {
            unimplemented!()
        }
        fn collect_mesh_ip(&self) -> Result<String, AdapterError> {
            unimplemented!()
        }
        fn install_daemon(
            &self,
            _source: &SourceArchive,
            _ctx: &OrchestrationContext,
        ) -> Result<InstallReport, AdapterError> {
            unimplemented!()
        }
        fn init_membership_snapshot(
            &self,
            _owner_key: &MembershipOwnerKey,
            _peers: &[NodeMembershipPeer],
        ) -> Result<MembershipSnapshot, AdapterError> {
            unimplemented!()
        }
        fn distribute_signed_bundle(
            &self,
            _kind: BundleKind,
            _bundle_path: &Path,
        ) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn distribute_verifier_key(
            &self,
            _kind: BundleKind,
            _pub_key_path: &Path,
        ) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn issue_bundles_to_dir(
            &self,
            _kind: BundleKind,
            _env_content: &str,
            _local_out_dir: &Path,
        ) -> Result<(), AdapterError> {
            unimplemented!()
        }
    }

    fn make_two_node_ctx() -> OrchestrationContext {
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
            membership_snapshot: Some(vec![1, 2, 3]),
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
        ctx.node_ids
            .insert("exit-1".to_owned(), "exit-node-id-abc".to_owned());
        ctx.node_ids
            .insert("client-1".to_owned(), "client-node-id-xyz".to_owned());
        ctx.collected_pubkeys
            .insert("exit-1".to_owned(), WireguardPublicKey("a".repeat(64)));
        ctx.collected_pubkeys
            .insert("client-1".to_owned(), WireguardPublicKey("b".repeat(64)));
        ctx.endpoints
            .insert("exit-1".to_owned(), "10.0.0.1:51820".to_owned());
        ctx.endpoints
            .insert("client-1".to_owned(), "10.0.0.2:51820".to_owned());
        // The platform must come from the live adapter record, not a silent
        // Linux default; the base fixture therefore registers one per node.
        ctx.adapters.insert(
            "exit-1".to_owned(),
            Box::new(FakePlatformAdapter {
                alias: "exit-1",
                platform: VmGuestPlatform::Linux,
            }),
        );
        ctx.adapters.insert(
            "client-1".to_owned(),
            Box::new(FakePlatformAdapter {
                alias: "client-1",
                platform: VmGuestPlatform::Linux,
            }),
        );
        ctx
    }

    /// Platform-branching audit R7: capabilities are minted per platform, so
    /// with no adapter registered the platform is UNKNOWN and the bundle env
    /// must not be built on a silent Linux assumption. If the fix reverts to
    /// `unwrap_or(VmGuestPlatform::Linux)` this test observes `Ok` and fails.
    #[test]
    fn build_bundle_env_fails_closed_without_a_registered_adapter() {
        let mut ctx = make_two_node_ctx();
        ctx.adapters.remove("exit-1");
        let err = match build_bundle_env(&ctx, &BundleKind::Traversal) {
            Ok(_) => panic!("missing adapter must fail closed, not default to Linux"),
            Err(err) => err,
        };
        assert!(
            err.contains("no adapter registered"),
            "error must name the missing platform, got: {err}"
        );
        assert!(
            err.contains("exit-1"),
            "error must name the alias, got: {err}"
        );
    }

    #[test]
    fn build_bundle_env_produces_correct_keys() {
        let ctx = make_two_node_ctx();
        let env = build_bundle_env(&ctx, &BundleKind::Assignment).unwrap();
        assert!(env.contains("NODES_SPEC="), "must have NODES_SPEC");
        assert!(env.contains("ALLOW_SPEC="), "must have ALLOW_SPEC");
        assert!(
            env.contains("ASSIGNMENTS_SPEC="),
            "must have ASSIGNMENTS_SPEC"
        );
        assert!(
            env.contains("exit-node-id-abc"),
            "must contain exit node id"
        );
        assert!(
            env.contains("client-node-id-xyz"),
            "must contain client node id"
        );
    }

    /// The four-guest soak shape on top of the two-node base fixture: the
    /// same exit/client pair plus entry-1 and aux-1, the aux node carrying
    /// the post-reconcile (stale) BlindExit snapshot role. aux's node_id is
    /// a prefix-distinct `aux-node-id` so NODES_SPEC segments are greppable.
    fn make_four_node_ctx_with_stale_aux_snapshot() -> OrchestrationContext {
        let mut ctx = make_two_node_ctx();
        ctx.assignments.push(NodeRoleAssignment {
            alias: "entry-1".to_owned(),
            role: NodeRole::Entry,
        });
        ctx.assignments.push(NodeRoleAssignment {
            alias: "aux-1".to_owned(),
            role: NodeRole::BlindExit,
        });
        ctx.node_ids
            .insert("entry-1".to_owned(), "entry-node-id-ent".to_owned());
        ctx.node_ids
            .insert("aux-1".to_owned(), "aux-node-id-aux".to_owned());
        ctx.collected_pubkeys
            .insert("entry-1".to_owned(), WireguardPublicKey("c".repeat(64)));
        ctx.collected_pubkeys
            .insert("aux-1".to_owned(), WireguardPublicKey("d".repeat(64)));
        ctx.endpoints
            .insert("entry-1".to_owned(), "10.0.0.3:51820".to_owned());
        ctx.endpoints
            .insert("aux-1".to_owned(), "10.0.0.4:51820".to_owned());
        ctx.adapters.insert(
            "entry-1".to_owned(),
            Box::new(FakePlatformAdapter {
                alias: "entry-1",
                platform: VmGuestPlatform::Linux,
            }),
        );
        ctx.adapters.insert(
            "aux-1".to_owned(),
            Box::new(FakePlatformAdapter {
                alias: "aux-1",
                platform: VmGuestPlatform::Linux,
            }),
        );
        ctx
    }

    /// The caps segment for one node out of the minted NODES_SPEC.
    fn caps_segment<'a>(env: &'a str, node_id: &str) -> &'a str {
        let spec = env
            .lines()
            .find(|l| l.starts_with("NODES_SPEC="))
            .expect("NODES_SPEC line");
        spec.trim_start_matches("NODES_SPEC=")
            .split(';')
            .find(|segment| segment.starts_with(node_id))
            .unwrap_or_else(|| panic!("no NODES_SPEC segment for {node_id}"))
            .split('|')
            .nth(3)
            .expect("the segment carries a caps field")
    }

    /// The HIGH-1 mint regression, at the caps level: minting aux-1 from the
    /// STALE blind_exit snapshot gives capabilities with NO `client` — the
    /// daemon (holding role `client` after the soak) would refuse the
    /// assignment ('assignment target intent lacks required local capability
    /// client'). Minting from the LIVE-true aux role (what the v2 restore's
    /// temporary override passes) carries `client` and no blind_exit, and
    /// the other three nodes' caps must not move between the two states.
    #[test]
    fn minting_the_four_guest_aux_from_the_live_role_carries_client() {
        let stale_ctx = make_four_node_ctx_with_stale_aux_snapshot();
        let stale_env = build_bundle_env(&stale_ctx, &BundleKind::Assignment).unwrap();
        let stale_caps = caps_segment(&stale_env, "aux-node-id-aux");
        assert!(
            stale_caps.split(',').all(|cap| cap != "client"),
            "the stale blind_exit mint must lack client (the HIGH-1 refusal): {stale_caps}"
        );
        assert!(
            stale_caps.split(',').any(|cap| cap == "blind_exit"),
            "the stale mint must still be a blind_exit mint: {stale_caps}"
        );
        assert!(
            stale_caps.split(',').any(|cap| cap == "exit_server"),
            "the stale mint must carry exit_server: {stale_caps}"
        );
        // The v2 override in action: the same fleet, aux-1's role temporarily
        // the RECORDED ORIGINAL (aux), the other roles untouched.
        let mut live_ctx = make_four_node_ctx_with_stale_aux_snapshot();
        for assignment in &mut live_ctx.assignments {
            if assignment.alias == "aux-1" {
                assignment.role = NodeRole::Aux;
            }
        }
        let live_env = build_bundle_env(&live_ctx, &BundleKind::Assignment).unwrap();
        let live_caps = caps_segment(&live_env, "aux-node-id-aux");
        assert!(
            live_caps.split(',').any(|cap| cap == "client"),
            "the live-true mint must carry client (the daemon's live role): {live_caps}"
        );
        assert!(
            live_caps.split(',').all(|cap| cap != "blind_exit"),
            "an aux mint must not carry blind_exit: {live_caps}"
        );
        // The override is scoped to the one node: the other three segments
        // are byte-identical between the two mints.
        for node_id in [
            "exit-node-id-abc",
            "client-node-id-xyz",
            "entry-node-id-ent",
        ] {
            assert_eq!(
                caps_segment(&stale_env, node_id),
                caps_segment(&live_env, node_id),
                "{node_id} caps must not move with the aux override"
            );
        }
    }

    // ── SRFLX_SPEC (cross-NAT, --lab-stun-servers) ─────────────────────────

    #[test]
    fn traversal_env_emits_srflx_spec_only_for_nodes_with_a_reflexive_endpoint() {
        let mut ctx = make_two_node_ctx();
        ctx.reflexive_endpoints
            .insert("client-1".to_owned(), "203.0.113.7:41338".to_owned());
        let env = build_bundle_env(&ctx, &BundleKind::Traversal).unwrap();
        let line = env
            .lines()
            .find(|l| l.starts_with("SRFLX_SPEC="))
            .expect("traversal env must carry SRFLX_SPEC when a node has a reflexive");
        assert_eq!(line, "SRFLX_SPEC=client-node-id-xyz|203.0.113.7:41338");
        // The exit (no reflexive) is absent from the spec, and the host
        // endpoints in NODES_SPEC are untouched.
        assert!(!line.contains("exit-node-id-abc"));
        assert!(env.contains("exit-node-id-abc|10.0.0.1:51820|"));
    }

    #[test]
    fn traversal_env_joins_multiple_srflx_entries_in_assignment_order() {
        let mut ctx = make_two_node_ctx();
        ctx.reflexive_endpoints
            .insert("exit-1".to_owned(), "198.51.100.3:15782".to_owned());
        ctx.reflexive_endpoints
            .insert("client-1".to_owned(), "203.0.113.7:41338".to_owned());
        let env = build_bundle_env(&ctx, &BundleKind::Traversal).unwrap();
        let line = env
            .lines()
            .find(|l| l.starts_with("SRFLX_SPEC="))
            .expect("SRFLX_SPEC present");
        assert_eq!(
            line,
            "SRFLX_SPEC=exit-node-id-abc|198.51.100.3:15782;client-node-id-xyz|203.0.113.7:41338"
        );
    }

    #[test]
    fn traversal_env_skips_a_reflexive_equal_to_the_host_endpoint_and_omits_an_empty_spec() {
        let mut ctx = make_two_node_ctx();
        // Same-LAN node: its "reflexive" is just its host endpoint — the
        // issuer would drop the duplicate anyway; the spec stays honest.
        ctx.reflexive_endpoints
            .insert("client-1".to_owned(), "10.0.0.2:51820".to_owned());
        let env = build_bundle_env(&ctx, &BundleKind::Traversal).unwrap();
        assert!(
            !env.contains("SRFLX_SPEC="),
            "a reflexive equal to the host endpoint must not produce a spec: {env}"
        );
        // Flag-off path: no reflexive endpoints at all → byte-identical env.
        let ctx = make_two_node_ctx();
        let env = build_bundle_env(&ctx, &BundleKind::Traversal).unwrap();
        assert!(!env.contains("SRFLX_SPEC="), "{env}");
    }

    #[test]
    fn only_the_traversal_bundle_carries_srflx_spec() {
        let mut ctx = make_two_node_ctx();
        ctx.reflexive_endpoints
            .insert("client-1".to_owned(), "203.0.113.7:41338".to_owned());
        for kind in [BundleKind::Assignment, BundleKind::DnsZone] {
            let env = build_bundle_env(&ctx, &kind).unwrap();
            assert!(
                !env.contains("SRFLX_SPEC="),
                "{kind:?} must never carry SRFLX_SPEC: {env}"
            );
        }
    }

    #[test]
    fn traversal_env_always_pins_the_traversal_ttl_explicitly() {
        // TraversalBundleFreshnessPlan_2026-09-07: the TTL must be set
        // explicitly on EVERY traversal mint. The local issuer
        // (issue_traversal_bundles_locally) hard-errors when the var is
        // absent, so this pin guarantees the orchestrator never trips it.
        let ctx = make_two_node_ctx();
        let env = build_bundle_env(&ctx, &BundleKind::Traversal).unwrap();
        let line = env
            .lines()
            .find(|l| l.starts_with("TRAVERSAL_TTL_SECS="))
            .expect("TRAVERSAL_TTL_SECS must be present in every traversal env");
        assert_eq!(line, "TRAVERSAL_TTL_SECS=86400");
    }

    #[test]
    fn build_bundle_env_traversal_has_no_assignments_spec() {
        let ctx = make_two_node_ctx();
        let env = build_bundle_env(&ctx, &BundleKind::Traversal).unwrap();
        assert!(
            !env.contains("ASSIGNMENTS_SPEC"),
            "traversal env must not have ASSIGNMENTS_SPEC"
        );
    }

    #[test]
    fn no_exit_node_fails() {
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
            DistributeAssignmentsStage::new(
                1,
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            )
            .execute(&mut ctx),
            StageOutcome::Failed(_)
        ));
    }

    #[test]
    fn verifier_failure_prevents_every_bundle_install() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let verify_calls = Arc::clone(&calls);
        let bundle_calls = Arc::clone(&calls);
        let errors = run_verifier_barrier(
            &["a", "b"],
            2,
            &std::sync::atomic::AtomicBool::new(false),
            move |alias| {
                verify_calls
                    .lock()
                    .expect("calls")
                    .push(format!("key:{alias}"));
                if *alias == "b" {
                    Err("fingerprint mismatch".to_owned())
                } else {
                    Ok(())
                }
            },
            move |alias| {
                bundle_calls
                    .lock()
                    .expect("calls")
                    .push(format!("bundle:{alias}"));
                Ok(())
            },
        );
        assert_eq!(errors, vec!["fingerprint mismatch"]);
        assert!(
            calls
                .lock()
                .expect("calls")
                .iter()
                .all(|call| call.starts_with("key:"))
        );
    }

    #[test]
    fn every_verifier_completes_before_first_bundle_install() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let verify_calls = Arc::clone(&calls);
        let bundle_calls = Arc::clone(&calls);
        let errors = run_verifier_barrier(
            &["a", "b", "c"],
            3,
            &std::sync::atomic::AtomicBool::new(false),
            move |alias| {
                verify_calls
                    .lock()
                    .expect("calls")
                    .push(format!("key:{alias}"));
                Ok(())
            },
            move |alias| {
                bundle_calls
                    .lock()
                    .expect("calls")
                    .push(format!("bundle:{alias}"));
                Ok(())
            },
        );
        assert!(errors.is_empty());
        let calls = calls.lock().expect("calls");
        let first_bundle = calls
            .iter()
            .position(|call| call.starts_with("bundle:"))
            .expect("bundle calls");
        assert_eq!(
            first_bundle, 3,
            "all three verifier calls must precede bundles"
        );
    }

    /// RACE (katana, 16 threads): the staging dir used to be
    /// `$TMPDIR/rn_bundles_<pid>_<kind>` — a pure function of (pid, kind) — so
    /// two parallel same-kind issuances in one test binary shared it and one
    /// thread read an empty `rn-<kind>.pub` while the other rewrote it. Every
    /// call must now mint its own directory.
    #[test]
    fn bundle_staging_dir_is_unique_per_issuance() {
        let first = create_bundle_staging_dir(&BundleKind::Traversal).expect("staging dir");
        let second = create_bundle_staging_dir(&BundleKind::Traversal).expect("staging dir");
        assert_ne!(
            first, second,
            "two same-kind issuances must not share a staging dir"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [&first, &second] {
                let mode = std::fs::metadata(dir)
                    .expect("staging dir should exist")
                    .permissions()
                    .mode();
                assert_eq!(
                    mode & 0o077,
                    0,
                    "staging dir must be owner-only: {dir:?} mode {mode:o}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&first);
        let _ = std::fs::remove_dir_all(&second);
    }

    // ── RELAY_SPEC (HP-3, --relay-forward-candidate-endpoint) ──────────────

    /// Three-node fixture (exit + client + exactly one relay) on top of the
    /// two-node base. The base fixture is deliberately left untouched: its
    /// no-relay shape is what pins the byte-identity golden below.
    fn make_relay_three_node_ctx() -> OrchestrationContext {
        let mut ctx = make_two_node_ctx();
        ctx.assignments.push(NodeRoleAssignment {
            alias: "relay-1".to_owned(),
            role: NodeRole::Relay,
        });
        ctx.node_ids
            .insert("relay-1".to_owned(), "relay-node-id-aaa".to_owned());
        ctx.collected_pubkeys
            .insert("relay-1".to_owned(), WireguardPublicKey("c".repeat(64)));
        ctx.endpoints
            .insert("relay-1".to_owned(), "10.0.0.3:51820".to_owned());
        ctx.adapters.insert(
            "relay-1".to_owned(),
            Box::new(FakePlatformAdapter {
                alias: "relay-1",
                platform: VmGuestPlatform::Linux,
            }),
        );
        ctx
    }

    /// Golden byte-identity: with NO candidate endpoint the traversal env is
    /// byte-identical whether the election flag is off (legacy run) or on —
    /// on the SAME assignment set. Both equal the untouched fixture's env.
    /// RELAY_SPEC must be absent in all variants, mirroring the ops_e2e
    /// golden (`RELAY_SPEC absent must leave bundle bytes untouched`).
    #[test]
    fn traversal_env_without_candidate_endpoint_is_byte_identical_golden() {
        // Legacy two-node run: flag off vs flag on, no endpoint either way.
        let two_node_legacy =
            build_bundle_env(&make_two_node_ctx(), &BundleKind::Traversal).unwrap();
        let two_node_elected = {
            let mut ctx = make_two_node_ctx();
            ctx.relay_forwarding_validation_elected = true;
            build_bundle_env(&ctx, &BundleKind::Traversal).unwrap()
        };
        assert_eq!(
            two_node_elected.as_bytes(),
            two_node_legacy.as_bytes(),
            "elected but endpoint-less two-node run must mint the legacy env byte for byte"
        );
        assert!(!two_node_legacy.contains("RELAY_SPEC"));

        // Three-node run (relay present): the endpoint-less env is again
        // independent of the flag.
        let three_node_legacy = {
            let mut ctx = make_relay_three_node_ctx();
            ctx.relay_forwarding_validation_elected = false;
            build_bundle_env(&ctx, &BundleKind::Traversal).unwrap()
        };
        assert!(!three_node_legacy.contains("RELAY_SPEC"));
        let three_node_elected_no_endpoint = {
            let mut ctx = make_relay_three_node_ctx();
            ctx.relay_forwarding_validation_elected = true;
            build_bundle_env(&ctx, &BundleKind::Traversal).unwrap()
        };
        assert_eq!(
            three_node_elected_no_endpoint.as_bytes(),
            three_node_legacy.as_bytes(),
            "elected but endpoint-less three-node run must mint the legacy env byte for byte"
        );
    }

    /// Present path: elected + endpoint mints exactly one RELAY_SPEC line
    /// naming the relay node, the shared relay label and the endpoint at the
    /// relay bind port — and that spec parses with the real minter parser
    /// into the emission the daemon will consume.
    #[test]
    fn traversal_env_emits_relay_spec_for_elected_candidate_and_parses_back() {
        let mut ctx = make_relay_three_node_ctx();
        ctx.relay_forwarding_validation_elected = true;
        ctx.relay_forward_candidate_endpoint = Some("198.18.64.5".to_owned());
        let env = build_bundle_env(&ctx, &BundleKind::Traversal).unwrap();
        let line = env
            .lines()
            .find(|l| l.starts_with("RELAY_SPEC="))
            .expect("elected run with endpoint must carry RELAY_SPEC");
        assert_eq!(
            line,
            "RELAY_SPEC=relay-node-id-aaa|relay-local|198.18.64.5:4500"
        );

        // Round-trip through the production parser: build the endpoints map
        // exactly as the minter does from NODES_SPEC.
        let nodes_spec = env
            .lines()
            .find(|l| l.starts_with("NODES_SPEC="))
            .expect("NODES_SPEC")
            .trim_start_matches("NODES_SPEC=");
        let endpoints: std::collections::BTreeMap<String, String> = nodes_spec
            .split(';')
            .filter(|e| !e.is_empty())
            .map(|entry| {
                let mut parts = entry.split('|');
                let node_id = parts.next().expect("node_id").to_owned();
                let endpoint = parts.next().expect("endpoint").to_owned();
                (node_id, endpoint)
            })
            .collect();
        let parsed =
            crate::ops_e2e::parse_relay_spec(line.trim_start_matches("RELAY_SPEC="), &endpoints)
                .expect("well-formed RELAY_SPEC must parse")
                .expect("spec named a relay");
        assert_eq!(parsed.node_id, "relay-node-id-aaa");
        assert_eq!(parsed.relay_label, "relay-local");
        assert_eq!(parsed.endpoint, "198.18.64.5:4500");
    }

    /// katana-xnet-1280, pinned at the minter boundary: the RELAY_SPEC this
    /// stage mints, round-tripped through the REAL issuer
    /// (`parse_relay_spec` -> `issue_traversal_bundle_artifacts`), must not
    /// put the relay candidate into the bundles SOURCED at the relay node
    /// itself. The daemon prefers a relay candidate over host candidates for
    /// the static peer endpoint, so a self-named candidate would pin the
    /// relay host's bypass route to its own address -- a kernel `local`
    /// route, rejected fail-closed -- and take the whole entry node
    /// FailClosed.
    #[test]
    fn relay_sourced_traversal_bundles_from_minted_env_omit_self_relay_candidate() {
        let mut ctx = make_relay_three_node_ctx();
        ctx.relay_forwarding_validation_elected = true;
        ctx.relay_forward_candidate_endpoint = Some("198.18.64.5".to_owned());
        let env = build_bundle_env(&ctx, &BundleKind::Traversal).unwrap();
        let spec_line = |prefix: &str| {
            env.lines()
                .find(|line| line.starts_with(prefix))
                .unwrap_or_else(|| panic!("{prefix} must be present in: {env}"))
                .trim_start_matches(prefix)
                .to_owned()
        };
        let nodes_spec = spec_line("NODES_SPEC=");
        let allow_spec = spec_line("ALLOW_SPEC=");
        let relay_spec = spec_line("RELAY_SPEC=");
        let endpoints: std::collections::BTreeMap<String, String> = nodes_spec
            .split(';')
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let (node_id, endpoint) = entry.split_once('|').expect("node_id|endpoint");
                (node_id.to_owned(), endpoint.to_owned())
            })
            .collect();
        let relay = crate::ops_e2e::parse_relay_spec(&relay_spec, &endpoints)
            .expect("well-formed RELAY_SPEC must parse")
            .expect("the elected relay run must mint a relay emission");
        let bundles = crate::ops_e2e::issue_traversal_pairs_from_specs_for_tests(
            &[7u8; 32],
            &nodes_spec,
            &allow_spec,
            86400,
            Some(&relay),
        )
        .expect("traversal pairs should issue from the minted specs");
        assert_eq!(bundles.len(), 6, "full mesh over three nodes");
        for (source, _target, wire) in &bundles {
            if source == "relay-node-id-aaa" {
                assert!(
                    !wire.contains("type=relay") && wire.contains("candidate_count=1"),
                    "relay-sourced bundle must not name the relay itself: {wire}"
                );
            } else {
                assert!(
                    wire.contains("type=relay") && wire.contains("candidate.1.addr=198.18.64.5"),
                    "non-relay source must keep the relay candidate: {wire}"
                );
            }
        }
    }

    /// Fail-closed: an endpoint without the election is a hard error naming
    /// the election flag — never a silent skip (the value would otherwise be
    /// ignored while the operator believes a relay is being exercised).
    #[test]
    fn traversal_env_refuses_candidate_endpoint_without_election() {
        let mut ctx = make_relay_three_node_ctx();
        ctx.relay_forwarding_validation_elected = false;
        ctx.relay_forward_candidate_endpoint = Some("198.18.64.5".to_owned());
        let err = build_bundle_env(&ctx, &BundleKind::Traversal)
            .expect_err("endpoint without election must fail closed");
        assert!(
            err.contains("--enable-relay-forwarding-validation"),
            "error must name the election flag, got: {err}"
        );
    }

    #[test]
    fn traversal_env_refuses_candidate_endpoint_without_a_relay_node() {
        let mut ctx = make_two_node_ctx();
        ctx.relay_forwarding_validation_elected = true;
        ctx.relay_forward_candidate_endpoint = Some("198.18.64.5".to_owned());
        let err = build_bundle_env(&ctx, &BundleKind::Traversal)
            .expect_err("elected endpoint without a relay role must fail closed");
        assert!(
            err.contains("no relay role node"),
            "error must name the missing relay, got: {err}"
        );
    }

    #[test]
    fn traversal_env_refuses_candidate_endpoint_with_two_relay_nodes() {
        let mut ctx = make_relay_three_node_ctx();
        ctx.assignments.push(NodeRoleAssignment {
            alias: "relay-2".to_owned(),
            role: NodeRole::Relay,
        });
        ctx.node_ids
            .insert("relay-2".to_owned(), "relay-node-id-bbb".to_owned());
        ctx.collected_pubkeys
            .insert("relay-2".to_owned(), WireguardPublicKey("d".repeat(64)));
        ctx.endpoints
            .insert("relay-2".to_owned(), "10.0.0.4:51820".to_owned());
        ctx.adapters.insert(
            "relay-2".to_owned(),
            Box::new(FakePlatformAdapter {
                alias: "relay-2",
                platform: VmGuestPlatform::Linux,
            }),
        );
        ctx.relay_forwarding_validation_elected = true;
        ctx.relay_forward_candidate_endpoint = Some("198.18.64.5".to_owned());
        let err = build_bundle_env(&ctx, &BundleKind::Traversal)
            .expect_err("two relay roles must fail closed");
        assert!(
            err.contains("exactly one relay node"),
            "error must name the ambiguity, got: {err}"
        );
    }

    /// Only traversal bundles carry RELAY_SPEC: assignment and dns-zone env
    /// files stay byte-identical to their legacy form even when the run is
    /// fully elected with an endpoint.
    #[test]
    fn non_traversal_bundle_kinds_never_carry_relay_spec() {
        for kind in [BundleKind::Assignment, BundleKind::DnsZone] {
            let mut ctx = make_relay_three_node_ctx();
            ctx.relay_forwarding_validation_elected = true;
            ctx.relay_forward_candidate_endpoint = Some("198.18.64.5".to_owned());
            let env = build_bundle_env(&ctx, &kind).unwrap();
            assert!(
                !env.contains("RELAY_SPEC"),
                "{kind:?} env must never carry RELAY_SPEC, got: {env}"
            );
            ctx.relay_forwarding_validation_elected = false;
            ctx.relay_forward_candidate_endpoint = None;
            let legacy = build_bundle_env(&ctx, &kind).unwrap();
            assert_eq!(
                env.as_bytes(),
                legacy.as_bytes(),
                "{kind:?} env with the relay election must stay byte-identical to legacy"
            );
        }
    }
}
