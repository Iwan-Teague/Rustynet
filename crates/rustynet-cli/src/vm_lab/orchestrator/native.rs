//! The Rust-native `--node` execution engine (executor + plan glue).
//!
//! Extracted from `vm_lab/mod.rs` (RNQ-15, behavior-preserving move): the
//! `execute_rust_native_orchestration` entry point the dispatcher routes to
//! when `--node` / `--run-only` is present, the stage-plan construction and
//! mode filtering, platform-selector role election, and the run network
//! profile record. Evidence emission lives in [`super::evidence`].

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::vm_lab::orchestrator;
use crate::vm_lab::orchestrator::evidence::{
    ReuseDigest, RustNativeFinalizeInputs, RustNativeStageRecorder, finalize_rust_native_run,
    validate_collected_os_version, validate_rust_native_reuse_evidence,
    write_rust_native_node_stage_plan, write_rust_native_report_state_initial,
};
use crate::vm_lab::{
    VmGuestPlatform, VmInventoryEntry, VmLabOrchestrateLiveLabConfig, collected_at_utc_now,
    ensure_local_regular_file_path, ensure_report_dir_fresh, file_sha256_hex,
    finalize_vm_lab_orchestration_result_with_inventory, load_inventory, network_audit,
    network_profile, normalize_manifest_path, resolve_absolute_path, write_orchestration_artifact,
};

/// Owner decision E4 (in-guest scope): the live-lab engine installs and runs
/// software inside every assigned node, so the gaming VM, named exactly, is
/// refused here before any stage runs.
fn refuse_protected_in_guest_nodes(
    entries: &[(
        &crate::vm_lab::VmInventoryEntry,
        &crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment,
    )],
) -> Result<(), String> {
    for (entry, _) in entries {
        crate::vm_lab::ensure_in_guest_target_not_protected(
            "inventory entry",
            entry.alias.as_str(),
        )?;
    }
    Ok(())
}

/// Fail-closed platform resolution for an inventory entry (platform-branching
/// audit R7): a missing `platform` must abort the run instead of silently
/// minting Linux capabilities into signed membership state.
fn entry_platform_or_fail(
    entry: &VmInventoryEntry,
    assignment: &crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment,
) -> Result<VmGuestPlatform, String> {
    entry.platform.ok_or_else(|| {
        format!(
            "'{}': no platform recorded; refusing to assume Linux",
            assignment.alias
        )
    })
}

/// Whether ANY prebuilt flag list (x86_64 or aarch64) is populated: the
/// gate for validation/probing/prepare and for the ignored-flags warning.
fn prebuilt_flags_present(
    prebuilt: &[(String, PathBuf)],
    prebuilt_aarch64: &[(String, PathBuf)],
) -> bool {
    !prebuilt.is_empty() || !prebuilt_aarch64.is_empty()
}

/// The flags to name in the "bootstrap_hosts does not run" warning, with the
/// verb agreeing with the count; `None` when no prebuilt list is populated.
fn prebuilt_ignored_flag_names(
    prebuilt: &[(String, PathBuf)],
    prebuilt_aarch64: &[(String, PathBuf)],
) -> Option<(String, &'static str)> {
    let mut flags: Vec<&str> = Vec::new();
    if !prebuilt.is_empty() {
        flags.push("--prebuilt-node-binaries");
    }
    if !prebuilt_aarch64.is_empty() {
        flags.push("--prebuilt-node-binaries-aarch64");
    }
    match flags.as_slice() {
        [] => None,
        [one] => Some(((*one).to_owned(), "is")),
        [a, b] => Some((format!("{a} and {b}"), "are")),
        _ => None,
    }
}

pub(crate) fn execute_rust_native_orchestration(
    config: VmLabOrchestrateLiveLabConfig,
) -> Result<String, String> {
    use orchestrator::adapter::factory::node_adapter_for;
    use orchestrator::connection::NodeConnection;
    use orchestrator::context::OrchestrationContext;
    use orchestrator::context::OrchestrationContextBinding;
    use orchestrator::context::OrchestratorDialect;
    use orchestrator::error::StageOutcome;
    use orchestrator::runner::StageObserver;
    use orchestrator::runner::StateMachineRunner;
    use orchestrator::stage::OrchestrationStage;

    // Capture scalar config while `config` is intact (fields below are consumed
    // by value). The Rust-path manifest selectors are built later from the
    // resolved topology, so the audit snapshot reflects only what this plan
    // actually honors.
    let dry_run = config.dry_run;
    let skip_live_suite = config.skip_linux_live_suite;
    let enable_chaos_suite = config.enable_chaos_suite;
    let enable_clock_remediation = config.enable_clock_remediation;
    let enable_negative_control = config.enable_negative_control;
    let enable_relay_forwarding_validation = config.enable_relay_forwarding_validation;
    let relay_forward_candidate_endpoint = config.relay_forward_candidate_endpoint.clone();
    let enable_cross_network_suite = !config.skip_cross_network;
    let cross_network_options = orchestrator::stage::cross_network::CrossNetworkOptions::from_cli(
        enable_cross_network_suite,
        config.cross_network_nat_profiles.as_deref(),
        config.cross_network_required_nat_profiles.as_deref(),
        config.cross_network_impairment_profile.as_deref(),
        config.cross_network_substrate.as_deref(),
    )?;
    let vxlan_substrate = matches!(
        cross_network_options.substrate,
        orchestrator::stage::cross_network::CrossNetworkSubstrate::Vxlan
    );
    let setup_only = config.setup_only;
    let run_only = config.run_only;
    // RNQ-07: a nonzero per-stage deadline is now enforced (real cancellable
    // process-isolated stages), not rejected. Zero = no deadline (unchanged).
    let stage_timeout_secs = config.stage_timeout_secs;

    let resume_from_stage = config.resume_from.clone().filter(|s| !s.is_empty());
    let rerun_stage = config.rerun_stage.clone().filter(|s| !s.is_empty());
    let iterate_mode = resume_from_stage.is_some() || rerun_stage.is_some();

    if run_only && iterate_mode {
        return Err("--run-only and --resume-from/--rerun-stage are mutually exclusive".to_owned());
    }
    // HP-3 needs the userspace-shared backend: refuse an explicit contradicting
    // pin before any host is touched (the stage re-checks the observed state).
    crate::vm_lab::validate_relay_forwarding_backend_pin(
        enable_relay_forwarding_validation,
        skip_live_suite,
        config.linux_backend.as_deref(),
    )?;
    // A candidate endpoint only makes sense together with the elected proof:
    // without it the consuming stage is not in the plan, so refuse instead of
    // silently ignoring the value.
    crate::vm_lab::validate_relay_forward_candidate_election(
        enable_relay_forwarding_validation,
        relay_forward_candidate_endpoint.as_deref(),
    )?;
    if resume_from_stage.is_some() && rerun_stage.is_some() {
        return Err("--resume-from and --rerun-stage are mutually exclusive".to_owned());
    }
    if let Some(ref stage) = resume_from_stage
        && !orchestrator::stage::StageId::ALL
            .iter()
            .any(|s| s.as_str() == stage.as_str())
    {
        return Err(format!(
            "--resume-from stage '{stage}' is not a Rust-native stage; valid stages: {}",
            orchestrator::stage::StageId::ALL
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    } else if let Some(ref stage) = rerun_stage
        && !orchestrator::stage::StageId::ALL
            .iter()
            .any(|s| s.as_str() == stage.as_str())
    {
        return Err(format!(
            "--rerun-stage stage '{stage}' is not a Rust-native stage; valid stages: {}",
            orchestrator::stage::StageId::ALL
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    // b119: `--skip-stage` names were validated at parse time
    // (`vm_lab::parse_skip_stages`), but the executor re-derives the ids so a
    // directly-constructed config cannot bypass validation, and so the
    // runtime set below works with [`orchestrator::stage::StageId`]s.
    // Mutual exclusion with the focused-invocation modes is enforced earlier
    // (`validate_orchestrate_live_lab_config`); an empty set changes nothing.
    let operator_skip_ids: Vec<orchestrator::stage::StageId> = config
        .skip_stages
        .iter()
        .map(|name| orchestrator::stage::StageId::try_from(name.as_str()))
        .collect::<Result<Vec<_>, _>>()?;

    let known_hosts = config
        .known_hosts_path
        .clone()
        .ok_or_else(|| "--known-hosts-file is required when --node flags are present".to_owned())?;
    ensure_local_regular_file_path(config.ssh_identity_file.as_path(), "SSH identity file")?;
    ensure_local_regular_file_path(known_hosts.as_path(), "SSH known-hosts file")?;

    let inventory_path = resolve_absolute_path(config.inventory_path.as_path())?;
    let inventory = load_inventory(&inventory_path)?;

    let report_dir = resolve_absolute_path(config.report_dir.as_path())?;
    if run_only {
        if !report_dir.is_dir() {
            return Err(format!(
                "--run-only requires an existing setup report directory: {}",
                report_dir.display()
            ));
        }
    } else if iterate_mode {
        if !report_dir.is_dir() {
            return Err(format!(
                "--resume-from / --rerun-stage requires an existing report directory: {}",
                report_dir.display()
            ));
        }
        let stages_tsv = report_dir.join("state/stages.tsv");
        if !stages_tsv.is_file() {
            return Err(format!(
                "no previous run evidence found at {} (state/stages.tsv missing); \
                 --resume-from / --rerun-stage requires a completed prior run",
                report_dir.display()
            ));
        }
    } else {
        ensure_report_dir_fresh(report_dir.as_path(), "vm-lab-orchestrate-live-lab")?;
    }
    fs::create_dir_all(report_dir.as_path()).map_err(|err| {
        format!(
            "create report directory failed ({}): {err}",
            report_dir.display()
        )
    })?;

    // Take the exclusive report-dir lease and mint this invocation's run
    // instance id (§3.1.1). Held for the whole run via `_run_lease` — dropping
    // it (or the process dying) releases the advisory flock. Acquired AFTER
    // `ensure_report_dir_fresh` so the lock file never trips the freshness
    // check, and for every path (fresh, run-only, resume/rerun) so two
    // orchestrator runs can never race the same report dir's recorder. A live
    // holder aborts here with a named error instead of corrupting stages.tsv.
    let run_lease = orchestrator::run_instance::acquire_report_dir_lease(report_dir.as_path())?;
    let run_instance_id = run_lease.run_instance_id().as_str().to_owned();

    // D1 (NodeEngineLedgerConsumerAudit 2026-09-09): record the run's START in
    // the shared run-matrix ledger so a crashed or killed run still leaves a
    // row saying it never finished; the finalize row replaces it via the
    // upsert's Final-over-empty-started match. Dry-run writes no row (its
    // report dir is removed afterwards). A ledger failure warns but never
    // aborts the run — the finalize path treats matrix failures the same way.
    if !dry_run {
        if let Err(err) = crate::live_lab_run_matrix::record_live_lab_run_matrix_run_start(
            report_dir.as_path(),
            Some("vm-lab-orchestrate-live-lab"),
        ) {
            eprintln!("warning: live-lab run-matrix start row failed: {err}");
        }
    }

    // The run's network profile is resolved and recorded (or, on resume,
    // digest-verified against the manifests) before anything else runs;
    // profile drift after launch fails closed (rulebook §15.4).
    let network_profile_record = ensure_orchestration_network_profile_record(
        report_dir.as_path(),
        inventory_path.as_path(),
        config.network_profile.as_deref(),
    )?;
    eprintln!(
        "network profile: {} digest={} (derived={}, enforced={})",
        network_profile_record.id,
        network_profile_record.digest,
        network_profile_record.derived,
        network_profile_record.enforced
    );

    // Install cancellation before readiness can update inventory or restart a
    // VM. Registration failure is fatal: default SIGTERM handling would bypass
    // the runner's always-run cleanup contract.
    let shutdown_flag = orchestrator::diagnostics::register_shutdown_handlers()?;

    // Capture run-start timing for run_summary.json (Bucket 2 evidence parity).
    let run_started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let run_started_utc = collected_at_utc_now();

    let context_path = report_dir.join("state/orchestration_context.json");
    let context_binding = || -> Result<OrchestrationContextBinding, String> {
        Ok(OrchestrationContextBinding {
            report_dir: normalize_manifest_path(report_dir.as_path()),
            inventory_sha256: file_sha256_hex(inventory_path.as_path())?,
            source_mode: config
                .source_mode
                .as_deref()
                .unwrap_or("working-tree")
                .to_owned(),
            repo_ref: config.repo_ref.clone(),
        })
    };
    let mut ctx = if run_only || iterate_mode {
        let loaded = OrchestrationContext::load_bound(
            context_path.as_path(),
            report_dir.clone(),
            &context_binding()?,
        )?;
        if loaded.assignments.is_empty() {
            return Err(format!(
                "persisted orchestration context '{}' contains no node assignments",
                context_path.display()
            ));
        }
        if !config.node_assignments.is_empty() && config.node_assignments != loaded.assignments {
            return Err(format!(
                "--run-only --node assignments do not match persisted context at {}; omit --node or pass the same aliases/roles",
                context_path.display()
            ));
        }
        loaded
    } else {
        let network_id = format!(
            "rustynet-lab-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        );
        OrchestrationContext::new(
            config.node_assignments.clone(),
            report_dir.clone(),
            network_id,
        )
    };
    // Set the dialect signal so any downstream tool can determine which
    // orchestrator engine produced this run (Bucket 4 dialect-awareness).
    ctx.set_dialect(OrchestratorDialect::RustNative);
    if let Some(cidrs) = config.orchestrate_ssh_allow_cidrs.as_deref() {
        let trimmed = cidrs.trim();
        if !trimmed.is_empty() {
            ctx.ssh_allow_cidrs = trimmed.to_owned();
        }
    }
    // Cross-NAT STUN override: run-local like ssh_allow_cidrs above — a
    // --run-only invocation re-derives it from the flag rather than the
    // persisted envelope, and an absent flag leaves the gateway-derived
    // default (and collect_pubkeys' optional stun recording) untouched.
    if !config.lab_stun_servers.is_empty() {
        ctx.lab_stun_servers = config.lab_stun_servers.clone();
    }
    // Linux backend pin: run-local for the same reason. Absent, the Linux
    // install keeps whatever `RUSTYNET_BACKEND` each guest's
    // /etc/default/rustynetd already carries (guest history), which is how a
    // kernel-backend client silently ended up in a STUN proof run.
    if let Some(mode) = config.linux_backend.as_deref() {
        ctx.linux_backend = Some(mode.to_owned());
    }

    // Augment node_assignments from platform selectors (--exit-platform,
    // --relay-platform, etc.) so a mac/win role cell runs live even when the
    // operator omits the explicit --node <alias>:<role> pair. Each selector
    // picks the first unassigned inventory entry whose platform matches.
    augment_assignments_from_platform_selectors(
        &mut ctx,
        &inventory,
        config.exit_platform.as_deref(),
        config.relay_platform.as_deref(),
        config.anchor_platform.as_deref(),
        config.admin_platform.as_deref(),
        config.blind_exit_platform.as_deref(),
    )?;

    // MAC-D1: record whether THIS run elected the macOS anchor validator set,
    // which dispatches deploy_macos_anchor_profile +
    // validate_macos_anchor_bundle_pull +
    // validate_macos_anchor_port_mapping_authority in this same invocation.
    // Election is OR-shaped: either the raw `--anchor-platform macos` flag was
    // passed, or this run's --node assignments already give the Anchor role to
    // a macOS inventory entry (the MCP/ai_lab_run path, which synthesizes
    // `--node <alias>:anchor` from its role selectors and never forwards the
    // raw flag).
    // The actual election is tightened further down, AFTER the plan is built:
    // the flag only stays true when the three validator stages really are in
    // this run's plan, so `anchor_validation` grades delegated evidence only
    // when the delegation actually dispatches (MAC-D3). A resumed context
    // reloads `false`, the fail-closed direction.
    let anchor_platform_macos_elected = anchor_platform_macos_elected(
        config.anchor_platform.as_deref(),
        &ctx.assignments,
        &|alias| {
            inventory
                .iter()
                .find(|e| e.alias == alias)
                .and_then(|e| e.platform)
        },
    );
    ctx.macos_anchor_validators_elected = anchor_platform_macos_elected;

    // C6: the macOS live role-transition validator is elected purely from the
    // run config (mirroring the legacy `is_macos_active_role_transition`
    // election, which read `role_switch_platform` alone). Like the MAC-D3
    // flag this is tightened further down, AFTER the plan is built, so the
    // flag only stays true when the stage really is in this run's plan. A
    // resumed context reloads `false`, the fail-closed direction.
    let role_switch_platform_macos_elected =
        role_switch_platform_macos_elected(config.role_switch_platform.as_deref());
    ctx.macos_role_transition_elected = role_switch_platform_macos_elected;

    // C7: the macOS live reboot-recovery validator is elected purely from the
    // run config (`--reboot-platform macos`), mirroring the C6 election. Like
    // the C6 flag this is tightened further down, AFTER the plan is built, so
    // the flag only stays true when the stage really is in this run's plan. A
    // resumed context reloads `false`, the fail-closed direction.
    let reboot_platform_macos_elected =
        reboot_platform_macos_elected(config.reboot_platform.as_deref());
    ctx.macos_reboot_recovery_elected = reboot_platform_macos_elected;

    // HP-3 freshness prerequisite: the refresh_signed_bundles stage only runs
    // when relay-forwarding validation is elected for this run. Like the flag
    // above this is tightened AFTER the plan is built, so it only stays true
    // when the stage really is in this run's plan. A resumed context reloads
    // `false`, the fail-closed direction (the stage grades as a reported skip).
    ctx.relay_forwarding_validation_elected = enable_relay_forwarding_validation;
    // Run-local only (never persisted): the endpoint travels with the
    // election, so a resumed context reloads `None` and bundle minting stays
    // byte-identical to the legacy emitter.
    ctx.relay_forward_candidate_endpoint = relay_forward_candidate_endpoint.clone();

    // MAC-D3: the macOS anchor validator stages need the inventory path to
    // resolve SSH targets inside the legacy vm_lab helpers they call. Run-local
    // only; a resumed context reloads `None` and the stages fail closed.
    ctx.inventory_path = Some(inventory_path.clone());

    // Collect node hosts first so we can auto-derive ssh_allow_cidrs when not
    // provided. This mirrors the bash orchestrator's auto-detection behaviour.
    let node_entries: Vec<(
        &crate::vm_lab::VmInventoryEntry,
        &crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment,
    )> = ctx
        .assignments
        .iter()
        .map(|assignment| {
            inventory
                .iter()
                .find(|e| e.alias == assignment.alias)
                .map(|entry| (entry, assignment))
                .ok_or_else(|| {
                    format!(
                        "alias '{}' not found in inventory ({})",
                        assignment.alias,
                        inventory_path.display()
                    )
                })
        })
        .collect::<Result<Vec<_>, String>>()?;
    // Owner decision E4 (in-guest scope): refuse the gaming VM before any
    // stage or readiness check can reach a guest.
    refuse_protected_in_guest_nodes(&node_entries)?;
    // A dataplane-addressed node is not on the management L2, so the /24
    // auto-derive below would allow the wrong network. Refuse before any
    // stage (and before readiness can touch a guest).
    //
    // Resume caveat: the check is "an explicit, non-empty ssh_allow_cidrs is
    // present", not "it was passed on THIS command line". A resumed /
    // `--run-only` run loads its saved context, and a saved context that
    // already carries ssh_allow_cidrs passes this guard — including one
    // persisted by a run that predates this guard, whose value may be an
    // auto-derived /24. The guard only stops NEW runs from auto-deriving.
    require_explicit_ssh_allow_cidrs_for_dataplane_nodes(
        ctx.ssh_allow_cidrs.as_str(),
        &node_entries
            .iter()
            .map(|(entry, _)| *entry)
            .collect::<Vec<_>>(),
    )?;
    for (entry, assignment) in &node_entries {
        let platform = entry_platform_or_fail(entry, assignment)?;
        if !assignment.role.is_lab_assignable_for_platform(&platform) {
            return Err(format!(
                "role '{}' is not lab-assignable on platform {platform:?}",
                assignment.role
            ));
        }
        assignment
            .role
            .daemon_node_role_for_platform(&platform)
            .map_err(|err| format!("role mapping for '{}': {err}", assignment.alias))?;
        assignment
            .role
            .product_capabilities_for_platform(&platform)
            .map_err(|err| format!("capability mapping for '{}': {err}", assignment.alias))?;
    }

    // Resolve the plan and validate any prior evidence before readiness can
    // restart a guest or the current invocation can overwrite prior evidence.
    let source_mode = orchestrator::stage::source_archive::parse_archive_source_mode(
        config.source_mode.as_deref(),
    )?;
    let rebuild_only = match config.rebuild_nodes.as_ref() {
        Some(rebuild) => {
            for alias in rebuild {
                if !ctx.assignments.iter().any(|a| &a.alias == alias) {
                    return Err(format!(
                        "--rebuild-nodes alias '{alias}' is not one of the --node aliases for this run"
                    ));
                }
            }
            Some(rebuild.clone())
        }
        None => None,
    };
    // --prebuilt-node-binaries[-aarch64]: flag-level checks first (cheap,
    // before any plan or evidence work); the directory validation follows once
    // the plan is known.
    orchestrator::stage::host_cross_build::check_prebuilt_flags_for_arch(
        config.source_mode.as_deref(),
        &config.prebuilt_node_binaries,
        &config.prebuilt_node_binaries_aarch64,
        config.prebuilt_glibc_floor.as_deref(),
        config.allow_dirty,
    )?;
    let stages = filter_rust_native_stages_for_mode(
        build_rust_native_orchestration_stages(
            rebuild_only.clone(),
            source_mode,
            config.allow_dirty,
            skip_live_suite,
            // MAC-D3 fast path: keep the three macOS anchor validator stages
            // in the plan when a macOS anchor is elected, even under
            // skip_live_suite, so the delegation tightening below stays true.
            anchor_platform_macos_elected,
            // C6 fast path: keep the macOS live role-transition validator in
            // the plan when macOS role transition is elected, even under
            // skip_live_suite, so the tightening below stays true.
            role_switch_platform_macos_elected,
            // C7 fast path: keep the macOS live reboot-recovery validator in
            // the plan when macOS reboot recovery is elected, even under
            // skip_live_suite, so the tightening below stays true.
            reboot_platform_macos_elected,
            enable_chaos_suite,
            enable_clock_remediation,
            enable_negative_control,
            enable_relay_forwarding_validation,
            config.skip_soak,
            cross_network_options,
            config.max_parallel_node_workers.unwrap_or(1),
            std::sync::Arc::clone(&shutdown_flag),
            // The same mode flags the filter below applies, so the preflight
            // stage can tell which planned stages this invocation executes.
            setup_only,
            run_only,
        ),
        setup_only,
        run_only,
    );

    // RNQ-07: wrap every stage in a real cancellable per-stage deadline. A
    // stage that exceeds `stage_timeout_secs` is cancelled, its subprocess
    // tree is reaped, and it records a terminal fail-closed `timed_out`
    // outcome (never a pass; the run fails). `stage_timeout_secs == 0` leaves
    // the plan untouched (no deadline). The wrapper forwards every plan-facing
    // trait method, so plan validation, topo order, skip-cascade, evidence
    // manifests, and always-run cleanup semantics are unchanged. The shared
    // `timeout_ledger` lets the evidence observer relabel a cancelled stage's
    // terminal row `timed_out` instead of a generic `fail`; deadlines are
    // additive and never touch the SIGTERM/SIGINT shutdown flag above.
    let stage_timeout_policy =
        orchestrator::diagnostics::StageDeadlinePolicy::for_timeout_secs(stage_timeout_secs);
    let subprocess_tree: std::sync::Arc<dyn orchestrator::diagnostics::SubprocessTreeControl> =
        std::sync::Arc::new(
            orchestrator::diagnostics::OrchestratorSubprocessTree::for_current_process(),
        );
    let timeout_ledger =
        std::sync::Arc::new(orchestrator::diagnostics::StageTimeoutLedger::default());
    let stages = orchestrator::diagnostics::apply_stage_deadlines(
        stages,
        stage_timeout_policy,
        &subprocess_tree,
        &timeout_ledger,
    );

    let setup_stage_ids = rust_native_setup_stage_ids();
    let plan_stage_ids: Vec<orchestrator::stage::StageId> = stages.iter().map(|s| s.id()).collect();

    // MAC-D3: tighten the MAC-D1 election — the flag only stays true when the
    // three macOS anchor validator stages really are in THIS run's plan. When
    // they were dropped (skip_live_suite / setup-only mode), the delegation
    // would never dispatch, so `anchor_validation` must grade the runtime as
    // a reported skip instead of delegated evidence. Never silently green.
    ctx.macos_anchor_validators_elected = anchor_platform_macos_elected
        && [
            orchestrator::stage::StageId::MacosAnchorProfileDeploy,
            orchestrator::stage::StageId::MacosAnchorBundlePullValidation,
            orchestrator::stage::StageId::MacosAnchorPortMappingAuthorityValidation,
        ]
        .iter()
        .all(|id| plan_stage_ids.contains(id));

    // C6: tighten the role-transition election the same way — the flag only
    // stays true when the macOS live role-transition stage really is in THIS
    // run's plan. When it was dropped (skip_live_suite / setup-only mode),
    // the validator would never dispatch, so the stage must grade the run as
    // a reported skip instead of attempted live evidence. Never silently green.
    ctx.macos_role_transition_elected = role_switch_platform_macos_elected
        && plan_stage_ids.contains(&orchestrator::stage::StageId::MacosRoleTransitionValidation);

    // C7: tighten the reboot-recovery election the same way — the flag only
    // stays true when the macOS live reboot-recovery stage really is in THIS
    // run's plan. When it was dropped (skip_live_suite / setup-only mode),
    // the validator would never dispatch, so the stage must grade the run as
    // a reported skip instead of attempted live evidence. Never silently green.
    ctx.macos_reboot_recovery_elected = reboot_platform_macos_elected
        && plan_stage_ids.contains(&orchestrator::stage::StageId::MacosRebootRecoveryValidation);
    ctx.relay_forwarding_validation_elected = enable_relay_forwarding_validation
        && plan_stage_ids.contains(&orchestrator::stage::StageId::RefreshSignedBundles);
    // Tighten the endpoint the same way: when the consuming stage dropped out
    // of this run's plan, no bundle may carry RELAY_SPEC (the minter checks
    // the election, but clearing the endpoint here keeps the context
    // internally consistent — elected=false never coexists with an endpoint).
    if !ctx.relay_forwarding_validation_elected {
        ctx.relay_forward_candidate_endpoint = None;
    }

    // b119: resolve the operator's --skip-stage set against THIS run's active
    // plan BEFORE anything runs. A named stage that is not in the plan is a
    // no-op (its plan membership governs what this run may claim), and an
    // always-run teardown stage is refused: the runner exempts teardown from
    // every skip source, so accepting that name would silently run a stage
    // the operator asked to omit.
    let always_run_stage_ids: Vec<orchestrator::stage::StageId> = stages
        .iter()
        .filter(|stage| stage.always_run())
        .map(|stage| stage.id())
        .collect();
    let (operator_skips, operator_skips_not_in_plan) =
        resolve_operator_skips(&operator_skip_ids, &plan_stage_ids, &always_run_stage_ids)?;
    if !operator_skips_not_in_plan.is_empty() {
        eprintln!(
            "note: --skip-stage named {} stage(s) that are not in this run's active plan \
             (no-op, nothing to omit): {}",
            operator_skips_not_in_plan.len(),
            operator_skips_not_in_plan.join(", ")
        );
    }

    // Audit F2: the binding is a validated `ReuseDigest`, not a raw String —
    // it can only be produced by `validate_rust_native_reuse_evidence`, so an
    // unvalidated digest can never reach `with_reused_skips`.
    let reuse_binding: Option<(Vec<orchestrator::stage::StageId>, ReuseDigest)> = if run_only {
        Some((
            setup_stage_ids.clone(),
            validate_rust_native_reuse_evidence(report_dir.as_path(), &setup_stage_ids)?,
        ))
    } else if let Some(ref target) = resume_from_stage {
        let target_id = orchestrator::stage::StageId::try_from(target.as_str())?;
        let pos = plan_stage_ids
            .iter()
            .position(|id| id == &target_id)
            .ok_or_else(|| format!("--resume-from stage '{target}' is not in the active plan"))?;
        let reused_ids = plan_stage_ids[..pos].to_vec();
        let digest = validate_rust_native_reuse_evidence(report_dir.as_path(), &reused_ids)?;
        Some((reused_ids, digest))
    } else if let Some(ref target) = rerun_stage {
        let target_id = orchestrator::stage::StageId::try_from(target.as_str())?;
        let pos = plan_stage_ids
            .iter()
            .position(|id| id == &target_id)
            .ok_or_else(|| format!("--rerun-stage stage '{target}' is not in the active plan"))?;
        let reused_ids = plan_stage_ids[..pos].to_vec();
        let digest = validate_rust_native_reuse_evidence(report_dir.as_path(), &reused_ids)?;
        Some((reused_ids, digest))
    } else {
        None
    };
    // --prebuilt-node-binaries: fail closed BEFORE readiness can restart a
    // guest or anything deploys — target aliases/platforms and every prebuilt
    // directory (owner/ELF/arch/glibc/sha256/commit). The manifest itself is
    // written (and the dirs re-validated) after readiness below.
    //
    // NB the binding this establishes is only as strong as PREBUILT.json:
    // `source_commit` and the hashes are SELF-DECLARED by whoever wrote the dir.
    // Passing proves internal consistency, label == this run's HEAD, and (via
    // the remote re-hash at install) host->node transfer integrity — not that
    // the build really came from that commit. The provenance file says so
    // ("attestation":"self-declared").
    //
    // Resume/rerun/run-only: everything here only matters when bootstrap_hosts
    // will actually execute in THIS invocation (a reused bootstrap installs
    // nothing). If it will, provenance left by an earlier invocation must be at
    // the same HEAD (with or without the flag), and with the flag must record
    // the same binaries (`prepare_prebuilt_node_binaries`).
    let bootstrap_executes = bootstrap_hosts_executes(
        &plan_stage_ids,
        reuse_binding.as_ref().map(|(reused, _)| reused.as_slice()),
    );
    let prebuilt_flags_present = prebuilt_flags_present(
        &config.prebuilt_node_binaries,
        &config.prebuilt_node_binaries_aarch64,
    );
    let prebuilt_run: Option<(String, String)> = if !bootstrap_executes {
        if let Some((names, verb)) = prebuilt_ignored_flag_names(
            &config.prebuilt_node_binaries,
            &config.prebuilt_node_binaries_aarch64,
        ) {
            eprintln!(
                "[prebuilt] bootstrap_hosts does not run in this invocation; \
                 {names} {verb} ignored"
            );
        }
        None
    } else {
        use orchestrator::stage::host_cross_build;
        let provenance_exists = report_dir
            .join(host_cross_build::PREBUILT_PROVENANCE_RELATIVE_PATH)
            .is_file();
        if !prebuilt_flags_present && !provenance_exists {
            None
        } else {
            let repo_dir = std::env::current_dir()
                .map_err(|e| format!("prebuilt-node-binaries: cannot resolve repo dir: {e}"))?;
            let commit = orchestrator::stage::source_archive::git_head_commit(&repo_dir)?;
            host_cross_build::check_prebuilt_provenance_commit(
                &report_dir,
                &commit,
                config.allow_dirty,
            )?;
            if !prebuilt_flags_present {
                None
            } else {
                let targets = node_entries
                    .iter()
                    .map(|(entry, assignment)| {
                        Ok((
                            assignment.alias.clone(),
                            entry_platform_or_fail(entry, assignment)?,
                        ))
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                host_cross_build::check_prebuilt_targets(&config.prebuilt_node_binaries, &targets)?;
                host_cross_build::check_prebuilt_targets_for(
                    &config.prebuilt_node_binaries_aarch64,
                    &targets,
                    "--prebuilt-node-binaries-aarch64",
                    host_cross_build::Arch::Aarch64,
                )?;
                let floor = host_cross_build::resolve_prebuilt_glibc_floor(
                    config.prebuilt_glibc_floor.as_deref(),
                )?;
                for (alias, dir) in &config.prebuilt_node_binaries {
                    host_cross_build::validate_prebuilt_dir(dir, &commit, &floor)
                        .map_err(|e| format!("prebuilt binaries for '{alias}': {e}"))?;
                }
                for (alias, dir) in &config.prebuilt_node_binaries_aarch64 {
                    host_cross_build::validate_prebuilt_dir_for_arch(
                        dir,
                        &commit,
                        &floor,
                        host_cross_build::Arch::Aarch64,
                    )
                    .map_err(|e| format!("prebuilt binaries for '{alias}': {e}"))?;
                }
                Some((commit, floor))
            }
        }
    };
    let selected_aliases: Vec<String> = ctx.assignments.iter().map(|a| a.alias.clone()).collect();
    // Evidence state must be writable before readiness can mutate inventory or
    // restart a guest. A run that cannot record its lifecycle does not start.
    write_rust_native_report_state_initial(
        report_dir.as_path(),
        config.source_mode.as_deref().unwrap_or("working-tree"),
        config.repo_ref.as_deref(),
    )?;
    let readiness_outcomes = orchestrator::readiness::run(
        &config,
        inventory_path.as_path(),
        &selected_aliases,
        report_dir.as_path(),
    )?;

    // Snapshot (alias, target, role) now for the run_summary nodes.tsv (Bucket 2);
    // node_id is filled from ctx.node_ids after the run populates it. Owned
    // strings so no borrow of `node_entries`/`inventory` lingers. Overlay-origin
    // nodes record the redacted stand-in target: this tuple feeds nodes.tsv, the
    // matrix parity check, and the {platform}_{role}_target columns — every one
    // of them committed.
    let overlay_redaction = crate::vm_lab::inventory_overlay_redaction()?;
    let node_targets: Vec<(String, String, String, String)> = node_entries
        .iter()
        .map(|(entry, assignment)| {
            let target = crate::vm_lab::ledger_target_for_entry(entry, overlay_redaction.as_ref());
            let platform =
                format!("{:?}", entry_platform_or_fail(entry, assignment)?).to_lowercase();
            Ok((
                assignment.alias.clone(),
                target,
                assignment.role.as_str().to_owned(),
                platform,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;

    // Auto-derive /24 ssh_allow_cidrs from node underlay IPs when not set.
    if ctx.ssh_allow_cidrs.is_empty() {
        use std::net::Ipv4Addr;
        use std::str::FromStr;
        let mut derived: Vec<String> = node_entries
            .iter()
            .filter_map(|(entry, _)| {
                let host = entry
                    .last_known_ip
                    .as_deref()
                    .unwrap_or(entry.ssh_target.as_str());
                // Strip optional user@ prefix from ssh_target.
                let ip_str = host.split('@').next_back().unwrap_or(host);
                Ipv4Addr::from_str(ip_str).ok().map(|ip| {
                    let o = ip.octets();
                    format!("{}.{}.{}.0/24", o[0], o[1], o[2])
                })
            })
            .collect();
        derived.sort();
        derived.dedup();
        if !derived.is_empty() {
            ctx.ssh_allow_cidrs = derived.join(",");
        }
    }

    for (entry, assignment) in &node_entries {
        let host = entry
            .last_known_ip
            .as_deref()
            .unwrap_or(entry.ssh_target.as_str())
            .to_owned();

        let platform = entry_platform_or_fail(entry, assignment)?;
        if !assignment.role.is_lab_assignable_for_platform(&platform) {
            return Err(format!(
                "role '{}' is not lab-assignable on platform {platform:?}; Windows Exit is lab-assignable for evidence generation only, but unsupported platforms remain fail-closed",
                assignment.role
            ));
        }

        let conn = NodeConnection::ssh(
            host.clone(),
            config.ssh_port,
            entry.ssh_user.clone(),
            config.ssh_identity_file.clone(),
            known_hosts.clone(),
            entry.ssh_password.clone(),
        )
        .map_err(|err| {
            format!(
                "build SSH connection for alias '{}' ({}): {err}",
                assignment.alias, host
            )
        })?;

        let adapter = node_adapter_for(
            assignment.alias.clone(),
            platform,
            conn,
            entry.rustynet_src_dir.clone(),
            config.lab_throwaway_release_manifest,
        )
        .map_err(|err| {
            format!(
                "create adapter for alias '{}' (platform {platform:?}): {err}",
                assignment.alias
            )
        })?;

        ctx.adapters.insert(assignment.alias.clone(), adapter);
    }

    // host-cross-binary (opt-in): build the node binaries on the HOST, per
    // target triple, before deploy. A strict no-op for every other source mode,
    // so a working-tree/head run takes the identical path it always has. The
    // fail-closed guarantee lives here: any arch-probe, build, or glibc-floor
    // error aborts the whole run before deploy (a host cross-build that would
    // fault on a guest must never reach the install step). The guest build still
    // runs today (a later increment skips it via a prebuilt-binaries flag), so
    // this is a superset of working-tree that additionally proves the host build.
    if source_mode == orchestrator::stage::source_archive::ArchiveSourceMode::HostCrossBinary {
        use orchestrator::adapter::ssh;
        use orchestrator::stage::host_cross_build;

        let repo_dir = std::env::current_dir()
            .map_err(|e| format!("host-cross: cannot resolve host repo dir: {e}"))?;
        // Persistent host target dir → warm/incremental across runs (the whole
        // point vs the guest's always-cold rebuild). Outside the repo tree.
        let target_root = std::env::temp_dir().join("rustynet-host-cross-target");

        let mut node_aa: Vec<(String, VmGuestPlatform, String)> =
            Vec::with_capacity(node_entries.len());
        for (entry, assignment) in &node_entries {
            let platform = entry_platform_or_fail(entry, assignment)?;
            let host = entry
                .last_known_ip
                .as_deref()
                .unwrap_or(entry.ssh_target.as_str())
                .to_owned();
            let conn = NodeConnection::ssh(
                host.clone(),
                config.ssh_port,
                entry.ssh_user.clone(),
                config.ssh_identity_file.clone(),
                known_hosts.clone(),
                entry.ssh_password.clone(),
            )
            .map_err(|err| {
                format!(
                    "host-cross: build SSH connection for '{}' ({host}): {err}",
                    assignment.alias
                )
            })?;
            let arch = ssh::run_remote(&conn, "uname -m", std::time::Duration::from_secs(30))
                .map_err(|err| {
                    format!(
                        "host-cross: arch probe (uname -m) for '{}' ({host}): {err}",
                        assignment.alias
                    )
                })?
                .trim()
                .to_owned();
            eprintln!("[host-cross] {} -> {platform:?}/{arch}", assignment.alias);
            node_aa.push((assignment.alias.clone(), platform, arch));
        }

        // 2.31 floor: every reachable lab guest ships glibc >= 2.31, so a binary
        // capped at 2.31 runs on all of them. (Configurable in a later increment.)
        let nodes_pa: Vec<(VmGuestPlatform, String)> =
            node_aa.iter().map(|(_, p, a)| (*p, a.clone())).collect();
        let tasks = host_cross_build::plan_host_builds(&nodes_pa, Some("2.31"))?;
        eprintln!(
            "[host-cross] building {} host triple(s) -> {}",
            tasks.len(),
            target_root.display()
        );
        let artifacts = host_cross_build::run_planned_host_builds(
            &repo_dir,
            &target_root,
            &tasks,
            vxlan_substrate,
        )?;
        for a in &artifacts {
            eprintln!(
                "[host-cross] built {} ({} binaries, glibc_max={:?})",
                a.triple,
                a.binaries.len(),
                a.glibc_max.as_ref().map(std::string::ToString::to_string)
            );
        }

        // Map each node's alias to the binaries of its triple, and write the
        // manifest the install adapter reads to ship prebuilts + skip the guest
        // build (increment 4). Fail closed: a node whose triple has no artifact
        // is a bug in the plan/build coupling, so abort rather than silently
        // letting that node fall through to a guest build.
        let mut alias_to_binaries: std::collections::BTreeMap<String, Vec<PathBuf>> =
            std::collections::BTreeMap::new();
        for (alias, platform, arch) in &node_aa {
            let triple = host_cross_build::target_triple(*platform, arch)?;
            let artifact = artifacts
                .iter()
                .find(|a| a.triple == triple)
                .ok_or_else(|| {
                    format!("host-cross: no built artifact for '{alias}' triple {triple}")
                })?;
            alias_to_binaries.insert(alias.clone(), artifact.binaries.clone());
        }
        let manifest =
            host_cross_build::write_host_cross_manifest(&report_dir, &alias_to_binaries)?;
        eprintln!(
            "[host-cross] wrote prebuilt-binary manifest for {} node(s): {}",
            alias_to_binaries.len(),
            manifest.display()
        );
    }

    // --prebuilt-node-binaries[-aarch64]: probe each listed node's arch (each
    // list against its own architecture), re-validate the directories and
    // write the same manifest the host-cross build writes, but ONLY for the
    // listed aliases (the others still build on their guest), plus
    // `state/prebuilt_binaries_provenance.json`. Any failure aborts before
    // deploy. A strict no-op unless a flag is present.
    if let Some((commit, floor)) = &prebuilt_run {
        use orchestrator::adapter::ssh;
        use orchestrator::stage::host_cross_build;

        let listed = config
            .prebuilt_node_binaries
            .iter()
            .map(|(alias, _)| (alias, host_cross_build::Arch::X86_64))
            .chain(
                config
                    .prebuilt_node_binaries_aarch64
                    .iter()
                    .map(|(alias, _)| (alias, host_cross_build::Arch::Aarch64)),
            );
        for (alias, arch) in listed {
            let (entry, _) = node_entries
                .iter()
                .find(|(_, assignment)| &assignment.alias == alias)
                .ok_or_else(|| {
                    format!("prebuilt-node-binaries: '{alias}' is not a --node alias")
                })?;
            let host = entry
                .last_known_ip
                .as_deref()
                .unwrap_or(entry.ssh_target.as_str())
                .to_owned();
            let conn = NodeConnection::ssh(
                host.clone(),
                config.ssh_port,
                entry.ssh_user.clone(),
                config.ssh_identity_file.clone(),
                known_hosts.clone(),
                entry.ssh_password.clone(),
            )
            .map_err(|err| {
                format!(
                    "prebuilt-node-binaries: build SSH connection for '{alias}' ({host}): {err}"
                )
            })?;
            let uname_m = ssh::run_remote(&conn, "uname -m", std::time::Duration::from_secs(30))
                .map_err(|err| {
                    format!("prebuilt-node-binaries: arch probe (uname -m) for '{alias}' ({host}): {err}")
                })?;
            host_cross_build::require_prebuilt_arch_for(alias, &uname_m, arch)?;
        }
        let count = host_cross_build::prepare_prebuilt_node_binaries_for_archs(
            &report_dir,
            &config.prebuilt_node_binaries,
            &config.prebuilt_node_binaries_aarch64,
            commit,
            floor,
        )?;
        eprintln!(
            "[prebuilt] {count} node(s) will install prebuilt binaries (commit {commit}, glibc floor {floor}); other nodes build on their guest"
        );
    }

    // Collect per-node OS version strings for nodes.tsv evidence. This must be a
    // real, attributable distro+version: the probe retries transient SSH, and a
    // bare platform placeholder ("linux"/"macos"/"windows") is rejected here and
    // now. Previously a transient first-connection SSH failure degraded silently
    // to the placeholder, which the run-matrix finalizer then refused as
    // Linux-umbrella evidence — silently dropping the ENTIRE matrix append so
    // even a green run left no §10.9 row (ledger 2026-07-11). Fail loud, early,
    // and attributably instead. Unsupported-by-design mobile adapters do not
    // assert attributable OS evidence, so they are exempt from the hard check.
    let mut os_versions: std::collections::HashMap<String, String> =
        std::collections::HashMap::with_capacity(ctx.adapters.len());
    for (alias, adapter) in &ctx.adapters {
        let version = adapter.collect_os_version();
        validate_collected_os_version(adapter.platform(), alias, &version)?;
        os_versions.insert(alias.clone(), version);
    }

    // Build the manifest audit snapshot from this run's resolved topology and
    // only the selectors the Rust plan honors. The `--node` plan now honors
    // chaos, cross-network, soak, skip-linux-live-suite, and the C6/C7
    // role-switch/reboot platform elections; the remaining bash-only platform
    // election selectors stay inactive. wants_macos/windows come from the real
    // `--node` guest platforms, not the ignored `*_platform` flags.
    let manifest_selectors = crate::live_lab_stage_registry::TargetSelectors {
        wants_macos: node_entries
            .iter()
            .any(|(entry, _)| entry.platform == Some(VmGuestPlatform::Macos)),
        wants_windows: node_entries
            .iter()
            .any(|(entry, _)| entry.platform == Some(VmGuestPlatform::Windows)),
        macos_promote_exit: false,
        exit_platform: String::new(),
        relay_platform: String::new(),
        anchor_platform: String::new(),
        admin_platform: String::new(),
        blind_exit_platform: String::new(),
        // C6/C7: record the raw selectors so the finalizer's plan
        // reconstruction
        // (resolved_plan::verify_recorded_plan_not_shrunk) re-derives the
        // same elections the runner made from the same inputs. Empty when
        // the flags are absent, which leaves the expected plan unelected —
        // the fail-closed direction. Hardcoding empty here (the pre-fix
        // behavior) made the finalizer reject every faithful
        // `--role-switch-platform macos` / `--reboot-platform macos` run at
        // evidence-finalization time with "unexpected added stages".
        role_switch_platform: config.role_switch_platform.clone().unwrap_or_default(),
        reboot_platform: config.reboot_platform.clone().unwrap_or_default(),
        skip_linux_live_suite: skip_live_suite,
        chaos_suite: enable_chaos_suite && !skip_live_suite,
        cross_network_suite: enable_cross_network_suite && !skip_live_suite,
        soak_suite: !config.skip_soak && !skip_live_suite,
        local_gate_suite: false,
        negative_control_suite: enable_negative_control && !skip_live_suite,
        relay_forwarding_validation: enable_relay_forwarding_validation && !skip_live_suite,
    };

    // Finding 1/4 (recorder-first): emit the run-scoped stage manifest that
    // reflects THIS run's actual plan — the Rust state-machine dialect enabled
    // + barrier-eligible, the bash dialect/sidecars not-planned — BEFORE any
    // stage runs, so every downstream consumer reads the plan from the report
    // dir. Capture the plan names now, since StateMachineRunner::new moves
    // `stages`.
    let plan_names: std::collections::HashSet<String> = stages
        .iter()
        .map(|stage| stage.id().as_str().to_owned())
        .collect();

    // Launch gate (triage-ledger plan §3.6/T3): refuse to start while a stage in
    // THIS plan has a failure with no recorded remedy. Re-running such a stage
    // produces a result that cannot be attributed to any change.
    //
    // Placed here deliberately:
    // - AFTER the plan is resolved, because the gate is scoped to planned stages
    //   (an unfilled stub for a stage this run does not exercise never blocks);
    // - BEFORE the stage manifest is emitted and before any stage executes, so a
    //   refused launch leaves no partial evidence behind and no guest is touched;
    // - SKIPPED for `--dry-run`, which executes no stage and produces no
    //   evidence, so it cannot "verify without recording" — the exact thing the
    //   gate exists to prevent. Gating a wiring check would be pure friction.
    //
    // The ledger is resolved through the same expression the auto-stub writer
    // uses, so the gate cannot read a file nobody writes.
    if !dry_run {
        let planned: Vec<String> = plan_names.iter().cloned().collect();
        let triage_ledger = crate::live_lab_stage_triage::default_triage_ledger_path(
            crate::live_lab_run_matrix::workspace_root_path().as_path(),
        );
        // The commit the tree about to launch is at — the same validated
        // derivation the run matrix and evidence bindings use, so a template
        // decline (`none:`) in the triage ledger is honored exactly while it
        // describes THIS tree. Unresolvable commit → empty string → never
        // matches a recorded `run_commit`, so a decline fails closed (blocks)
        // instead of waving through.
        let current_commit = super::super::git_head_commit().unwrap_or_default();
        let gate = crate::live_lab_stage_triage::enforce_launch_gate(
            triage_ledger.as_path(),
            &planned,
            current_commit.as_str(),
        )?;
        if gate.deferred_historical > 0 {
            // Printed on EVERY run, by design: this is the outstanding manual
            // work the TRIAGE_GATE_HISTORICAL_WATERMARK_UTC constant defers. If
            // it stops being visible the watermark silently becomes permanent.
            eprintln!(
                "note: {} historical unfilled triage stub(s) for planned stages are deferred by \
                 TRIAGE_GATE_HISTORICAL_WATERMARK_UTC ({}). They do NOT block this run. Disposition \
                 them as you touch each stage, then delete that constant — see its rustdoc for the \
                 retirement steps.",
                gate.deferred_historical,
                crate::live_lab_stage_triage::TRIAGE_GATE_HISTORICAL_WATERMARK_UTC,
            );
        }
    }
    // L0.4/L0.7a (§3.1.3/§3.4): resolve the immutable plan for a full run BEFORE
    // emitting the manifest, so the manifest's `native_run` block binds to the
    // resolved plan's kind + digest + required cleanup. `setup_only`/`run_only`
    // omit the final teardown (they leave the mesh up), carry no ResolvedPlan, and
    // make no release claim — they emit no `native_run` block (to the monitor,
    // indistinguishable from a bash run, which is never evaluated for VerifiedPass).
    // Reused-early from the former post-manifest block so the digest exists here.
    let native_run_manifest = if !setup_only && !run_only {
        let graph = orchestrator::resolved_plan::StageGraph::from_stages(&stages);
        let selection = orchestrator::resolved_plan::PlanSelection::Standard {
            stages: stages.iter().map(|stage| stage.id()).collect(),
        };
        // A full run runs the whole plan; `--skip-stage` is a RUNTIME skip on
        // stages still present in the plan, so the resolved (intended) set has
        // no removed targets and no explicit skips reach the resolver here.
        let resolved = orchestrator::resolved_plan::resolve(&graph, &selection, &[])?;
        orchestrator::resolved_plan::write_resolved_plan(report_dir.as_path(), &resolved)?;
        Some(crate::live_lab_stage_manifest::NativeRunManifest {
            execution_dialect: crate::live_lab_stage_manifest::NATIVE_EXECUTION_DIALECT.to_owned(),
            run_instance_id: run_instance_id.clone(),
            plan_kind: resolved.kind.as_str().to_owned(),
            resolved_plan_digest: resolved.digest.clone(),
            required_cleanup_stage_ids: resolved
                .cleanup
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
        })
    } else {
        None
    };

    // Record THIS run's node→role topology in the manifest so consumers (the
    // monitor) render live roles from the current run instead of inferring them
    // from the previous finalized matrix row (emit-don't-infer).
    let manifest_node_assignments: Vec<crate::live_lab_stage_manifest::ManifestNodeAssignment> =
        node_entries
            .iter()
            .map(
                |(entry, a)| crate::live_lab_stage_manifest::ManifestNodeAssignment {
                    alias: a.alias.clone(),
                    role: a.role.as_str().to_owned(),
                    platform: entry
                        .platform
                        .map(|p| p.as_str().to_owned())
                        .unwrap_or_default(),
                },
            )
            .collect();
    crate::live_lab_stage_manifest::ensure_stage_manifest_with_plan(
        report_dir.as_path(),
        "vm-lab-orchestrate-live-lab",
        if setup_only {
            "setup_only"
        } else if run_only {
            "run_only"
        } else {
            "full"
        },
        &manifest_selectors,
        &plan_names,
        &manifest_node_assignments,
        native_run_manifest,
    )?;
    write_rust_native_node_stage_plan(report_dir.as_path(), &stages)?;

    // (The immutable ResolvedPlan for a full run — §3.1.3 — is now written above,
    // before the manifest, so the manifest's `native_run` block can bind to its
    // digest. The verifier reconstructs this plan independently and compares
    // digests to detect a shrunk plan.)

    // --dry-run is a WIRING CHECK: the manifest above already records the
    // resolved plan (what WOULD run) and the adapters/topology were validated
    // when they were constructed. A dry run must NOT execute any stage or
    // bootstrap the guests. Return the plan summary now. (Previously the Rust
    // `--node` path ignored dry_run and ran a full real bootstrap — a foot-gun
    // for anyone using dry_run as a fast wiring check.)
    if dry_run {
        let node_count = ctx.adapters.len();
        let stage_count = plan_names.len();
        // Remove the report dir this dry run created (only the manifest lives
        // there) so a subsequent REAL run to the SAME --report-dir is not blocked
        // by ensure_report_dir_fresh's empty-dir precondition. The dry run's value
        // is this summary; the guests were never touched. Safe: this run created
        // the dir (ensure_report_dir_fresh required it fresh/absent).
        if let Err(err) = fs::remove_dir_all(report_dir.as_path()) {
            eprintln!(
                "warning: dry-run cleanup of {} failed: {err}",
                report_dir.display()
            );
        }
        return Ok(format!(
            "dry-run (rust --node): {node_count} node(s), {stage_count} planned stage(s); \
             topology + adapters validated, no stages executed (report dir not persisted).",
        ));
    }

    let mut runner = StateMachineRunner::new(stages)?.with_shutdown_flag(shutdown_flag.clone());
    if let Some((reused_ids, evidence_sha256)) = reuse_binding {
        runner = runner.with_reused_skips(reused_ids, evidence_sha256);
    }
    if let Some(ref target) = rerun_stage {
        let target_id = orchestrator::stage::StageId::try_from(target.as_str())?;
        let pos = plan_stage_ids
            .iter()
            .position(|id| id == &target_id)
            .ok_or_else(|| format!("--rerun-stage stage '{target}' is not in the active plan"))?;
        runner = runner.with_explicit_skips(plan_stage_ids.iter().skip(pos + 1).cloned());
    }
    // b119: the operator's --skip-stage set rides the same explicit-skip
    // channel as the rerun tail. Every entry is a bare (non-reused) skip, so
    // each records `NotRun` — a BLOCKING outcome — and its dependents
    // cascade-skip; the run verdict fails closed (see the finalizer).
    if !operator_skips.is_empty() {
        runner = runner.with_explicit_skips(operator_skips.iter().cloned());
    }
    // Realtime: the observer upserts a `running` stages.tsv row at each stage
    // start and its terminal row at finish, so the monitor reads active-stage
    // + outcomes directly instead of inferring them.
    let recorder = RustNativeStageRecorder {
        report_dir: report_dir.as_path(),
        started_at: std::cell::RefCell::new(std::collections::HashMap::new()),
        errors: std::cell::RefCell::new(Vec::new()),
        run_instance_id: Some(run_instance_id.clone()),
        operator_skips: operator_skips.iter().cloned().collect(),
    };
    let pre_cleanup_diagnostics = |hook_ctx: &orchestrator::context::OrchestrationContext,
                                   prior: &[(orchestrator::stage::StageId, StageOutcome)]|
     -> Result<(), String> {
        if !needs_failure_teardown(prior) {
            return Ok(());
        }
        orchestrator::diagnostics::collect_failure_diagnostics(
            hook_ctx,
            !config.skip_diagnose_on_failure,
            config.collect_artifacts_on_failure,
        )
    };
    // RNQ-07: the timeout-aware observer wraps the realtime recorder so a stage
    // the deadline cancelled records its terminal row as `timed_out` (closed
    // taxonomy) instead of the generic `fail` the recorder would derive from
    // `StageOutcome::Failed`. With no deadline the ledger is empty and every
    // event delegates verbatim to the inner recorder.
    let timeout_recorder = orchestrator::diagnostics::TimeoutAwareStageRecorder::new(
        &recorder,
        std::sync::Arc::clone(&timeout_ledger),
    );
    let mut results = runner.run_with_observer_and_pre_cleanup_hook(
        &mut ctx,
        &timeout_recorder,
        Some(&pre_cleanup_diagnostics),
    )?;
    if shutdown_flag.load(std::sync::atomic::Ordering::Acquire) {
        eprintln!(
            "rust orchestrator: received SIGTERM/SIGINT — {} stage(s) skipped; \
             always-run cleanup stage(s) were still executed",
            results
                .iter()
                .filter(|(_, o)| {
                    matches!(
                        o,
                        StageOutcome::Skipped(..)
                            | StageOutcome::NotRun
                            | StageOutcome::Reused { .. }
                    )
                })
                .count()
        );
    }
    if setup_only && needs_failure_teardown(&results) {
        // setup-only success intentionally leaves the mesh up for a later
        // run-only pass. Failure still tears down guest residue: stranded
        // killswitch or exit-NAT state is release-blocking.
        let cleanup =
            orchestrator::stage::final_cleanup::FinalCleanupStage::new(rebuild_only.clone());
        let cleanup_id = orchestrator::stage::StageId::Cleanup;
        recorder.stage_started(&cleanup_id);
        let diagnostic_error = orchestrator::diagnostics::collect_failure_diagnostics(
            &ctx,
            !config.skip_diagnose_on_failure,
            config.collect_artifacts_on_failure,
        )
        .err();
        let cleanup_outcome = match (cleanup.execute(&mut ctx), diagnostic_error) {
            (StageOutcome::Failed(cleanup_error), Some(diagnostic_error)) => {
                StageOutcome::Failed(format!(
                    "pre-cleanup diagnostics failed: {diagnostic_error}; cleanup failed: {cleanup_error}"
                ))
            }
            (_, Some(diagnostic_error)) => StageOutcome::Failed(format!(
                "pre-cleanup diagnostics failed: {diagnostic_error}; cleanup completed"
            )),
            (outcome, None) => outcome,
        };
        recorder.stage_finished(&cleanup_id, &cleanup_outcome);
        ctx.record_outcome(cleanup_id.clone(), cleanup_outcome.clone());
        results.push((cleanup_id, cleanup_outcome));
    }
    if setup_only
        && !needs_failure_teardown(&results)
        && let Err(err) = ctx.save_bound(context_path.as_path(), &context_binding()?)
    {
        let cleanup =
            orchestrator::stage::final_cleanup::FinalCleanupStage::new(rebuild_only.clone());
        let cleanup_id = orchestrator::stage::StageId::Cleanup;
        recorder.stage_started(&cleanup_id);
        let cleanup_outcome = cleanup.execute(&mut ctx);
        recorder.stage_finished(&cleanup_id, &cleanup_outcome);
        ctx.record_outcome(cleanup_id, cleanup_outcome.clone());
        return Err(format!(
            "persist setup-only orchestration context failed; cleanup outcome={cleanup_outcome:?}: {err}"
        ));
    }

    eprintln!(
        "{}",
        rust_native_result_line(
            ctx.assignments.len(),
            &results,
            report_dir.join("parity_input.json").as_path(),
        )
    );

    // RNQ-05: finalize this run's evidence as ONE transaction owned by
    // `finalize_rust_native_run` — run summary, failure digest, parity
    // snapshot, artifact completeness, context persist, reuse seal, the
    // fail-closed gate, the matrix append, the report-dir durability barrier,
    // and the commit marker STRICTLY LAST. The inline sequence this replaces
    // wrote `run_passed=true` BEFORE the matrix append and demoted on a
    // discarded Result — a crash in that window left a durable pass marker
    // with no matrix row. The transaction (with its per-writer
    // fault-injection tests) is now the single finalization path.
    let mut prior_evidence_errors = recorder.take_errors();
    // A full run persists its context inside the transaction (sealed into the
    // reuse digest); `--setup-only` persisted it above and `--run-only`
    // loaded it, so neither carries a binding here. A binding that cannot be
    // built is an evidence error: the run demotes rather than sealing
    // evidence that omits the context.
    let context_binding_for_finalize = if !setup_only && !run_only {
        match context_binding() {
            Ok(binding) => Some(binding),
            Err(err) => {
                prior_evidence_errors
                    .push(format!("build orchestration context binding failed: {err}"));
                None
            }
        }
    } else {
        None
    };

    let orchestration_dir = report_dir.join("orchestration");
    finalize_rust_native_run(
        RustNativeFinalizeInputs {
            ctx: &ctx,
            run_instance_id: run_instance_id.as_str(),
            results: &results,
            node_targets: &node_targets,
            os_versions: &os_versions,
            readiness_outcomes,
            context_binding: context_binding_for_finalize,
            prior_evidence_errors,
            run_started_unix,
            run_started_utc: run_started_utc.as_str(),
            source_mode: config.source_mode.as_deref().unwrap_or("working-tree"),
            repo_ref: config.repo_ref.as_deref(),
            skip_live_suite,
            skip_soak: config.skip_soak,
            skip_cross_network: config.skip_cross_network,
            operator_skips: operator_skips.iter().cloned().collect(),
        },
        |vm_lab_outcomes| {
            finalize_vm_lab_orchestration_result_with_inventory(
                "vm-lab-orchestrate-live-lab",
                report_dir.as_path(),
                orchestration_dir.as_path(),
                Some(inventory_path.as_path()),
                vm_lab_outcomes,
                Vec::new(),
                Vec::new(),
            )
        },
    )
}

/// The run's one-line result, the line every outside reader judges a run by
/// (`rust orchestrator: N node(s), M stage(s); passed= failed= skipped=
/// blocked= not_proven=; parity_input: <path>`). A pure function so its exact
/// shape is unit-tested: the counts come from [`RunTally`], which puts every
/// outcome in exactly one bucket, so a `NotProven` stage can no longer be
/// missing from a line that says `failed=0`.
fn rust_native_result_line(
    node_count: usize,
    results: &[(
        orchestrator::stage::StageId,
        orchestrator::error::StageOutcome,
    )],
    parity_input: &Path,
) -> String {
    format!(
        "rust orchestrator: {node_count} node(s), {} stage(s); {}; parity_input: {}",
        results.len(),
        orchestrator::evidence::RunTally::of(results).result_tokens(),
        parity_input.display()
    )
}

#[allow(clippy::too_many_arguments)]
fn build_rust_native_orchestration_stages(
    rebuild_only: Option<Vec<String>>,
    source_mode: orchestrator::stage::source_archive::ArchiveSourceMode,
    allow_dirty: bool,
    skip_live_suite: bool,
    anchor_platform_macos: bool,
    role_switch_platform_macos: bool,
    reboot_platform_macos: bool,
    enable_chaos_suite: bool,
    enable_clock_remediation: bool,
    enable_negative_control: bool,
    enable_relay_forwarding_validation: bool,
    skip_soak: bool,
    cross_network: orchestrator::stage::cross_network::CrossNetworkOptions,
    max_parallel_node_workers: usize,
    shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    setup_only: bool,
    run_only: bool,
) -> Vec<Box<dyn orchestrator::stage::OrchestrationStage>> {
    orchestrator::plan::PlanBuilder::new()
        .with_rebuild_only(rebuild_only)
        .with_source_mode(source_mode)
        .with_allow_dirty(allow_dirty)
        .with_skip_live_suite(skip_live_suite)
        .with_anchor_platform_macos(anchor_platform_macos)
        .with_role_switch_platform_macos(role_switch_platform_macos)
        .with_reboot_platform_macos(reboot_platform_macos)
        .with_enable_chaos_suite(enable_chaos_suite)
        .with_enable_clock_remediation(enable_clock_remediation)
        .with_enable_negative_control(enable_negative_control)
        .with_enable_relay_forwarding_validation(enable_relay_forwarding_validation)
        .with_skip_soak(skip_soak)
        .with_cross_network_options(cross_network)
        .with_max_parallel_node_workers(max_parallel_node_workers)
        .with_shutdown_flag(shutdown_flag)
        .with_invocation_mode(setup_only, run_only)
        .build()
}

pub(crate) fn rust_native_setup_stage_ids() -> Vec<orchestrator::stage::StageId> {
    // Derived from the stage catalog's Setup suite tag (RNQ-16), minus
    // `admin_issue` and `blind_exit` — the two Setup-suite stages the proven
    // `--setup-only` contract has always omitted (pinned by the
    // setup-only-plan mode tests in `vm_lab/mod.rs`).
    use orchestrator::stage::{StageId, StageSuite};
    StageId::ALL
        .iter()
        .filter(|id| {
            id.suite() == StageSuite::Setup
                && !matches!(id, StageId::AdminIssue | StageId::BlindExit)
        })
        .cloned()
        .collect()
}

/// Augment `ctx.assignments` from platform selectors so `--exit-platform macos`
/// etc. actually assign the matching guest to the requested role (F8-6).
fn augment_assignments_from_platform_selectors(
    ctx: &mut orchestrator::context::OrchestrationContext,
    inventory: &[VmInventoryEntry],
    exit_platform: Option<&str>,
    relay_platform: Option<&str>,
    anchor_platform: Option<&str>,
    admin_platform: Option<&str>,
    blind_exit_platform: Option<&str>,
) -> Result<(), String> {
    use orchestrator::role::NodeRole;
    let selectors: &[(&str, NodeRole, Option<&str>)] = &[
        ("exit", NodeRole::Exit, exit_platform),
        ("relay", NodeRole::Relay, relay_platform),
        ("anchor", NodeRole::Anchor, anchor_platform),
        ("admin", NodeRole::Admin, admin_platform),
        ("blind_exit", NodeRole::BlindExit, blind_exit_platform),
    ];
    for (selector_name, role, platform_opt) in selectors {
        let Some(platform_str) = platform_opt else {
            continue;
        };
        let target_platform = VmGuestPlatform::parse(platform_str)
            .map_err(|e| format!("--{selector_name}-platform: {e}"))?;
        let assigned_aliases: std::collections::HashSet<&str> =
            ctx.assignments.iter().map(|a| a.alias.as_str()).collect();
        let Some(entry) = inventory.iter().find(|e| {
            e.platform == Some(target_platform) && !assigned_aliases.contains(e.alias.as_str())
        }) else {
            return Err(format!(
                "--{selector_name}-platform={platform_str}: no unassigned inventory entry found for that platform"
            ));
        };
        ctx.assignments
            .push(orchestrator::role_assignment::NodeRoleAssignment {
                alias: entry.alias.clone(),
                role: role.clone(),
            });
    }
    Ok(())
}

/// MAC-D1 anchor-platform election — the single source of truth for every
/// plan-structure consumer of a macOS anchor. A macOS anchor is elected when
/// EITHER the raw `--anchor-platform macos` flag was passed OR this run's node
/// assignments already place the Anchor role on a macOS inventory entry. The
/// second disjunct is what makes the MCP/ai_lab_run path work: it synthesizes
/// `--node <alias>:anchor` from its role selectors and never forwards the raw
/// flag, so reading the flag alone starved the three MacosAnchor* validator
/// stages of their plan-structure election (see
/// AnchorPlatformSelectorPropagationInvestigation_2026-08-31.md §4).
/// `platform_of_alias` resolves an assignment alias to its inventory platform
/// (`None` when the alias is absent, which never counts as macOS).
pub(crate) fn anchor_platform_macos_elected(
    anchor_platform: Option<&str>,
    assignments: &[orchestrator::role_assignment::NodeRoleAssignment],
    platform_of_alias: &dyn Fn(&str) -> Option<VmGuestPlatform>,
) -> bool {
    use orchestrator::role::NodeRole;
    if anchor_platform == Some("macos") {
        return true;
    }
    assignments.iter().any(|assignment| {
        assignment.role == NodeRole::Anchor
            && platform_of_alias(&assignment.alias) == Some(VmGuestPlatform::Macos)
    })
}

/// C6: election for the macOS live role-transition validator. Mirrors the
/// legacy `is_macos_active_role_transition` gate (vm_lab/mod.rs), which read
/// the run config's `role_switch_platform` alone — the flip target is the
/// single macOS guest, so unlike the MAC-D3 anchor election there is no
/// role-assignment disjunct.
pub(crate) fn role_switch_platform_macos_elected(role_switch_platform: Option<&str>) -> bool {
    role_switch_platform == Some("macos")
}

/// C7: election for the macOS live reboot-recovery validator. Mirrors the C6
/// role-transition election: the reboot target is the single macOS guest, so
/// the run config's `reboot_platform` alone decides the election — no
/// role-assignment disjunct.
pub(crate) fn reboot_platform_macos_elected(reboot_platform: Option<&str>) -> bool {
    reboot_platform == Some("macos")
}

/// Whether `bootstrap_hosts` will actually execute in this invocation: it must
/// be in the (mode-filtered) plan and not be among the stages reused as
/// already-passed by `--run-only` / `--resume-from` / `--rerun-stage`.
fn bootstrap_hosts_executes(
    plan_stage_ids: &[orchestrator::stage::StageId],
    reused_stage_ids: Option<&[orchestrator::stage::StageId]>,
) -> bool {
    plan_stage_ids.contains(&orchestrator::stage::StageId::BootstrapHosts)
        && reused_stage_ids
            .is_none_or(|reused| !reused.contains(&orchestrator::stage::StageId::BootstrapHosts))
}

fn filter_rust_native_stages_for_mode(
    mut stages: Vec<Box<dyn orchestrator::stage::OrchestrationStage>>,
    setup_only: bool,
    run_only: bool,
) -> Vec<Box<dyn orchestrator::stage::OrchestrationStage>> {
    stages.retain(|stage| stage_id_retained_for_mode(&stage.id(), setup_only, run_only));
    stages
}

/// Whether a run's stage outcomes mean its state was NOT cleanly established,
/// so guest residue must be torn down and diagnostics collected.
///
/// `Failed` and `NotProven` both qualify. The setup-only teardown and the
/// pre-cleanup diagnostics hook used to look for `Failed` alone, although
/// `StageOutcome::is_blocking` also counts `NotProven` ("we do not know" - a
/// blocking non-pass). A setup stage demoted to `NotProven` therefore skipped
/// the teardown that exists because stranded killswitch and exit-NAT state is
/// release-blocking, skipped diagnostics, and let the context be saved as if
/// setup had succeeded. `NotRun` is deliberately not counted: it is an
/// operator-selected omission, not evidence that anything was applied.
fn needs_failure_teardown(
    results: &[(
        orchestrator::stage::StageId,
        orchestrator::error::StageOutcome,
    )],
) -> bool {
    use orchestrator::error::StageOutcome;
    results.iter().any(|(_, outcome)| {
        matches!(
            outcome,
            StageOutcome::Failed(_) | StageOutcome::NotProven { .. }
        )
    })
}

/// Whether the `--setup-only` / `--run-only` mode keeps `id` in the plan. The
/// single authority for the mode filter: [`filter_rust_native_stages_for_mode`]
/// applies it to the built stages and `PlanBuilder` applies it to the planned
/// ids it hands the preflight stage.
pub(crate) fn stage_id_retained_for_mode(
    id: &orchestrator::stage::StageId,
    setup_only: bool,
    run_only: bool,
) -> bool {
    use orchestrator::stage::StageSuite;
    if setup_only {
        // Setup-only stops after the last Setup-suite stage (leaves the mesh
        // up on success; the runner still cleans up on failure).
        rust_native_setup_stage_ids().contains(id)
    } else if run_only {
        // Run-only reloads persisted setup state and runs the live suites
        // against the existing mesh — every suite EXCEPT the final teardown
        // (the mesh stays up). Setup stages are retained so the runner can
        // inject them as Passed dependencies. Suite tags are the RNQ-16
        // authority; this can no longer drift from the catalog.
        id.suite() != StageSuite::Cleanup
    } else {
        true
    }
}

#[cfg(test)]
pub(crate) fn rust_native_orchestration_stage_ids() -> Vec<orchestrator::stage::StageId> {
    build_rust_native_orchestration_stages(
        None,
        orchestrator::stage::source_archive::ArchiveSourceMode::Head,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        orchestrator::stage::cross_network::CrossNetworkOptions::default(),
        1,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        false,
        false,
    )
    .iter()
    .map(|stage| stage.id())
    .collect()
}

#[cfg(test)]
pub(crate) fn rust_native_orchestration_stage_ids_for_mode(
    setup_only: bool,
    run_only: bool,
) -> Vec<orchestrator::stage::StageId> {
    filter_rust_native_stages_for_mode(
        build_rust_native_orchestration_stages(
            None,
            orchestrator::stage::source_archive::ArchiveSourceMode::Head,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            orchestrator::stage::cross_network::CrossNetworkOptions::default(),
            1,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            setup_only,
            run_only,
        ),
        setup_only,
        run_only,
    )
    .iter()
    .map(|stage| stage.id())
    .collect()
}

const NETWORK_PROFILE_RECORD_RELATIVE_PATH: &str = "orchestration/network_profile.json";
const NETWORK_EVIDENCE_RELATIVE_PATH: &str = "orchestration/vm_network_evidence.json";

/// Resolve the operator's `--skip-stage` requests against the run's active
/// plan (b119). An id outside the plan is a no-op and is reported back so the
/// caller can surface it as a note; an id in the plan that names an
/// always-run teardown stage is a hard error — the runner exempts teardown
/// from every skip source, so honoring the name is impossible and refusing is
/// the only honest answer. The returned skips preserve operator order.
fn resolve_operator_skips(
    requested: &[orchestrator::stage::StageId],
    plan: &[orchestrator::stage::StageId],
    always_run: &[orchestrator::stage::StageId],
) -> Result<(Vec<orchestrator::stage::StageId>, Vec<String>), String> {
    let mut skips = Vec::new();
    let mut not_in_plan = Vec::new();
    for id in requested {
        if !plan.contains(id) {
            not_in_plan.push(id.as_str().to_owned());
            continue;
        }
        if always_run.contains(id) {
            return Err(format!(
                "--skip-stage: stage '{}' is an always-run teardown stage and cannot be skipped; \
                 the teardown exemption is what guarantees this run's own residue is removed",
                id.as_str()
            ));
        }
        skips.push(id.clone());
    }
    Ok((skips, not_in_plan))
}

/// Resolve and immutably record the run's network profile (rulebook §15.4),
/// then capture a read-only network audit into the report directory.
///
/// - First launch: resolves `--network-profile` (or the unique derived
///   management-plane default), runs the Slice A audit against it, writes
///   `orchestration/network_profile.json` + `orchestration/vm_network_evidence.json`.
///   An EXPLICIT profile is enforced: an audit that is not `pass` stops the
///   run before deployment or signed-state mutation. The derived default
///   records observations without blocking (the fleet migration to the
///   dual-plane target is approval-gated; see the connectivity ledger).
/// - Resume/run-only: the existing record is digest-verified against the
///   on-repo manifests; profile drift after launch fails closed.
pub(crate) fn ensure_orchestration_network_profile_record(
    report_dir: &Path,
    inventory_path: &Path,
    explicit_profile: Option<&str>,
) -> Result<network_profile::OrchestrationNetworkProfileRecord, String> {
    let record_path = report_dir.join(NETWORK_PROFILE_RECORD_RELATIVE_PATH);
    let profile_dir = PathBuf::from(network_profile::DEFAULT_NETWORK_PROFILE_DIR);
    if record_path.is_file() {
        let raw = fs::read_to_string(&record_path).map_err(|err| {
            format!(
                "read network profile record failed ({}): {err}",
                record_path.display()
            )
        })?;
        let record: network_profile::OrchestrationNetworkProfileRecord = serde_json::from_str(&raw)
            .map_err(|err| {
                format!(
                    "parse network profile record failed ({}): {err}",
                    record_path.display()
                )
            })?;
        record.verify_against_manifests(&profile_dir)?;
        if let Some(explicit) = explicit_profile
            && explicit != record.id
        {
            return Err(format!(
                "this run is bound to network profile {} (recorded at launch); it cannot be switched to {explicit:?} mid-run",
                record.id
            ));
        }
        return Ok(record);
    }
    let (profile, derived) =
        network_profile::resolve_orchestration_network_profile(explicit_profile, &profile_dir)?;
    let evidence_path = report_dir.join(NETWORK_EVIDENCE_RELATIVE_PATH);
    let audit_result =
        network_audit::execute_ops_vm_lab_network_audit(network_audit::VmLabNetworkAuditConfig {
            inventory_path: Some(inventory_path.to_path_buf()),
            profile_dir: Some(profile_dir.clone()),
            profile: Some(profile.id.as_str().to_owned()),
            utmctl_path: None,
            ssh_identity_file: None,
            known_hosts_path: None,
            output_path: Some(evidence_path.clone()),
            skip_guests: true,
            repo_root: None,
        });
    let evidence_recorded = match &audit_result {
        Ok(_) => Some(NETWORK_EVIDENCE_RELATIVE_PATH.to_owned()),
        Err(_) => None,
    };
    let record = network_profile::OrchestrationNetworkProfileRecord::from_profile(
        &profile,
        derived,
        evidence_recorded,
    );
    if record.enforced {
        if let Err(err) = &audit_result {
            return Err(format!(
                "--network-profile {} launch audit failed; the run stops before deployment: {err}",
                record.id
            ));
        }
        let evidence_raw = fs::read_to_string(&evidence_path).map_err(|err| {
            format!(
                "read network evidence failed ({}): {err}",
                evidence_path.display()
            )
        })?;
        let evidence: Value = serde_json::from_str(&evidence_raw)
            .map_err(|err| format!("parse network evidence failed: {err}"))?;
        let status = evidence
            .get("overall_status")
            .and_then(Value::as_str)
            .unwrap_or("fail");
        if status != "pass" {
            return Err(format!(
                "--network-profile {} preflight status is {status}; the observed fleet does not satisfy the profile and the run stops before deployment (evidence: {})",
                record.id,
                evidence_path.display()
            ));
        }
    } else if let Err(err) = &audit_result {
        eprintln!("warning: launch network audit failed (recorded without evidence): {err}");
    }
    let serialized = serde_json::to_string_pretty(&record)
        .map_err(|err| format!("serialize network profile record failed: {err}"))?;
    write_orchestration_artifact(&record_path, &serialized)?;
    Ok(record)
}

/// Fail-closed guard for nodes that declare an inventory `dataplane_endpoint`
/// (a cloud node reached over the tailnet for management, its public address
/// for dataplane). Such a node is by definition not on the management L2, so
/// deriving `ssh_allow_cidrs` from its ssh address's /24 would open the wrong
/// network. When any selected node has the override and no explicit
/// `--ssh-allow-cidrs` was given, the run is refused instead of auto-deriving.
fn require_explicit_ssh_allow_cidrs_for_dataplane_nodes(
    ssh_allow_cidrs: &str,
    selected: &[&VmInventoryEntry],
) -> Result<(), String> {
    if !ssh_allow_cidrs.trim().is_empty() {
        return Ok(());
    }
    let aliases: Vec<&str> = selected
        .iter()
        .filter(|entry| entry.dataplane_endpoint.is_some())
        .map(|entry| entry.alias.as_str())
        .collect();
    if aliases.is_empty() {
        return Ok(());
    }
    Err(format!(
        "node(s) {} declare a dataplane_endpoint, so they are not on the management L2 and \
         ssh_allow_cidrs cannot be auto-derived from their ssh address; pass --ssh-allow-cidrs \
         covering the orchestrator's management source as the node sees it (for a \
         tailnet-managed node, the orchestrator host's tailnet /32) plus the guests' \
         management CIDR",
        aliases.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchestrator::role::NodeRole;
    use orchestrator::role_assignment::NodeRoleAssignment;

    fn assignment(alias: &str, role: NodeRole) -> NodeRoleAssignment {
        NodeRoleAssignment {
            alias: alias.to_string(),
            role,
        }
    }

    /// The result line is what the fleet keeper and launch gate judge a run
    /// by. Every outcome lands in exactly one of passed/failed/skipped/
    /// not_proven, cascade skips are also counted as `blocked`, and the three
    /// long-standing keys keep their position. MUTANT: drop `not_proven` from
    /// the line (the old shape) and this test fails.
    #[test]
    fn result_line_counts_not_proven_and_blocked_stages() {
        use orchestrator::error::{ReasonCode, StageOutcome};
        use orchestrator::stage::StageId;
        let results = vec![
            (StageId::Preflight, StageOutcome::Passed),
            (
                StageId::ExitDnsFailclosedValidation,
                StageOutcome::Failed("leak".to_owned()),
            ),
            (
                StageId::ExitNatLifecycleValidation,
                StageOutcome::blocked_by_dependency("exit_dns_failclosed_validation"),
            ),
            (
                StageId::AnchorValidation,
                StageOutcome::Skipped(
                    "no node in this topology is assigned the anchor role".to_owned(),
                ),
            ),
            (StageId::LiveTwoHopValidation, StageOutcome::NotRun),
            (
                StageId::LiveLanToggleValidation,
                StageOutcome::NotProven {
                    reason: ReasonCode::MissingWitness,
                    detail: "report absent".to_owned(),
                },
            ),
        ];
        let line = rust_native_result_line(3, &results, Path::new("/r/parity_input.json"));
        assert_eq!(
            line,
            "rust orchestrator: 3 node(s), 6 stage(s); passed=1 failed=1 skipped=3 blocked=1 \
             not_proven=1; parity_input: /r/parity_input.json"
        );
        let tally = orchestrator::evidence::RunTally::of(&results);
        assert_eq!(
            tally.passed + tally.failed + tally.skipped + tally.not_proven,
            results.len(),
            "every outcome is in exactly one bucket"
        );
        assert_eq!(tally.overall_status(), "fail");

        // A run with an unproven stage and nothing `Failed` is not clean.
        let only_unproven = vec![
            (StageId::Preflight, StageOutcome::Passed),
            (
                StageId::LiveLanToggleValidation,
                StageOutcome::NotProven {
                    reason: ReasonCode::StaleEvidence,
                    detail: String::new(),
                },
            ),
        ];
        let line = rust_native_result_line(1, &only_unproven, Path::new("/p"));
        assert!(
            line.contains("failed=0 skipped=0 blocked=0 not_proven=1"),
            "{line}"
        );
        assert_eq!(
            orchestrator::evidence::RunTally::of(&only_unproven).overall_status(),
            "fail"
        );
        // The honest PASS path is intact: all passed is `pass`, a topology
        // skip alone is `partial`, never `fail`.
        let clean = vec![(StageId::Preflight, StageOutcome::Passed)];
        assert_eq!(
            orchestrator::evidence::RunTally::of(&clean).overall_status(),
            "pass"
        );
        let with_skip = vec![
            (StageId::Preflight, StageOutcome::Passed),
            (
                StageId::AnchorValidation,
                StageOutcome::Skipped("no anchor".to_owned()),
            ),
        ];
        assert_eq!(
            orchestrator::evidence::RunTally::of(&with_skip).overall_status(),
            "partial"
        );
    }

    #[test]
    fn live_lab_engine_refuses_the_gaming_vm_before_any_stage() {
        let entry = |alias: &str| crate::vm_lab::VmInventoryEntry {
            alias: alias.to_owned(),
            ssh_target: "10.250.0.1".to_owned(),
            ssh_user: Some("labadmin".to_owned()),
            ssh_password: None,
            include_in_all: None,
            os: None,
            last_known_ip: None,
            parent_device: None,
            last_known_network: None,
            network_group: None,
            node_id: None,
            lab_role: None,
            mesh_ip: None,
            exit_capable: None,
            relay_capable: None,
            remote_temp_dir: None,
            utm_staging_dir: None,
            rustynet_src_dir: None,
            platform: None,
            remote_shell: None,
            guest_exec_mode: None,
            service_manager: None,
            controller: None,
            dataplane_endpoint: None,
        };
        let gaming = entry("windows-x86-1");
        let utm = entry("windows-utm-1");
        let gaming_assignment = assignment("windows-x86-1", NodeRole::Client);
        let utm_assignment = assignment("windows-utm-1", NodeRole::Client);
        let err = refuse_protected_in_guest_nodes(&[
            (&utm, &utm_assignment),
            (&gaming, &gaming_assignment),
        ])
        .expect_err("the gaming VM must be refused as a live-lab node (E4)");
        assert!(err.contains("owner decision E4"), "{err}");
        refuse_protected_in_guest_nodes(&[(&utm, &utm_assignment)])
            .expect("windows-utm-1 stays assignable");
    }

    // ── setup-only teardown trigger ────────────────────────────────────────────

    #[test]
    fn failure_teardown_is_needed_for_failed_and_not_proven_but_not_for_clean_runs() {
        use orchestrator::error::{ReasonCode, StageOutcome};
        use orchestrator::stage::StageId;
        let passed = (StageId::Cleanup, StageOutcome::Passed);
        let failed = (StageId::Cleanup, StageOutcome::Failed("boom".to_owned()));
        let not_proven = (
            StageId::Cleanup,
            StageOutcome::NotProven {
                reason: ReasonCode::MissingWitness,
                detail: "witness never produced".to_owned(),
            },
        );
        assert!(!needs_failure_teardown(&[]));
        assert!(!needs_failure_teardown(std::slice::from_ref(&passed)));
        assert!(needs_failure_teardown(&[passed.clone(), failed]));
        assert!(
            needs_failure_teardown(&[passed.clone(), not_proven.clone()]),
            "NotProven is a blocking non-pass and must trigger teardown"
        );
        assert!(needs_failure_teardown(&[not_proven]));
        // An operator omission or a skip applied nothing, so it does not.
        assert!(!needs_failure_teardown(&[
            (StageId::Cleanup, StageOutcome::NotRun),
            (
                StageId::Cleanup,
                StageOutcome::Skipped("no node".to_owned())
            ),
        ]));
    }

    /// Wiring pin: the pre-cleanup diagnostics hook, the setup-only failure
    /// teardown and the setup-only context save must all use the shared trigger,
    /// not a private `Failed`-only match. Scans only the production part of the
    /// file, so this test's own text is outside it.
    #[test]
    fn teardown_sites_use_the_shared_failure_trigger() {
        // Read the file at run time (not `include_str!`, which the self-include
        // scanner rejects for a file that has `#[cfg(test)]` regions) and keep only
        // what precedes the test module: that is the production code.
        let source = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/vm_lab/orchestrator/native.rs"
        ))
        .expect("native.rs must read");
        let production = source
            .split("\nmod tests {")
            .next()
            .expect("production section precedes the test module");
        assert_eq!(
            production.matches("needs_failure_teardown(").count(),
            4,
            "one definition plus the three call sites"
        );
        assert!(
            !production.contains("matches!(outcome, StageOutcome::Failed(_)))"),
            "a Failed-only match at a teardown site re-opens the NotProven residue gap"
        );
    }

    // ── b119: --skip-stage resolution against the active plan ─────────────────

    #[test]
    fn operator_skip_in_plan_resolves_and_teardown_is_refused() {
        let plan = rust_native_orchestration_stage_ids();
        let always_run = [orchestrator::stage::StageId::Cleanup];
        let (skips, not_in_plan) = resolve_operator_skips(
            &[orchestrator::stage::StageId::LiveManagedDnsValidation],
            &plan,
            &always_run,
        )
        .expect("a planned non-teardown stage must resolve");
        assert_eq!(
            skips,
            vec![orchestrator::stage::StageId::LiveManagedDnsValidation],
            "the named stage must survive into the runtime skip set"
        );
        assert!(not_in_plan.is_empty());

        let err =
            resolve_operator_skips(&[orchestrator::stage::StageId::Cleanup], &plan, &always_run)
                .expect_err("an always-run teardown stage must be refused");
        assert!(
            err.contains("always-run"),
            "the refusal must say teardown cannot be skipped: {err}"
        );
    }

    #[test]
    fn operator_skip_outside_plan_is_a_reported_noop_not_an_error() {
        let plan = vec![orchestrator::stage::StageId::Preflight];
        let (skips, not_in_plan) = resolve_operator_skips(
            &[orchestrator::stage::StageId::CrossNetworkPreflight],
            &plan,
            &[],
        )
        .expect("a stage outside the plan is a no-op, not an error");
        assert!(
            skips.is_empty(),
            "nothing outside the plan may enter the runtime skip set: {skips:?}"
        );
        assert_eq!(not_in_plan, vec!["cross_network_preflight"]);
    }

    /// b119 review F2 (mutant M9): the ONLY thing that carries the operator's
    /// `--skip-stage` set into the executor is the `with_explicit_skips`
    /// wiring inside `execute_rust_native_orchestration`. If that wiring
    /// regresses, the named stages execute AND pass (run_passed = true) while
    /// the summary still attests "focused run ... omitted by --skip-stage" —
    /// a false focused-run attestation no other test can catch: the runner
    /// tests pin the skip mechanics, the evidence tests pin the wording, and
    /// the full executor path needs real guests, so it cannot run under test.
    /// Pin the wiring at source level (the b115 style): the call must exist,
    /// and it must sit INSIDE the `!operator_skips.is_empty()` guard, because
    /// the empty set must stay a byte-identical legacy run.
    #[test]
    fn operator_skip_set_reaches_the_runner_through_the_guarded_explicit_skip_wiring() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/vm_lab/orchestrator/native.rs"
        ));
        let wiring = "runner = runner.with_explicit_skips(operator_skips.iter().cloned());";
        let call = source
            .find(wiring)
            .expect("the operator skip set must ride the runner's explicit-skip channel");
        let guard = source
            .find("if !operator_skips.is_empty() {")
            .expect("the explicit-skip wiring must be guarded by the non-empty check");
        assert!(
            guard < call,
            "the explicit-skip wiring must come after its non-empty guard"
        );
        let block_open = guard + "if !operator_skips.is_empty() ".len();
        assert!(
            !source[block_open..call].contains('}'),
            "the explicit-skip wiring must sit INSIDE the non-empty guard block"
        );
    }

    fn inventory_entry(alias: &str, platform: Option<VmGuestPlatform>) -> VmInventoryEntry {
        VmInventoryEntry {
            alias: alias.to_owned(),
            ssh_target: format!("{alias}.lab"),
            ssh_user: None,
            ssh_password: None,
            include_in_all: None,
            os: None,
            last_known_ip: None,
            parent_device: None,
            last_known_network: None,
            network_group: None,
            node_id: None,
            lab_role: None,
            mesh_ip: None,
            exit_capable: None,
            relay_capable: None,
            remote_temp_dir: None,
            utm_staging_dir: None,
            rustynet_src_dir: None,
            platform,
            remote_shell: None,
            guest_exec_mode: None,
            service_manager: None,
            dataplane_endpoint: None,
            controller: None,
        }
    }

    /// R7: a missing inventory platform must fail closed with the alias named
    /// instead of silently resolving to Linux. If the helper reverts to
    /// `unwrap_or(VmGuestPlatform::Linux)` this returns `Ok(Linux)` and the
    /// `expect_err` below fails.
    #[test]
    fn entry_platform_or_fail_rejects_missing_platform_with_named_alias() {
        let entry = inventory_entry("mystery-node", None);
        let a = assignment("mystery-node", NodeRole::Client);
        let err =
            entry_platform_or_fail(&entry, &a).expect_err("missing platform must fail closed");
        assert!(err.contains("no platform recorded"), "got: {err}");
        assert!(
            err.contains("mystery-node"),
            "error must name the alias, got: {err}"
        );
    }

    #[test]
    fn entry_platform_or_fail_returns_the_recorded_platform() {
        let entry = inventory_entry("mac-node", Some(VmGuestPlatform::Macos));
        let a = assignment("mac-node", NodeRole::Client);
        assert_eq!(
            entry_platform_or_fail(&entry, &a).unwrap(),
            VmGuestPlatform::Macos
        );
    }

    /// Mutation guard for the union gate: the aarch64 list alone counts as
    /// "flags present" (otherwise an aarch64-only run would skip probe,
    /// validation and prepare entirely), and the ignored-flags warning names
    /// every populated flag with an agreeing verb.
    #[test]
    fn prebuilt_flags_present_is_a_union_and_ignored_names_cover_both_flags() {
        let x86 = vec![("a".to_owned(), PathBuf::from("/x"))];
        let arm = vec![("b".to_owned(), PathBuf::from("/y"))];
        assert!(!prebuilt_flags_present(&[], &[]));
        assert!(prebuilt_flags_present(&x86, &[]));
        assert!(prebuilt_flags_present(&[], &arm));
        assert!(prebuilt_flags_present(&x86, &arm));

        assert_eq!(prebuilt_ignored_flag_names(&[], &[]), None);
        assert_eq!(
            prebuilt_ignored_flag_names(&x86, &[]),
            Some(("--prebuilt-node-binaries".to_owned(), "is"))
        );
        assert_eq!(
            prebuilt_ignored_flag_names(&[], &arm),
            Some(("--prebuilt-node-binaries-aarch64".to_owned(), "is"))
        );
        assert_eq!(
            prebuilt_ignored_flag_names(&x86, &arm),
            Some((
                "--prebuilt-node-binaries and --prebuilt-node-binaries-aarch64".to_owned(),
                "are"
            ))
        );
    }

    #[test]
    fn anchor_election_uses_macos_assignment_without_raw_flag() {
        // Simulates the MCP/ai_lab_run path: the selector is synthesized into
        // `--node macos-utm-1:anchor` and config.anchor_platform stays empty.
        let assignments = vec![assignment("macos-utm-1", NodeRole::Anchor)];
        let platform_of_alias =
            |alias: &str| (alias == "macos-utm-1").then_some(VmGuestPlatform::Macos);
        assert!(anchor_platform_macos_elected(
            None,
            &assignments,
            &platform_of_alias
        ));
    }

    #[test]
    fn anchor_election_stays_false_without_macos_anchor_or_flag() {
        // No anchor role at all.
        let assignments = vec![assignment("linux-x86-exit-1", NodeRole::Exit)];
        let platform_of_alias =
            |alias: &str| (alias == "linux-x86-exit-1").then_some(VmGuestPlatform::Linux);
        assert!(!anchor_platform_macos_elected(
            None,
            &assignments,
            &platform_of_alias
        ));
        // Anchor role on a non-macOS node does not elect (platform gate).
        let assignments = vec![assignment("linux-x86-exit-1", NodeRole::Anchor)];
        assert!(!anchor_platform_macos_elected(
            None,
            &assignments,
            &platform_of_alias
        ));
        // Unknown alias resolves to no platform, so it never elects.
        assert!(!anchor_platform_macos_elected(
            None,
            &assignments,
            &|_: &str| None
        ));
        // The raw flag alone still elects (backwards-compatible path).
        assert!(anchor_platform_macos_elected(
            Some("macos"),
            &[],
            &|_: &str| None
        ));
    }

    /// Pin the ordering `--prebuilt-node-binaries` depends on: the flag
    /// combination and every prebuilt dir are checked BEFORE readiness can
    /// restart a guest, and the manifest is only written after that (and after
    /// the arch probe) but before any stage deploys. Mutation caught: deleting
    /// the early validation, or moving the manifest write ahead of readiness.
    #[test]
    fn prebuilt_node_binaries_are_validated_before_readiness_and_written_before_stages() {
        // native.rs has `#[cfg(test)]` fns, which `implementation_source_slice`
        // does not support, so read the file (not `include_str!`, which the
        // self-include scanner would reject) and keep everything before the
        // first test region: that is the production code.
        let full = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/vm_lab/orchestrator/native.rs"
        ))
        .expect("native.rs must read");
        let source = &full[..full
            .find("\n#[cfg(test)]")
            .expect("test region marker present")];
        let at = |needle: &str| {
            source
                .find(needle)
                .unwrap_or_else(|| panic!("native.rs must contain {needle}"))
        };
        let flags = at("host_cross_build::check_prebuilt_flags_for_arch(");
        let targets = at("host_cross_build::check_prebuilt_targets(");
        let validate = at("host_cross_build::validate_prebuilt_dir(");
        let readiness = at("orchestrator::readiness::run(");
        let arch = at("host_cross_build::require_prebuilt_arch_for(");
        let manifest = at("host_cross_build::prepare_prebuilt_node_binaries_for_archs(");
        let os_versions = at("let mut os_versions");
        // The resume branch (no flag, leftover provenance) must refuse a dirty
        // tree: the check is handed the real --allow-dirty setting.
        let commit_check = at("host_cross_build::check_prebuilt_provenance_commit(");
        assert!(
            source[commit_check..commit_check + 160].contains("config.allow_dirty"),
            "check_prebuilt_provenance_commit must receive config.allow_dirty"
        );
        assert!(flags < targets && targets < validate && validate < readiness);
        assert!(readiness < arch && arch < manifest && manifest < os_versions);
    }

    /// `bootstrap_hosts_executes` gates all prebuilt work on resume/rerun paths.
    /// Mutation caught: `true ||` (always executes) or dropping the reuse test.
    #[test]
    fn bootstrap_hosts_executes_only_when_planned_and_not_reused() {
        use orchestrator::stage::StageId;
        let plan = rust_native_orchestration_stage_ids();
        let pos = plan
            .iter()
            .position(|id| *id == StageId::BootstrapHosts)
            .expect("bootstrap_hosts is in the full plan");
        // Fresh run: nothing reused.
        assert!(bootstrap_hosts_executes(&plan, None));
        // --run-only: the setup stages (bootstrap included) are reused.
        let setup = rust_native_setup_stage_ids();
        assert!(setup.contains(&StageId::BootstrapHosts));
        assert!(!bootstrap_hosts_executes(&plan, Some(&setup)));
        // The run-only plan keeps the setup stages (as injected Passed
        // dependencies), so it is the reuse set that stops bootstrap; and a plan
        // that lacks the stage altogether never executes it.
        let run_only_plan = rust_native_orchestration_stage_ids_for_mode(false, true);
        assert!(!bootstrap_hosts_executes(&run_only_plan, Some(&setup)));
        let without: Vec<StageId> = plan
            .iter()
            .filter(|id| **id != StageId::BootstrapHosts)
            .cloned()
            .collect();
        assert!(!bootstrap_hosts_executes(&without, None));
        // --resume-from / --rerun-stage at the stage AFTER bootstrap: bootstrap
        // is among the reused ids, so it does not run.
        assert!(!bootstrap_hosts_executes(&plan, Some(&plan[..=pos])));
        // ...AT bootstrap_hosts: reused = everything before it, so it runs.
        assert!(bootstrap_hosts_executes(&plan, Some(&plan[..pos])));
        // An empty reuse set (resume at the very first stage) runs it.
        assert!(bootstrap_hosts_executes(&plan, Some(&[])));
    }

    /// Guard for dataplane-addressed nodes: refuses without an explicit
    /// `--ssh-allow-cidrs`, passes with one, and is a no-op when no selected
    /// node declares a `dataplane_endpoint`. Mutation caught: dropping the
    /// `dataplane_endpoint` filter or the explicit-flag early return.
    #[test]
    fn dataplane_endpoint_node_requires_explicit_ssh_allow_cidrs() {
        let plain = inventory_entry("guest-1", Some(VmGuestPlatform::Linux));
        let mut cloud = inventory_entry("azure-vm-1", Some(VmGuestPlatform::Linux));
        cloud.dataplane_endpoint = Some("203.0.113.7".parse().unwrap());

        // Endpoint node selected, flag absent => refused, alias named, the
        // address never echoed, the operator told what to pass.
        let err = require_explicit_ssh_allow_cidrs_for_dataplane_nodes("", &[&plain, &cloud])
            .expect_err("must refuse");
        assert!(err.contains("azure-vm-1"), "{err}");
        assert!(!err.contains("guest-1"), "{err}");
        assert!(!err.contains("203.0.113.7"), "{err}");
        assert!(err.contains("--ssh-allow-cidrs"), "{err}");
        assert!(err.contains("tailnet /32"), "{err}");
        // Whitespace-only is not explicit.
        assert!(require_explicit_ssh_allow_cidrs_for_dataplane_nodes("  ", &[&cloud]).is_err());
        // Flag present => passes.
        assert!(
            require_explicit_ssh_allow_cidrs_for_dataplane_nodes(
                "100.64.0.5/32,192.168.122.0/24",
                &[&plain, &cloud]
            )
            .is_ok()
        );
        // No selected node has an endpoint => unchanged (auto-derive path).
        assert!(require_explicit_ssh_allow_cidrs_for_dataplane_nodes("", &[&plain]).is_ok());
        assert!(require_explicit_ssh_allow_cidrs_for_dataplane_nodes("", &[]).is_ok());
    }

    /// The guard must actually be wired into the run path, and ahead of
    /// anything that touches a guest or derives the allow-list. Whitespace is
    /// stripped before searching so a rustfmt re-layout of the call cannot
    /// break the match. Mutation caught: deleting the call, or moving it after
    /// readiness / the /24 auto-derive.
    #[test]
    fn dataplane_ssh_allow_cidrs_guard_runs_before_readiness_and_auto_derive() {
        let full = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/vm_lab/orchestrator/native.rs"
        ))
        .expect("native.rs must read");
        let production = &full[..full
            .find("\n#[cfg(test)]")
            .expect("test region marker present")];
        let compact: String = production.split_whitespace().collect();
        let at = |needle: &str| {
            let needle: String = needle.split_whitespace().collect();
            compact
                .find(needle.as_str())
                .unwrap_or_else(|| panic!("native.rs must contain {needle}"))
        };
        let guard = at(
            "require_explicit_ssh_allow_cidrs_for_dataplane_nodes(ctx.ssh_allow_cidrs.as_str(),",
        );
        let readiness = at("orchestrator::readiness::run(");
        let derive = at("if ctx.ssh_allow_cidrs.is_empty() {");
        assert!(guard < readiness && guard < derive);
    }
}
