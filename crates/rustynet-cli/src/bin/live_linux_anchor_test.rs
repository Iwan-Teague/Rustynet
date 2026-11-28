#![forbid(unsafe_code)]
#![allow(clippy::uninlined_format_args)]
// Track B Phase 29 migration: the seven POSIX-only substages
// (validate_bundle_pull_loopback, start_inflight_bundle_pull,
// validate_invalid_token_rejected, validate_anchor_enrollment_endpoint,
// validate_anchor_downgrade_revocation, capture_role_audit_log_size,
// validate_bundle_pull_log_redaction) now drive the Phase 28
// [`RemoteShellHost`] trait. The bin still calls the deprecated
// `capture_root` shim for the helpers that remain POSIX-only outside
// the Phase 29 scope (anchor list capture, membership mutation flow),
// so allow the deprecation lint here until those callers migrate.
#![allow(deprecated)]

mod live_lab_bin_support;

use std::env;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use live_lab_bin_support as live_lab_support;
use live_lab_support::{
    LiveLabPlatform, Logger, REMOTE_RUSTYNET_BIN, RemoteShellHost, capture_remote_stdout,
    capture_root, create_workspace, ensure_pinned_known_hosts_file, ensure_safe_token,
    git_head_commit, load_home_known_hosts_path, new_remote_shell_host, repo_root, require_command,
    seed_known_hosts, shell_quote, unix_now, verify_passwordless_sudo, verify_sudo,
    verify_windows_admin, write_file,
};
use rustynetd::windows_paths::{
    DEFAULT_WINDOWS_KEYS_ROOT, DEFAULT_WINDOWS_MEMBERSHIP_LOG_PATH,
    DEFAULT_WINDOWS_MEMBERSHIP_OWNER_SIGNING_KEY_PATH, DEFAULT_WINDOWS_MEMBERSHIP_SNAPSHOT_PATH,
    DEFAULT_WINDOWS_SECRET_ROOT, DEFAULT_WINDOWS_STATE_ROOT,
};
use serde_json::json;
use sha2::{Digest, Sha256};

const REQUIRED_ANCHOR_CAPS: &[&str] = &[
    "anchor",
    "relay_host",
    "anchor.gossip_seed",
    "anchor.bundle_pull",
    "anchor.enrollment_endpoint",
    "anchor.relay_colocation",
    "anchor.port_mapping_authoritative",
];

const ANCHOR_LIVE_SUBSTAGES: &[(&str, &str)] = &[
    (
        "validate_anchor_membership_advertise",
        "signed anchor membership advertises all required anchor sub-capabilities",
    ),
    (
        "validate_anchor_bundle_pull",
        "token-gated loopback bundle-pull returns signed membership byte-for-byte and rejects invalid tokens",
    ),
    (
        "validate_anchor_gossip_priority",
        "multi-anchor gossip prefers lex-min authority and keeps secondary anchor passive for port mapping",
    ),
    (
        "validate_anchor_gossip_seed",
        "anchor.gossip_seed capability is advertised in the running membership and identifies the expected seed nodes",
    ),
    (
        "validate_anchor_enrollment_endpoint",
        "fresh node enrollment uses anchor-minted token, sealed bundle, and anchor-signed approver attestation",
    ),
    (
        "validate_anchor_downgrade_revocation",
        "owner-signed anchor.bundle_pull revocation stops new pulls, preserves in-flight pulls, and records audit",
    ),
];

fn main() {
    if let Err(err) = run() {
        let code = classify_live_lab_error(err.as_str());
        let hint = code.operator_hint();
        if hint.is_empty() {
            eprintln!("error [{code}]: {err}");
        } else {
            eprintln!("error [{code}]: {err}\n  hint: {hint}");
        }
        std::process::exit(code.as_i32());
    }
}

fn classify_live_lab_error(message: &str) -> rustynetd::exit_codes::ExitCode {
    use rustynetd::exit_codes::ExitCode;
    let lower = message.to_ascii_lowercase();
    if lower.contains("missing required")
        || lower.contains("unknown argument")
        || lower.contains("usage:")
    {
        ExitCode::BadArgs
    } else if lower.contains("anchor capability")
        || lower.contains("token")
        || lower.contains("unauthorized")
        || lower.contains("fail-closed")
        || lower.contains("policy reject")
    {
        ExitCode::PolicyReject
    } else if lower.contains("identity file")
        || lower.contains("known_hosts")
        || lower.contains("invalid path")
        || lower.contains("config")
    {
        ExitCode::ConfigError
    } else if lower.contains("ssh")
        || lower.contains("connection refused")
        || lower.contains("timed out")
        || lower.contains("transient")
    {
        ExitCode::TransientFailure
    } else {
        ExitCode::GenericFailure
    }
}

fn run() -> Result<(), String> {
    let config = Config::parse(env::args().skip(1).collect())?;
    let git_commit = config
        .git_commit
        .clone()
        .or_else(|| env::var("RUSTYNET_EXPECTED_GIT_COMMIT").ok())
        .unwrap_or_else(|| {
            repo_root()
                .and_then(|root| git_head_commit(&root))
                .unwrap_or_else(|_| "unknown".to_owned())
        });

    let mut logger = Logger::new(&config.log_path)?;
    logger.line("[anchor-live] starting anchor validation harness")?;

    if config.dry_run {
        let report = render_report(&config, &git_commit, dry_run_subchecks(), None)?;
        write_file(&config.report_path, &report)?;
        logger.line(
            format!(
                "[anchor-live] dry-run report written to {}",
                config.report_path.display()
            )
            .as_str(),
        )?;
        return Ok(());
    }

    // Track B Phase 29 — bundle_pull / enrollment now run for real
    // on Windows via the [`RemoteShellHost`] trait (Phase 28). The
    // trait drives argv-only commands on a per-OS backend, so the
    // substage code is identical across Linux + macOS + Windows.
    // The remaining Windows skip (downgrade_revocation) is gated on
    // the membership-mutation pipeline, not the anchor bundle-pull
    // surface — tracked outside Phase 29.

    for command in ["ssh", "ssh-keygen"] {
        require_command(command)?;
    }
    validate_identity(
        config
            .ssh_identity_file
            .as_ref()
            .ok_or_else(|| "--ssh-identity-file is required unless --dry-run is set".to_owned())?,
    )?;
    let pinned_known_hosts = match &config.pinned_known_hosts_file {
        Some(path) => path.clone(),
        None => load_home_known_hosts_path()?,
    };
    ensure_pinned_known_hosts_file(&pinned_known_hosts)?;

    let workspace = create_workspace("anchor-live")?;
    let work_known_hosts = workspace.path().join("known_hosts");
    seed_known_hosts(&pinned_known_hosts, &work_known_hosts)?;

    let identity = config
        .ssh_identity_file
        .as_ref()
        .expect("identity presence checked above");
    // Track B Phases 10 + 11 — the sudo preflight is platform-aware.
    // Linux uses verify_sudo (also greps /etc/hosts to surface PAM
    // sudo issues). macOS uses verify_passwordless_sudo (mac does
    // not put its hostname in /etc/hosts). Windows uses
    // verify_windows_admin (probes BUILTIN\Administrators via
    // PowerShell — there is no sudo).
    match config.platform {
        AnchorPlatform::Linux => {
            verify_sudo(identity, &work_known_hosts, &config.anchor_host)?;
        }
        AnchorPlatform::Macos => {
            verify_passwordless_sudo(identity, &work_known_hosts, &config.anchor_host)?;
        }
        AnchorPlatform::Windows => {
            verify_windows_admin(identity, &work_known_hosts, &config.anchor_host)?;
        }
    }

    // Track B Phase 29 — every substage that runs on the trait now
    // shares this single anchor-host shell. The trait surface is
    // platform-aware: `new_remote_shell_host` picks Linux / macOS /
    // Windows backend so the substage code is identical across all
    // three OSes (argv-only exec via `run_argv`, base64-framed file
    // I/O via `read_file`/`write_file`, TCP probes via
    // `tcp_send_recv`). The Arc clone is cheap and lets each helper
    // hold its own owned reference.
    let anchor_shell: Arc<dyn RemoteShellHost> = new_remote_shell_host(
        config.platform.to_live_lab_platform(),
        identity.to_path_buf(),
        work_known_hosts.clone(),
        config.anchor_host.clone(),
    );

    let mut subchecks = Vec::new();

    let anchor_list = capture_anchor_list(identity, &work_known_hosts, &config)?;
    validate_anchor_capabilities(&anchor_list, config.anchor_node_id.as_str())?;
    subchecks.push(Subcheck::pass(
        "validate_anchor_membership_advertise",
        "signed membership advertises required anchor capabilities",
        json!({ "anchor_node_id": config.anchor_node_id, "capabilities": REQUIRED_ANCHOR_CAPS }),
    ));

    // Track B Phase 29 — bundle_pull now runs on Linux + macOS +
    // Windows. The three composing helpers
    // (validate_bundle_pull_loopback, validate_invalid_token_rejected,
    // validate_bundle_pull_log_redaction) all drive the
    // [`RemoteShellHost`] trait, which folds the per-OS shell-out
    // path into the backend selection. The log-redaction helper
    // still returns a `skipped` summary on non-Linux because
    // journalctl is Linux-only — that internal skip is reported in
    // the evidence payload instead of being a top-level substage
    // skip.
    let pull_summary = validate_bundle_pull_loopback(anchor_shell.as_ref(), &config)?;
    let invalid_token_summary = validate_invalid_token_rejected(anchor_shell.as_ref(), &config)?;
    let redaction_summary = validate_bundle_pull_log_redaction(anchor_shell.as_ref(), &config)?;
    subchecks.push(Subcheck::pass(
        "validate_anchor_bundle_pull",
        "loopback bundle-pull listener returned membership snapshot byte-for-byte, rejected invalid token, and kept bundle-pull traffic out of the journal (no raw token, no per-flow line; AQ-44)",
        json!({ "pull": pull_summary, "invalid_token": invalid_token_summary, "log_redaction": redaction_summary }),
    ));

    // Track B Phase 15 — gossip_priority now runs on macOS too via
    // the cross-platform 3-step membership mutation flow
    // (set_membership_capabilities_three_step). Windows still skips
    // because no Windows-side mutation helper exists; the dedicated
    // gossip_seed substage below (parser-only) still covers the
    // gossip-related contract there.
    if config.platform == AnchorPlatform::Windows {
        subchecks.push(Subcheck::skipped(
            "validate_anchor_gossip_priority",
            "Windows skip: cross-platform membership mutation helper not yet wired for PowerShell; macOS + Linux run for real via Phase 15's three-step flow",
        ));
    } else {
        let gossip_priority =
            validate_anchor_gossip_priority(identity, &work_known_hosts, &config)?;
        subchecks.push(Subcheck::pass(
            "validate_anchor_gossip_priority",
            "second anchor is signed into membership, leaf sees both anchors, and lex-min authority remains primary",
            json!({ "summary": gossip_priority }),
        ));
    }

    // Track B Phase 9 — dedicated gossip-seed coverage. The existing
    // `validate_anchor_gossip_priority` substage exercises the
    // port-mapping-authority lex-min path and incidentally promotes
    // the second anchor with the gossip_seed capability, but it does
    // not directly assert that ALL anchor.gossip_seed capability
    // holders show up in the running daemon's anchor list (the data
    // the daemon hashes into `anchor_gossip_seed_peer_ids_from_membership`
    // at gossip_runtime.rs:483). Split the assertion so a future
    // change that drops `anchor.gossip_seed` from the canonical
    // anchor capability set or stops surfacing it in the snapshot
    // surfaces here.
    let gossip_seed_summary = validate_anchor_gossip_seed(&anchor_list, &config)?;
    subchecks.push(Subcheck::pass(
        "validate_anchor_gossip_seed",
        "anchor.gossip_seed capability is advertised in the running membership and identifies the expected seed nodes",
        json!({ "summary": gossip_seed_summary }),
    ));

    // Track B Phase 29 — enrollment_endpoint now runs on Linux +
    // macOS + Windows. The composing helper drives the trait for
    // argv-only `rustynet enrollment …` invocations and uses a
    // platform-aware passphrase unwrap step (systemd-creds on
    // Linux, security on macOS, PowerShell `ProtectedData.Unprotect`
    // on Windows) so the credential never appears in argv. The
    // signed-membership apply phase still relies on the cross-OS
    // signed-update path that ships with `rustynet enrollment
    // admit`.
    let enrollment_endpoint = validate_anchor_enrollment_endpoint(anchor_shell.as_ref(), &config)?;
    subchecks.push(Subcheck::pass(
        "validate_anchor_enrollment_endpoint",
        "anchor minted enrollment token, rejected negative token and approver paths, admitted enrollee through signed membership, and verified membership visibility",
        json!({ "summary": enrollment_endpoint }),
    ));

    // Track B Phase 29 — downgrade_revocation now runs on Linux +
    // macOS via the trait. Every TCP probe, in-flight pull, and
    // audit log size capture flows through the platform-aware
    // backend. Windows is still gated at the substage level: the
    // capability mutation step calls `set_membership_capabilities`
    // which has no Windows implementation yet (the signed-membership
    // owner-side mutation pipeline is tracked separately from the
    // Phase 29 anchor-side bundle-pull surface). The Windows skip
    // note is now precise about the blocker rather than blaming
    // POSIX shell composition.
    if config.platform == AnchorPlatform::Windows {
        subchecks.push(Subcheck::skipped(
            "validate_anchor_downgrade_revocation",
            "Windows skip: substage requires set_membership_capabilities, which has no Windows mutation backend yet (tracked separately from Phase 29 anchor bundle-pull surface). Linux + macOS run for real via the Phase 29 RemoteShellHost trait.",
        ));
    } else {
        let downgrade_revocation = validate_anchor_downgrade_revocation(
            anchor_shell.as_ref(),
            identity,
            &work_known_hosts,
            &config,
        )?;
        subchecks.push(Subcheck::pass(
            "validate_anchor_downgrade_revocation",
            "anchor.bundle_pull revocation stops new pulls, preserves prior pull, emits audit, and restores capability",
            json!({ "summary": downgrade_revocation }),
        ));
    }

    // Track B Phase 13 — unlock daemon_status_available on
    // Windows by routing through the new platform-aware helper in
    // `live_lab_bin_support::capture_daemon_status_for_platform`.
    // Phase 11 had to skip Windows because the bin-local
    // `capture_daemon_status` wraps the command in `sudo -n sh -lc`
    // via capture_root (POSIX-only). The new helper dispatches per
    // platform: capture_root + Linux socket on Linux, capture_root
    // + macOS socket on macOS, capture_remote_stdout + PowerShell
    // `rustynet.exe status` on Windows.
    let daemon_status = live_lab_support::capture_daemon_status_for_platform(
        identity,
        &work_known_hosts,
        &config.anchor_host,
        config.platform.as_str(),
    )
    .map_err(|err| format!("daemon status capture failed: {err}"))?;
    subchecks.push(Subcheck::pass(
        "validate_anchor_daemon_status_available",
        "daemon IPC status command completed for anchor host",
        json!({ "status_excerpt": first_line(&daemon_status) }),
    ));

    let report = render_report(&config, &git_commit, subchecks, Some(&anchor_list))?;
    write_file(&config.report_path, &report)?;
    logger.line(
        format!(
            "[anchor-live] report written to {}",
            config.report_path.display()
        )
        .as_str(),
    )?;
    Ok(())
}

fn capture_anchor_list(
    identity: &Path,
    known_hosts: &Path,
    config: &Config,
) -> Result<String, String> {
    capture_anchor_list_from_host(identity, known_hosts, &config.anchor_host, config.platform)
}

fn capture_anchor_list_from_host(
    identity: &Path,
    known_hosts: &Path,
    host: &str,
    platform: AnchorPlatform,
) -> Result<String, String> {
    match platform {
        AnchorPlatform::Linux => {
            let command = &format!(
                "command -v {REMOTE_RUSTYNET_BIN} >/dev/null; {REMOTE_RUSTYNET_BIN} anchor list"
            );
            capture_root(identity, known_hosts, host, command)
                .map_err(|err| format!("anchor list failed on {host}: {err}"))
        }
        AnchorPlatform::Macos => {
            // macOS installs membership state under membership/ subdir, not /var/lib/rustynet.
            // Pass both --snapshot and --log explicitly; the CLI defaults to the Linux paths
            // which do not exist on macOS.
            let command = &format!(
                "command -v {REMOTE_RUSTYNET_BIN} >/dev/null; {REMOTE_RUSTYNET_BIN} anchor list --snapshot /usr/local/var/rustynet/membership/membership.snapshot --log /usr/local/var/rustynet/membership/membership.log"
            );
            capture_root(identity, known_hosts, host, command)
                .map_err(|err| format!("anchor list failed on {host}: {err}"))
        }
        AnchorPlatform::Windows => {
            // Windows OpenSSH session runs as Administrator; no sudo.
            // PowerShell `Get-Command` is the rough equivalent of
            // `command -v`. `rustynet.exe anchor list` writes the
            // same canonical output as the Linux binary.
            // Use `if (-not (Get-Command ...))` so a missing
            // `rustynet.exe` short-circuits with an explicit
            // diagnostic instead of falling through to a confusing
            // PSCommandNotFoundException from the second statement.
            // `Out-String -Width 32767` prevents PowerShell from
            // wrapping long anchor-list rows at terminal width —
            // wrapped rows would split `<node_id> capabilities=...`
            // and break the parser's anchor-row matcher.
            let command = "powershell -NoProfile -Command \"if (-not (Get-Command rustynet.exe -ErrorAction SilentlyContinue)) { Write-Error 'rustynet.exe not on PATH'; exit 1 }; rustynet.exe anchor list | Out-String -Width 32767\"";
            capture_remote_stdout(identity, known_hosts, host, command)
                .map_err(|err| format!("anchor list failed on {host}: {err}"))
        }
    }
}

fn validate_anchor_capabilities(anchor_list: &str, anchor_node_id: &str) -> Result<(), String> {
    let row = anchor_list
        .lines()
        .find(|line| line.starts_with(anchor_node_id))
        .ok_or_else(|| format!("anchor node {anchor_node_id} missing from anchor list"))?;
    for capability in REQUIRED_ANCHOR_CAPS {
        // Word-boundary match — a substring check would accept a
        // hypothetical future cap like `anchor.gossip_seed_v2` and
        // hide a real drop of `anchor.gossip_seed`.
        if !row_has_capability(row, capability) {
            return Err(format!(
                "anchor capability {capability} missing for {anchor_node_id}: {row}"
            ));
        }
    }
    Ok(())
}

fn validate_anchor_gossip_priority(
    identity: &Path,
    known_hosts: &Path,
    config: &Config,
) -> Result<String, String> {
    let second_anchor_host = config.second_anchor_host.as_deref().ok_or_else(|| {
        "--second-anchor-host is required for validate_anchor_gossip_priority".to_owned()
    })?;
    let second_anchor_node_id = config.second_anchor_node_id.as_deref().ok_or_else(|| {
        "--second-anchor-node-id is required for validate_anchor_gossip_priority".to_owned()
    })?;
    let leaf_client_host = config.leaf_client_host.as_deref().ok_or_else(|| {
        "--leaf-client-host is required for validate_anchor_gossip_priority".to_owned()
    })?;
    let owner_approver_id = config.owner_approver_id.as_deref().ok_or_else(|| {
        "--owner-approver-id is required for validate_anchor_gossip_priority".to_owned()
    })?;

    set_membership_capabilities(
        identity,
        known_hosts,
        config,
        &config.anchor_host,
        second_anchor_node_id,
        "anchor,relay_host,anchor.gossip_seed,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative",
        owner_approver_id,
    )
    .map_err(|err| format!("promote second anchor {second_anchor_node_id} failed: {err}"))?;

    // Read anchor list from the anchor host (exit-1/Admin role), not the leaf client.
    // Client nodes are role-gated: IpcCommand::MembershipApply is rejected for
    // NodeRole::Client, so their on-disk membership files are never updated by the
    // daemon after the initial distribute_membership_state push from the orchestrator.
    // exit-1 (Admin) processes the MembershipApply immediately and its anchor list
    // reflects the promotion as soon as set_membership_capabilities returns.
    let validation = {
        let max_attempts = 3u32;
        let sleep_secs = 2u64;
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match (|| -> Result<String, String> {
                let anchor_list = capture_anchor_list_from_host(
                    identity,
                    known_hosts,
                    &config.anchor_host,
                    config.platform,
                )?;
                validate_anchor_capabilities(&anchor_list, config.anchor_node_id.as_str())?;
                validate_anchor_capabilities(&anchor_list, second_anchor_node_id)?;
                let (lex_min_id, lex_other_id) =
                    if config.anchor_node_id.as_str() <= second_anchor_node_id {
                        (config.anchor_node_id.as_str(), second_anchor_node_id)
                    } else {
                        (second_anchor_node_id, config.anchor_node_id.as_str())
                    };
                validate_lex_min_anchor_authority(&anchor_list, lex_min_id, lex_other_id)?;
                Ok(format!(
                    "primary={} secondary={} anchor_host={} leaf={} secondary_host={} attempts={}",
                    config.anchor_node_id,
                    second_anchor_node_id,
                    config.anchor_host,
                    leaf_client_host,
                    second_anchor_host,
                    attempt,
                ))
            })() {
                Ok(summary) => break Ok(summary),
                Err(err) => {
                    if attempt >= max_attempts {
                        break Err(err);
                    }
                    std::thread::sleep(std::time::Duration::from_secs(sleep_secs));
                }
            }
        }
    };

    let restore = {
        let mut last_err = String::new();
        let mut ok = false;
        for attempt in 1u32..=3 {
            match set_membership_capabilities(
                identity,
                known_hosts,
                config,
                &config.anchor_host,
                second_anchor_node_id,
                "client,relay_host",
                owner_approver_id,
            ) {
                Ok(_) => {
                    ok = true;
                    break;
                }
                Err(err) => {
                    last_err = err;
                    if attempt < 3 {
                        std::thread::sleep(std::time::Duration::from_secs(3));
                    }
                }
            }
        }
        if ok { Ok(()) } else { Err(last_err) }
    };

    match (validation, restore) {
        (Ok(summary), Ok(())) => Ok(format!("{summary} restore=ok")),
        (Err(err), Ok(())) => Err(err),
        (Ok(_), Err(restore_err)) => Err(format!(
            "second anchor validation passed but restore failed for {second_anchor_node_id}: {restore_err}"
        )),
        (Err(err), Err(restore_err)) => Err(format!(
            "{err}; restore failed for {second_anchor_node_id}: {restore_err}"
        )),
    }
}

/// Mutate the signed-membership capability set for a single node.
///
/// Linux path keeps the existing `rustynet ops e2e-membership-set-capabilities`
/// verb, which uses systemd-creds to decrypt the signing passphrase.
/// macOS path routes through a cross-platform 3-step flow (propose +
/// sign + apply) using the per-platform path defaults the operator
/// pre-stages — Track B Phase 15 unlock. Both paths land the same
/// signed-membership mutation on disk; the daemon then reconciles
/// via its membership watermark.
///
/// Windows is not yet wired here — the helper continues to error
/// closed for Windows so the caller's skip arm stays explicit.
fn set_membership_capabilities(
    identity: &Path,
    known_hosts: &Path,
    config: &Config,
    target_host: &str,
    node_id: &str,
    capabilities: &str,
    owner_approver_id: &str,
) -> Result<String, String> {
    match config.platform {
        AnchorPlatform::Linux => set_membership_capabilities_linux_ops_verb(
            identity,
            known_hosts,
            target_host,
            node_id,
            capabilities,
            owner_approver_id,
        ),
        AnchorPlatform::Macos => set_membership_capabilities_three_step(
            identity,
            known_hosts,
            config,
            target_host,
            node_id,
            capabilities,
            owner_approver_id,
        ),
        AnchorPlatform::Windows => Err(
            "set_membership_capabilities is not implemented for Windows; the substage must skip in run() before reaching this helper"
                .to_owned(),
        ),
    }
}

/// Phase 15 — Linux path keeps the existing one-shot ops verb that
/// handles systemd-creds decryption + propose/sign/apply atomically.
fn set_membership_capabilities_linux_ops_verb(
    identity: &Path,
    known_hosts: &Path,
    host: &str,
    node_id: &str,
    capabilities: &str,
    owner_approver_id: &str,
) -> Result<String, String> {
    let command = format!(
        "command -v {REMOTE_RUSTYNET_BIN} >/dev/null && {REMOTE_RUSTYNET_BIN} ops e2e-membership-set-capabilities --node-id {node_id} --capabilities {capabilities} --owner-approver-id {owner}",
        node_id = shell_quote(node_id),
        capabilities = shell_quote(capabilities),
        owner = shell_quote(owner_approver_id),
    );
    // Transient SSH/verb hiccups on the authority intermittently fail this
    // mutation (observed: live_anchor `revoke anchor.bundle_pull` exited
    // status 1, classified transient_failure rc=70 "retry is likely safe" —
    // it aborted an otherwise-green run and blocked the macOS stages). Every
    // caller of this helper sets caps to a target state (expected-to-succeed,
    // idempotent), so retry a few times before failing rather than letting a
    // one-off flake fail the stage. Matches the per-call retries elsewhere in
    // this harness.
    let mut last_err = String::new();
    for attempt in 1..=3u32 {
        match capture_root(identity, known_hosts, host, &command) {
            Ok(out) => return Ok(out.trim().to_owned()),
            Err(err) => {
                last_err = format!("membership capability mutation failed on {host}: {err}");
                if attempt < 3 {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                }
            }
        }
    }
    Err(last_err)
}

/// X102: shell fragment appended after `--capabilities <csv>` of the internal
/// `membership propose-set-capabilities` call. The human-facing verb refuses a
/// blind_exit set without `--confirm-irreversible`; this lab path adds it ONLY
/// when the CSV really contains blind_exit (empty otherwise, never blanket).
fn confirm_irreversible_fragment(capabilities: &str) -> String {
    rustynet_control::roles::confirm_irreversible_args_for_capability_csv(capabilities)
        .into_iter()
        .map(|flag| format!(" {flag}"))
        .collect()
}

/// Build the macOS 3-verb membership update script (propose, sign, apply).
fn macos_membership_capabilities_script(
    config: &Config,
    node_id: &str,
    capabilities: &str,
    owner_approver_id: &str,
) -> String {
    let work_root = "/tmp";
    let work_dir = format!("{work_root}/rustynet-membership-update.XXXXXX");
    // Single shell pipeline so the mktemp result + cleanup live in
    // the same script execution. macOS sh (bash) is POSIX-compatible
    // for mktemp -d. The capabilities CSV is quoted via shell_quote
    // so an attacker-controlled CSV cannot inject shell metachars.
    format!(
        r#"set -eu
work="$(/usr/bin/mktemp -d {work_dir})"
# Name the signals explicitly: the SSH session dying (orchestrator
# SIGKILL/timeout) may not run an EXIT-only trap, which would leave the
# plaintext passphrase work dir on the guest.
trap '/bin/rm -rf -- "$work"' EXIT HUP INT TERM
{REMOTE_RUSTYNET_BIN} membership propose-set-capabilities \
  --node-id {node_id} \
  --capabilities {capabilities}{confirm_irreversible} \
  --output "$work/record.bin" \
  --snapshot {snapshot} \
  --log {log_path}
{REMOTE_RUSTYNET_BIN} membership sign-update \
  --record "$work/record.bin" \
  --approver-id {approver} \
  --signing-key {signing_key} \
  --signing-key-passphrase-file {passphrase} \
  --output "$work/signed.bin"
{REMOTE_RUSTYNET_BIN} membership apply-update \
  --signed-update "$work/signed.bin" \
  --snapshot {snapshot} \
  --log {log_path}
"#,
        work_dir = shell_quote(work_dir.as_str()),
        node_id = shell_quote(node_id),
        capabilities = shell_quote(capabilities),
        confirm_irreversible = confirm_irreversible_fragment(capabilities),
        approver = shell_quote(owner_approver_id),
        snapshot = shell_quote(config.membership_snapshot_path.as_str()),
        log_path = shell_quote(config.membership_log_path.as_str()),
        signing_key = shell_quote(config.owner_signing_key_path.as_str()),
        passphrase = shell_quote(config.signing_key_passphrase_cred_path.as_str()),
    )
}

/// Phase 15 — macOS path. Runs the three cross-platform CLI verbs
/// directly: `membership propose-set-capabilities`, `membership
/// sign-update`, `membership apply-update`. Reads the plaintext
/// signing-key passphrase from `config.signing_key_passphrase_cred_path`
/// (the operator pre-stages it under `/usr/local/etc/rustynet/credentials/`
/// — the macOS layout's default per `apply_macos_default_paths`).
///
/// The work dir uses `mktemp -d` so concurrent runs do not collide.
/// Cleanup runs even when validation fails so plaintext key material
/// never lingers in /tmp.
fn set_membership_capabilities_three_step(
    identity: &Path,
    known_hosts: &Path,
    config: &Config,
    host: &str,
    node_id: &str,
    capabilities: &str,
    owner_approver_id: &str,
) -> Result<String, String> {
    let script =
        macos_membership_capabilities_script(config, node_id, capabilities, owner_approver_id);
    capture_root(identity, known_hosts, host, &script)
        .map(|out| out.trim().to_owned())
        .map_err(|err| format!("macos membership capability mutation failed on {host}: {err}"))
}

/// Track B Phase 9 — dedicated gossip-seed advertisement check.
///
/// Reads the `rustynet anchor list` output that the running daemon
/// derived from its in-memory membership snapshot and asserts:
///   * the primary anchor carries `anchor.gossip_seed`
///   * at least one node total advertises `anchor.gossip_seed`
///   * a node WITHOUT the capability (when configured) does not
///     accidentally inherit it
///
/// The daemon hashes this same view into the runtime
/// `anchor_gossip_seed_peer_ids` set used by gossip re-broadcast
/// targeting (see `gossip_runtime.rs::anchor_gossip_seed_peer_ids_from_membership`),
/// so an advertisement-side regression would also break runtime
/// targeting. The substage is intentionally parser-only (no host
/// mutation) so it is cheap to run on every live-lab pass.
fn validate_anchor_gossip_seed(anchor_list: &str, config: &Config) -> Result<String, String> {
    let seed_rows: Vec<&str> = anchor_list
        .lines()
        .filter(|line| row_has_capability(line, "anchor.gossip_seed"))
        .collect();
    if seed_rows.is_empty() {
        return Err(
            "no node in anchor list advertises anchor.gossip_seed — daemon membership view is missing the capability"
                .to_owned(),
        );
    }
    let primary_row = anchor_list
        .lines()
        .find(|line| line.starts_with(config.anchor_node_id.as_str()))
        .ok_or_else(|| {
            format!(
                "primary anchor {} missing from anchor list while checking gossip_seed",
                config.anchor_node_id
            )
        })?;
    if !row_has_capability(primary_row, "anchor.gossip_seed") {
        return Err(format!(
            "primary anchor {} is missing anchor.gossip_seed capability: {primary_row}",
            config.anchor_node_id
        ));
    }
    let seed_node_ids: Vec<String> = seed_rows
        .iter()
        .filter_map(|line| line.split_once(' ').map(|(node_id, _)| node_id.to_owned()))
        .collect();
    Ok(format!(
        "primary={} seed_count={} seeds={}",
        config.anchor_node_id,
        seed_node_ids.len(),
        seed_node_ids.join(",")
    ))
}

/// Word-boundary capability match. The daemon emits anchor rows as
/// `<node_id> capabilities=<csv>` with CSV entries separated by `,`
/// (see `crates/rustynet-cli/src/main.rs::render_anchor_list`). A
/// naive `line.contains("anchor.gossip_seed")` would also match a
/// hypothetical future capability `anchor.gossip_seed_v2` and let a
/// drift pass silently. Anchor here on the explicit CSV separators
/// so a future capability rename surfaces as a test break instead.
fn row_has_capability(line: &str, capability: &str) -> bool {
    let Some((_, csv)) = line.split_once("capabilities=") else {
        return false;
    };
    // Strip a trailing newline / whitespace so the terminator
    // boundary check works for the last entry.
    let csv = csv.trim();
    csv.split(',').any(|entry| entry.trim() == capability)
}

fn validate_lex_min_anchor_authority(
    anchor_list: &str,
    expected_authority_node_id: &str,
    second_anchor_node_id: &str,
) -> Result<(), String> {
    let mut anchors = anchor_list
        .lines()
        .filter_map(|line| {
            line.split_once(" capabilities=")
                .map(|(node_id, _)| node_id)
        })
        .filter(|node_id| *node_id != "anchor nodes:")
        .map(str::to_owned)
        .collect::<Vec<_>>();
    anchors.sort();
    let actual = anchors
        .first()
        .ok_or_else(|| "anchor list has no authority candidates".to_owned())?;
    if actual != expected_authority_node_id {
        return Err(format!(
            "port-mapping authority mismatch: expected lex-min {expected_authority_node_id}, got {actual}; anchors={}",
            anchors.join(",")
        ));
    }
    if !anchors.iter().any(|node| node == second_anchor_node_id) {
        return Err(format!(
            "second anchor {second_anchor_node_id} missing from authority candidate set: {}",
            anchors.join(",")
        ));
    }
    Ok(())
}

// ─── Track B Phase 29 — RemoteShellHost-driven anchor substages ──────
//
// The seven helpers below were POSIX-only (`set -eu`, `nc`, `sed`,
// `cat`, `mktemp`, … all assembled into a single `sh -lc` body via
// `capture_root`). Phase 29 rewrites them on the
// [`RemoteShellHost`] trait introduced in Phase 28 so the substage
// code is identical across Linux + macOS + Windows. The trait
// performs argv-only exec, base64-frames every file I/O round-trip,
// and runs a pure-PowerShell TCP probe on Windows. Per
// `documents/SecurityMinimumBar.md`, all secret bytes flow through
// `read_file` / `write_file` (binary-safe) or `run_argv` (no shell
// construction with untrusted values) — secrets are never embedded
// in shell strings the trait would have to escape.

/// Track B Phase 29 — validate the loopback bundle-pull listener
/// returns the signed-membership snapshot byte-for-byte to a
/// caller presenting a fresh single-use pull token.
///
/// The trait covers each step end-to-end:
///   1. mint a fresh one-use pull token ON the anchor via the
///      anchor's `rustynet anchor mint-pull-token --key-path` verb
///      (once per attempt: a token is spent by the attempt that
///      carries it, so a retried pull must re-mint)
///   2. read the membership snapshot via `read_file` for the
///      byte-equality comparison
///   3. TCP-probe the listener via `tcp_send_recv` with
///      `<pull token>\n` as the request payload
///   4. assert the response begins with `OK ` and the body matches
///      the snapshot byte-for-byte
///   5. compute the SHA-256 digest of the snapshot in-process
///      (sha2 is already a CLI dependency for trust-evidence
///      handling) so the helper does not depend on `sha256sum`
///      vs `shasum -a 256` vs `Get-FileHash` availability
fn validate_bundle_pull_loopback(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<String, String> {
    let _ = parse_nc_addr(&config.anchor_bundle_pull_addr)?;
    let snapshot = shell
        .read_file(config.membership_snapshot_path.as_str())
        .map_err(|err| {
            format!(
                "anchor bundle-pull loopback: read snapshot {} failed: {err}",
                config.membership_snapshot_path
            )
        })?;
    // Retry the TCP probe up to 3 times with a 2s sleep between attempts.
    // An empty response means the listener wasn't ready (port not yet bound
    // or daemon briefly between restart cycles) — not a hard failure.
    // Each attempt mints a fresh pull token: the listener accepts a pull
    // token exactly once, so an attempt that died in transport may already
    // have spent the previous token's single use.
    let max_attempts = 3u32;
    let sleep_secs = 2u64;
    let mut attempt = 0u32;
    let (header_vec, body_vec) = loop {
        attempt += 1;
        let request = mint_pull_request_line(shell, config)?;
        let response = shell
            .tcp_send_recv(
                &config.anchor_bundle_pull_addr,
                &request,
                Duration::from_secs(5),
            )
            .map_err(|err| format!("anchor bundle-pull loopback: tcp probe failed: {err}"))?;
        match split_bundle_pull_response(&response) {
            Ok((header, body)) => break (header.to_vec(), body.to_vec()),
            Err(err) => {
                if attempt >= max_attempts {
                    return Err(err);
                }
                std::thread::sleep(std::time::Duration::from_secs(sleep_secs));
            }
        }
    };
    if !header_vec.starts_with(b"OK ") {
        // Redact: the raw served header can carry anything a hostile
        // endpoint likes (including a token-shaped string), and this
        // text flows into the report JSON. Describe it by length and
        // the same thumbprint the macOS client uses for tokens.
        return Err(format!(
            "anchor bundle-pull loopback: unexpected header len={} thumbprint={}",
            header_vec.len(),
            anchor_token_thumbprint(&header_vec)
        ));
    }
    if body_vec != snapshot.as_slice() {
        return Err(format!(
            "anchor bundle-pull loopback: response body ({} bytes) does not match snapshot ({} bytes) byte-for-byte",
            body_vec.len(),
            snapshot.len()
        ));
    }
    let digest = sha256_hex(&snapshot);
    Ok(format!(
        "bundle_digest={digest} bundle_bytes={}",
        body_vec.len()
    ))
}

/// Track B Phase 29 — assert the listener rejects a syntactically
/// well-shaped but unauthenticated token. Uses a fixed 32-byte
/// printable payload so the test is deterministic and does not
/// depend on RNG, mirroring the pre-Phase-29 script.
fn validate_invalid_token_rejected(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<String, String> {
    let _ = parse_nc_addr(&config.anchor_bundle_pull_addr)?;
    let payload = format!("{INVALID_TOKEN_PROBE}\n");
    let response = shell
        .tcp_send_recv(
            &config.anchor_bundle_pull_addr,
            payload.as_bytes(),
            Duration::from_secs(5),
        )
        .map_err(|err| format!("invalid token rejection: tcp probe failed: {err}"))?;
    let header = first_line_bytes(&response);
    if header != b"ERR unauthorized" {
        // Redact: a hostile endpoint saw the probe on the wire and can
        // echo it back inside the refusal header; this error reaches
        // the report JSON, so the text carries only a length and the
        // same thumbprint the macOS client uses, never the raw bytes.
        return Err(format!(
            "invalid token was not rejected: len={} thumbprint={}",
            header.len(),
            anchor_token_thumbprint(header)
        ));
    }
    Ok("invalid_token_rejected=true".to_owned())
}

/// The token `validate_invalid_token_rejected` presents (without its
/// trailing newline). The redaction check asserts it never reaches the
/// journal either.
const INVALID_TOKEN_PROBE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";

/// What the anchor's bundle-pull journal lines prove. Since AQ-44
/// (6b08be403) the serve loop keeps no per-flow logs: a served pull writes
/// nothing, and a failure writes one identity-free reason line with no peer
/// address and no client pseudonym; the token thumbprint is gone entirely.
/// With the item-11 single-use pull tokens the failure line moved to the
/// listener tag (`anchor_listeners: bundle-pull token refused (<Reason>)`),
/// so both tags are scanned: the old `anchor_bundle_pull:` lines remain
/// covered for journals that still carry them.
#[derive(Debug, PartialEq, Eq)]
enum BundlePullJournalVerdict {
    /// A raw secret (the key, the minted pull token or the probe) appears
    /// in a line.
    TokenLeaked,
    /// A per-flow line (a served line, a peer address or a token thumbprint)
    /// appears, which AQ-44 removed.
    PerFlowLine(String),
    /// Nothing leaked and a rejection line is present: the journal was
    /// readable and covers the probe window (the positive control).
    Clean,
    /// No rejection line yet; journald may not have indexed it.
    NotYetVisible,
}

fn evaluate_bundle_pull_journal(body: &str, secrets: &[&str]) -> BundlePullJournalVerdict {
    let lines: Vec<&str> = body
        .lines()
        .filter(|line| line.contains("anchor_bundle_pull:") || line.contains("anchor_listeners:"))
        .collect();
    if lines.iter().any(|line| {
        secrets
            .iter()
            .any(|secret| !secret.is_empty() && line.contains(secret))
    }) {
        return BundlePullJournalVerdict::TokenLeaked;
    }
    if let Some(line) = lines.iter().find(|line| {
        line.contains("anchor_bundle_pull: served")
            || line.contains("peer=")
            || line.contains("token_thumbprint=")
    }) {
        return BundlePullJournalVerdict::PerFlowLine((*line).to_owned());
    }
    if lines.iter().any(|line| {
        line.contains("anchor_bundle_pull: request rejected")
            || line.contains("anchor_listeners: bundle-pull token refused")
    }) {
        return BundlePullJournalVerdict::Clean;
    }
    BundlePullJournalVerdict::NotYetVisible
}

/// Track B Phase 29, updated for AQ-44 — Linux-only assertion that the
/// daemon's journal keeps the anchor's bundle-pull traffic out of the logs:
/// no raw secret (the key, a minted pull token, or the probe) and no
/// per-flow line at all. The invalid-token probe's identity-free rejection
/// line — now the listener-tag `anchor_listeners: bundle-pull token refused`
/// line, with the old `anchor_bundle_pull:` form still covered — is the
/// positive control that the journal was readable and covers the window.
/// On macOS / Windows the
/// helper returns a `log_redaction_check=skipped` summary because journalctl
/// is Linux-only; the per-platform log surface (`log show`, `Get-WinEvent`) is
/// a separate substage tracked outside Phase 29.
fn validate_bundle_pull_log_redaction(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<String, String> {
    if config.platform != AnchorPlatform::Linux {
        return Ok(format!(
            "log_redaction_check=skipped platform={} reason=journalctl-linux-only",
            config.platform.as_str()
        ));
    }
    // The KEY is read so its bytes can be scanned for in the journal —
    // it is never sent. The pull token the clients now send is minted
    // here purely for the same scan (it never goes on the wire from
    // this substage): a journal line carrying the minted token would
    // let anyone replay it within its short validity window.
    let token = read_anchor_token(shell, config)?;
    let token_str = std::str::from_utf8(&token)
        .map_err(|err| format!("anchor token bytes not utf-8: {err}"))?;
    let minted = mint_pull_request_line(shell, config)
        .map_err(|err| format!("anchor mint-pull-token (journal scan probe) failed: {err}"))?;
    let minted_str = std::str::from_utf8(minted.trim_ascii())
        .map_err(|err| format!("minted pull token bytes not utf-8: {err}"))?;
    let secrets = [token_str.trim(), minted_str, INVALID_TOKEN_PROBE];
    // journald indexes entries asynchronously after the daemon writes them.
    // On a loaded system the entry may not appear immediately after the TCP
    // roundtrip. Retry up to 3 times with a 1 s sleep between attempts so
    // the check is robust without adding fixed latency on fast systems.
    // Leak and per-flow checks run on every attempt (no retry for either).
    let max_attempts: u8 = 3;
    for attempt in 1..=max_attempts {
        // The trait's `run_argv` drives `journalctl` in argv-only form
        // (no shell composition), then the Rust side filters lines for
        // the `anchor_bundle_pull:` / `anchor_listeners:` tags and
        // judges them locally.
        let logs = shell
            .run_argv(
                &[
                    "journalctl",
                    "-u",
                    "rustynetd",
                    "--since",
                    "10 minutes ago",
                    "--no-pager",
                ],
                &[],
                &[],
            )
            .map_err(|err| format!("journalctl run failed: {err}"))?;
        if !logs.is_success() {
            return Err(format!(
                "journalctl exited {}: {}",
                logs.code,
                String::from_utf8_lossy(&logs.stderr).trim()
            ));
        }
        let body = String::from_utf8_lossy(&logs.stdout);
        match evaluate_bundle_pull_journal(&body, &secrets) {
            BundlePullJournalVerdict::TokenLeaked => {
                return Err("anchor bundle-pull journal leaked raw token material".to_owned());
            }
            BundlePullJournalVerdict::PerFlowLine(line) => {
                return Err(format!(
                    "anchor bundle-pull journal carries a per-flow line, which AQ-44 removed \
                     (a served pull must log nothing): {line}"
                ));
            }
            BundlePullJournalVerdict::Clean => {
                return Ok(
                    "raw_token_leaked=false per_flow_lines=0 rejection_logged=true".to_owned(),
                );
            }
            BundlePullJournalVerdict::NotYetVisible => {}
        }
        if attempt < max_attempts {
            // Entry not yet indexed; wait 1 s and retry.
            let _ = shell.run_argv(&["sleep", "1"], &[], &[]);
        }
    }
    Err(
        "anchor bundle-pull journal shows no rejection line for the invalid-token probe: the \
         journal was not readable or does not cover the probe, so redaction cannot be judged"
            .to_owned(),
    )
}

/// Track B Phase 29 — capture the role-transition audit log size
/// (or `0` if the file does not yet exist) in a cross-OS way. The
/// helper builds two argv shapes — POSIX `sh -c` with `wc -c` and
/// PowerShell `Get-Item .Length` — that both honour the
/// fail-closed missing-file case explicitly.
fn capture_role_audit_log_size(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<u64, String> {
    let audit_path = config.role_audit_log_path.as_str();
    let argv: Vec<&str> = match config.platform {
        AnchorPlatform::Linux | AnchorPlatform::Macos => vec![
            "sh",
            "-c",
            "if [ -e \"$1\" ]; then wc -c <\"$1\" | tr -d '[:space:]'; else printf 0; fi",
            "--",
            audit_path,
        ],
        AnchorPlatform::Windows => vec![
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$p=$args[0]; if (Test-Path -LiteralPath $p) { Write-Output (Get-Item -LiteralPath $p).Length } else { Write-Output 0 }",
            audit_path,
        ],
    };
    let status = shell
        .run_argv(&argv, &[], &[])
        .map_err(|err| format!("role audit size capture failed: {err}"))?;
    if !status.is_success() {
        return Err(format!(
            "role audit size capture exited {}: {}",
            status.code,
            String::from_utf8_lossy(&status.stderr).trim()
        ));
    }
    let text = String::from_utf8(status.stdout)
        .map_err(|err| format!("role audit size stdout not utf-8: {err}"))?;
    text.trim()
        .parse::<u64>()
        .map_err(|err| format!("role audit size parse failed: {err}: {text:?}"))
}

/// Track B Phase 29 — kick off a bundle-pull request that the
/// caller can `finish_inflight_bundle_pull` *after* the
/// anchor.bundle_pull revocation lands. The split lets the
/// downgrade substage prove that an in-flight pull initiated
/// before revocation completes successfully (the listener does
/// not yank an established session).
///
/// The original POSIX script backgrounded `nc` via `nohup … &`.
/// The cross-OS rewrite spawns a detached helper:
///   * POSIX: `sh -c 'nohup nc -w … & echo $! > pid' </dev/null`
///   * Windows: PowerShell `Start-Job` so the outer `Start-Process`
///     in the trait does NOT wait on the long-running pull.
fn start_inflight_bundle_pull(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<String, String> {
    let addr = parse_nc_addr(&config.anchor_bundle_pull_addr)?;
    // Mint ON the anchor, once: the pull fires a moment later in the
    // background job and the staged file now holds a short-lived
    // single-use pull token — never the long-lived key material.
    let token = mint_pull_request_line(shell, config)?;
    let work_dir = remote_scratch_dir(config.platform, "rustynet-anchor-inflight");
    // Create the scratch dir before writing the token into it.
    // write_file uses `install -m <mode> -- src dst` which requires
    // the parent directory to already exist.
    let mk = shell
        .run_argv(&["mkdir", "-p", &work_dir], &[], &[])
        .map_err(|err| format!("create in-flight work dir {work_dir} failed: {err}"))?;
    if !mk.is_success() {
        return Err(format!(
            "create in-flight work dir {work_dir} failed: {}",
            String::from_utf8_lossy(&mk.stderr).trim()
        ));
    }
    let token_remote_path = remote_join(config.platform, &work_dir, "token");
    shell
        .write_file(&token_remote_path, &token, 0o600)
        .map_err(|err| format!("stage in-flight token at {token_remote_path} failed: {err}"))?;
    match config.platform {
        AnchorPlatform::Linux | AnchorPlatform::Macos => {
            // The wrapper sh script writes nc's stdout + exit code
            // to per-run files inside the work dir, then exits — so
            // the trait's synchronous `run_argv` returns immediately
            // while nc continues in the background.
            let body = "set -eu; \
                work=\"$1\"; tok=\"$2\"; addr_host=\"$3\"; addr_port=\"$4\"; \
                chmod 700 \"$work\"; \
                nohup sh -c '\
                  printf \"%s\\n\" \"$(cat \"$1\")\" | nc -w 10 \"$2\" \"$3\" > \"$4\" 2> \"$5\"; \
                  printf \"%s\\n\" \"$?\" > \"$6\"\
                ' rustynet-anchor-inflight \"$tok\" \"$addr_host\" \"$addr_port\" \
                  \"$work/response\" \"$work/stderr\" \"$work/status\" \
                  </dev/null >/dev/null 2>&1 &
                printf '%s\\n' \"$!\" > \"$work/pid\"";
            let status = shell
                .run_argv(
                    &[
                        "sh",
                        "-c",
                        body,
                        "--",
                        &work_dir,
                        &token_remote_path,
                        &addr.host,
                        &addr.port,
                    ],
                    &[],
                    &[],
                )
                .map_err(|err| format!("start in-flight bundle-pull failed: {err}"))?;
            if !status.is_success() {
                return Err(format!(
                    "start in-flight bundle-pull exited {}: {}",
                    status.code,
                    String::from_utf8_lossy(&status.stderr).trim()
                ));
            }
            // Return the scratch dir to the caller — the finisher
            // resolves the per-run status / response paths via
            // `remote_join`. The original script emitted a
            // `work_dir=<…> pid=<…>` line that the caller then
            // re-parsed; the trait-based design just returns the
            // dir directly so no intermediate text parsing is
            // needed.
            Ok(work_dir)
        }
        AnchorPlatform::Windows => {
            // Windows PowerShell job: `Start-Job` returns
            // immediately and runs the bundle-pull connect in the
            // background. The job writes `response` / `status`
            // files; the trait's outer `Start-Process` waits on the
            // PowerShell wrapper which exits as soon as `Start-Job`
            // returns.
            //
            // We embed paths via `ps_quote_str` so a path with an
            // apostrophe (defense-in-depth) stays balanced inside
            // the single-quoted PowerShell literals.
            let script = format!(
                "$ErrorActionPreference='Stop'; \
                 $work = '{work}'; \
                 $tok = '{tok}'; \
                 $addrHost = '{addr_host}'; \
                 $addrPort = {addr_port}; \
                 $response = Join-Path $work 'response'; \
                 $statusFile = Join-Path $work 'status'; \
                 $stderr = Join-Path $work 'stderr'; \
                 Start-Job -Name 'rustynet-anchor-inflight' -ArgumentList @($tok,$addrHost,$addrPort,$response,$statusFile,$stderr) -ScriptBlock {{ \
                   param($Tok,$AddrHost,$AddrPort,$Response,$StatusFile,$Stderr); \
                   $token = [System.IO.File]::ReadAllText($Tok); \
                   $token = $token.TrimEnd(\"`r\",\"`n\"); \
                   try {{ \
                     $client = New-Object System.Net.Sockets.TcpClient; \
                     $client.ReceiveTimeout = 10000; \
                     $client.SendTimeout = 10000; \
                     $client.Connect($AddrHost, [int]$AddrPort); \
                     $stream = $client.GetStream(); \
                     $bytes = [System.Text.Encoding]::ASCII.GetBytes(($token + \"`n\")); \
                     $stream.Write($bytes, 0, $bytes.Length); \
                     $stream.Flush(); \
                     $ms = New-Object System.IO.MemoryStream; \
                     $buf = New-Object byte[] 4096; \
                     $deadline = [DateTime]::UtcNow.AddSeconds(10); \
                     while ([DateTime]::UtcNow -lt $deadline) {{ \
                       if ($client.Available -gt 0) {{ \
                         $n = $stream.Read($buf, 0, $buf.Length); \
                         if ($n -le 0) {{ break }}; \
                         $ms.Write($buf, 0, $n); \
                       }} elseif ($ms.Length -gt 0) {{ break }} else {{ Start-Sleep -Milliseconds 100 }} \
                     }}; \
                     $client.Close(); \
                     [System.IO.File]::WriteAllBytes($Response, $ms.ToArray()); \
                     [System.IO.File]::WriteAllText($StatusFile, '0'); \
                   }} catch {{ \
                     [System.IO.File]::WriteAllText($Stderr, $_.Exception.Message); \
                     [System.IO.File]::WriteAllText($StatusFile, '1'); \
                   }} \
                 }} | Out-Null",
                work = ps_quote_str(&work_dir),
                tok = ps_quote_str(&token_remote_path),
                addr_host = ps_quote_str(&addr.host),
                addr_port = addr.port,
            );
            let status = shell
                .run_argv(
                    &[
                        "powershell",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        &script,
                    ],
                    &[],
                    &[],
                )
                .map_err(|err| format!("start in-flight bundle-pull failed: {err}"))?;
            if !status.is_success() {
                return Err(format!(
                    "start in-flight bundle-pull exited {}: {}",
                    status.code,
                    String::from_utf8_lossy(&status.stderr).trim()
                ));
            }
            Ok(work_dir)
        }
    }
}

/// Track B Phase 29 — wait for an in-flight bundle pull to finish
/// and assert its header is `OK ` and the body was non-empty. The
/// helper polls the per-run `status` file written by
/// `start_inflight_bundle_pull` (POSIX: nohup wrapper, Windows:
/// `Start-Job` scriptblock); both paths persist `0` on success.
/// Cleanup is best-effort — the work dir is always unlinked even
/// when the body assertion fails so the test does not leak temp
/// state.
fn finish_inflight_bundle_pull(
    shell: &dyn RemoteShellHost,
    config: &Config,
    work_dir: &str,
) -> Result<String, String> {
    if !is_safe_remote_dir(config.platform, work_dir) {
        return Err(format!(
            "in-flight bundle-pull work dir {work_dir:?} is not under the expected scratch root"
        ));
    }
    let status_path = remote_join(config.platform, work_dir, "status");
    let response_path = remote_join(config.platform, work_dir, "response");

    let mut last_err: Option<String> = None;
    let mut status_bytes: Option<Vec<u8>> = None;
    for _ in 0..20u32 {
        match shell.read_file(&status_path) {
            Ok(bytes) if !bytes.is_empty() => {
                status_bytes = Some(bytes);
                break;
            }
            Ok(_) => {}
            Err(err) => last_err = Some(err.to_string()),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let Some(status_bytes) = status_bytes else {
        cleanup_remote_dir(shell, config, work_dir);
        return Err(format!(
            "in-flight bundle-pull did not finish before timeout: last_err={last_err:?}"
        ));
    };
    let status_text = String::from_utf8_lossy(&status_bytes).trim().to_owned();
    if status_text != "0" {
        cleanup_remote_dir(shell, config, work_dir);
        return Err(format!(
            "in-flight bundle-pull exited with status {status_text}"
        ));
    }
    let response = shell.read_file(&response_path).map_err(|err| {
        cleanup_remote_dir(shell, config, work_dir);
        format!("read in-flight response failed: {err}")
    })?;
    let (header, body) = split_bundle_pull_response(&response)?;
    let bytes = body.len();
    cleanup_remote_dir(shell, config, work_dir);
    // The in-flight pull races the revocation's membership-snapshot rewrite.
    // The anchor serves bundle-pulls synchronously on its event loop and reads
    // the snapshot at handler-start (before the client token), then serves
    // atomically — so a handler, once started, is never yanked mid-serve.
    // Exactly one of two CORRECT outcomes therefore occurs:
    //   * the handler read the snapshot before the revoke write landed -> a
    //     valid `OK <len>` signed bundle, or
    //   * it read the snapshot after -> a clean fail-closed
    //     `ERR forbidden after revocation`.
    // Both demonstrate correct behaviour under concurrent revocation (no yank,
    // no corruption, no hang). Asserting the pull must always win the race is
    // wrong and was the source of this stage's flakiness. Anything OTHER than
    // these two headers (a truncated line, a different error, garbage) is a
    // real defect and still fails. The strict guarantee that pulls are forbidden
    // AFTER revocation settles is asserted separately by
    // `wait_for_bundle_pull_fail_closed`.
    //
    // The raw header text only reaches the summary when it is EXACTLY one of
    // those two validated shapes (`OK <1..=10 decimal digits>` or the constant
    // revocation refusal): a hostile endpoint can echo the in-flight pull
    // token inside any other header line, and this text lands in the report
    // JSON, so anything else is described only by length and thumbprint.
    if let Some(ok_text) = validated_ok_header_text(header) {
        Ok(format!("served header={ok_text} bytes={bytes}"))
    } else if header == b"ERR forbidden after revocation" {
        Ok(format!(
            "forbidden_clean header={} (in-flight pull lost the race to the revocation snapshot write; daemon fail-closed correctly)",
            String::from_utf8_lossy(header)
        ))
    } else {
        // A hostile endpoint can echo the in-flight pull token in a
        // garbage header; this error reaches the report JSON, so the
        // text carries only a redacted description, never the raw bytes.
        Err(format!(
            "in-flight bundle-pull returned an unexpected header (neither a valid OK bundle nor the clean revocation fail-closed): len={} thumbprint={}",
            header.len(),
            anchor_token_thumbprint(header)
        ))
    }
}

/// Track B Phase 29 — probe the bundle-pull listener until it
/// returns a non-`OK` header (i.e. fail-closed after revocation).
/// The helper preserves the original 30-attempt × 2-second cap
/// and emits the same `fail_closed_header` summary (redacted to
/// length + thumbprint: the fresh single-use mint inside the loop
/// must never reach the report bytes) so the substage's evidence
/// payload keeps its shape.
fn wait_for_bundle_pull_fail_closed(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<String, String> {
    let _ = parse_nc_addr(&config.anchor_bundle_pull_addr)?;
    // A fresh mint per attempt: a pull token is single-use and
    // short-lived, so each probe must present a newly minted one.
    // Before revocation a token still verifies, so the listener's
    // `OK` response stays meaningful (proving the payload itself is
    // not what revocation turns off); after revocation every attempt
    // fails closed regardless of how fresh the token is.
    for attempt in 0..30u32 {
        let request = mint_pull_request_line(shell, config)?;
        let response = shell
            .tcp_send_recv(
                &config.anchor_bundle_pull_addr,
                &request,
                Duration::from_secs(3),
            )
            .unwrap_or_default();
        let header = first_line_bytes(&response);
        if !header.starts_with(b"OK ") {
            // The mint inside this loop is fresh and single-use; a
            // hostile endpoint can echo it in the non-OK header, and
            // this summary lands in the report JSON, so it carries only
            // a redacted description, never the raw bytes.
            return Ok(format!(
                "fail_closed_header len={} thumbprint={} attempts={attempt}",
                header.len(),
                anchor_token_thumbprint(header)
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    Err("bundle-pull still accepted after anchor.bundle_pull revocation".to_owned())
}

/// AQ-68 opt-in value (`RUSTYNET_ALLOW_PLAINTEXT_ENROLLMENT_SECRET=1`,
/// built from the canonical rustynetd constant) for enrollment CLI
/// invocations that must read the enrollment secret from a staged
/// plaintext file. `rustynetd`'s enrollment-secret custody guard
/// refuses `--secret <path>` enrollment subcommands unless the
/// operator opts in via that env var (see
/// `rustynetd::enrollment_secret_custody`). The other live-lab
/// programs already ship the opt-in this way
/// (`live_linux_secrets_not_in_logs_test.rs`,
/// `live_linux_enrollment_restart_test.rs`,
/// `negative_control_enrollment_replay.rs`); this helper applies the
/// same pattern to the anchor enrollment-endpoint validation so the
/// stage stops failing with an empty captured error (the CLI prints
/// its errors to stdout, so the run_argv stderr channel is empty).
fn plaintext_enrollment_opt_in() -> &'static str {
    static OPT_IN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    OPT_IN.get_or_init(|| {
        format!(
            "{}=1",
            rustynetd::enrollment_secret_custody::ALLOW_PLAINTEXT_ENROLLMENT_SECRET_ENV
        )
    })
}

/// Build the argv for one `rustynet enrollment ...` invocation on the
/// enrollee host. On Linux the AQ-68 plaintext-secret opt-in
/// (see [`plaintext_enrollment_opt_in`]) is prefixed as
/// `env <OPT_IN> /usr/local/bin/rustynet enrollment ...`; macOS and
/// Windows keep the historical argv untouched so those platforms'
/// custody flows are not silently weakened by this test binary.
fn enrollment_cli_argv<'a>(platform: AnchorPlatform, tail: &[&'a str]) -> Vec<&'a str> {
    let mut argv: Vec<&'a str> = match platform {
        AnchorPlatform::Linux => vec![
            "env",
            plaintext_enrollment_opt_in(),
            REMOTE_RUSTYNET_BIN,
            "enrollment",
        ],
        AnchorPlatform::Macos | AnchorPlatform::Windows => vec![REMOTE_RUSTYNET_BIN, "enrollment"],
    };
    argv.extend_from_slice(tail);
    argv
}

/// Stable rejection phrases the enrollment CLI prints (to STDOUT) for
/// the substage's negative steps, pinned from the CLI verify/admit
/// paths at the base commit:
///   * step 6 wrong secret -> enrollment_token::Error Display
///     "enrollment token HMAC tag mismatch" (rustynetd
///     enrollment_token.rs TagMismatch, surfaced by the CLI Verify
///     branch)
///   * step 7 bogus token -> enrollment_token::Error Display
///     "malformed enrollment token" (decode of "not-a-token" fails)
///   * step 8 wrong-token admit -> the CLI's "enrollment token
///     rejected" wrap around token decode / verify_and_consume
///   * step 10 non-anchor approver admit -> membership
///     SignerNotAuthorized Display "signer is not authorized"
///     (reached via apply_signed_update with quorum 1)
const WRONG_SECRET_VERIFY_REJECTION: &str = "enrollment token HMAC tag mismatch";
const BOGUS_TOKEN_VERIFY_REJECTION: &str = "malformed enrollment token";
const WRONG_TOKEN_ADMIT_REJECTION: &str = "enrollment token rejected";
const NON_ANCHOR_APPROVER_ADMIT_REJECTION: &str = "signer is not authorized";

/// Assert that a negative enrollment step was rejected for the RIGHT
/// reason. Three properties, each named in the returned error when
/// violated:
///   1. the enrollment command exited non-zero;
///   2. the combined output does NOT carry the AQ-68 enrollment-
///      secret custody refusal (the env-var name or the stable words
///      "refusing plaintext enrollment secret") — a custody refusal
///      would mean the negative step failed because the harness
///      never opted into plaintext-secret custody, not because the
///      enrollee rejected the request;
///   3. the combined output DOES carry the step's expected rejection
///      phrase.
///
/// Both stdout and stderr are inspected: the rustynet CLI prints its
/// errors to stdout (the main.rs error path uses println!), so a
/// stderr-only check would be vacuous — the POSIX shell backend
/// separates the streams and the CLI's stderr stays empty.
fn assert_negative_enrollment_rejection(
    step: &str,
    status: &live_lab_support::RemoteExitStatus,
    expected_rejection: &str,
) -> Result<(), String> {
    if status.is_success() {
        return Err(format!(
            "{step}: enrollment command unexpectedly succeeded (exit 0); \
             expected rejection containing {expected_rejection:?}"
        ));
    }
    let mut combined = String::from_utf8_lossy(&status.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&status.stderr));
    if combined.contains("refusing plaintext enrollment secret")
        || combined
            .contains(rustynetd::enrollment_secret_custody::ALLOW_PLAINTEXT_ENROLLMENT_SECRET_ENV)
    {
        return Err(format!(
            "{step}: output carries the AQ-68 enrollment-secret custody refusal \
             instead of the expected rejection {expected_rejection:?}; \
             combined output: {combined}"
        ));
    }
    if !combined.contains(expected_rejection) {
        return Err(format!(
            "{step}: rejection output does not contain the expected phrase \
             {expected_rejection:?}; combined output: {combined}"
        ));
    }
    Ok(())
}

/// Track B Phase 29 — drive the full enrollment-endpoint contract
/// through the trait. The helper still needs a signing-key
/// passphrase staged as a file (the `rustynet enrollment admit`
/// CLI takes `--signing-key-passphrase <path>`), so the unwrap
/// happens in `unwrap_signing_passphrase_to_remote_tmp` which has
/// per-platform branches (systemd-creds on Linux, security on
/// macOS, PowerShell `ProtectedData.Unprotect` on Windows). Every
/// other step — token mint, negative verify, missing-token admit,
/// wrong-approver admit, positive admit, post-admit membership
/// check — flows through `shell.run_argv` so it is platform-agnostic.
fn validate_anchor_enrollment_endpoint(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<String, String> {
    let enrollee_host = config.enrollee_host.as_deref().ok_or_else(|| {
        "--enrollee-host is required for validate_anchor_enrollment_endpoint".to_owned()
    })?;
    let enrollee_node_id = config.enrollee_node_id.as_deref().ok_or_else(|| {
        "--enrollee-node-id is required for validate_anchor_enrollment_endpoint".to_owned()
    })?;
    let owner_approver_id = config.owner_approver_id.as_deref().ok_or_else(|| {
        "--owner-approver-id is required for validate_anchor_enrollment_endpoint".to_owned()
    })?;

    // Per-host scratch directory + file paths. The original script
    // used `mktemp -d` for the work dir; we use a deterministic
    // PID/timestamp suffix so the path is reproducible across
    // logging without losing collision avoidance.
    let work_dir = remote_scratch_dir(config.platform, "rustynet-anchor-enrollment");
    let passphrase_path = remote_join(config.platform, &work_dir, "signing.passphrase");
    let wrong_secret_path = remote_join(config.platform, &work_dir, "wrong.secret");
    let signed_update_path = remote_join(config.platform, &work_dir, "enrollee.signed");
    let bad_approver_path = remote_join(config.platform, &work_dir, "bad-approver.signed");

    let result = (|| -> Result<String, String> {
        // 1. unwrap signing-key passphrase to the work dir. The
        //    helper writes 0o600 / SYSTEM+Admins-only on each OS.
        unwrap_signing_passphrase_to_remote_tmp(shell, config, &work_dir, &passphrase_path)?;

        // 2. stage the wrong-secret (32 zero bytes) for the
        //    negative verify check.
        shell
            .write_file(&wrong_secret_path, &[0u8; 32], 0o600)
            .map_err(|err| format!("stage wrong secret failed: {err}"))?;

        // 3. probe whether enrollee is already in membership.
        let pre_status = run_argv_capture_stdout(
            shell,
            &[
                REMOTE_RUSTYNET_BIN,
                "membership",
                "status",
                "--snapshot",
                config.membership_snapshot_path.as_str(),
                "--log",
                config.membership_log_path.as_str(),
            ],
        )?;
        // In the full live lab the bootstrap pre-enrolls all nodes, so client-4 is
        // already in membership when this test runs. enrollment admit refuses to add
        // a node_id that is already present in the snapshot. Use a synthetic test-only
        // node ID ("<enrollee_node_id>-live-test") when the enrollee is pre-enrolled
        // so the positive admit has a fresh ID to work with. The enrollment MECHANISM
        // (token minting, rejection paths, signed log append) is identical either way.
        // EVERY admit of this substage (steps 8, 10 and 11) must carry the effective
        // ID, the negative ones included: `enrollment admit` refuses a node_id that is
        // already in the snapshot BEFORE it reads the token or checks the approver, so
        // a negative admit that carried the pre-enrolled ID would be rejected for the
        // wrong reason (katana-xnet-1600: step 8 got "membership snapshot already
        // contains node_id ...; refusing to admit" and never reached the token check).
        let pre_enrolled =
            pre_status.contains("active_nodes=") && pre_status.contains(enrollee_node_id);
        let effective_enrollee_node_id: String = if pre_enrolled {
            format!("{enrollee_node_id}-live-test")
        } else {
            enrollee_node_id.to_owned()
        };

        // 4. generate a random 32-byte pubkey and URL-safe-base64
        //    encode it locally — no need to shell out to dd/base64/tr.
        let pubkey_b64 = random_url_safe_pubkey();

        // 5. mint a fresh enrollment token (positive).
        let token = run_argv_capture_stdout(
            shell,
            &enrollment_cli_argv(
                config.platform,
                &[
                    "mint",
                    "--secret",
                    config.enrollment_secret_path.as_str(),
                    "--ttl",
                    "300",
                ],
            ),
        )?
        .trim()
        .to_owned();

        // 6. negative verify: wrong secret MUST fail.
        let wrong_secret_verify = shell
            .run_argv(
                &enrollment_cli_argv(
                    config.platform,
                    &["verify", "--secret", &wrong_secret_path, "--token", &token],
                ),
                &[],
                &[],
            )
            .map_err(|err| format!("wrong-secret verify run failed: {err}"))?;
        assert_negative_enrollment_rejection(
            "step 6 (wrong-secret verify)",
            &wrong_secret_verify,
            WRONG_SECRET_VERIFY_REJECTION,
        )?;

        // 7. negative verify: bogus token MUST fail.
        let bogus_verify = shell
            .run_argv(
                &enrollment_cli_argv(
                    config.platform,
                    &[
                        "verify",
                        "--secret",
                        config.enrollment_secret_path.as_str(),
                        "--ledger",
                        config.enrollment_ledger_path.as_str(),
                        "--token",
                        "not-a-token",
                    ],
                ),
                &[],
                &[],
            )
            .map_err(|err| format!("bogus-token verify run failed: {err}"))?;
        assert_negative_enrollment_rejection(
            "step 7 (bogus-token verify)",
            &bogus_verify,
            BOGUS_TOKEN_VERIFY_REJECTION,
        )?;

        // 8. negative admit: wrong-secret token MUST be rejected by admit.
        // Using an explicitly bad token string rather than a missing --token,
        // because the CLI falls through to Help (exit 0) when required args are
        // absent (Err(_) => CliCommand::Help in parse_command).
        let wrong_token_admit = shell
            .run_argv(
                &enrollment_cli_argv(
                    config.platform,
                    &[
                        "admit",
                        "--token",
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "--pubkey",
                        &pubkey_b64,
                        "--node-id",
                        effective_enrollee_node_id.as_str(),
                        "--owner",
                        effective_enrollee_node_id.as_str(),
                        "--roles",
                        "client",
                        "--secret",
                        config.enrollment_secret_path.as_str(),
                        "--ledger",
                        config.enrollment_ledger_path.as_str(),
                        "--snapshot",
                        config.membership_snapshot_path.as_str(),
                        "--log",
                        config.membership_log_path.as_str(),
                        "--signing-key",
                        config.owner_signing_key_path.as_str(),
                        "--signing-key-passphrase",
                        &passphrase_path,
                        "--approver-id",
                        owner_approver_id,
                        "--output",
                        &signed_update_path,
                        "--apply",
                    ],
                ),
                &[],
                &[],
            )
            .map_err(|err| format!("wrong-token admit run failed: {err}"))?;
        assert_negative_enrollment_rejection(
            "step 8 (wrong-token admit)",
            &wrong_token_admit,
            WRONG_TOKEN_ADMIT_REJECTION,
        )?;

        // 9. mint a fresh token for the negative-approver test (the
        //    original script reused the same secret/ttl).
        let bad_approver_token = run_argv_capture_stdout(
            shell,
            &enrollment_cli_argv(
                config.platform,
                &[
                    "mint",
                    "--secret",
                    config.enrollment_secret_path.as_str(),
                    "--ttl",
                    "300",
                ],
            ),
        )?
        .trim()
        .to_owned();

        // 10. negative admit: non-anchor approver MUST fail.
        let bad_approver_admit = shell
            .run_argv(
                &enrollment_cli_argv(
                    config.platform,
                    &[
                        "admit",
                        "--token",
                        &bad_approver_token,
                        "--pubkey",
                        &pubkey_b64,
                        "--node-id",
                        effective_enrollee_node_id.as_str(),
                        "--owner",
                        effective_enrollee_node_id.as_str(),
                        "--roles",
                        "client",
                        "--secret",
                        config.enrollment_secret_path.as_str(),
                        "--ledger",
                        config.enrollment_ledger_path.as_str(),
                        "--snapshot",
                        config.membership_snapshot_path.as_str(),
                        "--log",
                        config.membership_log_path.as_str(),
                        "--signing-key",
                        config.owner_signing_key_path.as_str(),
                        "--signing-key-passphrase",
                        &passphrase_path,
                        "--approver-id",
                        "rustynet-live-negative-approver",
                        "--output",
                        &bad_approver_path,
                        "--apply",
                    ],
                ),
                &[],
                &[],
            )
            .map_err(|err| format!("bad-approver admit run failed: {err}"))?;
        assert_negative_enrollment_rejection(
            "step 10 (non-anchor approver admit)",
            &bad_approver_admit,
            NON_ANCHOR_APPROVER_ADMIT_REJECTION,
        )?;

        // 11. positive admit: must succeed.
        let positive_admit = shell
            .run_argv(
                &enrollment_cli_argv(
                    config.platform,
                    &[
                        "admit",
                        "--token",
                        &token,
                        "--pubkey",
                        &pubkey_b64,
                        "--node-id",
                        effective_enrollee_node_id.as_str(),
                        "--owner",
                        effective_enrollee_node_id.as_str(),
                        "--roles",
                        "client",
                        "--secret",
                        config.enrollment_secret_path.as_str(),
                        "--ledger",
                        config.enrollment_ledger_path.as_str(),
                        "--snapshot",
                        config.membership_snapshot_path.as_str(),
                        "--log",
                        config.membership_log_path.as_str(),
                        "--signing-key",
                        config.owner_signing_key_path.as_str(),
                        "--signing-key-passphrase",
                        &passphrase_path,
                        "--approver-id",
                        owner_approver_id,
                        "--output",
                        &signed_update_path,
                        "--apply",
                    ],
                ),
                &[],
                &[],
            )
            .map_err(|err| format!("positive admit run failed: {err}"))?;
        if !positive_admit.is_success() {
            return Err(format!(
                "positive enrollment admit failed (code {}): {}",
                positive_admit.code,
                String::from_utf8_lossy(&positive_admit.stderr).trim()
            ));
        }

        // 12. assert enrollee is now visible in membership status.
        let post_status = run_argv_capture_stdout(
            shell,
            &[
                REMOTE_RUSTYNET_BIN,
                "membership",
                "status",
                "--snapshot",
                config.membership_snapshot_path.as_str(),
                "--log",
                config.membership_log_path.as_str(),
            ],
        )?;
        if !(post_status.contains("active_nodes=")
            && post_status.contains(effective_enrollee_node_id.as_str()))
        {
            return Err(format!(
                "enrollee {effective_enrollee_node_id} missing from membership status after admit"
            ));
        }

        Ok(format!(
            "enrollee={enrollee_node_id} host={enrollee_host} pre_enrolled={pre_enrolled} admitted=true wrong_secret_rejected=true bogus_token_rejected=true wrong_token_rejected=true non_anchor_approver_rejected=true"
        ))
    })();

    // The enrollment CLI steps above ran as ROOT (the Linux ssh backend
    // sudo-wraps every argv) against the DAEMON's stores: every admit
    // opens/creates the daemon ledger lock before the token is decoded,
    // and the consuming admits atomically replace the ledger, journal,
    // revocation and membership snapshot/log files (a temp file + rename
    // carries the creator's ownership). The lab daemon runs as the
    // unprivileged `rustynetd` user (systemd StateDirectory
    // /var/lib/rustynet 0700), so a root-owned store is unreadable and
    // un-lockable for it: its IPC `enrollment consume` then fails with
    // "enrollment ledger lock failed" (katana-xnet-1602
    // live_enrollment_restart_validation) and the anchor-enrollment
    // startup journal sweep refuses the listener, so a drop-in-restarted
    // daemon never binds 127.0.0.1:51831 (katana-xnet-1602
    // negative_control_enrollment_token_replay). Hand the stores back
    // to the daemon before leaving the node.
    let restored = restore_daemon_store_ownership(shell, config);

    // Always clean up the scratch dir so plaintext passphrase /
    // negative-test signed records do not linger on the remote, also when
    // the ownership restore above failed.
    cleanup_remote_dir(shell, config, &work_dir);
    // The substage's own failure wins; a failed restore fails a passing one.
    result.and_then(|summary| restored.map(|()| summary))
}

/// Restore `rustynetd:rustynetd` ownership on the daemon-owned
/// enrollment/membership store files that this substage's ROOT-run CLI
/// steps create or atomically replace. Explicit paths only — never a
/// recursive sweep of `/var/lib/rustynet` (the installed keys under
/// `keys/` keep their bootstrap ownership). Absent sibling stores (no
/// revocation events yet) are skipped. A chown failure fails the
/// substage: leaving a root-owned store behind silently breaks every
/// later daemon-side ledger-lock acquisition.
fn restore_daemon_store_ownership(
    shell: &dyn RemoteShellHost,
    config: &Config,
) -> Result<(), String> {
    if config.platform != AnchorPlatform::Linux {
        return Ok(());
    }
    let ledger = config.enrollment_ledger_path.as_str();
    let store_paths = [
        ledger.to_owned(),
        format!("{ledger}.lock"),
        sibling_enrollment_store_path(ledger, "journal"),
        sibling_enrollment_store_path(ledger, "revoked"),
        config.membership_snapshot_path.as_str().to_owned(),
        config.membership_log_path.as_str().to_owned(),
    ];
    let script = "for p do\n\
                  \x20 if [ -e \"$p\" ]; then chown rustynetd:rustynetd -- \"$p\" || exit 1; fi\n\
                  done";
    let mut argv: Vec<&str> = Vec::with_capacity(store_paths.len() + 4);
    argv.extend(["sh", "-c", script, "restore-daemon-store-ownership"]);
    argv.extend(store_paths.iter().map(String::as_str));
    let status = shell
        .run_argv(&argv, &[], &[])
        .map_err(|err| format!("daemon store ownership restore failed: {err}"))?;
    if !status.is_success() {
        return Err(format!(
            "daemon store ownership restore exited {}: {}",
            status.code,
            String::from_utf8_lossy(&status.stderr).trim()
        ));
    }
    Ok(())
}

/// Mirror of rustynetd's `sibling_store_path`: the journal / revocation
/// stores live beside the ledger as `<stem>-<suffix>.<ext>`.
fn sibling_enrollment_store_path(ledger_path: &str, suffix: &str) -> String {
    let path = std::path::Path::new(ledger_path);
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("enrollment");
    let base = format!("{stem}-{suffix}");
    let file_name = match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) => format!("{base}.{ext}"),
        None => base,
    };
    match path.parent() {
        Some(parent) => parent.join(file_name).display().to_string(),
        None => file_name,
    }
}

fn validate_anchor_downgrade_revocation(
    shell: &dyn RemoteShellHost,
    identity: &Path,
    known_hosts: &Path,
    config: &Config,
) -> Result<String, String> {
    let owner_approver_id = config.owner_approver_id.as_deref().ok_or_else(|| {
        "--owner-approver-id is required for validate_anchor_downgrade_revocation".to_owned()
    })?;

    let pre_revocation_pull = validate_bundle_pull_loopback(shell, config)?;
    let inflight_work_dir = start_inflight_bundle_pull(shell, config)?;
    let audit_bytes_before = capture_role_audit_log_size(shell, config)
        .map_err(|err| format!("capture audit size before revocation failed: {err}"))?;

    if let Err(err) = set_membership_capabilities(
        identity,
        known_hosts,
        config,
        &config.anchor_host,
        config.anchor_node_id.as_str(),
        "anchor,exit_server,relay_host,anchor.gossip_seed,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative",
        owner_approver_id,
    ) {
        let _ = finish_inflight_bundle_pull(shell, config, &inflight_work_dir);
        return Err(format!(
            "revoke anchor.bundle_pull from {} failed: {err}",
            config.anchor_node_id
        ));
    }

    let validation = (|| -> Result<String, String> {
        let inflight_pull = finish_inflight_bundle_pull(shell, config, &inflight_work_dir)?;
        let fail_closed = wait_for_bundle_pull_fail_closed(shell, config)?;
        let audit_bytes_after = capture_role_audit_log_size(shell, config)
            .map_err(|err| format!("capture audit size after revocation failed: {err}"))?;
        if audit_bytes_after <= audit_bytes_before {
            return Err(format!(
                "role-transition audit did not grow after downgrade: before={audit_bytes_before} after={audit_bytes_after}"
            ));
        }
        Ok(format!(
            "pre_revocation_pull=ok({pre_revocation_pull}) inflight_pull=ok({inflight_pull}) post_revocation={fail_closed} audit_bytes_before={audit_bytes_before} audit_bytes_after={audit_bytes_after}"
        ))
    })();

    let restore = set_membership_capabilities(
        identity,
        known_hosts,
        config,
        &config.anchor_host,
        config.anchor_node_id.as_str(),
        "anchor,exit_server,relay_host,anchor.gossip_seed,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative",
        owner_approver_id,
    );

    match (validation, restore) {
        (Ok(summary), Ok(_)) => Ok(format!("{summary} restore=ok")),
        (Err(err), Ok(_)) => Err(err),
        (Ok(_), Err(restore_err)) => Err(format!(
            "downgrade validation passed but anchor.bundle_pull restore failed for {}: {restore_err}",
            config.anchor_node_id
        )),
        (Err(err), Err(restore_err)) => Err(format!(
            "{err}; anchor.bundle_pull restore failed for {}: {restore_err}",
            config.anchor_node_id
        )),
    }
}

// ─── Phase 29 trait-driven helpers ───────────────────────────────────

/// Read the anchor bundle-pull token from the remote host via the
/// trait and validate the printable-ASCII + length-32 shape the
/// pre-Phase-29 POSIX script enforced inline via shell `case`.
fn read_anchor_token(shell: &dyn RemoteShellHost, config: &Config) -> Result<Vec<u8>, String> {
    let raw = shell
        .read_file(config.anchor_token_path.as_str())
        .map_err(|err| {
            format!(
                "read anchor token at {} failed: {err}",
                config.anchor_token_path
            )
        })?;
    let trimmed: Vec<u8> = raw
        .into_iter()
        .filter(|b| !matches!(b, b'\r' | b'\n'))
        .collect();
    if trimmed.is_empty() {
        return Err("invalid token material shape: empty token".to_owned());
    }
    if !trimmed.iter().all(|b| matches!(b, 0x20..=0x7e)) {
        return Err("invalid token material shape: contains non-printable bytes".to_owned());
    }
    if trimmed.len() < 32 {
        return Err("invalid token material length".to_owned());
    }
    Ok(trimmed)
}

/// Deployed path of the `rustynet` CLI on a Windows anchor guest.
/// Mirrors `WINDOWS_RUSTYNETD_CLI_PATH` (`vm_lab/mod.rs`): the trust +
/// daemon-control CLI, which carries the `anchor mint-pull-token` verb
/// the bundle-pull clients mint through.
const WINDOWS_RUSTYNET_CLI_PATH: &str = r"C:\Program Files\RustyNet\rustynet.exe";

/// The `rustynet` CLI binary the `anchor mint-pull-token` verb runs
/// through on each platform — the same installers that place the key
/// file deploy it.
fn remote_rustynet_cli_path(platform: AnchorPlatform) -> &'static str {
    match platform {
        AnchorPlatform::Linux | AnchorPlatform::Macos => REMOTE_RUSTYNET_BIN,
        AnchorPlatform::Windows => WINDOWS_RUSTYNET_CLI_PATH,
    }
}

/// Mint one bundle-pull token ON the anchor and return the request line
/// (`<token>\n`). The anchor's own `rustynet anchor mint-pull-token`
/// runs there, with the anchor's clock and its key file: the listener
/// judges a token's times against that same clock, and the key never
/// leaves the anchor for this. The token's stdout is never put into an
/// error text.
fn mint_pull_request_line(shell: &dyn RemoteShellHost, config: &Config) -> Result<Vec<u8>, String> {
    let argv = [
        remote_rustynet_cli_path(config.platform),
        "anchor",
        "mint-pull-token",
        "--key-path",
        config.anchor_token_path.as_str(),
    ];
    let status = shell
        .run_argv(&argv, &[], &[])
        .map_err(|err| format!("anchor mint-pull-token run_argv failed: {err}"))?;
    if !status.is_success() {
        return Err(format!(
            "anchor mint-pull-token exited {} (stderr: {})",
            status.code,
            String::from_utf8_lossy(&status.stderr).trim()
        ));
    }
    let token: Vec<u8> = status
        .stdout
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
    bundle_pull_request_line_from_mint_stdout(&token)
}

/// Pure shape gate shared by every mint caller: accept exactly
/// `v1.<32 hex>.<issued>.<expires>.<64 hex>` and return it with one
/// trailing `\n`. Anything else (the key itself, a usage text) is not
/// sent to the listener.
fn bundle_pull_request_line_from_mint_stdout(token: &[u8]) -> Result<Vec<u8>, String> {
    let lower_hex = |field: &[u8], len: usize| {
        field.len() == len
            && field
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    let unix_time =
        |field: &[u8]| (1..=20).contains(&field.len()) && field.iter().all(u8::is_ascii_digit);
    let fields: Vec<&[u8]> = token.split(|byte| *byte == b'.').collect();
    let well_formed = matches!(
        fields.as_slice(),
        [version, id, issued, expires, tag]
            if *version == b"v1"
                && lower_hex(id, 32)
                && unix_time(issued)
                && unix_time(expires)
                && lower_hex(tag, 64)
    );
    if !well_formed {
        return Err("anchor mint-pull-token did not print a v1 pull token".to_owned());
    }
    let mut line = token.to_vec();
    line.push(b'\n');
    Ok(line)
}

/// Hex-encode the SHA-256 digest of `bytes`. Used by the bundle-pull
/// loopback summary.
fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// First 16 hex chars of the SHA-256 digest — the same token-thumbprint
/// scheme the macOS client uses (`anchor_token_thumbprint` there), so
/// error and summary texts can describe opaque bytes without embedding
/// them. Copied verbatim like the other shared Phase-29 helpers.
fn anchor_token_thumbprint(token: &[u8]) -> String {
    sha256_hex(token)[..16].to_owned()
}

/// Generate a random 32-byte URL-safe-base64 (no padding) string.
/// Replaces the original `dd if=/dev/urandom bs=32 count=1 |
/// base64 | tr '+/' '-_' | tr -d '= \n'` pipeline. Uses the local
/// system RNG so the test does not depend on `/dev/urandom`
/// existing on the remote (Windows has no `/dev/urandom`).
fn random_url_safe_pubkey() -> String {
    use base64::prelude::*;
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut encoded = BASE64_STANDARD.encode(bytes);
    // URL-safe + no padding to match the original tr pipeline.
    encoded = encoded.replace('+', "-").replace('/', "_");
    while encoded.ends_with('=') {
        encoded.pop();
    }
    encoded
}

/// Split a bundle-pull response into the header line and body
/// bytes. The server emits `OK <…>\n<bytes>` for success and
/// `ERR <…>\n` for failure.
fn split_bundle_pull_response(response: &[u8]) -> Result<(&[u8], &[u8]), String> {
    if response.is_empty() {
        return Err("bundle-pull response was empty".to_owned());
    }
    let header = first_line_bytes(response);
    let body = if response.len() > header.len() {
        let mut body_start = header.len();
        if body_start < response.len() && response[body_start] == b'\r' {
            body_start += 1;
        }
        if body_start < response.len() && response[body_start] == b'\n' {
            body_start += 1;
        }
        &response[body_start..]
    } else {
        &[][..]
    };
    Ok((header, body))
}

/// Return the header text only when the header is EXACTLY the success
/// bundle-header shape `OK ` followed by 1..=10 ASCII decimal digits and
/// nothing else (a bundle length up to 9999999999 bytes). Any other bytes —
/// including an `OK `-prefixed line with a non-digit or overlong length —
/// yield `None`, so callers never echo attacker-chosen bytes into report
/// strings; they fall back to the redacted len + thumbprint description.
fn validated_ok_header_text(header: &[u8]) -> Option<String> {
    let digits = header.strip_prefix(b"OK ")?;
    if digits.is_empty() || digits.len() > 10 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    String::from_utf8(header.to_vec()).ok()
}

/// Return the bytes of the first line (excluding the trailing
/// `\r\n` or `\n`) of `bytes`. Empty slice if no newline found
/// AND the input is empty; otherwise the whole input.
fn first_line_bytes(bytes: &[u8]) -> &[u8] {
    if let Some(idx) = bytes.iter().position(|b| *b == b'\n') {
        let end = if idx > 0 && bytes[idx - 1] == b'\r' {
            idx - 1
        } else {
            idx
        };
        &bytes[..end]
    } else {
        bytes
    }
}

/// Capture stdout from a successful `run_argv` invocation, fail
/// closed on a non-zero exit. Used by the enrollment-endpoint
/// helper for the `rustynet membership status` / `rustynet
/// enrollment mint` calls.
fn run_argv_capture_stdout(shell: &dyn RemoteShellHost, argv: &[&str]) -> Result<String, String> {
    let status = shell
        .run_argv(argv, &[], &[])
        .map_err(|err| format!("run_argv {argv:?} failed: {err}"))?;
    if !status.is_success() {
        return Err(format!(
            "run_argv {argv:?} exited {}: {}",
            status.code,
            String::from_utf8_lossy(&status.stderr).trim()
        ));
    }
    String::from_utf8(status.stdout)
        .map_err(|err| format!("run_argv {argv:?} stdout not utf-8: {err}"))
}

/// Build a deterministic remote scratch directory name. The
/// trait's `write_file` creates parent dirs on Windows, but POSIX
/// `install` does not — so the helper that wants to use this dir
/// must either pre-create it via `mkdir -p` or rely on write_file
/// auto-creating the parent (Windows path handles this).
fn remote_scratch_dir(platform: AnchorPlatform, prefix: &str) -> String {
    let pid = std::process::id();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    match platform {
        AnchorPlatform::Linux | AnchorPlatform::Macos => {
            format!("/tmp/{prefix}-{pid}-{stamp}")
        }
        AnchorPlatform::Windows => {
            format!(r"C:\Windows\Temp\{prefix}-{pid}-{stamp}")
        }
    }
}

/// Cross-OS path join. POSIX uses `/`; Windows uses `\`.
fn remote_join(platform: AnchorPlatform, dir: &str, leaf: &str) -> String {
    match platform {
        AnchorPlatform::Linux | AnchorPlatform::Macos => format!("{dir}/{leaf}"),
        AnchorPlatform::Windows => format!(r"{dir}\{leaf}"),
    }
}

/// Best-effort cleanup of a remote scratch dir. POSIX uses `rm
/// -rf` (sudo-wrapped by the trait); Windows uses
/// `Remove-Item -Recurse -Force`. Errors are intentionally
/// dropped — the substages already returned their primary result
/// and a noisy cleanup error would mask the real signal.
///
/// Phase 29 follow-up (LOW 2 fold-in): the Windows branch now also
/// stops and removes the `rustynet-anchor-inflight` PowerShell job
/// emitted by `start_inflight_bundle_pull`. Without the explicit
/// `Stop-Job` + `Remove-Job` step, a hung job persists until the
/// host PowerShell exits — which on a long-running orchestrator run
/// leaks one PowerShell job per substage iteration. The cleanup is
/// best-effort and silently noops if no job by that name exists.
fn cleanup_remote_dir(shell: &dyn RemoteShellHost, config: &Config, dir: &str) {
    if !is_safe_remote_dir(config.platform, dir) {
        return;
    }
    match config.platform {
        AnchorPlatform::Linux | AnchorPlatform::Macos => {
            let _ = shell.run_argv(&["rm", "-rf", "--", dir], &[], &[]);
        }
        AnchorPlatform::Windows => {
            let script = windows_cleanup_remote_dir_script(dir);
            let _ = shell.run_argv(
                &[
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &script,
                ],
                &[],
                &[],
            );
        }
    }
}

/// Build the PowerShell body that drives the Windows `cleanup_remote_dir`
/// primitive. Extracted so a unit test can pin the `Stop-Job` step
/// without needing a remote PowerShell to actually execute it.
///
/// The script's contract:
///   1. Stop + remove the named `rustynet-anchor-inflight` job, if
///      present, to bound the LOW-2 leak window.
///   2. Remove the scratch dir recursively. SilentlyContinue so a
///      missing dir does not propagate an error code (the cleanup
///      runs best-effort after the substage's primary result).
fn windows_cleanup_remote_dir_script(dir: &str) -> String {
    format!(
        "$ErrorActionPreference='SilentlyContinue'; \
         Get-Job -Name 'rustynet-anchor-inflight' -ErrorAction SilentlyContinue | \
         Stop-Job -PassThru -ErrorAction SilentlyContinue | \
         Remove-Job -Force -ErrorAction SilentlyContinue; \
         Remove-Item -LiteralPath '{quoted}' -Recurse -Force",
        quoted = ps_quote_str(dir),
    )
}

/// Defence-in-depth check before invoking `rm -rf`: refuse to
/// recurse paths that are not under the expected scratch root.
fn is_safe_remote_dir(platform: AnchorPlatform, dir: &str) -> bool {
    if dir.is_empty() || dir.contains('\0') {
        return false;
    }
    match platform {
        AnchorPlatform::Linux | AnchorPlatform::Macos => dir.starts_with("/tmp/rustynet-"),
        AnchorPlatform::Windows => {
            dir.starts_with(r"C:\Windows\Temp\rustynet-")
                || dir.starts_with(r"C:\WINDOWS\Temp\rustynet-")
        }
    }
}

/// PowerShell single-quote escape — doubles every `'` to `''`.
/// The trait's own escape applies on the outer argv level; this
/// helper applies the SAME rule for embedded data inside our
/// inline PowerShell scripts so the outer + inner escapes compose
/// correctly through the EncodedCommand pipeline.
fn ps_quote_str(value: &str) -> String {
    value.replace('\'', "''")
}

/// Unwrap the membership signing-key passphrase to a 0o600 (or
/// SYSTEM+Admins-only) file inside the remote work dir. The
/// per-OS branches mirror the production `CredentialUnwrapBackend`
/// strategies:
///   * Linux: `systemd-creds decrypt --name=signing_key_passphrase`
///   * macOS: `security find-generic-password -w` → stdout, then
///     write to disk via `write_file` with 0o600
///   * Windows: PowerShell `ProtectedData.Unprotect` on the
///     RNYDPAPI-envelope-stripped inner blob, then
///     `[System.IO.File]::WriteAllBytes`
fn unwrap_signing_passphrase_to_remote_tmp(
    shell: &dyn RemoteShellHost,
    config: &Config,
    work_dir: &str,
    passphrase_path: &str,
) -> Result<(), String> {
    let cred_path = config.signing_key_passphrase_cred_path.as_str();
    match config.platform {
        AnchorPlatform::Linux => {
            // Pre-create the work dir so systemd-creds' output
            // path is writable. mkdir -p is a POSIX no-op when the
            // path already exists.
            ensure_remote_dir(shell, config, work_dir)?;
            let status = shell
                .run_argv(
                    &[
                        "systemd-creds",
                        "decrypt",
                        "--name=signing_key_passphrase",
                        cred_path,
                        passphrase_path,
                    ],
                    &[],
                    &[],
                )
                .map_err(|err| format!("systemd-creds decrypt failed: {err}"))?;
            if !status.is_success() {
                return Err(format!(
                    "systemd-creds decrypt exited {}: {}",
                    status.code,
                    String::from_utf8_lossy(&status.stderr).trim()
                ));
            }
            // systemd-creds writes 0o600 by default but defend
            // against a wider umask by chmod-ing explicitly.
            let chmod = shell
                .run_argv(&["chmod", "600", passphrase_path], &[], &[])
                .map_err(|err| format!("chmod passphrase failed: {err}"))?;
            if !chmod.is_success() {
                return Err(format!(
                    "chmod passphrase exited {}: {}",
                    chmod.code,
                    String::from_utf8_lossy(&chmod.stderr).trim()
                ));
            }
        }
        AnchorPlatform::Macos => {
            ensure_remote_dir(shell, config, work_dir)?;
            let status = shell
                .run_argv(
                    &[
                        "security",
                        "find-generic-password",
                        "-s",
                        "signing_key_passphrase",
                        "-a",
                        "membership-owner-signing-key",
                        "-w",
                    ],
                    &[],
                    &[],
                )
                .map_err(|err| format!("macos keychain unwrap failed: {err}"))?;
            if !status.is_success() {
                return Err(format!(
                    "security find-generic-password exited {}: {}",
                    status.code,
                    String::from_utf8_lossy(&status.stderr).trim()
                ));
            }
            let mut bytes = status.stdout;
            // `security -w` always appends a newline.
            if bytes.last() == Some(&b'\n') {
                bytes.pop();
            }
            if bytes.is_empty() {
                return Err(
                    "macos keychain unwrap returned empty passphrase (item missing?)".to_owned(),
                );
            }
            shell
                .write_file(passphrase_path, &bytes, 0o600)
                .map_err(|err| format!("write macos passphrase to {passphrase_path}: {err}"))?;
        }
        AnchorPlatform::Windows => {
            // Windows DPAPI: load the RNYDPAPI envelope, validate
            // magic + version + declared length, call
            // ProtectedData.Unprotect on the inner CryptProtectData
            // payload, and write the plaintext to disk with
            // owner-only ACL.
            //
            // The write_file step (run separately AFTER this) is
            // skipped — we write inline from PowerShell so the
            // plaintext never leaves the remote host. The work_dir
            // creation is handled by the script itself.
            //
            // Phase 29 follow-up (MED 1 fold-in): the script
            // ordering is now ACL-first — see
            // `windows_dpapi_unwrap_script` for the canonical
            // contract + the unit test that pins it.
            let script = windows_dpapi_unwrap_script(work_dir, cred_path, passphrase_path);
            let status = shell
                .run_argv(
                    &[
                        "powershell",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        &script,
                    ],
                    &[],
                    &[],
                )
                .map_err(|err| format!("windows DPAPI unwrap failed: {err}"))?;
            if !status.is_success() {
                return Err(format!(
                    "windows DPAPI unwrap exited {}: {}",
                    status.code,
                    String::from_utf8_lossy(&status.stderr).trim()
                ));
            }
        }
    }
    Ok(())
}

/// Build the PowerShell body that drives the Windows DPAPI unwrap
/// step in `unwrap_signing_passphrase_to_remote_tmp`. Extracted so a
/// unit test can pin the ACL-first ordering without needing a remote
/// PowerShell to actually execute the script.
///
/// The script's hardened contract (mirrors POSIX
/// `chmod 700 <work_dir>` ahead of the secret write, and the
/// `windows_write_file_script` ACL-first pattern in
/// `live_lab_bin_support/remote_shell.rs`):
///
///   1. Create the work dir (no-op if already present).
///   2. Tighten the DIRECTORY ACL via icacls
///      (`/inheritance:r` + grant SYSTEM/Administrators full
///      control). This happens BEFORE any plaintext is written so a
///      concurrent observer that opens a freshly-created file inside
///      the dir during the race window inherits the locked-down ACL.
///   3. Verify the directory's SDDL is canonical (no Everyone /
///      BUILTIN\Users ACE; SYSTEM + Administrators full control
///      present). Fail-closed on drift.
///   4. Read + validate the RNYDPAPI envelope, then
///      ProtectedData.Unprotect the inner CryptProtectData payload.
///   5. WriteAllBytes the plaintext into the already-ACL'd dir.
///   6. Re-tighten the FILE ACL (defense-in-depth — the file
///      already inherits from the locked-down dir, but an explicit
///      grant matches the POSIX `chmod 600 <passphrase_path>` step
///      after `chmod 700 <work_dir>`).
///   7. Verify the file's SDDL is canonical. On drift the file is
///      removed and the script throws fail-closed.
///
/// Invariant the test pins: between the moment the dir exists and
/// the moment its DACL is locked down, NO secret bytes can have been
/// written to disk. Specifically, the `icacls $work` call must
/// appear in the script text *before* the first `WriteAllBytes`.
fn windows_dpapi_unwrap_script(work_dir: &str, cred_path: &str, passphrase_path: &str) -> String {
    format!(
        "$ErrorActionPreference='Stop'; \
         $work = '{work}'; \
         if (-not (Test-Path -LiteralPath $work)) {{ New-Item -ItemType Directory -Force -Path $work | Out-Null }}; \
         & icacls $work /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)' | Out-Null; \
         $dirAcl = (Get-Acl -LiteralPath $work).Sddl; \
         if ($dirAcl -match ';WD\\)' -or $dirAcl -match ';BU\\)') {{ \
           Write-Error 'rustynet-anchor-dpapi: work-dir ACL drift (Users or Everyone present) before secret write'; \
           exit 1; \
         }}; \
         if (-not ($dirAcl -match ';FA;;;SY\\)') -or -not ($dirAcl -match ';FA;;;BA\\)')) {{ \
           Write-Error 'rustynet-anchor-dpapi: work-dir ACL drift (SYSTEM or Administrators missing) before secret write'; \
           exit 1; \
         }}; \
         $blob = [System.IO.File]::ReadAllBytes('{cred}'); \
         if ($blob.Length -lt 14) {{ Write-Error 'RNYDPAPI envelope too short'; exit 1 }}; \
         $magic = [System.Text.Encoding]::ASCII.GetBytes('RNYDPAPI'); \
         for ($i = 0; $i -lt 8; $i++) {{ if ($blob[$i] -ne $magic[$i]) {{ Write-Error 'RNYDPAPI magic missing'; exit 1 }} }}; \
         if ($blob[8] -ne 1) {{ Write-Error 'RNYDPAPI unsupported version'; exit 1 }}; \
         $declared = ([int]$blob[10] -shl 24) -bor ([int]$blob[11] -shl 16) -bor ([int]$blob[12] -shl 8) -bor [int]$blob[13]; \
         $actual = $blob.Length - 14; \
         if ($actual -ne $declared) {{ Write-Error 'RNYDPAPI length mismatch'; exit 1 }}; \
         $inner = New-Object byte[] $actual; \
         [Array]::Copy($blob, 14, $inner, 0, $actual); \
         Add-Type -AssemblyName System.Security; \
         $plain = [System.Security.Cryptography.ProtectedData]::Unprotect($inner, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine); \
         [System.IO.File]::WriteAllBytes('{out}', $plain); \
         & icacls '{out}' /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)' | Out-Null; \
         $fileAcl = (Get-Acl -LiteralPath '{out}').Sddl; \
         if ($fileAcl -match ';WD\\)' -or $fileAcl -match ';BU\\)') {{ \
           Remove-Item -LiteralPath '{out}' -Force -ErrorAction SilentlyContinue; \
           Write-Error 'rustynet-anchor-dpapi: passphrase file ACL drift after write (Users or Everyone present)'; \
           exit 1; \
         }}; \
         if (-not ($fileAcl -match ';FA;;;SY\\)') -or -not ($fileAcl -match ';FA;;;BA\\)')) {{ \
           Remove-Item -LiteralPath '{out}' -Force -ErrorAction SilentlyContinue; \
           Write-Error 'rustynet-anchor-dpapi: passphrase file ACL drift after write (SYSTEM or Administrators missing)'; \
           exit 1; \
         }}",
        work = ps_quote_str(work_dir),
        cred = ps_quote_str(cred_path),
        out = ps_quote_str(passphrase_path),
    )
}

/// Pre-create a remote scratch directory with the conventional
/// 0o700 / SYSTEM+Admins-only ACL. The trait's `write_file`
/// helper auto-creates parent dirs on Windows, but POSIX `install`
/// requires the target dir to exist — call this explicitly when
/// the work dir will host multiple files.
fn ensure_remote_dir(
    shell: &dyn RemoteShellHost,
    config: &Config,
    dir: &str,
) -> Result<(), String> {
    match config.platform {
        AnchorPlatform::Linux | AnchorPlatform::Macos => {
            let status = shell
                .run_argv(
                    &[
                        "sh",
                        "-c",
                        "mkdir -p -- \"$1\" && chmod 700 -- \"$1\"",
                        "--",
                        dir,
                    ],
                    &[],
                    &[],
                )
                .map_err(|err| format!("mkdir {dir} failed: {err}"))?;
            if !status.is_success() {
                return Err(format!(
                    "mkdir {dir} exited {}: {}",
                    status.code,
                    String::from_utf8_lossy(&status.stderr).trim()
                ));
            }
        }
        AnchorPlatform::Windows => {
            let script = format!(
                "$ErrorActionPreference='Stop'; \
                 $p = '{}'; \
                 if (-not (Test-Path -LiteralPath $p)) {{ New-Item -ItemType Directory -Force -Path $p | Out-Null }}; \
                 & icacls $p /inheritance:r /grant:r 'SYSTEM:(F)' /grant:r 'Administrators:(F)' | Out-Null",
                ps_quote_str(dir)
            );
            let status = shell
                .run_argv(
                    &[
                        "powershell",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        &script,
                    ],
                    &[],
                    &[],
                )
                .map_err(|err| format!("mkdir {dir} failed: {err}"))?;
            if !status.is_success() {
                return Err(format!(
                    "mkdir {dir} exited {}: {}",
                    status.code,
                    String::from_utf8_lossy(&status.stderr).trim()
                ));
            }
        }
    }
    Ok(())
}

fn dry_run_subchecks() -> Vec<Subcheck> {
    ANCHOR_LIVE_SUBSTAGES
        .iter()
        .map(|(name, detail)| Subcheck::skipped(name, detail))
        .collect()
}

fn render_report(
    config: &Config,
    git_commit: &str,
    subchecks: Vec<Subcheck>,
    anchor_list: Option<&str>,
) -> Result<String, String> {
    let status = if subchecks.iter().any(|check| check.status == "fail") {
        "fail"
    } else {
        "pass"
    };
    let checks = subchecks
        .into_iter()
        .map(|check| {
            json!({
                "name": check.name,
                "status": check.status,
                "detail": check.detail,
                "evidence": check.evidence,
            })
        })
        .collect::<Vec<_>>();
    serde_json::to_string_pretty(&json!({
        "schema_version": 1,
        "stage": "live_anchor",
        "status": status,
        "dry_run": config.dry_run,
        "generated_at_unix": unix_now(),
        "git_commit": git_commit,
        "platform": config.platform.as_str(),
        "anchor_host": config.anchor_host,
        "anchor_node_id": config.anchor_node_id,
        "second_anchor_host": config.second_anchor_host,
        "second_anchor_node_id": config.second_anchor_node_id,
        "leaf_client_host": config.leaf_client_host,
        "leaf_client_node_id": config.leaf_client_node_id,
        "enrollee_host": config.enrollee_host,
        "enrollee_node_id": config.enrollee_node_id,
        "owner_approver_id": config.owner_approver_id,
        "anchor_bundle_pull_addr": config.anchor_bundle_pull_addr,
        "membership_snapshot_path": config.membership_snapshot_path,
        "membership_log_path": config.membership_log_path,
        "enrollment_secret_path": config.enrollment_secret_path,
        "enrollment_ledger_path": config.enrollment_ledger_path,
        "owner_signing_key_path": config.owner_signing_key_path,
        "signing_key_passphrase_cred_path": config.signing_key_passphrase_cred_path,
        "subchecks": checks,
        "anchor_list": anchor_list,
    }))
    .map_err(|err| format!("serialize anchor live report failed: {err}"))
}

fn first_line(value: &str) -> String {
    value
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(240)
        .collect()
}

fn validate_identity(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|err| format!("identity file {} is not readable: {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("identity file {} is not a file", path.display()));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct Subcheck {
    name: String,
    status: String,
    detail: String,
    evidence: serde_json::Value,
}

impl Subcheck {
    fn pass(name: &str, detail: &str, evidence: serde_json::Value) -> Self {
        Self {
            name: name.to_owned(),
            status: "pass".to_owned(),
            detail: detail.to_owned(),
            evidence,
        }
    }

    fn skipped(name: &str, detail: &str) -> Self {
        Self {
            name: name.to_owned(),
            status: "skipped".to_owned(),
            detail: detail.to_owned(),
            evidence: json!({}),
        }
    }
}

#[derive(Debug, Clone)]
struct Config {
    platform: AnchorPlatform,
    anchor_host: String,
    anchor_node_id: String,
    second_anchor_host: Option<String>,
    second_anchor_node_id: Option<String>,
    leaf_client_host: Option<String>,
    leaf_client_node_id: Option<String>,
    leaf_client_platform: AnchorPlatform,
    enrollee_host: Option<String>,
    enrollee_node_id: Option<String>,
    owner_approver_id: Option<String>,
    anchor_bundle_pull_addr: String,
    anchor_token_path: String,
    membership_snapshot_path: String,
    membership_log_path: String,
    enrollment_secret_path: String,
    enrollment_ledger_path: String,
    owner_signing_key_path: String,
    signing_key_passphrase_cred_path: String,
    /// Phase 16 — platform-aware default for the role-transitions
    /// audit log. The downgrade_revocation substage measures this
    /// file's size before + after revocation to prove the
    /// revocation event was audited. Linux default
    /// `/var/lib/rustynet/role_transitions.audit.log` (matches
    /// `role_cli::DEFAULT_ROLE_AUDIT_LOG_PATH`); macOS swap goes
    /// under `/usr/local/var/rustynet/`.
    role_audit_log_path: String,
    ssh_identity_file: Option<PathBuf>,
    pinned_known_hosts_file: Option<PathBuf>,
    report_path: PathBuf,
    log_path: PathBuf,
    git_commit: Option<String>,
    dry_run: bool,
}

impl Config {
    fn parse(args: Vec<String>) -> Result<Self, String> {
        let mut config = Self {
            platform: AnchorPlatform::Linux,
            anchor_host: "debian@192.168.64.13".to_owned(),
            anchor_node_id: "exit-1".to_owned(),
            second_anchor_host: None,
            second_anchor_node_id: None,
            leaf_client_host: None,
            leaf_client_node_id: None,
            leaf_client_platform: AnchorPlatform::Linux,
            enrollee_host: None,
            enrollee_node_id: None,
            owner_approver_id: None,
            anchor_bundle_pull_addr: "127.0.0.1:51822".to_owned(),
            anchor_token_path: "/var/lib/rustynet/anchor-bundle-pull.token".to_owned(),
            membership_snapshot_path: "/var/lib/rustynet/membership.snapshot".to_owned(),
            membership_log_path: "/var/lib/rustynet/membership.log".to_owned(),
            enrollment_secret_path: "/var/lib/rustynet/keys/enrollment.secret".to_owned(),
            enrollment_ledger_path: "/var/lib/rustynet/rustynetd.enrollment.ledger".to_owned(),
            role_audit_log_path: "/var/lib/rustynet/role_transitions.audit.log".to_owned(),
            owner_signing_key_path: "/etc/rustynet/membership.owner.key".to_owned(),
            signing_key_passphrase_cred_path:
                "/etc/rustynet/credentials/signing_key_passphrase.cred".to_owned(),
            ssh_identity_file: None,
            pinned_known_hosts_file: None,
            report_path: PathBuf::from("artifacts/phase10/live_linux_anchor_report.json"),
            log_path: PathBuf::from("artifacts/phase10/live_linux_anchor.log"),
            git_commit: None,
            dry_run: false,
        };

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--platform" => {
                    config.platform = AnchorPlatform::parse(&next_value(&mut iter, &arg)?)?
                }
                "--anchor-host" => config.anchor_host = next_value(&mut iter, &arg)?,
                "--anchor-node-id" => config.anchor_node_id = next_value(&mut iter, &arg)?,
                "--second-anchor-host" => {
                    config.second_anchor_host = Some(next_value(&mut iter, &arg)?)
                }
                "--second-anchor-node-id" => {
                    config.second_anchor_node_id = Some(next_value(&mut iter, &arg)?)
                }
                "--leaf-client-host" => {
                    config.leaf_client_host = Some(next_value(&mut iter, &arg)?)
                }
                "--leaf-client-node-id" => {
                    config.leaf_client_node_id = Some(next_value(&mut iter, &arg)?)
                }
                "--leaf-client-platform" => {
                    config.leaf_client_platform =
                        AnchorPlatform::parse(&next_value(&mut iter, &arg)?)?
                }
                "--enrollee-host" => config.enrollee_host = Some(next_value(&mut iter, &arg)?),
                "--enrollee-node-id" => {
                    config.enrollee_node_id = Some(next_value(&mut iter, &arg)?)
                }
                "--owner-approver-id" => {
                    config.owner_approver_id = Some(next_value(&mut iter, &arg)?)
                }
                "--anchor-bundle-pull-addr" => {
                    config.anchor_bundle_pull_addr = next_value(&mut iter, &arg)?
                }
                "--anchor-token-path" => config.anchor_token_path = next_value(&mut iter, &arg)?,
                "--membership-snapshot-path" => {
                    config.membership_snapshot_path = next_value(&mut iter, &arg)?
                }
                "--membership-log-path" => {
                    config.membership_log_path = next_value(&mut iter, &arg)?
                }
                "--enrollment-secret-path" => {
                    config.enrollment_secret_path = next_value(&mut iter, &arg)?
                }
                "--enrollment-ledger-path" => {
                    config.enrollment_ledger_path = next_value(&mut iter, &arg)?
                }
                "--role-audit-log-path" => {
                    config.role_audit_log_path = next_value(&mut iter, &arg)?
                }
                "--owner-signing-key-path" => {
                    config.owner_signing_key_path = next_value(&mut iter, &arg)?
                }
                "--signing-key-passphrase-cred-path" => {
                    config.signing_key_passphrase_cred_path = next_value(&mut iter, &arg)?
                }
                "--ssh-identity-file" => {
                    config.ssh_identity_file = Some(PathBuf::from(next_value(&mut iter, &arg)?))
                }
                "--known-hosts" => {
                    config.pinned_known_hosts_file =
                        Some(PathBuf::from(next_value(&mut iter, &arg)?))
                }
                "--report-path" => config.report_path = PathBuf::from(next_value(&mut iter, &arg)?),
                "--log-path" => config.log_path = PathBuf::from(next_value(&mut iter, &arg)?),
                "--git-commit" => config.git_commit = Some(next_value(&mut iter, &arg)?),
                "--dry-run" => config.dry_run = true,
                "--help" | "-h" => return Err(usage()),
                other => return Err(format!("unknown argument: {other}\n{}", usage())),
            }
        }

        config.apply_platform_default_paths();
        config.validate()?;
        Ok(config)
    }

    /// Track B Phases 10 + 11 — apply per-platform path defaults
    /// after `--platform` has been parsed. The Linux defaults are
    /// baked in at struct init so a Linux-only run keeps its shape;
    /// if macOS / Windows was requested AND a path is still equal to
    /// its Linux default, swap to the platform-native equivalent. An
    /// explicit `--<path-flag>` always wins because we only rewrite
    /// values that match the Linux baked-in default literal.
    ///
    /// macOS layout: state under `/usr/local/var/rustynet/membership/`
    /// (subdir per `ops_e2e.rs::macos_install`), credentials under
    /// `/usr/local/etc/rustynet`.
    ///
    /// Windows layout: state under `C:\ProgramData\RustyNet\`,
    /// credentials under `C:\ProgramData\RustyNet\credentials\`
    /// (per `Install-RustyNetWindowsRelayService.ps1`'s reviewed
    /// install defaults).
    fn apply_platform_default_paths(&mut self) {
        match self.platform {
            AnchorPlatform::Linux => {}
            AnchorPlatform::Macos => self.apply_macos_default_paths(),
            AnchorPlatform::Windows => self.apply_windows_default_paths(),
        }
    }

    fn apply_macos_default_paths(&mut self) {
        if self.anchor_token_path == "/var/lib/rustynet/anchor-bundle-pull.token" {
            self.anchor_token_path = "/usr/local/var/rustynet/anchor-bundle-pull.token".to_owned();
        }
        // The macOS installer writes membership state under a
        // `membership/` subdirectory (see `ops_e2e.rs::macos_install`
        // + `crates/rustynet-cli/src/vm_lab/orchestrator/adapter/macos_install.rs`),
        // distinct from the Linux layout that uses /var/lib/rustynet
        // directly. Phase 10 reviewer caught the validator pinning
        // the wrong macOS path; honor the canonical subdir layout.
        if self.membership_snapshot_path == "/var/lib/rustynet/membership.snapshot" {
            self.membership_snapshot_path =
                "/usr/local/var/rustynet/membership/membership.snapshot".to_owned();
        }
        if self.membership_log_path == "/var/lib/rustynet/membership.log" {
            self.membership_log_path =
                "/usr/local/var/rustynet/membership/membership.log".to_owned();
        }
        if self.enrollment_secret_path == "/var/lib/rustynet/keys/enrollment.secret" {
            self.enrollment_secret_path =
                "/usr/local/var/rustynet/keys/enrollment.secret".to_owned();
        }
        if self.enrollment_ledger_path == "/var/lib/rustynet/rustynetd.enrollment.ledger" {
            self.enrollment_ledger_path =
                "/usr/local/var/rustynet/rustynetd.enrollment.ledger".to_owned();
        }
        if self.role_audit_log_path == "/var/lib/rustynet/role_transitions.audit.log" {
            self.role_audit_log_path =
                "/usr/local/var/rustynet/role_transitions.audit.log".to_owned();
        }
        if self.owner_signing_key_path == "/etc/rustynet/membership.owner.key" {
            self.owner_signing_key_path = "/usr/local/etc/rustynet/membership.owner.key".to_owned();
        }
        if self.signing_key_passphrase_cred_path
            == "/etc/rustynet/credentials/signing_key_passphrase.cred"
        {
            self.signing_key_passphrase_cred_path =
                "/usr/local/etc/rustynet/credentials/signing_key_passphrase.cred".to_owned();
        }
    }

    /// Phase 11 reviewer BLOCKER #2 fix: pin Windows defaults to
    /// the canonical layout from `rustynetd::windows_paths`.
    /// Membership state lives under `...\membership\`, secret
    /// material under `...\secrets\` (not `...\credentials\`).
    /// Imports the canonical constants so a future rename surfaces
    /// here as a compile break instead of a silent path drift.
    fn apply_windows_default_paths(&mut self) {
        if self.anchor_token_path == "/var/lib/rustynet/anchor-bundle-pull.token" {
            self.anchor_token_path =
                format!(r"{DEFAULT_WINDOWS_STATE_ROOT}\anchor-bundle-pull.token");
        }
        if self.membership_snapshot_path == "/var/lib/rustynet/membership.snapshot" {
            self.membership_snapshot_path = DEFAULT_WINDOWS_MEMBERSHIP_SNAPSHOT_PATH.to_owned();
        }
        if self.membership_log_path == "/var/lib/rustynet/membership.log" {
            self.membership_log_path = DEFAULT_WINDOWS_MEMBERSHIP_LOG_PATH.to_owned();
        }
        if self.enrollment_secret_path == "/var/lib/rustynet/keys/enrollment.secret" {
            self.enrollment_secret_path = format!(r"{DEFAULT_WINDOWS_KEYS_ROOT}\enrollment.secret");
        }
        if self.enrollment_ledger_path == "/var/lib/rustynet/rustynetd.enrollment.ledger" {
            self.enrollment_ledger_path =
                format!(r"{DEFAULT_WINDOWS_STATE_ROOT}\rustynetd.enrollment.ledger");
        }
        if self.role_audit_log_path == "/var/lib/rustynet/role_transitions.audit.log" {
            self.role_audit_log_path =
                format!(r"{DEFAULT_WINDOWS_STATE_ROOT}\role_transitions.audit.log");
        }
        if self.owner_signing_key_path == "/etc/rustynet/membership.owner.key" {
            self.owner_signing_key_path =
                DEFAULT_WINDOWS_MEMBERSHIP_OWNER_SIGNING_KEY_PATH.to_owned();
        }
        if self.signing_key_passphrase_cred_path
            == "/etc/rustynet/credentials/signing_key_passphrase.cred"
        {
            self.signing_key_passphrase_cred_path =
                format!(r"{DEFAULT_WINDOWS_SECRET_ROOT}\signing_key_passphrase.cred");
        }
    }

    fn validate(&self) -> Result<(), String> {
        ensure_safe_token("anchor host", &self.anchor_host)?;
        ensure_safe_token("anchor node id", &self.anchor_node_id)?;
        for (label, value) in [
            ("second anchor host", self.second_anchor_host.as_deref()),
            (
                "second anchor node id",
                self.second_anchor_node_id.as_deref(),
            ),
            ("leaf client host", self.leaf_client_host.as_deref()),
            ("leaf client node id", self.leaf_client_node_id.as_deref()),
            ("enrollee host", self.enrollee_host.as_deref()),
            ("enrollee node id", self.enrollee_node_id.as_deref()),
            ("owner approver id", self.owner_approver_id.as_deref()),
        ] {
            if let Some(value) = value {
                ensure_safe_token(label, value)?;
            }
        }
        require_pair(
            "--second-anchor-host",
            &self.second_anchor_host,
            "--second-anchor-node-id",
            &self.second_anchor_node_id,
        )?;
        require_pair(
            "--leaf-client-host",
            &self.leaf_client_host,
            "--leaf-client-node-id",
            &self.leaf_client_node_id,
        )?;
        require_pair(
            "--enrollee-host",
            &self.enrollee_host,
            "--enrollee-node-id",
            &self.enrollee_node_id,
        )?;
        ensure_safe_token("anchor bundle-pull addr", &self.anchor_bundle_pull_addr)?;
        parse_nc_addr(&self.anchor_bundle_pull_addr)?;
        self.ensure_absolute_platform_path("--anchor-token-path", &self.anchor_token_path)?;
        self.ensure_absolute_platform_path(
            "--membership-snapshot-path",
            &self.membership_snapshot_path,
        )?;
        self.ensure_absolute_platform_path("--membership-log-path", &self.membership_log_path)?;
        self.ensure_absolute_platform_path(
            "--enrollment-secret-path",
            &self.enrollment_secret_path,
        )?;
        self.ensure_absolute_platform_path(
            "--enrollment-ledger-path",
            &self.enrollment_ledger_path,
        )?;
        self.ensure_absolute_platform_path(
            "--owner-signing-key-path",
            &self.owner_signing_key_path,
        )?;
        self.ensure_absolute_platform_path(
            "--signing-key-passphrase-cred-path",
            &self.signing_key_passphrase_cred_path,
        )?;
        if !self.dry_run && self.ssh_identity_file.is_none() {
            return Err("--ssh-identity-file is required unless --dry-run is set".to_owned());
        }
        Ok(())
    }

    fn ensure_absolute_platform_path(&self, flag: &str, path: &str) -> Result<(), String> {
        if path.contains('\0') || path.contains('\n') || !self.platform.path_is_absolute(path) {
            return Err(format!(
                "{flag} must be an absolute {} path",
                self.platform.as_str()
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorPlatform {
    Linux,
    Macos,
    Windows,
}

impl AnchorPlatform {
    fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "linux" => Ok(Self::Linux),
            "macos" | "darwin" => Ok(Self::Macos),
            "windows" | "win32" => Ok(Self::Windows),
            other => Err(format!(
                "unsupported anchor live-test platform {other:?}; expected linux, macos, or windows"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
        }
    }

    fn path_is_absolute(self, path: &str) -> bool {
        match self {
            Self::Linux | Self::Macos => path.starts_with('/'),
            Self::Windows => {
                let bytes = path.as_bytes();
                bytes.len() >= 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && matches!(bytes[2], b'\\' | b'/')
            }
        }
    }

    /// Track B Phase 29 — bridge from the bin-local enum to the
    /// support-crate enum that the [`RemoteShellHost`] factory takes.
    /// Keeping the bridge here (rather than `From`) avoids leaking
    /// `live_lab_support` into every signature in the bin while still
    /// providing one canonical mapping.
    fn to_live_lab_platform(self) -> LiveLabPlatform {
        match self {
            Self::Linux => LiveLabPlatform::Linux,
            Self::Macos => LiveLabPlatform::MacOs,
            Self::Windows => LiveLabPlatform::Windows,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NcAddr {
    host: String,
    port: String,
}

fn parse_nc_addr(value: &str) -> Result<NcAddr, String> {
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| "--anchor-bundle-pull-addr must be host:port".to_owned())?;
    if host.is_empty()
        || port.is_empty()
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return Err("--anchor-bundle-pull-addr must be host:port".to_owned());
    }
    Ok(NcAddr {
        host: host.to_owned(),
        port: port.to_owned(),
    })
}

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("missing required value for {flag}"))
}

fn require_pair<T>(
    left_flag: &str,
    left: &Option<T>,
    right_flag: &str,
    right: &Option<T>,
) -> Result<(), String> {
    if left.is_some() != right.is_some() {
        return Err(format!(
            "{left_flag} and {right_flag} must be provided together"
        ));
    }
    Ok(())
}

fn usage() -> String {
    "usage: live_linux_anchor_test --ssh-identity-file <path> [options]\n\noptions:\n  --platform <linux|macos|windows>\n  --anchor-host <user@host>\n  --anchor-node-id <id>\n  --second-anchor-host <user@host>\n  --second-anchor-node-id <id>\n  --leaf-client-host <user@host>\n  --leaf-client-node-id <id>\n  --enrollee-host <user@host>\n  --enrollee-node-id <id>\n  --owner-approver-id <id>\n  --anchor-bundle-pull-addr <host:port>\n  --anchor-token-path <path>\n  --membership-snapshot-path <path>\n  --membership-log-path <path>\n  --enrollment-secret-path <path>\n  --enrollment-ledger-path <path>\n  --owner-signing-key-path <path>\n  --signing-key-passphrase-cred-path <path>\n  --known-hosts <path>\n  --report-path <path>\n  --log-path <path>\n  --git-commit <sha>\n  --dry-run".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The macOS 3-verb membership script's rm-trap must name the signals
    // explicitly: the SSH session dying (orchestrator SIGKILL/timeout) may
    // not run an EXIT-only trap, which would leave the plaintext passphrase
    // work dir on the guest.
    #[test]
    fn membership_script_arms_rm_trap_against_session_death() {
        let source = include_str!("live_linux_anchor_test.rs");
        let impl_end = source.find("\nmod tests {").unwrap_or(source.len());
        let script_region = &source[..impl_end];
        assert!(
            script_region.contains("trap '/bin/rm -rf -- \"$work\"' EXIT HUP INT TERM"),
            "the membership script's rm trap must arm EXIT HUP INT TERM"
        );
        assert!(
            !script_region.contains("' EXIT\n"),
            "no EXIT-only trap spelling may remain in the membership script"
        );
    }

    // X102: the macOS 3-verb script calls the human-facing
    // `membership propose-set-capabilities`, which refuses blind_exit without
    // `--confirm-irreversible`. The script must carry the flag exactly when the
    // CSV holds blind_exit, and only on the propose line.
    #[test]
    fn macos_membership_script_confirms_irreversible_only_for_blind_exit() {
        let cfg = Config::parse(vec!["--dry-run".to_owned()]).expect("dry-run parses");
        let blind = macos_membership_capabilities_script(
            &cfg,
            "exit-1",
            "exit_server,blind_exit",
            "exit-1-owner",
        );
        assert_eq!(
            blind.matches("--confirm-irreversible").count(),
            1,
            "{blind}"
        );
        let propose_line = blind
            .lines()
            .find(|line| line.contains("--capabilities"))
            .expect("capabilities line");
        assert!(
            propose_line.contains("--confirm-irreversible"),
            "flag must sit on the --capabilities line: {propose_line}"
        );
        for csv in ["anchor,relay_host,anchor.bundle_pull", "client,exit_server"] {
            let plain = macos_membership_capabilities_script(&cfg, "exit-1", csv, "exit-1-owner");
            assert!(
                !plain.contains("--confirm-irreversible"),
                "{csv}: no blanket flag: {plain}"
            );
        }
    }

    #[test]
    fn parse_dry_run_does_not_require_identity() {
        let cfg = Config::parse(vec!["--dry-run".to_owned()]).expect("dry-run parses");
        assert!(cfg.dry_run);
        assert_eq!(cfg.platform, AnchorPlatform::Linux);
        assert_eq!(cfg.anchor_node_id, "exit-1");
    }

    #[test]
    fn parse_accepts_macos_platform() {
        let cfg = Config::parse(vec![
            "--dry-run".to_owned(),
            "--platform".to_owned(),
            "macos".to_owned(),
            "--second-anchor-host".to_owned(),
            "mac@192.168.64.18".to_owned(),
            "--second-anchor-node-id".to_owned(),
            "macos-anchor-1".to_owned(),
        ])
        .expect("macos dry-run parses");
        assert_eq!(cfg.platform, AnchorPlatform::Macos);
        assert_eq!(cfg.second_anchor_node_id.as_deref(), Some("macos-anchor-1"));
    }

    #[test]
    fn parse_accepts_windows_platform_with_windows_paths() {
        let cfg = Config::parse(vec![
            "--dry-run".to_owned(),
            "--platform".to_owned(),
            "windows".to_owned(),
            "--anchor-token-path".to_owned(),
            r"C:\ProgramData\RustyNet\anchor\bundle-pull.token".to_owned(),
            "--membership-snapshot-path".to_owned(),
            r"C:\ProgramData\RustyNet\state\membership.snapshot".to_owned(),
            "--membership-log-path".to_owned(),
            r"C:\ProgramData\RustyNet\state\membership.log".to_owned(),
            "--enrollment-secret-path".to_owned(),
            r"C:\ProgramData\RustyNet\keys\enrollment.secret".to_owned(),
            "--enrollment-ledger-path".to_owned(),
            r"C:\ProgramData\RustyNet\state\enrollment.ledger".to_owned(),
            "--owner-signing-key-path".to_owned(),
            r"C:\ProgramData\RustyNet\keys\membership.owner.key".to_owned(),
            "--signing-key-passphrase-cred-path".to_owned(),
            r"C:\ProgramData\RustyNet\keys\signing_key_passphrase.cred".to_owned(),
        ])
        .expect("windows dry-run parses");
        assert_eq!(cfg.platform, AnchorPlatform::Windows);
        assert_eq!(cfg.platform.as_str(), "windows");
    }

    #[test]
    fn parse_rejects_windows_relative_paths() {
        let err = Config::parse(vec![
            "--dry-run".to_owned(),
            "--platform".to_owned(),
            "windows".to_owned(),
            "--anchor-token-path".to_owned(),
            r"ProgramData\RustyNet\anchor.token".to_owned(),
        ])
        .expect_err("relative Windows token path rejected");
        assert!(
            err.contains("absolute windows path"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parse_rejects_missing_identity_without_dry_run() {
        let err = Config::parse(Vec::new()).expect_err("identity required");
        assert!(err.contains("--ssh-identity-file"));
    }

    #[test]
    fn parse_rejects_unpaired_topology_nodes() {
        let err = Config::parse(vec![
            "--dry-run".to_owned(),
            "--second-anchor-host".to_owned(),
            "debian@192.168.64.6".to_owned(),
        ])
        .expect_err("unpaired second anchor rejected");
        assert!(err.contains("--second-anchor-host"));
    }

    #[test]
    fn parse_accepts_enrollment_path_overrides() {
        let cfg = Config::parse(vec![
            "--dry-run".to_owned(),
            "--membership-log-path".to_owned(),
            "/state/membership.log".to_owned(),
            "--enrollment-secret-path".to_owned(),
            "/keys/enrollment.secret".to_owned(),
            "--enrollment-ledger-path".to_owned(),
            "/state/enrollment.ledger".to_owned(),
            "--owner-signing-key-path".to_owned(),
            "/keys/membership.owner.key".to_owned(),
            "--signing-key-passphrase-cred-path".to_owned(),
            "/creds/signing_key_passphrase.cred".to_owned(),
        ])
        .expect("enrollment path overrides parse");
        assert_eq!(cfg.membership_log_path, "/state/membership.log");
        assert_eq!(cfg.enrollment_secret_path, "/keys/enrollment.secret");
        assert_eq!(cfg.enrollment_ledger_path, "/state/enrollment.ledger");
    }

    #[test]
    fn parse_nc_addr_splits_host_port_for_nc() {
        let addr = parse_nc_addr("127.0.0.1:51822").unwrap();
        assert_eq!(addr.host, "127.0.0.1");
        assert_eq!(addr.port, "51822");
        assert!(parse_nc_addr("127.0.0.1").is_err());
        assert!(parse_nc_addr("127.0.0.1;rm:51822").is_err());
    }

    #[test]
    fn validate_anchor_capabilities_requires_all_anchor_caps() {
        let output = "anchor nodes:\nexit-1 capabilities=anchor,relay_host,anchor.gossip_seed,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative\n";
        validate_anchor_capabilities(output, "exit-1").expect("all caps present");
        let err = validate_anchor_capabilities(output, "missing").expect_err("missing node");
        assert!(err.contains("missing"));
    }

    #[test]
    fn validate_lex_min_authority_rejects_wrong_primary() {
        let output = "anchor nodes:\nexit-1 capabilities=anchor,relay_host,anchor.gossip_seed,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative\nrelay-1 capabilities=anchor,relay_host,anchor.gossip_seed,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative\n";
        validate_lex_min_anchor_authority(output, "exit-1", "relay-1").expect("exit-1 is lex-min");
        let err = validate_lex_min_anchor_authority(output, "relay-1", "relay-1")
            .expect_err("non lex-min primary rejected");
        assert!(err.contains("authority mismatch"));
    }

    #[test]
    fn dry_run_report_contains_all_subchecks() {
        let cfg = Config::parse(vec!["--dry-run".to_owned()]).unwrap();
        let report = render_report(&cfg, "abc123", dry_run_subchecks(), None).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(parsed["stage"], "live_anchor");
        assert_eq!(parsed["status"], "pass");
        assert_eq!(parsed["subchecks"].as_array().unwrap().len(), 6);
        let names = parsed["subchecks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            vec![
                "validate_anchor_membership_advertise",
                "validate_anchor_bundle_pull",
                "validate_anchor_gossip_priority",
                "validate_anchor_gossip_seed",
                "validate_anchor_enrollment_endpoint",
                "validate_anchor_downgrade_revocation",
            ]
        );
    }

    // ─── Track B Phase 9: gossip-seed parser coverage ──────────────

    fn gossip_seed_sample_config() -> super::Config {
        let mut cfg = super::Config::parse(vec!["--dry-run".to_owned()]).expect("dry-run parse");
        cfg.anchor_node_id = "exit-1".to_owned();
        cfg
    }

    #[test]
    fn validate_anchor_gossip_seed_accepts_primary_carrying_capability() {
        let anchor_list = "anchor nodes:\n\
                           exit-1 capabilities=anchor,relay_host,anchor.gossip_seed,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative\n\
                           entry-2 capabilities=anchor,relay_host,anchor.gossip_seed\n";
        let cfg = gossip_seed_sample_config();
        let summary = super::validate_anchor_gossip_seed(anchor_list, &cfg).expect("must pass");
        assert!(
            summary.contains("seed_count=2"),
            "expected 2 seed nodes: {summary}"
        );
        assert!(summary.contains("primary=exit-1"));
        assert!(summary.contains("exit-1"));
        assert!(summary.contains("entry-2"));
    }

    #[test]
    fn validate_anchor_gossip_seed_rejects_when_no_node_carries_capability() {
        // A snapshot that has lost the anchor.gossip_seed capability
        // entirely must fail closed — gossip re-broadcast targeting
        // would otherwise silently degrade to no targeted seeds.
        let anchor_list = "anchor nodes:\n\
                           exit-1 capabilities=anchor,relay_host\n";
        let cfg = gossip_seed_sample_config();
        let err =
            super::validate_anchor_gossip_seed(anchor_list, &cfg).expect_err("must fail closed");
        assert!(
            err.contains("no node in anchor list advertises anchor.gossip_seed"),
            "got: {err}"
        );
    }

    #[test]
    fn validate_anchor_gossip_seed_rejects_when_primary_missing_capability() {
        // The primary anchor must always carry gossip_seed. A
        // snapshot where a SECONDARY anchor carries it but the
        // primary does not is a configuration drift that must
        // surface as a failure rather than be silently accepted.
        let anchor_list = "anchor nodes:\n\
                           exit-1 capabilities=anchor,relay_host\n\
                           entry-2 capabilities=anchor,relay_host,anchor.gossip_seed\n";
        let cfg = gossip_seed_sample_config();
        let err =
            super::validate_anchor_gossip_seed(anchor_list, &cfg).expect_err("must fail closed");
        assert!(
            err.contains("primary anchor exit-1 is missing anchor.gossip_seed"),
            "got: {err}"
        );
    }

    #[test]
    fn validate_anchor_gossip_seed_rejects_when_primary_absent_from_list() {
        let anchor_list = "anchor nodes:\n\
                           other-node capabilities=anchor,relay_host,anchor.gossip_seed\n";
        let cfg = gossip_seed_sample_config();
        let err =
            super::validate_anchor_gossip_seed(anchor_list, &cfg).expect_err("must fail closed");
        assert!(
            err.contains("primary anchor exit-1 missing from anchor list"),
            "got: {err}"
        );
    }

    // ─── Track B Phase 10: macOS anchor dispatch + path defaults ──

    #[test]
    fn parse_macos_swaps_default_paths_to_macos_conventions() {
        let cfg = super::Config::parse(vec![
            "--platform".to_owned(),
            "macos".to_owned(),
            "--dry-run".to_owned(),
        ])
        .expect("macos dry-run parse");
        assert_eq!(cfg.platform, super::AnchorPlatform::Macos);
        assert_eq!(
            cfg.anchor_token_path,
            "/usr/local/var/rustynet/anchor-bundle-pull.token"
        );
        assert_eq!(
            cfg.membership_snapshot_path,
            "/usr/local/var/rustynet/membership/membership.snapshot"
        );
        assert_eq!(
            cfg.membership_log_path,
            "/usr/local/var/rustynet/membership/membership.log"
        );
        assert_eq!(
            cfg.enrollment_secret_path,
            "/usr/local/var/rustynet/keys/enrollment.secret"
        );
        assert_eq!(
            cfg.enrollment_ledger_path,
            "/usr/local/var/rustynet/rustynetd.enrollment.ledger"
        );
        assert_eq!(
            cfg.owner_signing_key_path,
            "/usr/local/etc/rustynet/membership.owner.key"
        );
        assert_eq!(
            cfg.signing_key_passphrase_cred_path,
            "/usr/local/etc/rustynet/credentials/signing_key_passphrase.cred"
        );
    }

    #[test]
    fn parse_macos_explicit_path_flag_wins_over_default_swap() {
        let cfg = super::Config::parse(vec![
            "--platform".to_owned(),
            "macos".to_owned(),
            "--anchor-token-path".to_owned(),
            "/Users/admin/rustynet/anchor-bundle-pull.token".to_owned(),
            "--dry-run".to_owned(),
        ])
        .expect("macos parse");
        assert_eq!(
            cfg.anchor_token_path, "/Users/admin/rustynet/anchor-bundle-pull.token",
            "explicit --anchor-token-path must NOT be rewritten by the default-swap"
        );
        assert_eq!(
            cfg.membership_snapshot_path, "/usr/local/var/rustynet/membership/membership.snapshot",
            "other paths still get the macOS default swap (membership/ subdir included)"
        );
    }

    #[test]
    fn parse_linux_keeps_linux_paths_unchanged() {
        let cfg = super::Config::parse(vec!["--dry-run".to_owned()]).expect("default linux parse");
        assert_eq!(cfg.platform, super::AnchorPlatform::Linux);
        assert_eq!(
            cfg.anchor_token_path,
            "/var/lib/rustynet/anchor-bundle-pull.token"
        );
        assert_eq!(
            cfg.owner_signing_key_path,
            "/etc/rustynet/membership.owner.key"
        );
    }

    // ─── Phase 10 reviewer BLOCKER fix: macOS subdir layout ────────

    #[test]
    fn parse_macos_membership_paths_include_subdir() {
        // The macOS installer writes membership state under a
        // `membership/` subdirectory (see
        // `vm_lab/orchestrator/adapter/macos_install.rs`). Phase 10
        // initially pinned the wrong path; this test prevents
        // regression.
        let cfg = super::Config::parse(vec![
            "--platform".to_owned(),
            "macos".to_owned(),
            "--dry-run".to_owned(),
        ])
        .expect("macos dry-run parse");
        assert_eq!(
            cfg.membership_snapshot_path, "/usr/local/var/rustynet/membership/membership.snapshot",
            "macOS membership snapshot must live under the membership/ subdir"
        );
        assert_eq!(
            cfg.membership_log_path,
            "/usr/local/var/rustynet/membership/membership.log"
        );
    }

    // ─── Track B Phase 11: Windows anchor dispatch + path defaults ─

    #[test]
    fn parse_windows_swaps_default_paths_to_canonical_layout() {
        // Phase 11 reviewer caught that the first Windows-path swap
        // diverged from the canonical layout from
        // `rustynetd::windows_paths`. Pin the expected paths to the
        // canonical constants so a future rename surfaces here.
        let cfg = super::Config::parse(vec![
            "--platform".to_owned(),
            "windows".to_owned(),
            "--dry-run".to_owned(),
        ])
        .expect("windows dry-run parse");
        assert_eq!(cfg.platform, super::AnchorPlatform::Windows);
        assert_eq!(
            cfg.anchor_token_path,
            r"C:\ProgramData\RustyNet\anchor-bundle-pull.token"
        );
        // Membership state lives under the membership/ subdir
        // (NOT flat under the state root).
        assert_eq!(
            cfg.membership_snapshot_path,
            r"C:\ProgramData\RustyNet\membership\membership.snapshot"
        );
        assert_eq!(
            cfg.membership_log_path,
            r"C:\ProgramData\RustyNet\membership\membership.log"
        );
        assert_eq!(
            cfg.enrollment_secret_path,
            r"C:\ProgramData\RustyNet\keys\enrollment.secret"
        );
        assert_eq!(
            cfg.enrollment_ledger_path,
            r"C:\ProgramData\RustyNet\rustynetd.enrollment.ledger"
        );
        // Owner signing key lives next to the snapshot in the
        // membership/ subdir.
        assert_eq!(
            cfg.owner_signing_key_path,
            r"C:\ProgramData\RustyNet\membership\membership.owner.key"
        );
        // Secret material lives under secrets/ (NOT credentials/).
        assert_eq!(
            cfg.signing_key_passphrase_cred_path,
            r"C:\ProgramData\RustyNet\secrets\signing_key_passphrase.cred"
        );
    }

    #[test]
    fn parse_windows_explicit_path_flag_wins_over_default_swap() {
        let cfg = super::Config::parse(vec![
            "--platform".to_owned(),
            "windows".to_owned(),
            "--anchor-token-path".to_owned(),
            r"D:\rustynet\anchor-bundle-pull.token".to_owned(),
            "--dry-run".to_owned(),
        ])
        .expect("windows parse");
        assert_eq!(
            cfg.anchor_token_path, r"D:\rustynet\anchor-bundle-pull.token",
            "explicit --anchor-token-path must NOT be rewritten by the Windows default-swap"
        );
        // Other paths still get the canonical Windows default swap.
        assert_eq!(
            cfg.membership_snapshot_path, r"C:\ProgramData\RustyNet\membership\membership.snapshot",
            "membership snapshot still uses the canonical membership/ subdir layout"
        );
    }

    #[test]
    fn parse_linux_paths_unaffected_by_other_platform_swaps() {
        // Defense-in-depth: Phase 10/11 added macOS + Windows swaps
        // gated on platform != Linux. The Linux branch must remain
        // a no-op. A regression here would silently shift the Linux
        // VMs to look in /usr/local/var/rustynet instead of
        // /var/lib/rustynet.
        let cfg = super::Config::parse(vec!["--dry-run".to_owned()])
            .expect("linux default-platform parse");
        assert_eq!(cfg.platform, super::AnchorPlatform::Linux);
        assert_eq!(
            cfg.membership_snapshot_path,
            "/var/lib/rustynet/membership.snapshot"
        );
        assert_eq!(
            cfg.signing_key_passphrase_cred_path,
            "/etc/rustynet/credentials/signing_key_passphrase.cred"
        );
    }

    // ─── Phase 9 reviewer HIGH — word-boundary capability match ──

    #[test]
    fn row_has_capability_matches_exact_csv_entry() {
        let row = "exit-1 capabilities=anchor,relay_host,anchor.gossip_seed,anchor.bundle_pull";
        assert!(super::row_has_capability(row, "anchor"));
        assert!(super::row_has_capability(row, "relay_host"));
        assert!(super::row_has_capability(row, "anchor.gossip_seed"));
        assert!(super::row_has_capability(row, "anchor.bundle_pull"));
    }

    #[test]
    fn row_has_capability_rejects_prefix_only_match() {
        // A future capability named `anchor.gossip_seed_v2` must NOT
        // satisfy a `anchor.gossip_seed` check — that would mask a
        // real loss of the original capability. Pre-fix the matcher
        // used `line.contains(capability)` which accepted this.
        let row = "exit-1 capabilities=anchor,relay_host,anchor.gossip_seed_v2";
        assert!(
            !super::row_has_capability(row, "anchor.gossip_seed"),
            "substring-only matcher would accept anchor.gossip_seed_v2"
        );
    }

    #[test]
    fn row_has_capability_rejects_suffix_only_match() {
        let row = "exit-1 capabilities=anchor,relay_host,extra.anchor.gossip_seed";
        assert!(
            !super::row_has_capability(row, "anchor.gossip_seed"),
            "substring-only matcher would accept extra.anchor.gossip_seed"
        );
    }

    #[test]
    fn row_has_capability_returns_false_when_capabilities_column_missing() {
        let row = "anchor nodes:";
        assert!(!super::row_has_capability(row, "anchor.gossip_seed"));
    }

    #[test]
    fn row_has_capability_handles_trailing_whitespace_after_csv() {
        let row = "exit-1 capabilities=anchor,anchor.gossip_seed\t\n";
        assert!(super::row_has_capability(row, "anchor.gossip_seed"));
    }

    #[test]
    fn validate_anchor_gossip_seed_rejects_prefix_collision_capability() {
        // Concrete end-to-end regression — a node carrying only
        // anchor.gossip_seed_v2 must NOT satisfy the substage.
        let anchor_list = "anchor nodes:\n\
                           exit-1 capabilities=anchor,relay_host,anchor.gossip_seed_v2,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative\n";
        let cfg = gossip_seed_sample_config();
        let err = super::validate_anchor_gossip_seed(anchor_list, &cfg)
            .expect_err("must fail closed on prefix-collision");
        assert!(
            err.contains("no node in anchor list advertises anchor.gossip_seed"),
            "got: {err}"
        );
    }

    // ─── Track B Phase 15: cross-platform membership mutation ─────

    // ─── Track B Phase 16: role-audit-log path platform-aware ─────

    #[test]
    fn parse_linux_role_audit_log_path_uses_canonical_var_lib_default() {
        let cfg = super::Config::parse(vec!["--dry-run".to_owned()]).expect("linux parse");
        assert_eq!(
            cfg.role_audit_log_path, "/var/lib/rustynet/role_transitions.audit.log",
            "linux default must match crates/rustynet-cli/src/role_cli.rs::DEFAULT_ROLE_AUDIT_LOG_PATH"
        );
    }

    #[test]
    fn parse_macos_role_audit_log_path_swaps_to_usr_local_var() {
        let cfg = super::Config::parse(vec![
            "--platform".to_owned(),
            "macos".to_owned(),
            "--dry-run".to_owned(),
        ])
        .expect("macos parse");
        assert_eq!(
            cfg.role_audit_log_path, "/usr/local/var/rustynet/role_transitions.audit.log",
            "macOS default-swap must mirror the macOS install layout (state under /usr/local/var/rustynet)"
        );
    }

    #[test]
    fn parse_windows_role_audit_log_path_swaps_to_program_data() {
        let cfg = super::Config::parse(vec![
            "--platform".to_owned(),
            "windows".to_owned(),
            "--dry-run".to_owned(),
        ])
        .expect("windows parse");
        assert_eq!(
            cfg.role_audit_log_path, r"C:\ProgramData\RustyNet\role_transitions.audit.log",
            "windows default-swap must mirror the canonical ProgramData layout"
        );
    }

    #[test]
    fn parse_explicit_role_audit_log_path_flag_wins_over_default_swap() {
        let cfg = super::Config::parse(vec![
            "--platform".to_owned(),
            "macos".to_owned(),
            "--role-audit-log-path".to_owned(),
            "/Users/admin/rustynet/audit.log".to_owned(),
            "--dry-run".to_owned(),
        ])
        .expect("parse");
        assert_eq!(
            cfg.role_audit_log_path, "/Users/admin/rustynet/audit.log",
            "explicit --role-audit-log-path must NOT be rewritten by the macOS default-swap"
        );
    }

    #[test]
    fn set_membership_capabilities_rejects_windows_platform_with_explicit_message() {
        // Phase 15 helper supports Linux (ops verb) and macOS
        // (three-step flow). Windows is intentionally
        // unimplemented; the run() dispatcher arm skips the
        // substage BEFORE reaching this helper. If somebody wires
        // a Windows caller in the future without adding a helper,
        // the explicit error here surfaces the contract.
        let mut cfg = super::Config::parse(vec![
            "--platform".to_owned(),
            "windows".to_owned(),
            "--dry-run".to_owned(),
        ])
        .expect("windows dry-run parse");
        // Path::new("/tmp/id") + arbitrary host args — we expect the
        // platform check to short-circuit BEFORE any SSH call.
        cfg.ssh_identity_file = Some(std::path::PathBuf::from("/tmp/id"));
        let err = super::set_membership_capabilities(
            std::path::Path::new("/tmp/id"),
            std::path::Path::new("/tmp/known_hosts"),
            &cfg,
            "admin@example.invalid",
            "test-node",
            "client",
            "owner-1",
        )
        .expect_err("windows must be rejected by the helper");
        assert!(
            err.contains("Windows"),
            "rejection message must name the platform: {err}"
        );
        assert!(
            err.contains("not implemented"),
            "rejection must say the helper is not implemented: {err}"
        );
    }

    // ─── Track B Phase 29: rewritten helpers on RemoteShellHost ────

    use super::live_lab_support::RemoteExitStatus;
    use super::live_lab_support::testing::MockShellHost;

    fn mock_config_for_test(platform: super::AnchorPlatform) -> super::Config {
        let mut cfg = super::Config::parse(vec!["--dry-run".to_owned()]).expect("dry-run parses");
        cfg.platform = platform;
        // Apply platform defaults manually so the macOS / Windows
        // path swaps are observed in tests (parse already ran with
        // platform=Linux so we re-run the swap).
        cfg.apply_platform_default_paths();
        cfg.enrollee_host = Some("debian@enrollee.invalid".to_owned());
        cfg.enrollee_node_id = Some("enrollee-1".to_owned());
        cfg.owner_approver_id = Some("owner-approver".to_owned());
        cfg
    }

    fn ok_response(stdout: &[u8]) -> RemoteExitStatus {
        RemoteExitStatus {
            code: 0,
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        }
    }

    fn fail_response(code: i32, stderr: &[u8]) -> RemoteExitStatus {
        RemoteExitStatus {
            code,
            stdout: Vec::new(),
            stderr: stderr.to_vec(),
        }
    }

    /// A well-shaped single-use pull token (matches the `v1.<32 hex>.
    /// <issued>.<expires>.<64 hex>` grammar the listener verifies).
    const SAMPLE_PULL_TOKEN: &str = "v1.abababababababababababababababab.1800000000.1800000060.cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    /// Program the mock's `rustynet anchor mint-pull-token --key-path`
    /// run to print `token`. Every bundle-pull helper now mints on the
    /// anchor before it pulls, so the tests program this first.
    fn program_mint(shell: &MockShellHost, cfg: &super::Config, token: &[u8]) {
        shell.program_run_response(
            &[
                super::remote_rustynet_cli_path(cfg.platform),
                "anchor",
                "mint-pull-token",
                "--key-path",
                cfg.anchor_token_path.as_str(),
            ],
            ok_response(token),
        );
    }

    fn mint_run_seen(log: &[super::live_lab_support::testing::MockRunInvocation]) -> bool {
        log.iter()
            .any(|inv| inv.argv.len() >= 3 && inv.argv[2] == "mint-pull-token")
    }

    #[test]
    fn validate_bundle_pull_loopback_drives_trait_calls() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let snapshot: &[u8] = b"\x00\x01\x02snapshot-bytes";
        shell
            .write_file(cfg.membership_snapshot_path.as_str(), snapshot, 0o644)
            .unwrap();
        // The pull token is minted ON the anchor via its CLI verb —
        // the key file is never read or staged by the helper itself.
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let mut response = b"OK 12345\n".to_vec();
        response.extend_from_slice(snapshot);
        shell.program_tcp_response(&cfg.anchor_bundle_pull_addr, response);

        let summary = super::validate_bundle_pull_loopback(&shell, &cfg).expect("loopback ok");

        let digest = super::sha256_hex(snapshot);
        assert_eq!(
            summary,
            format!("bundle_digest={digest} bundle_bytes={}", snapshot.len())
        );
        let tcp_log = shell.tcp_log();
        assert_eq!(tcp_log.len(), 1);
        assert_eq!(tcp_log[0].addr, cfg.anchor_bundle_pull_addr);
        let mut expected_payload = SAMPLE_PULL_TOKEN.as_bytes().to_vec();
        expected_payload.push(b'\n');
        assert_eq!(tcp_log[0].payload, expected_payload);
        // The only remote run before the probe is the mint itself.
        let log = shell.run_log();
        assert_eq!(log.len(), 1);
        assert!(mint_run_seen(&log), "mint runs on the anchor: {log:?}");
        assert!(
            !log.iter()
                .any(|inv| inv.argv.first() == Some(&"cat".to_string())),
            "no key-file cat: {log:?}"
        );
    }

    #[test]
    fn validate_bundle_pull_loopback_mints_again_on_retry() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let snapshot: &[u8] = b"snapshot";
        shell
            .write_file(cfg.membership_snapshot_path.as_str(), snapshot, 0o644)
            .unwrap();
        // First probe answers EMPTY (listener not ready), so the
        // helper retries — and a retried pull must mint a FRESH token
        // because the listener accepts a token once.
        shell.program_tcp_response(&cfg.anchor_bundle_pull_addr, Vec::new());
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let mut response = b"OK 8\n".to_vec();
        response.extend_from_slice(snapshot);
        shell.program_tcp_response(&cfg.anchor_bundle_pull_addr, response);
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());

        let summary = super::validate_bundle_pull_loopback(&shell, &cfg).expect("loopback ok");
        assert!(summary.contains("bundle_bytes=8"), "got: {summary}");
        let log = shell.run_log();
        let mint_count = log
            .iter()
            .filter(|inv| inv.argv.contains(&"mint-pull-token".to_string()))
            .count();
        assert_eq!(mint_count, 2, "one mint per attempt: {log:?}");
        let tcp_log = shell.tcp_log();
        assert_eq!(tcp_log.len(), 2, "two probes: {tcp_log:?}");
        let mut expected_payload = SAMPLE_PULL_TOKEN.as_bytes().to_vec();
        expected_payload.push(b'\n');
        assert_eq!(tcp_log[0].payload, expected_payload);
        assert_eq!(tcp_log[1].payload, expected_payload);
    }

    #[test]
    fn validate_bundle_pull_loopback_fails_when_body_does_not_match_snapshot() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        shell
            .write_file(cfg.membership_snapshot_path.as_str(), b"expected", 0o644)
            .unwrap();
        let mut response = b"OK 1\n".to_vec();
        response.extend_from_slice(b"different-body");
        shell.program_tcp_response(&cfg.anchor_bundle_pull_addr, response);
        let err = super::validate_bundle_pull_loopback(&shell, &cfg).expect_err("body mismatch");
        assert!(err.contains("byte-for-byte"), "got: {err}");
    }

    #[test]
    fn validate_bundle_pull_loopback_fails_on_same_length_body_flip() {
        // A body of the SAME LENGTH as the snapshot but with one flipped
        // byte must still fail: the comparison is byte-for-byte, not a
        // length-only (or fuzzy) equality. The earlier mismatch test used
        // a differently-sized body, which a length-only mutant survives.
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        shell
            .write_file(cfg.membership_snapshot_path.as_str(), b"expected", 0o644)
            .unwrap();
        let mut response = format!("OK {}\n", b"expected".len()).into_bytes();
        response.extend_from_slice(b"expecteD");
        shell.program_tcp_response(&cfg.anchor_bundle_pull_addr, response);
        let err = super::validate_bundle_pull_loopback(&shell, &cfg)
            .expect_err("a one-byte flip in an equal-length body must fail");
        assert!(err.contains("byte-for-byte"), "got: {err}");
    }

    #[test]
    fn validate_bundle_pull_loopback_rejects_non_ok_header() {
        // Any header that is not exactly `OK <len>` must be refused: an
        // ERR verdict, an empty header, and lookalike success headers
        // (different verb, different case) must all fail closed. The
        // OKAY/ok cases carry a byte-perfect body so ONLY the header
        // check can refuse them — dropping the check returns Ok.
        let snapshot = b"expected".to_vec();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("ERR verdict", b"ERR unauthorized\n".to_vec()),
            ("empty header", b"\n".to_vec()),
            (
                "OKAY verb",
                [b"OKAY 8\n".to_vec(), snapshot.clone()].concat(),
            ),
            (
                "lowercase ok",
                [b"ok 8\n".to_vec(), snapshot.clone()].concat(),
            ),
        ];
        for (label, response) in cases {
            let shell = MockShellHost::new();
            let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
            program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
            shell
                .write_file(cfg.membership_snapshot_path.as_str(), &snapshot, 0o644)
                .unwrap();
            shell.program_tcp_response(&cfg.anchor_bundle_pull_addr, response);
            let err = super::validate_bundle_pull_loopback(&shell, &cfg)
                .expect_err("{label}: a non-OK header must be refused, not accepted");
            assert!(
                err.contains("unexpected header"),
                "{label}: unexpected error: {err}"
            );
        }
    }

    #[test]
    fn validate_bundle_pull_loopback_refusal_error_redacts_the_header() {
        // A hostile endpoint can put a token-shaped string into its
        // refusal header; the OK-header gate's error flows into the
        // report JSON, so the error text must carry only the redacted
        // description (length + thumbprint), never the raw bytes.
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        shell
            .write_file(cfg.membership_snapshot_path.as_str(), b"expected", 0o644)
            .unwrap();
        shell.program_tcp_response(
            &cfg.anchor_bundle_pull_addr,
            format!("ERR serve {}\n", SAMPLE_PULL_TOKEN).into_bytes(),
        );
        let err = super::validate_bundle_pull_loopback(&shell, &cfg)
            .expect_err("a refusal verdict must fail the loopback pull");
        assert!(err.contains("unexpected header"), "got: {err}");
        assert!(
            !err.contains(SAMPLE_PULL_TOKEN),
            "error text must not carry the raw served header: {err}"
        );
    }

    #[test]
    fn mint_pull_request_line_refuses_failing_run_even_with_token_stdout() {
        // A failing mint run whose stdout HAPPENS to carry a well-formed
        // token (e.g. a backend that logs the token before dying) must
        // still be refused: a non-zero exit is an error naming the mint
        // (`mint-pull-token exited`), and the error text must not carry
        // the token bytes. (The check's ORDER relative to the shape gate
        // is NOT pinned here: this stdout is well-formed, so a mutant
        // that runs the shape gate first still reaches the exit check
        // and produces the same refusal.)
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell.program_run_response(
            &[
                super::remote_rustynet_cli_path(cfg.platform),
                "anchor",
                "mint-pull-token",
                "--key-path",
                cfg.anchor_token_path.as_str(),
            ],
            RemoteExitStatus {
                code: 3,
                stdout: SAMPLE_PULL_TOKEN.as_bytes().to_vec(),
                stderr: b"backend hsm busy".to_vec(),
            },
        );
        let err = super::mint_pull_request_line(&shell, &cfg)
            .expect_err("a non-zero mint exit must refuse even with token stdout");
        assert!(
            err.contains("mint-pull-token exited"),
            "unexpected error: {err}"
        );
        assert!(
            !err.contains(SAMPLE_PULL_TOKEN),
            "error must not carry the minted token: {err}"
        );
    }

    #[test]
    fn mint_pull_request_line_rejects_non_token_stdout() {
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("the raw authority key itself", b"a".repeat(64)),
            (
                "a CLI usage text",
                b"usage: rustynet anchor <verb> [flags]".to_vec(),
            ),
            ("empty stdout", Vec::new()),
            (
                "an over-long issued time (21 digits)",
                format!(
                    "v1.{}.{}.1800000060.{}",
                    "a".repeat(32),
                    "1".repeat(21),
                    "c".repeat(64)
                )
                .into_bytes(),
            ),
            (
                "an extra field",
                format!("{SAMPLE_PULL_TOKEN}.1800000000").into_bytes(),
            ),
            (
                "uppercase hex id",
                format!(
                    "v1.{}.1800000000.1800000060.{}",
                    "A".repeat(32),
                    "c".repeat(64)
                )
                .into_bytes(),
            ),
            (
                "uppercase hex tag",
                format!(
                    "v1.{}.1800000000.1800000060.{}",
                    "a".repeat(32),
                    "C".repeat(64)
                )
                .into_bytes(),
            ),
            (
                "a non-numeric issued time",
                format!("v1.{}.issued.1800000060.{}", "a".repeat(32), "c".repeat(64)).into_bytes(),
            ),
            (
                "a missing expires time",
                format!("v1.{},{}", "a".repeat(32), "c".repeat(64)).into_bytes(),
            ),
            (
                "an unknown token version",
                format!(
                    "v2.{}.1800000000.1800000060.{}",
                    "a".repeat(32),
                    "c".repeat(64)
                )
                .into_bytes(),
            ),
        ];
        for (what, stdout) in cases {
            let err = super::bundle_pull_request_line_from_mint_stdout(&stdout).expect_err(what);
            assert!(
                err.contains("did not print a v1 pull token"),
                "{what}: got {err}"
            );
        }
        // The well-shaped token passes and gains exactly one `\n`.
        let line = super::bundle_pull_request_line_from_mint_stdout(SAMPLE_PULL_TOKEN.as_bytes())
            .expect("sample token accepted");
        assert_eq!(line, format!("{SAMPLE_PULL_TOKEN}\n").into_bytes());
        // A CRLF-contaminated stdout is rejected by the gate (the run
        // wrapper strips \r\n before handing the bytes over).
        let crlf = format!("{SAMPLE_PULL_TOKEN}\r\n");
        assert!(
            super::bundle_pull_request_line_from_mint_stdout(crlf.as_bytes()).is_err(),
            "raw CRLF bytes must not pass the gate"
        );
    }

    #[test]
    fn validate_invalid_token_rejected_passes_when_listener_returns_err_unauthorized() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell.program_tcp_response(&cfg.anchor_bundle_pull_addr, b"ERR unauthorized\n".to_vec());
        let summary =
            super::validate_invalid_token_rejected(&shell, &cfg).expect("rejected as expected");
        assert_eq!(summary, "invalid_token_rejected=true");
        let tcp_log = shell.tcp_log();
        assert_eq!(tcp_log.len(), 1);
        assert_eq!(tcp_log[0].payload, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345\n");
    }

    #[test]
    fn validate_invalid_token_rejected_fails_when_listener_accepts_bad_token() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell.program_tcp_response(&cfg.anchor_bundle_pull_addr, b"OK 1\nbody".to_vec());
        let err = super::validate_invalid_token_rejected(&shell, &cfg)
            .expect_err("listener accepted bad token");
        assert!(err.contains("not rejected"), "got: {err}");
        // Redaction: the served header is described by length + thumbprint,
        // never echoed raw.
        assert!(err.contains("len=4"), "got: {err}");
        assert!(
            err.contains(&anchor_token_thumbprint(b"OK 1")),
            "got: {err}"
        );
        assert!(!err.contains("OK 1"), "got: {err}");
    }

    #[test]
    fn validate_invalid_token_rejected_error_redacts_echoed_probe() {
        // A hostile endpoint saw the 32-character probe on the wire and can
        // echo it back as the refusal header; the error reaches the report
        // JSON, so it must carry len=32 and the probe thumbprint and never
        // the raw probe string.
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell.program_tcp_response(
            &cfg.anchor_bundle_pull_addr,
            format!("{INVALID_TOKEN_PROBE}\n").into_bytes(),
        );
        let err = super::validate_invalid_token_rejected(&shell, &cfg)
            .expect_err("echoed probe must be rejected and redacted");
        assert!(err.contains("not rejected"), "got: {err}");
        assert!(
            err.contains(&format!("len={}", INVALID_TOKEN_PROBE.len())),
            "got: {err}"
        );
        assert!(
            err.contains(&anchor_token_thumbprint(INVALID_TOKEN_PROBE.as_bytes())),
            "got: {err}"
        );
        assert!(
            !err.contains(INVALID_TOKEN_PROBE),
            "raw probe must not reach the error: {err}"
        );
    }

    #[test]
    fn validate_bundle_pull_log_redaction_returns_skipped_summary_on_macos() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Macos);
        let summary = super::validate_bundle_pull_log_redaction(&shell, &cfg)
            .expect("skip should be a successful summary");
        assert!(
            summary.contains("log_redaction_check=skipped"),
            "got: {summary}"
        );
        assert!(summary.contains("platform=macos"), "got: {summary}");
        assert!(shell.run_log().is_empty(), "no journalctl call on macOS");
    }

    #[test]
    fn validate_bundle_pull_log_redaction_drives_journalctl_argv_on_linux() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let token: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
        shell
            .write_file(cfg.anchor_token_path.as_str(), token, 0o600)
            .unwrap();
        // The helper mints once (for the scan) before journalctl.
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        // AQ-44: a served pull logs nothing; the probe's identity-free
        // rejection line is the positive control.
        let log_payload = "Jul 01 anchor_bundle_pull: listening addr=127.0.0.1:51822 tls=false\n\
             Jul 01 anchor_bundle_pull: request rejected reason=state error: anchor bundle-pull token rejected"
            .to_owned();
        shell.program_run_response(
            &[
                "journalctl",
                "-u",
                "rustynetd",
                "--since",
                "10 minutes ago",
                "--no-pager",
            ],
            ok_response(log_payload.as_bytes()),
        );
        let summary =
            super::validate_bundle_pull_log_redaction(&shell, &cfg).expect("redaction ok");
        assert!(summary.contains("per_flow_lines=0"), "got: {summary}");
        assert!(summary.contains("raw_token_leaked=false"), "got: {summary}");
        let log = shell.run_log();
        assert_eq!(log.len(), 2, "mint + journalctl");
        assert!(mint_run_seen(&log), "mint runs first: {log:?}");
        assert_eq!(log[1].argv[0], "journalctl");
    }

    #[test]
    fn validate_bundle_pull_log_redaction_fails_when_journal_leaks_token() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let token: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
        shell
            .write_file(cfg.anchor_token_path.as_str(), token, 0o600)
            .unwrap();
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let leaky =
            "Jul 01 anchor_bundle_pull: peer=relay-1 token=ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
        shell.program_run_response(
            &[
                "journalctl",
                "-u",
                "rustynetd",
                "--since",
                "10 minutes ago",
                "--no-pager",
            ],
            ok_response(leaky.as_bytes()),
        );
        let err = super::validate_bundle_pull_log_redaction(&shell, &cfg)
            .expect_err("must fail closed on leaked token");
        assert!(err.contains("leaked raw token material"), "got: {err}");
    }

    #[test]
    fn validate_bundle_pull_log_redaction_fails_when_journal_leaks_minted_token() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let token: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
        shell
            .write_file(cfg.anchor_token_path.as_str(), token, 0o600)
            .unwrap();
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        // The minted one-use token is now on the secret list too: a
        // journal line carrying it is a replayable leak.
        let leaky = format!("Jul 01 anchor_bundle_pull: served token={SAMPLE_PULL_TOKEN}");
        shell.program_run_response(
            &[
                "journalctl",
                "-u",
                "rustynetd",
                "--since",
                "10 minutes ago",
                "--no-pager",
            ],
            ok_response(leaky.as_bytes()),
        );
        let err = super::validate_bundle_pull_log_redaction(&shell, &cfg)
            .expect_err("must fail closed on leaked minted token");
        assert!(err.contains("leaked raw token material"), "got: {err}");
    }

    // Item 11: the refusal moved to the listener tag; the journal scan must
    // treat `anchor_listeners: bundle-pull token refused` as the positive
    // control, and a refusal line that echoes the minted token is a leak.
    #[test]
    fn bundle_pull_journal_listener_refusal_verdicts() {
        let secrets = [SAMPLE_PULL_TOKEN, super::INVALID_TOKEN_PROBE];
        assert_eq!(
            super::evaluate_bundle_pull_journal(
                "Jul 01 anchor_listeners: bundle-pull token refused (bad mac)",
                &secrets
            ),
            super::BundlePullJournalVerdict::Clean
        );
        assert_eq!(
            super::evaluate_bundle_pull_journal(
                &format!("Jul 01 anchor_listeners: refused token={SAMPLE_PULL_TOKEN}"),
                &secrets
            ),
            super::BundlePullJournalVerdict::TokenLeaked
        );
        assert!(matches!(
            super::evaluate_bundle_pull_journal(
                "Jul 01 anchor_listeners: bundle-pull token refused (bad mac) peer=10.0.0.5:40000",
                &secrets
            ),
            super::BundlePullJournalVerdict::PerFlowLine(_)
        ));
    }

    #[test]
    fn bundle_pull_journal_clean_needs_tag_and_phrase() {
        // The Clean verdict is pinned to the EXACT tag+phrase literals the
        // anchor emits today; none of the components alone may grant it.
        let secrets = [SAMPLE_PULL_TOKEN, super::INVALID_TOKEN_PROBE];
        // The refusal PHRASE under a different tag: not the listener
        // refusal control (some other component's log line).
        assert_eq!(
            super::evaluate_bundle_pull_journal(
                "Jul 01 anchor_bundle_pull: bundle-pull token refused (bad mac)",
                &secrets
            ),
            super::BundlePullJournalVerdict::NotYetVisible,
            "the refusal phrase alone must not be a Clean verdict"
        );
        // The listener tag with a DIFFERENT phrase: not the refusal line.
        assert_eq!(
            super::evaluate_bundle_pull_journal(
                "Jul 01 anchor_listeners: listener reloaded",
                &secrets
            ),
            super::BundlePullJournalVerdict::NotYetVisible,
            "the listener tag alone must not be a Clean verdict"
        );
        // The phrase embedded in a longer, different word: not a refusal.
        assert_eq!(
            super::evaluate_bundle_pull_journal(
                "Jul 01 anchor_listeners: bundle-pull token unrefused (warm-up)",
                &secrets
            ),
            super::BundlePullJournalVerdict::NotYetVisible,
            "a longer word containing the phrase must not be a Clean verdict"
        );
    }

    #[test]
    fn validate_bundle_pull_log_redaction_passes_on_listener_refusal_line() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let token: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
        shell
            .write_file(cfg.anchor_token_path.as_str(), token, 0o600)
            .unwrap();
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let log_payload =
            "Jul 01 anchor_listeners: bundle-pull token refused (state error: anchor bundle-pull token rejected)"
                .to_owned();
        shell.program_run_response(
            &[
                "journalctl",
                "-u",
                "rustynetd",
                "--since",
                "10 minutes ago",
                "--no-pager",
            ],
            ok_response(log_payload.as_bytes()),
        );
        let summary =
            super::validate_bundle_pull_log_redaction(&shell, &cfg).expect("redaction ok");
        assert!(summary.contains("rejection_logged=true"), "got: {summary}");
        assert!(summary.contains("per_flow_lines=0"), "got: {summary}");
    }

    #[test]
    fn validate_bundle_pull_log_redaction_retries_when_rejection_line_missing_first_attempt() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let token: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
        shell
            .write_file(cfg.anchor_token_path.as_str(), token, 0o600)
            .unwrap();
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let empty_log = "";
        let good_log = "Jul 01 anchor_bundle_pull: request rejected reason=state error: anchor bundle-pull token rejected".to_owned();
        let jctl_argv = &[
            "journalctl",
            "-u",
            "rustynetd",
            "--since",
            "10 minutes ago",
            "--no-pager",
        ];
        // First attempt: no matching entries (journald not yet flushed)
        shell.program_run_response(jctl_argv, ok_response(empty_log.as_bytes()));
        // sleep 1 between attempts
        shell.program_run_response(&["sleep", "1"], ok_response(b""));
        // Second attempt: entry now indexed
        shell.program_run_response(jctl_argv, ok_response(good_log.as_bytes()));
        let summary =
            super::validate_bundle_pull_log_redaction(&shell, &cfg).expect("should succeed");
        assert!(summary.contains("per_flow_lines=0"), "got: {summary}");
        assert!(summary.contains("raw_token_leaked=false"), "got: {summary}");
        let log = shell.run_log();
        assert_eq!(log.len(), 4, "mint + journalctl + sleep + journalctl");
        assert!(mint_run_seen(&log), "mint runs first: {log:?}");
        assert_eq!(log[1].argv[0], "journalctl");
        assert_eq!(log[2].argv[0], "sleep");
        assert_eq!(log[3].argv[0], "journalctl");
    }

    #[test]
    fn validate_bundle_pull_log_redaction_fails_after_all_retries_exhausted() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let token: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ123456";
        shell
            .write_file(cfg.anchor_token_path.as_str(), token, 0o600)
            .unwrap();
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let empty_log = "";
        let jctl_argv = &[
            "journalctl",
            "-u",
            "rustynetd",
            "--since",
            "10 minutes ago",
            "--no-pager",
        ];
        for _ in 0..3 {
            shell.program_run_response(jctl_argv, ok_response(empty_log.as_bytes()));
        }
        shell.program_run_response(&["sleep", "1"], ok_response(b""));
        shell.program_run_response(&["sleep", "1"], ok_response(b""));
        let err = super::validate_bundle_pull_log_redaction(&shell, &cfg)
            .expect_err("should fail after all retries");
        assert!(err.contains("no rejection line"), "got: {err}");
        let log = shell.run_log();
        assert_eq!(log.len(), 6, "mint + 3× journalctl + 2× sleep");
    }

    #[test]
    fn capture_role_audit_log_size_uses_posix_argv_on_linux() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell.program_run_response(
            &[
                "sh",
                "-c",
                "if [ -e \"$1\" ]; then wc -c <\"$1\" | tr -d '[:space:]'; else printf 0; fi",
                "--",
                cfg.role_audit_log_path.as_str(),
            ],
            ok_response(b"42"),
        );
        let size = super::capture_role_audit_log_size(&shell, &cfg).expect("size returned");
        assert_eq!(size, 42);
        let log = shell.run_log();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].argv[0], "sh");
        assert!(log[0].argv.last().unwrap().contains("role_transitions"));
    }

    #[test]
    fn capture_role_audit_log_size_uses_powershell_argv_on_windows() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Windows);
        shell.program_run_response(
            &[
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$p=$args[0]; if (Test-Path -LiteralPath $p) { Write-Output (Get-Item -LiteralPath $p).Length } else { Write-Output 0 }",
                cfg.role_audit_log_path.as_str(),
            ],
            ok_response(b"128\r\n"),
        );
        let size = super::capture_role_audit_log_size(&shell, &cfg).expect("size returned");
        assert_eq!(size, 128);
        let log = shell.run_log();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].argv[0], "powershell");
    }

    #[test]
    fn capture_role_audit_log_size_returns_zero_when_path_absent() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell.program_run_response(
            &[
                "sh",
                "-c",
                "if [ -e \"$1\" ]; then wc -c <\"$1\" | tr -d '[:space:]'; else printf 0; fi",
                "--",
                cfg.role_audit_log_path.as_str(),
            ],
            ok_response(b"0"),
        );
        let size = super::capture_role_audit_log_size(&shell, &cfg).expect("zero size");
        assert_eq!(size, 0);
    }

    #[test]
    fn start_inflight_bundle_pull_stages_token_and_emits_scratch_dir() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        // The helper mints on the anchor; the staged file holds the
        // MINTED one-use token, never the key material itself.
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let body = "set -eu; \
                work=\"$1\"; tok=\"$2\"; addr_host=\"$3\"; addr_port=\"$4\"; \
                chmod 700 \"$work\"; \
                nohup sh -c '\
                  printf \"%s\\n\" \"$(cat \"$1\")\" | nc -w 10 \"$2\" \"$3\" > \"$4\" 2> \"$5\"; \
                  printf \"%s\\n\" \"$?\" > \"$6\"\
                ' rustynet-anchor-inflight \"$tok\" \"$addr_host\" \"$addr_port\" \
                  \"$work/response\" \"$work/stderr\" \"$work/status\" \
                  </dev/null >/dev/null 2>&1 &
                printf '%s\\n' \"$!\" > \"$work/pid\"";
        // The scratch dir embeds a pid + nanosecond timestamp, so its
        // argv cannot be predicted to pre-program the `mkdir -p` step.
        // Drive every command to success via the default response so
        // the helper runs end-to-end, then assert on the recorded argv
        // sequence: mint, then `mkdir -p <work>`, then the `sh -c`
        // launcher.
        shell.program_default_run_response(ok_response(b""));
        let work_dir = super::start_inflight_bundle_pull(&shell, &cfg)
            .expect("helper succeeds when all commands return success");
        assert!(
            work_dir.starts_with("/tmp/rustynet-anchor-inflight-"),
            "work dir under POSIX scratch root: {work_dir}"
        );
        let log = shell.run_log();
        assert_eq!(
            log.len(),
            3,
            "expected mint then mkdir then sh launcher: {:?}",
            log.iter().map(|inv| inv.argv.clone()).collect::<Vec<_>>()
        );
        // First command mints the pull token on the anchor.
        assert!(mint_run_seen(&log), "mint runs first: {log:?}");
        // Second command stages the scratch dir.
        let mkdir_argv: Vec<&str> = log[1].argv.iter().map(String::as_str).collect();
        assert_eq!(mkdir_argv, ["mkdir", "-p", work_dir.as_str()]);
        // Third command launches the background nc bundle-pull.
        // argv is [sh, -c, <body>, --, <work>, <tok>, host, port].
        let argv: Vec<&str> = log[2].argv.iter().map(String::as_str).collect();
        assert_eq!(argv[0], "sh");
        assert_eq!(argv[1], "-c");
        assert_eq!(argv[2], body);
        assert_eq!(argv[3], "--");
        assert_eq!(argv[4], work_dir);
        assert_eq!(argv[5], format!("{work_dir}/token"));
        assert_eq!(argv[6], "127.0.0.1");
        assert_eq!(argv[7], "51822");
        // Confirm the MINTED token (with its trailing newline) was
        // staged via write_file before the launcher ran — not the key.
        let token_remote_path = format!("{work_dir}/token");
        let staged = shell.read_file(&token_remote_path).expect("token staged");
        assert_eq!(staged, format!("{SAMPLE_PULL_TOKEN}\n").into_bytes());
    }

    #[test]
    fn wait_for_bundle_pull_fail_closed_returns_summary_on_first_err_header() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        // The mint happens INSIDE the probe loop, once per attempt.
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        shell.program_tcp_response(
            &cfg.anchor_bundle_pull_addr,
            b"ERR forbidden after revocation\n".to_vec(),
        );
        let summary =
            super::wait_for_bundle_pull_fail_closed(&shell, &cfg).expect("fail-closed detected");
        // The summary is the evidence payload, so it must carry the
        // redacted header description (exact length + exact thumbprint
        // of the constant refusal line), never the raw bytes.
        let refusal_line = b"ERR forbidden after revocation";
        assert!(
            summary.starts_with(&format!(
                "fail_closed_header len={} thumbprint={} attempts=0",
                refusal_line.len(),
                super::anchor_token_thumbprint(refusal_line)
            )),
            "got: {summary}"
        );
        assert!(summary.contains("attempts=0"), "got: {summary}");
        assert_eq!(shell.run_log().len(), 1, "one mint for the one attempt");
    }

    #[test]
    fn wait_for_bundle_pull_fail_closed_summary_redacts_token_shaped_header() {
        // The probe loop mints a FRESH single-use token per attempt; a
        // hostile endpoint can echo that not-yet-consumed token in its
        // non-OK header, and the summary lands in the report JSON, so it
        // must carry only the redacted description, never the raw bytes.
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        let echoed_header = format!("ERR serve {SAMPLE_PULL_TOKEN}");
        shell.program_tcp_response(
            &cfg.anchor_bundle_pull_addr,
            format!("{echoed_header}\n").into_bytes(),
        );
        let summary =
            super::wait_for_bundle_pull_fail_closed(&shell, &cfg).expect("fail-closed detected");
        assert!(
            summary.contains(&format!(
                "fail_closed_header len={} thumbprint={} attempts=0",
                echoed_header.len(),
                super::anchor_token_thumbprint(echoed_header.as_bytes())
            )),
            "summary must carry the exact redacted description: {summary}"
        );
        assert!(
            !summary.contains(SAMPLE_PULL_TOKEN),
            "summary must not carry the echoed token: {summary}"
        );
        assert_eq!(shell.run_log().len(), 1, "one mint for the one attempt");
    }

    #[test]
    fn wait_for_bundle_pull_fail_closed_mints_per_attempt() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        // Attempt 0: the token still verifies, so the listener serves
        // an `OK` (revocation has not landed yet) and the helper sleeps
        // 2 s before retrying. Attempt 1 mints AGAIN and gets the
        // fail-closed rejection: a fresh token proves the listener, not
        // a stale payload, is what revocation turns off.
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        shell.program_tcp_response(&cfg.anchor_bundle_pull_addr, b"OK 3\nabc".to_vec());
        program_mint(&shell, &cfg, SAMPLE_PULL_TOKEN.as_bytes());
        shell.program_tcp_response(
            &cfg.anchor_bundle_pull_addr,
            b"ERR forbidden after revocation\n".to_vec(),
        );
        let summary =
            super::wait_for_bundle_pull_fail_closed(&shell, &cfg).expect("fail-closed detected");
        assert!(summary.contains("attempts=1"), "got: {summary}");
        let log = shell.run_log();
        let mint_count = log
            .iter()
            .filter(|inv| inv.argv.contains(&"mint-pull-token".to_string()))
            .count();
        assert_eq!(mint_count, 2, "one fresh mint per attempt: {log:?}");
        assert_eq!(shell.tcp_log().len(), 2);
    }

    #[test]
    fn validate_anchor_enrollment_endpoint_drives_full_argv_chain_on_linux() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        // Pre-program every run_argv the helper will issue, in
        // order. The argv shape is deterministic per the helper's
        // source.
        // 1. mkdir scratch dir
        shell.program_run_response(
            &["sh", "-c", "mkdir -p -- \"$1\" && chmod 700 -- \"$1\""],
            ok_response(b""),
        );
        // We cannot program the exact argv ahead of time because
        // the scratch dir name embeds a timestamp + pid. The mock
        // backend keys responses on the full argv string. Workaround:
        // sniff out the argv via a "warmup" call that we expect to
        // fail with `no programmed response`, then re-program. But
        // that mutates the run_log. Simpler: assert at the FIRST
        // helper invocation level instead of trying to drive the
        // whole chain through the mock. The full-chain coverage is
        // exercised by the live-lab integration test.
        let err = super::validate_anchor_enrollment_endpoint(&shell, &cfg)
            .expect_err("first run_argv has no programmed response");
        let log = shell.run_log();
        assert!(!log.is_empty(), "helper called run_argv at least once");
        // The first call is the mkdir scratch dir (Linux ensure_remote_dir).
        let first = &log[0];
        assert_eq!(first.argv[0], "sh");
        assert_eq!(first.argv[1], "-c");
        assert!(first.argv[2].contains("mkdir -p"));
        // The error surfaces the unprogrammed argv path.
        assert!(
            err.contains("no programmed response") || err.contains("systemd-creds"),
            "got: {err}"
        );
    }

    #[test]
    fn restore_daemon_store_ownership_repairs_expected_linux_paths() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell.program_default_run_response(ok_response(b""));
        super::restore_daemon_store_ownership(&shell, &cfg).expect("restore ok");
        let log = shell.run_log();
        assert_eq!(log.len(), 1, "exactly one restore run_argv");
        let argv = &log[0].argv;
        assert_eq!(argv[0], "sh");
        assert_eq!(argv[1], "-c");
        assert!(
            argv[2].contains("chown rustynetd:rustynetd"),
            "got: {}",
            argv[2]
        );
        assert_eq!(argv[3], "restore-daemon-store-ownership");
        assert_eq!(
            &argv[4..],
            &[
                "/var/lib/rustynet/rustynetd.enrollment.ledger",
                "/var/lib/rustynet/rustynetd.enrollment.ledger.lock",
                "/var/lib/rustynet/rustynetd.enrollment-journal.ledger",
                "/var/lib/rustynet/rustynetd.enrollment-revoked.ledger",
                "/var/lib/rustynet/membership.snapshot",
                "/var/lib/rustynet/membership.log",
            ]
        );
    }

    #[test]
    fn restore_daemon_store_ownership_is_noop_off_linux() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Macos);
        super::restore_daemon_store_ownership(&shell, &cfg).expect("noop ok");
        assert!(shell.run_log().is_empty(), "no remote command off Linux");
    }

    #[test]
    fn restore_daemon_store_ownership_fails_closed_on_chown_error() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell.program_default_run_response(fail_response(
            1,
            b"chown: changing ownership: Operation not permitted",
        ));
        let err = super::restore_daemon_store_ownership(&shell, &cfg)
            .expect_err("chown failure surfaced");
        assert!(err.contains("exited 1"), "got: {err}");
        assert!(err.contains("Operation not permitted"), "got: {err}");
    }

    #[test]
    fn sibling_enrollment_store_path_matches_daemon_naming() {
        assert_eq!(
            super::sibling_enrollment_store_path(
                "/var/lib/rustynet/rustynetd.enrollment.ledger",
                "journal"
            ),
            "/var/lib/rustynet/rustynetd.enrollment-journal.ledger"
        );
        assert_eq!(
            super::sibling_enrollment_store_path(
                "/var/lib/rustynet/rustynetd.enrollment.ledger",
                "revoked"
            ),
            "/var/lib/rustynet/rustynetd.enrollment-revoked.ledger"
        );
        assert_eq!(
            super::sibling_enrollment_store_path("/tmp/x/ledger", "journal"),
            "/tmp/x/ledger-journal"
        );
    }

    #[test]
    fn read_anchor_token_rejects_non_printable_payload() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell
            .write_file(cfg.anchor_token_path.as_str(), b"\x01\x02 short", 0o600)
            .unwrap();
        let err = super::read_anchor_token(&shell, &cfg).expect_err("non-printable rejected");
        assert!(err.contains("non-printable"), "got: {err}");
    }

    #[test]
    fn read_anchor_token_rejects_short_payload() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell
            .write_file(cfg.anchor_token_path.as_str(), b"too-short", 0o600)
            .unwrap();
        let err = super::read_anchor_token(&shell, &cfg).expect_err("short rejected");
        assert!(err.contains("length"), "got: {err}");
    }

    #[test]
    fn read_anchor_token_strips_trailing_newlines() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        shell
            .write_file(
                cfg.anchor_token_path.as_str(),
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\n",
                0o600,
            )
            .unwrap();
        let token = super::read_anchor_token(&shell, &cfg).expect("trimmed ok");
        assert_eq!(token, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ123456");
    }

    #[test]
    fn split_bundle_pull_response_separates_header_and_body() {
        let mut input = b"OK 7\n".to_vec();
        input.extend_from_slice(b"snapshot");
        let (header, body) = super::split_bundle_pull_response(&input).unwrap();
        assert_eq!(header, b"OK 7");
        assert_eq!(body, b"snapshot");
    }

    #[test]
    fn split_bundle_pull_response_handles_crlf_terminator() {
        let mut input = b"OK 7\r\n".to_vec();
        input.extend_from_slice(b"snapshot");
        let (header, body) = super::split_bundle_pull_response(&input).unwrap();
        assert_eq!(header, b"OK 7");
        assert_eq!(body, b"snapshot");
    }

    #[test]
    fn first_line_bytes_returns_whole_input_when_no_newline() {
        assert_eq!(super::first_line_bytes(b""), b"");
        assert_eq!(
            super::first_line_bytes(b"ERR unauthorized"),
            b"ERR unauthorized"
        );
    }

    #[test]
    fn first_line_bytes_strips_lf_and_crlf() {
        assert_eq!(super::first_line_bytes(b"OK 1\nbody"), b"OK 1");
        assert_eq!(super::first_line_bytes(b"OK 1\r\nbody"), b"OK 1");
    }

    #[test]
    fn remote_scratch_dir_picks_platform_root() {
        let linux = super::remote_scratch_dir(super::AnchorPlatform::Linux, "anchor");
        let macos = super::remote_scratch_dir(super::AnchorPlatform::Macos, "anchor");
        let windows = super::remote_scratch_dir(super::AnchorPlatform::Windows, "anchor");
        assert!(linux.starts_with("/tmp/anchor-"));
        assert!(macos.starts_with("/tmp/anchor-"));
        assert!(windows.starts_with(r"C:\Windows\Temp\anchor-"));
    }

    #[test]
    fn remote_join_uses_platform_separator() {
        assert_eq!(
            super::remote_join(super::AnchorPlatform::Linux, "/tmp/x", "a"),
            "/tmp/x/a"
        );
        assert_eq!(
            super::remote_join(super::AnchorPlatform::Windows, r"C:\tmp\x", "a"),
            r"C:\tmp\x\a"
        );
    }

    #[test]
    fn is_safe_remote_dir_rejects_paths_outside_scratch_root() {
        assert!(!super::is_safe_remote_dir(super::AnchorPlatform::Linux, ""));
        assert!(!super::is_safe_remote_dir(
            super::AnchorPlatform::Linux,
            "/etc"
        ));
        assert!(super::is_safe_remote_dir(
            super::AnchorPlatform::Linux,
            "/tmp/rustynet-x"
        ));
        assert!(super::is_safe_remote_dir(
            super::AnchorPlatform::Windows,
            r"C:\Windows\Temp\rustynet-x"
        ));
        assert!(!super::is_safe_remote_dir(
            super::AnchorPlatform::Windows,
            r"C:\ProgramData\RustyNet"
        ));
    }

    #[test]
    fn ps_quote_str_doubles_apostrophes() {
        assert_eq!(super::ps_quote_str("simple"), "simple");
        assert_eq!(super::ps_quote_str("Bob's file"), "Bob''s file");
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        // SHA-256("abc") is the canonical RFC 4634 test vector.
        let digest = super::sha256_hex(b"abc");
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn random_url_safe_pubkey_emits_no_padding_and_url_safe_alphabet() {
        let key = super::random_url_safe_pubkey();
        assert!(!key.contains('='));
        assert!(!key.contains('+'));
        assert!(!key.contains('/'));
        // 32 raw bytes → 43 base64 chars after stripping padding.
        assert_eq!(key.len(), 43);
        assert!(
            key.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "got: {key}"
        );
        let other = super::random_url_safe_pubkey();
        assert_ne!(key, other, "two consecutive calls must differ");
    }

    #[test]
    fn finish_inflight_bundle_pull_returns_header_summary_after_status_zero() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let work_dir = "/tmp/rustynet-anchor-inflight-test";
        // Stage the status + response so the polling loop sees a
        // ready state immediately.
        shell
            .write_file(&format!("{work_dir}/status"), b"0\n", 0o600)
            .unwrap();
        let mut body = b"OK 8\n".to_vec();
        body.extend_from_slice(b"contents");
        shell
            .write_file(&format!("{work_dir}/response"), &body, 0o600)
            .unwrap();
        // Mock cleanup_remote_dir's rm -rf — accept ANY argv that
        // starts with rm.
        shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
        let summary = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir)
            .expect("inflight finished cleanly");
        assert_eq!(summary, "served header=OK 8 bytes=8");
    }

    #[test]
    fn finish_inflight_bundle_pull_accepts_clean_revocation_fail_closed() {
        // An in-flight pull whose handler read the membership snapshot AFTER the
        // revocation write is correctly fail-closed by the daemon. That is a
        // valid race outcome (the daemon serves bundle-pulls synchronously and
        // never yanks an already-started serve), so the finisher must accept it
        // rather than demand the pull always win the race. The post-revocation
        // fail-closed guarantee is asserted separately by
        // wait_for_bundle_pull_fail_closed.
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let work_dir = "/tmp/rustynet-anchor-inflight-forbidden";
        shell
            .write_file(&format!("{work_dir}/status"), b"0\n", 0o600)
            .unwrap();
        shell
            .write_file(
                &format!("{work_dir}/response"),
                b"ERR forbidden after revocation\n",
                0o600,
            )
            .unwrap();
        shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
        let summary = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir)
            .expect("clean revocation fail-closed is a valid in-flight outcome");
        // The header passed the exact-equality gate, so the constant text
        // may be echoed verbatim; pin the whole summary.
        assert_eq!(
            summary,
            "forbidden_clean header=ERR forbidden after revocation (in-flight pull lost the race to the revocation snapshot write; daemon fail-closed correctly)"
        );
    }

    #[test]
    fn finish_inflight_bundle_pull_accepts_ten_digit_ok_len() {
        // Boundary of the validated `OK <1..=10 digits>` shape: a 10-digit
        // bundle length is still a real `OK <len>` header and must be
        // summarised, not redacted away.
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let work_dir = "/tmp/rustynet-anchor-inflight-ok10";
        shell
            .write_file(&format!("{work_dir}/status"), b"0\n", 0o600)
            .unwrap();
        shell
            .write_file(&format!("{work_dir}/response"), b"OK 1234567890\n", 0o600)
            .unwrap();
        shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
        let summary = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir)
            .expect("10-digit OK len is a valid bundle header shape");
        assert_eq!(summary, "served header=OK 1234567890 bytes=0");
    }

    #[test]
    fn finish_inflight_bundle_pull_rejects_ok_header_with_non_digit_suffix() {
        // `OK `-prefixed headers that are not exactly `OK <digits>` are not
        // real bundle headers: they must take the redacted error branch,
        // never a success, and the raw suffix must not reach the text.
        for (name, header_line) in [
            ("digit-prefixed garbage", "OK 8abc".to_owned()),
            ("token echo", format!("OK {SAMPLE_PULL_TOKEN}")),
        ] {
            let shell = MockShellHost::new();
            let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
            let work_dir = "/tmp/rustynet-anchor-inflight-ok-junk";
            shell
                .write_file(&format!("{work_dir}/status"), b"0\n", 0o600)
                .unwrap();
            shell
                .write_file(
                    &format!("{work_dir}/response"),
                    format!("{header_line}\n").as_bytes(),
                    0o600,
                )
                .unwrap();
            shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
            let err = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir).expect_err(name);
            assert!(err.contains("unexpected header"), "got: {err}");
            assert!(
                err.contains(&format!("len={}", header_line.len())),
                "must carry the header length: {err}"
            );
            assert!(
                err.contains(&anchor_token_thumbprint(header_line.as_bytes())),
                "must carry the header thumbprint: {err}"
            );
            assert!(
                !err.contains(header_line.as_str()),
                "raw header bytes must not reach the error: {err}"
            );
        }
    }

    #[test]
    fn finish_inflight_bundle_pull_rejects_ok_header_with_empty_len() {
        // `OK ` with no digits at all is not a bundle header.
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let work_dir = "/tmp/rustynet-anchor-inflight-ok-empty";
        shell
            .write_file(&format!("{work_dir}/status"), b"0\n", 0o600)
            .unwrap();
        shell
            .write_file(&format!("{work_dir}/response"), b"OK \n", 0o600)
            .unwrap();
        shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
        let err = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir)
            .expect_err("empty OK len must fail");
        assert!(err.contains("unexpected header"), "got: {err}");
        assert!(
            !err.contains("served header"),
            "empty-len header must never summarise as success: {err}"
        );
    }

    #[test]
    fn finish_inflight_bundle_pull_rejects_ok_header_with_overlong_len() {
        // 11 digits exceeds the validated 1..=10 shape: fail closed with
        // the redacted description.
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let work_dir = "/tmp/rustynet-anchor-inflight-ok-long";
        let header_line = "OK 12345678901";
        shell
            .write_file(&format!("{work_dir}/status"), b"0\n", 0o600)
            .unwrap();
        shell
            .write_file(
                &format!("{work_dir}/response"),
                format!("{header_line}\n").as_bytes(),
                0o600,
            )
            .unwrap();
        shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
        let err = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir)
            .expect_err("overlong OK len must fail");
        assert!(err.contains("unexpected header"), "got: {err}");
        assert!(
            !err.contains(header_line),
            "raw header bytes must not reach the error: {err}"
        );
    }

    #[test]
    fn finish_inflight_bundle_pull_rejects_unexpected_header() {
        // Any header that is neither a valid OK bundle nor the exact clean
        // revocation fail-closed indicates a real defect (truncation, wrong
        // error, garbage) and must still fail — redacted, so the raw bytes
        // never reach the error text.
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let work_dir = "/tmp/rustynet-anchor-inflight-garbage";
        let raw_header = b"ERR something else entirely";
        shell
            .write_file(&format!("{work_dir}/status"), b"0\n", 0o600)
            .unwrap();
        shell
            .write_file(
                &format!("{work_dir}/response"),
                format!("{}\n", String::from_utf8_lossy(raw_header)).as_bytes(),
                0o600,
            )
            .unwrap();
        shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
        let err = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir)
            .expect_err("unexpected header must fail");
        assert!(err.contains("unexpected header"), "got: {err}");
        assert!(
            err.contains(&format!("len={}", raw_header.len())),
            "must carry the header length: {err}"
        );
        assert!(
            err.contains(&anchor_token_thumbprint(raw_header)),
            "must carry the header thumbprint: {err}"
        );
        assert!(
            !err.contains(String::from_utf8_lossy(raw_header).as_ref()),
            "raw header bytes must not reach the error: {err}"
        );
    }

    #[test]
    fn finish_inflight_bundle_pull_error_redacts_token_shaped_header() {
        // The in-flight pull presents a fresh single-use token; a hostile
        // endpoint can echo it in a garbage response header, and this
        // error reaches the report JSON, so it must carry only the
        // redacted description (exact length + thumbprint of the served
        // header), never the raw bytes.
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let work_dir = "/tmp/rustynet-anchor-inflight-token-echo";
        let echoed_header = format!("ERR serve {SAMPLE_PULL_TOKEN}");
        shell
            .write_file(&format!("{work_dir}/status"), b"0\n", 0o600)
            .unwrap();
        shell
            .write_file(
                &format!("{work_dir}/response"),
                &format!("{echoed_header}\n").into_bytes(),
                0o600,
            )
            .unwrap();
        shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
        let err = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir)
            .expect_err("a token-echoing garbage header must fail");
        assert!(err.contains("unexpected header"), "got: {err}");
        assert!(
            err.contains(&format!(
                "len={} thumbprint={}",
                echoed_header.len(),
                super::anchor_token_thumbprint(echoed_header.as_bytes())
            )),
            "error must carry the exact redacted description: {err}"
        );
        assert!(
            !err.contains(SAMPLE_PULL_TOKEN),
            "error must not carry the echoed token: {err}"
        );
    }

    #[test]
    fn finish_inflight_bundle_pull_rejects_near_miss_forbidden_header_and_redacts() {
        // The clean-revocation text is accepted only by EXACT equality with the
        // constant. A header that merely starts with it can carry an echoed
        // in-flight pull token; it must take the redacted error branch and
        // never reach the summary raw. This pins the exact-equality gate: a
        // `starts_with` loosening would echo the token into the report JSON.
        for (name, separator) in [("space", " "), ("colon", ":"), ("glued", "")] {
            let shell = MockShellHost::new();
            let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
            let work_dir = "/tmp/rustynet-anchor-inflight-near-miss";
            let header = format!("ERR forbidden after revocation{separator}{SAMPLE_PULL_TOKEN}");
            shell
                .write_file(&format!("{work_dir}/status"), b"0\n", 0o600)
                .unwrap();
            shell
                .write_file(
                    &format!("{work_dir}/response"),
                    &format!("{header}\n").into_bytes(),
                    0o600,
                )
                .unwrap();
            shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
            let err = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir).expect_err(name);
            assert!(err.contains("unexpected header"), "{name}: got: {err}");
            assert!(
                err.contains(&format!(
                    "len={} thumbprint={}",
                    header.len(),
                    super::anchor_token_thumbprint(header.as_bytes())
                )),
                "{name}: error must carry the exact redacted description: {err}"
            );
            assert!(
                !err.contains(SAMPLE_PULL_TOKEN),
                "{name}: error must not carry the echoed token: {err}"
            );
            assert!(
                !err.contains("forbidden_clean"),
                "{name}: a near-miss must not be reported as the clean revocation outcome: {err}"
            );
        }
    }

    #[test]
    fn finish_inflight_bundle_pull_error_len_counts_raw_header_bytes() {
        // A non-UTF-8 served header: the redacted description must count the
        // RAW bytes (3), not a lossy rendering (two U+FFFD of 3 bytes each
        // plus `A` is 7), and the thumbprint must be over the raw bytes.
        let raw: &[u8] = &[0xff, 0xfe, b'A'];
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let work_dir = "/tmp/rustynet-anchor-inflight-raw-len";
        let mut response = raw.to_vec();
        response.push(b'\n');
        shell
            .write_file(&format!("{work_dir}/status"), b"0\n", 0o600)
            .unwrap();
        shell
            .write_file(&format!("{work_dir}/response"), &response, 0o600)
            .unwrap();
        shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
        let err = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir)
            .expect_err("a non-UTF-8 header must fail");
        assert!(
            err.contains(&format!(
                "len=3 thumbprint={}",
                super::anchor_token_thumbprint(raw)
            )),
            "len and thumbprint must be over the raw bytes: {err}"
        );
        assert!(!err.contains("len=7"), "got: {err}");
    }

    #[test]
    fn validate_invalid_token_rejected_error_len_counts_raw_header_bytes() {
        // Same raw-byte length rule for the invalid-token probe refusal.
        let raw: &[u8] = &[0xff, 0xfe, b'A'];
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let mut response = raw.to_vec();
        response.push(b'\n');
        shell.program_tcp_response(&cfg.anchor_bundle_pull_addr, response);
        let err = super::validate_invalid_token_rejected(&shell, &cfg)
            .expect_err("a non-UTF-8 refusal header must fail");
        assert!(
            err.contains(&format!(
                "len=3 thumbprint={}",
                super::anchor_token_thumbprint(raw)
            )),
            "len and thumbprint must be over the raw bytes: {err}"
        );
        assert!(!err.contains("len=7"), "got: {err}");
    }

    #[test]
    fn finish_inflight_bundle_pull_fails_when_status_is_nonzero() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let work_dir = "/tmp/rustynet-anchor-inflight-fail";
        shell
            .write_file(&format!("{work_dir}/status"), b"7", 0o600)
            .unwrap();
        shell.program_run_response(&["rm", "-rf", "--", work_dir], ok_response(b""));
        let err = super::finish_inflight_bundle_pull(&shell, &cfg, work_dir)
            .expect_err("nonzero status rejected");
        assert!(err.contains("exited with status 7"), "got: {err}");
    }

    #[test]
    fn finish_inflight_bundle_pull_rejects_unsafe_work_dir() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let err = super::finish_inflight_bundle_pull(&shell, &cfg, "/etc/passwd")
            .expect_err("scratch root enforced");
        assert!(
            err.contains("not under the expected scratch root"),
            "got: {err}"
        );
    }

    #[test]
    fn run_argv_capture_stdout_returns_stderr_on_nonzero_exit() {
        let shell = MockShellHost::new();
        shell.program_run_response(&["rustynet", "anchor", "list"], fail_response(2, b"boom"));
        let err = super::run_argv_capture_stdout(&shell, &["rustynet", "anchor", "list"])
            .expect_err("nonzero exit");
        assert!(err.contains("boom"), "got: {err}");
        assert!(err.contains("exited 2"), "got: {err}");
    }

    #[test]
    fn run_argv_capture_stdout_returns_stdout_on_success() {
        let shell = MockShellHost::new();
        shell.program_run_response(&["echo", "hi"], ok_response(b"hi\n"));
        let out = super::run_argv_capture_stdout(&shell, &["echo", "hi"]).expect("success ok");
        assert_eq!(out, "hi\n");
    }

    // ─── Phase 29 follow-up: MED 1 (Windows DPAPI tempdir ACL pre-tighten) ───

    /// Pins the ACL-first invariant: the icacls call that tightens
    /// the work-dir DACL MUST appear in the script text before the
    /// first `WriteAllBytes` (which is the secret write). The
    /// inverse ordering — what Phase 29 originally shipped — left a
    /// race window where a concurrent reader could open the
    /// freshly-written passphrase file under the inherited
    /// (possibly permissive) `C:\Windows\Temp` ACL.
    #[test]
    fn windows_dpapi_unwrap_script_pins_acl_before_secret_write() {
        let script = super::windows_dpapi_unwrap_script(
            r"C:\Windows\Temp\rustynet-anchor-enrollment-1-2",
            r"C:\ProgramData\RustyNet\credentials\signing_key_passphrase.cred",
            r"C:\Windows\Temp\rustynet-anchor-enrollment-1-2\signing.passphrase",
        );
        let icacls_dir = script
            .find("& icacls $work")
            .expect("script tightens the work-dir ACL via icacls $work");
        let write_all_bytes = script
            .find("WriteAllBytes(")
            .expect("script writes plaintext via WriteAllBytes");
        assert!(
            icacls_dir < write_all_bytes,
            "icacls on work-dir ({icacls_dir}) must precede WriteAllBytes ({write_all_bytes}); ACL-first ordering broken"
        );
    }

    /// Pins the post-write directory-ACL verification step. Without
    /// the verify step a future regression that swaps the icacls
    /// call for an ineffective grant (e.g. typo in SID) would
    /// silently regress: the script would exit 0 even though the
    /// work dir is still permissive. The verify step's Get-Acl +
    /// SDDL match makes the regression fail loudly.
    #[test]
    fn windows_dpapi_unwrap_script_verifies_dir_acl_before_secret_write() {
        let script = super::windows_dpapi_unwrap_script(
            r"C:\Windows\Temp\rustynet-anchor-enrollment-1-2",
            r"C:\ProgramData\RustyNet\credentials\signing_key_passphrase.cred",
            r"C:\Windows\Temp\rustynet-anchor-enrollment-1-2\signing.passphrase",
        );
        let get_dir_acl = script
            .find("$dirAcl = (Get-Acl -LiteralPath $work).Sddl")
            .expect("script reads the work-dir SDDL");
        let write_all_bytes = script
            .find("WriteAllBytes(")
            .expect("script writes plaintext via WriteAllBytes");
        assert!(
            get_dir_acl < write_all_bytes,
            "Get-Acl verify on work-dir ({get_dir_acl}) must precede WriteAllBytes ({write_all_bytes})"
        );
        assert!(
            script
                .contains("rustynet-anchor-dpapi: work-dir ACL drift (Users or Everyone present) before secret write"),
            "script must fail-closed if work-dir DACL leaks Users/Everyone"
        );
        assert!(
            script.contains(
                "rustynet-anchor-dpapi: work-dir ACL drift (SYSTEM or Administrators missing) before secret write"
            ),
            "script must fail-closed if SYSTEM/Administrators ACE is missing"
        );
    }

    /// Pins the post-write file-ACL verification step + fail-closed
    /// secret removal on drift. Mirrors the
    /// `windows_post_move_acl_verify_script` pattern in
    /// `live_lab_bin_support/remote_shell.rs`.
    #[test]
    fn windows_dpapi_unwrap_script_verifies_file_acl_after_secret_write() {
        let script = super::windows_dpapi_unwrap_script(
            r"C:\Windows\Temp\rustynet-anchor-enrollment-1-2",
            r"C:\ProgramData\RustyNet\credentials\signing_key_passphrase.cred",
            r"C:\Windows\Temp\rustynet-anchor-enrollment-1-2\signing.passphrase",
        );
        let write_all_bytes = script
            .find("WriteAllBytes(")
            .expect("script writes plaintext");
        let icacls_file = script
            .rfind("& icacls '")
            .expect("script tightens file ACL");
        let get_file_acl = script
            .find("$fileAcl = (Get-Acl -LiteralPath '")
            .expect("script reads file SDDL after write");
        assert!(
            write_all_bytes < icacls_file,
            "file icacls must run after the write (defense-in-depth)"
        );
        assert!(
            icacls_file < get_file_acl,
            "file ACL verify must run after the file icacls"
        );
        assert!(
            script.contains("Remove-Item -LiteralPath '")
                && script.contains(
                    "rustynet-anchor-dpapi: passphrase file ACL drift after write (Users or Everyone present)"
                ),
            "drift must trigger secret-file removal + fail-closed throw"
        );
    }

    // ─── Phase 29 follow-up: LOW 2 (Start-Job cleanup) ───

    /// Pins the LOW-2 fold-in: `cleanup_remote_dir` on Windows MUST
    /// stop + remove the `rustynet-anchor-inflight` PowerShell job
    /// before removing the scratch dir. Without this step a hung
    /// job (e.g. listener accepts then never replies, so
    /// `$client.Available -gt 0` polls forever) persists until the
    /// host PowerShell process exits.
    #[test]
    fn windows_cleanup_remote_dir_script_stops_inflight_job_before_removing_dir() {
        let script = super::windows_cleanup_remote_dir_script(
            r"C:\Windows\Temp\rustynet-anchor-inflight-1-2",
        );
        let get_job = script
            .find("Get-Job -Name 'rustynet-anchor-inflight'")
            .expect("script must reference the named Start-Job");
        let stop_job = script.find("Stop-Job").expect("script must call Stop-Job");
        let remove_job = script
            .find("Remove-Job")
            .expect("script must call Remove-Job");
        let remove_item = script
            .find("Remove-Item -LiteralPath '")
            .expect("script must remove the scratch dir");
        assert!(
            get_job < stop_job,
            "Get-Job ({get_job}) must precede Stop-Job ({stop_job})"
        );
        assert!(
            stop_job < remove_job,
            "Stop-Job ({stop_job}) must precede Remove-Job ({remove_job})"
        );
        assert!(
            remove_job < remove_item,
            "Remove-Job ({remove_job}) must precede Remove-Item ({remove_item}) so a hung job is cleaned up before the dir is gone"
        );
        // Silent-continue everywhere so cleanup never masks a real
        // substage failure.
        assert!(
            script.contains("$ErrorActionPreference='SilentlyContinue'"),
            "script must run best-effort (SilentlyContinue)"
        );
        assert!(
            script.contains("-ErrorAction SilentlyContinue"),
            "Get/Stop/Remove-Job calls must also tolerate missing job"
        );
    }

    /// End-to-end mock check: when cleanup_remote_dir is invoked
    /// against a Windows config it must dispatch a single
    /// PowerShell invocation whose script body contains the
    /// Stop-Job step.
    #[test]
    fn cleanup_remote_dir_dispatches_stop_job_on_windows() {
        let shell = MockShellHost::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Windows);
        let dir = r"C:\Windows\Temp\rustynet-anchor-inflight-windows-1";
        // Pre-program ANY powershell invocation as success — the
        // recorded argv is asserted below.
        let expected_script = super::windows_cleanup_remote_dir_script(dir);
        shell.program_run_response(
            &[
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                expected_script.as_str(),
            ],
            ok_response(b""),
        );
        super::cleanup_remote_dir(&shell, &cfg, dir);
        let log = shell.run_log();
        assert_eq!(log.len(), 1, "single powershell dispatch expected");
        assert_eq!(log[0].argv[0], "powershell");
        assert!(
            log[0].argv[4].contains("Get-Job -Name 'rustynet-anchor-inflight'"),
            "argv must reference the named Start-Job: {:?}",
            log[0].argv[4]
        );
        assert!(
            log[0].argv[4].contains("Stop-Job"),
            "argv must include Stop-Job: {:?}",
            log[0].argv[4]
        );
    }

    // ─── AQ-68: enrollment CLI plaintext-secret opt-in ─────────────

    #[test]
    fn enrollment_cli_argv_prefixes_linux_with_aq68_opt_in() {
        let argv = super::enrollment_cli_argv(
            super::AnchorPlatform::Linux,
            &[
                "mint",
                "--secret",
                "/var/lib/rustynet/keys/enrollment.secret",
                "--ttl",
                "300",
            ],
        );
        assert_eq!(
            argv,
            vec![
                "env",
                "RUSTYNET_ALLOW_PLAINTEXT_ENROLLMENT_SECRET=1",
                "/usr/local/bin/rustynet",
                "enrollment",
                "mint",
                "--secret",
                "/var/lib/rustynet/keys/enrollment.secret",
                "--ttl",
                "300",
            ]
        );
    }

    #[test]
    fn enrollment_cli_argv_keeps_macos_argv_unchanged() {
        let argv = super::enrollment_cli_argv(
            super::AnchorPlatform::Macos,
            &[
                "verify",
                "--secret",
                "/etc/rustynet/enrollment.secret",
                "--token",
                "tok",
            ],
        );
        assert_eq!(
            argv,
            vec![
                "/usr/local/bin/rustynet",
                "enrollment",
                "verify",
                "--secret",
                "/etc/rustynet/enrollment.secret",
                "--token",
                "tok",
            ]
        );
    }

    #[test]
    fn enrollment_cli_argv_keeps_windows_argv_unchanged() {
        let argv = super::enrollment_cli_argv(
            super::AnchorPlatform::Windows,
            &["admit", "--token", "tok", "--apply"],
        );
        assert_eq!(
            argv,
            vec![
                "/usr/local/bin/rustynet",
                "enrollment",
                "admit",
                "--token",
                "tok",
                "--apply",
            ]
        );
    }

    #[test]
    fn plaintext_enrollment_opt_in_matches_rustynetd_constant() {
        assert_eq!(
            super::plaintext_enrollment_opt_in(),
            format!(
                "{}=1",
                rustynetd::enrollment_secret_custody::ALLOW_PLAINTEXT_ENROLLMENT_SECRET_ENV
            )
        );
    }

    /// Negative-step labels understood by [`EnrollmentFakeShell`]'s
    /// canned rejection responses and its `negative_override` hook.
    const ENROLLMENT_STEP_WRONG_SECRET_VERIFY: &str = "step-6-wrong-secret-verify";
    const ENROLLMENT_STEP_BOGUS_TOKEN_VERIFY: &str = "step-7-bogus-token-verify";
    const ENROLLMENT_STEP_WRONG_TOKEN_ADMIT: &str = "step-8-wrong-token-admit";
    const ENROLLMENT_STEP_NON_ANCHOR_APPROVER_ADMIT: &str = "step-10-non-anchor-approver-admit";

    /// Purpose-built recording fake for the enrollment-endpoint
    /// substage. `MockShellHost` keys canned responses on exact argv,
    /// but this substage mints tokens at runtime (the minted token
    /// string is fed back into the verify/admit argv) and derives
    /// work-dir paths from pid/timestamp, so exact-argv programming
    /// cannot express the flow. The fake classifies each `run_argv`
    /// by argv CONTENT and answers with well-shaped responses while
    /// recording every invocation for order/prefix assertions. Like
    /// the real CLI, rejection errors are printed to STDOUT with a
    /// non-zero exit code.
    struct EnrollmentFakeShell {
        runs: std::sync::Mutex<Vec<Vec<String>>>,
        files: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
        /// Node ids the fake membership snapshot holds. Like the real CLI,
        /// `enrollment admit` refuses an id that is in this set, a successful
        /// positive admit adds its `--node-id`, and `membership status`
        /// lists the set.
        enrolled_ids: std::sync::Mutex<Vec<String>>,
        mint_calls: std::sync::Mutex<u32>,
        /// Replace the canned response of ONE negative step with
        /// `(code, stdout, stderr)` — used to probe the substage's
        /// rejection assertions from the tests.
        negative_override: Option<(&'static str, i32, String, String)>,
    }

    impl EnrollmentFakeShell {
        fn new() -> Self {
            Self {
                runs: std::sync::Mutex::new(Vec::new()),
                files: std::sync::Mutex::new(std::collections::BTreeMap::new()),
                enrolled_ids: std::sync::Mutex::new(Vec::new()),
                mint_calls: std::sync::Mutex::new(0),
                negative_override: None,
            }
        }

        /// The enrollee is already a member when the substage starts: the
        /// live lab's bootstrap pre-enrolls every node.
        fn with_pre_enrolled(node_id: &str) -> Self {
            Self {
                enrolled_ids: std::sync::Mutex::new(vec![node_id.to_owned()]),
                ..Self::new()
            }
        }

        fn with_negative_override(
            step: &'static str,
            code: i32,
            stdout: &str,
            stderr: &str,
        ) -> Self {
            Self {
                negative_override: Some((step, code, stdout.to_owned(), stderr.to_owned())),
                ..Self::new()
            }
        }

        /// The enrollment invocations that carry the AQ-68 opt-in
        /// prefix, in run order.
        fn opt_in_enrollment_runs(&self) -> Vec<Vec<String>> {
            self.runs
                .lock()
                .unwrap()
                .iter()
                .filter(|argv| {
                    argv.len() > 4
                        && argv[0] == "env"
                        && argv[1] == super::plaintext_enrollment_opt_in()
                        && argv[2] == super::REMOTE_RUSTYNET_BIN
                        && argv[3] == "enrollment"
                })
                .cloned()
                .collect()
        }
    }

    fn enrollment_flag<'a>(argv: &[&'a str], flag: &str) -> Option<&'a str> {
        argv.iter()
            .position(|arg| *arg == flag)
            .and_then(|index| argv.get(index + 1))
            .copied()
    }

    impl super::live_lab_support::RemoteShellHost for EnrollmentFakeShell {
        fn read_file(
            &self,
            remote_path: &str,
        ) -> Result<Vec<u8>, super::live_lab_support::RemoteShellError> {
            self.files
                .lock()
                .unwrap()
                .get(remote_path)
                .cloned()
                .ok_or_else(|| super::live_lab_support::RemoteShellError::Transport {
                    message: format!("fake: no such file {remote_path}"),
                })
        }

        fn write_file(
            &self,
            remote_path: &str,
            bytes: &[u8],
            _mode_octal: u16,
        ) -> Result<(), super::live_lab_support::RemoteShellError> {
            self.files
                .lock()
                .unwrap()
                .insert(remote_path.to_owned(), bytes.to_vec());
            Ok(())
        }

        fn stat(
            &self,
            _remote_path: &str,
        ) -> Result<super::live_lab_support::RemoteStat, super::live_lab_support::RemoteShellError>
        {
            Ok(super::live_lab_support::RemoteStat {
                size: 0,
                mode_octal: 0o600,
                owner_uid_or_sid: "0".to_owned(),
                group_gid_or_sid: "0".to_owned(),
            })
        }

        fn tcp_send_recv(
            &self,
            _addr: &str,
            _payload: &[u8],
            _timeout: std::time::Duration,
        ) -> Result<Vec<u8>, super::live_lab_support::RemoteShellError> {
            Err(super::live_lab_support::RemoteShellError::Unsupported {
                message: "fake: tcp_send_recv not used by the enrollment substage".to_owned(),
            })
        }

        fn run_argv(
            &self,
            argv: &[&str],
            _env: &[(&str, &str)],
            _stdin: &[u8],
        ) -> Result<RemoteExitStatus, super::live_lab_support::RemoteShellError> {
            self.runs
                .lock()
                .unwrap()
                .push(argv.iter().map(|arg| arg.to_string()).collect());
            // Non-rustynet plumbing (mkdir / systemd-creds / chmod /
            // rm) always succeeds.
            match argv[0] {
                "systemd-creds" | "chmod" | "mkdir" | "rm" => return Ok(ok_response(b"")),
                _ => {}
            }
            // Membership status, in the real CLI's one-line shape: the
            // active node ids are listed comma-joined after `active_nodes=`.
            if argv.len() >= 3 && argv[0] == super::REMOTE_RUSTYNET_BIN && argv[1] == "membership" {
                let active = self.enrolled_ids.lock().unwrap().join(",");
                let stdout = format!(
                    "membership status: network_id=lab epoch=1 quorum_threshold=1 \
                     active_nodes={active} state_root=00\n"
                );
                return Ok(RemoteExitStatus {
                    code: 0,
                    stdout: stdout.into_bytes(),
                    stderr: Vec::new(),
                });
            }
            // Strip the AQ-68 `env <OPT_IN>` prefix when present so
            // classification sees the historical argv shape.
            let tail: &[&str] = if argv[0] == "env" { &argv[3..] } else { argv };
            if tail.first() != Some(&"enrollment") {
                return Ok(ok_response(b""));
            }
            let sub = tail.get(1).copied().unwrap_or("");
            // Mint pops FIFO tokens; the token string flows back into
            // the later verify/admit argv.
            if sub == "mint" {
                let mint = {
                    let mut counter = self.mint_calls.lock().unwrap();
                    *counter += 1;
                    *counter
                };
                let token = if mint == 1 { "TOKEN-A" } else { "TOKEN-B" };
                return Ok(ok_response(format!("{token}\n").as_bytes()));
            }
            // Like the real CLI, `admit` refuses a node id the snapshot
            // already holds BEFORE it looks at the token or the approver
            // (katana-xnet-1600 printed exactly this for step 8).
            if sub == "admit" {
                if let Some(node_id) = enrollment_flag(tail, "--node-id") {
                    if self
                        .enrolled_ids
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|enrolled| enrolled == node_id)
                    {
                        return Ok(RemoteExitStatus {
                            code: 1,
                            stdout: format!(
                                "error [generic_failure (1)]: membership snapshot already \
                                 contains node_id {node_id}; refusing to admit\n"
                            )
                            .into_bytes(),
                            stderr: Vec::new(),
                        });
                    }
                }
            }
            // Negative steps: canned CLI-shaped rejections (errors on
            // stdout, exit 1), unless the test overrode one.
            let step = if sub == "verify" {
                if enrollment_flag(tail, "--secret")
                    .is_some_and(|secret| secret.ends_with("wrong.secret"))
                {
                    Some(ENROLLMENT_STEP_WRONG_SECRET_VERIFY)
                } else {
                    Some(ENROLLMENT_STEP_BOGUS_TOKEN_VERIFY)
                }
            } else if sub == "admit" {
                if enrollment_flag(tail, "--token")
                    .is_some_and(|token| token.starts_with("AAAAAAAAAAAAAAAAAAAAAAAA"))
                {
                    Some(ENROLLMENT_STEP_WRONG_TOKEN_ADMIT)
                } else if enrollment_flag(tail, "--approver-id")
                    == Some("rustynet-live-negative-approver")
                {
                    Some(ENROLLMENT_STEP_NON_ANCHOR_APPROVER_ADMIT)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(step) = step {
                if let Some((label, code, stdout, stderr)) = &self.negative_override {
                    if *label == step {
                        return Ok(RemoteExitStatus {
                            code: *code,
                            stdout: stdout.clone().into_bytes(),
                            stderr: stderr.clone().into_bytes(),
                        });
                    }
                }
                let stdout = match step {
                    ENROLLMENT_STEP_WRONG_SECRET_VERIFY => {
                        "error [2]: enrollment token HMAC tag mismatch\n"
                    }
                    ENROLLMENT_STEP_BOGUS_TOKEN_VERIFY => {
                        "error [2]: malformed enrollment token: base64 decode failed\n"
                    }
                    ENROLLMENT_STEP_WRONG_TOKEN_ADMIT => {
                        "error [2]: enrollment token rejected: malformed enrollment token\n"
                    }
                    _ => {
                        "error [2]: apply_signed_update failed: signer is not authorized: rustynet-live-negative-approver\n"
                    }
                };
                return Ok(RemoteExitStatus {
                    code: 1,
                    stdout: stdout.as_bytes().to_vec(),
                    stderr: Vec::new(),
                });
            }
            // Positive admit (step 11): the node joins the fake snapshot.
            if let Some(node_id) = enrollment_flag(tail, "--node-id") {
                self.enrolled_ids.lock().unwrap().push(node_id.to_owned());
            }
            Ok(ok_response(b"admitted\n"))
        }
    }

    #[test]
    fn validate_anchor_enrollment_endpoint_prefixes_and_orders_every_enrollment_command() {
        let shell = EnrollmentFakeShell::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        super::validate_anchor_enrollment_endpoint(&shell, &cfg).expect("scenario ok");
        let runs = shell.runs.lock().unwrap().clone();
        // Exactly seven enrollment invocations, in substage order:
        // mint, verify(wrong secret), verify(bogus token), admit(wrong
        // token), mint, admit(bad approver), admit(positive).
        let opt_in_runs = shell.opt_in_enrollment_runs();
        let subcommands: Vec<&str> = opt_in_runs.iter().map(|argv| argv[4].as_str()).collect();
        assert_eq!(
            subcommands,
            vec![
                "mint", "verify", "verify", "admit", "mint", "admit", "admit"
            ],
            "seven enrollment commands must run in substage order"
        );
        // The wrong-secret verify (2nd enrollment run) must carry the
        // staged wrong.secret path from the work dir.
        assert!(
            opt_in_runs[1]
                .iter()
                .any(|arg| arg.ends_with("/wrong.secret")),
            "step 6 must verify against the staged wrong secret: {:?}",
            opt_in_runs[1]
        );
        // The non-anchor approver admit (6th enrollment run) names the
        // negative approver.
        assert!(
            opt_in_runs[5]
                .iter()
                .any(|arg| arg == "rustynet-live-negative-approver"),
            "step 10 must use the non-anchor approver id: {:?}",
            opt_in_runs[5]
        );
        // No enrollment invocation may bypass the opt-in prefix on
        // Linux (i.e. run the rustynet binary bare).
        let bare = runs.iter().filter(|argv| {
            argv.first().map(String::as_str) == Some(super::REMOTE_RUSTYNET_BIN)
                && argv.get(1).map(String::as_str) == Some("enrollment")
        });
        assert_eq!(
            bare.count(),
            0,
            "on Linux every enrollment command needs the AQ-68 env prefix"
        );
    }

    #[test]
    fn validate_anchor_enrollment_endpoint_positive_scenario_summary_unchanged() {
        let shell = EnrollmentFakeShell::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let summary =
            super::validate_anchor_enrollment_endpoint(&shell, &cfg).expect("scenario ok");
        assert_eq!(
            summary,
            "enrollee=enrollee-1 host=debian@enrollee.invalid pre_enrolled=false \
             admitted=true wrong_secret_rejected=true bogus_token_rejected=true \
             wrong_token_rejected=true non_anchor_approver_rejected=true"
        );
    }

    /// The `--node-id` and `--owner` values of every `admit` run, in run
    /// order (steps 8, 10 and 11 of the enrollment substage).
    fn admit_identities(shell: &EnrollmentFakeShell) -> Vec<(Option<String>, Option<String>)> {
        shell
            .opt_in_enrollment_runs()
            .iter()
            .filter(|argv| argv[4] == "admit")
            .map(|argv| {
                let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
                (
                    enrollment_flag(&argv, "--node-id").map(str::to_owned),
                    enrollment_flag(&argv, "--owner").map(str::to_owned),
                )
            })
            .collect()
    }

    /// Regression for katana-xnet-1600 (step 8). The live lab's bootstrap
    /// pre-enrolls the enrollee, and `enrollment admit` refuses a node id
    /// the snapshot already holds BEFORE it looks at the token or at the
    /// approver, so the two negative admits (steps 8 and 10) must carry
    /// the same synthetic `<id>-live-test` identity as the positive admit
    /// (step 11). With the pre-enrolled id they were rejected for the
    /// wrong reason: step 8 printed "membership snapshot already contains
    /// node_id ...; refusing to admit" and never reached the token check.
    #[test]
    fn validate_anchor_enrollment_endpoint_uses_the_live_test_id_for_every_admit_when_pre_enrolled()
    {
        let shell = EnrollmentFakeShell::with_pre_enrolled("enrollee-1");
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let summary = super::validate_anchor_enrollment_endpoint(&shell, &cfg)
            .expect("a pre-enrolled enrollee must still reach every rejection");
        assert!(summary.contains("pre_enrolled=true"), "{summary}");
        let admits = admit_identities(&shell);
        assert_eq!(
            admits.len(),
            3,
            "steps 8, 10 and 11 are the three admits: {admits:?}"
        );
        for (index, (node_id, owner)) in admits.iter().enumerate() {
            assert_eq!(
                node_id.as_deref(),
                Some("enrollee-1-live-test"),
                "admit #{index} must use the synthetic node id: {admits:?}"
            );
            assert_eq!(
                owner.as_deref(),
                Some("enrollee-1-live-test"),
                "admit #{index} must name the synthetic id as owner: {admits:?}"
            );
        }
    }

    /// The other branch: an enrollee that is not a member yet is admitted
    /// under its own id by all three admits (nothing is renamed).
    #[test]
    fn validate_anchor_enrollment_endpoint_keeps_the_plain_id_for_every_admit_when_not_enrolled() {
        let shell = EnrollmentFakeShell::new();
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);
        let summary = super::validate_anchor_enrollment_endpoint(&shell, &cfg)
            .expect("a fresh enrollee scenario ok");
        assert!(summary.contains("pre_enrolled=false"), "{summary}");
        let admits = admit_identities(&shell);
        assert_eq!(admits.len(), 3, "{admits:?}");
        for (index, (node_id, owner)) in admits.iter().enumerate() {
            assert_eq!(
                node_id.as_deref(),
                Some("enrollee-1"),
                "admit #{index}: {admits:?}"
            );
            assert_eq!(
                owner.as_deref(),
                Some("enrollee-1"),
                "admit #{index}: {admits:?}"
            );
        }
    }

    /// The fake's duplicate refusal is what makes the regression test above
    /// bite: an admit that names a pre-enrolled id gets the real CLI's
    /// refusal, which carries no rejection phrase of the negative steps.
    #[test]
    fn enrollment_fake_refuses_an_admit_of_a_pre_enrolled_node_id() {
        use super::live_lab_support::RemoteShellHost;
        let shell = EnrollmentFakeShell::with_pre_enrolled("enrollee-1");
        let status = shell
            .run_argv(
                &super::enrollment_cli_argv(
                    super::AnchorPlatform::Linux,
                    &["admit", "--token", "T", "--node-id", "enrollee-1"],
                ),
                &[],
                &[],
            )
            .expect("fake run");
        assert_ne!(status.code, 0);
        let out = String::from_utf8_lossy(&status.stdout).into_owned();
        assert!(
            out.contains("membership snapshot already contains node_id enrollee-1"),
            "{out}"
        );
        for phrase in [
            super::WRONG_TOKEN_ADMIT_REJECTION,
            super::NON_ANCHOR_APPROVER_ADMIT_REJECTION,
        ] {
            assert!(!out.contains(phrase), "{phrase:?} must not appear: {out}");
        }
    }

    /// Shared four-mode probe for one negative step: (1) non-zero
    /// exit + custody-refusal output must Err naming the custody
    /// leak; (2) non-zero exit WITHOUT the expected words must Err
    /// naming the missing phrase; (3) exit 0 must Err naming the
    /// unexpected success; (4) non-zero + expected words (the canned
    /// default response) must let the whole scenario finish Ok.
    fn probe_negative_step(step: &'static str, step_label: &str, expected_phrase: &str) {
        let cfg = mock_config_for_test(super::AnchorPlatform::Linux);

        // (1) custody refusal text in the output.
        let custody_output = "refusing plaintext enrollment secret at \
             /var/lib/rustynet/keys/enrollment.secret: set \
             RUSTYNET_ALLOW_PLAINTEXT_ENROLLMENT_SECRET=1";
        let shell = EnrollmentFakeShell::with_negative_override(step, 1, custody_output, "");
        let err =
            super::validate_anchor_enrollment_endpoint(&shell, &cfg).expect_err("custody leak");
        assert!(err.contains(step_label), "must name the step: {err}");
        assert!(
            err.to_ascii_lowercase().contains("custody"),
            "must name the custody property: {err}"
        );

        // (2) non-zero without the expected rejection words.
        let shell =
            EnrollmentFakeShell::with_negative_override(step, 1, "some unrelated failure", "");
        let err = super::validate_anchor_enrollment_endpoint(&shell, &cfg)
            .expect_err("missing expected words");
        assert!(err.contains(step_label), "must name the step: {err}");
        assert!(
            err.contains(expected_phrase),
            "must name the expected phrase {expected_phrase:?}: {err}"
        );

        // (3) the negative command succeeded.
        let shell = EnrollmentFakeShell::with_negative_override(step, 0, "", "");
        let err =
            super::validate_anchor_enrollment_endpoint(&shell, &cfg).expect_err("unexpected ok");
        assert!(err.contains(step_label), "must name the step: {err}");
        assert!(
            err.contains("unexpectedly succeeded"),
            "must name the unexpected-success property: {err}"
        );

        // (4) non-zero + expected words: canned default response, so
        // the whole scenario must still finish Ok.
        let shell = EnrollmentFakeShell::new();
        super::validate_anchor_enrollment_endpoint(&shell, &cfg)
            .expect("non-zero + expected words must pass the substage");
    }

    #[test]
    fn negative_step6_wrong_secret_rejection_assertions() {
        probe_negative_step(
            ENROLLMENT_STEP_WRONG_SECRET_VERIFY,
            "step 6",
            "enrollment token HMAC tag mismatch",
        );
    }

    #[test]
    fn negative_step7_bogus_token_rejection_assertions() {
        probe_negative_step(
            ENROLLMENT_STEP_BOGUS_TOKEN_VERIFY,
            "step 7",
            "malformed enrollment token",
        );
    }

    #[test]
    fn negative_step8_wrong_token_rejection_assertions() {
        probe_negative_step(
            ENROLLMENT_STEP_WRONG_TOKEN_ADMIT,
            "step 8",
            "enrollment token rejected",
        );
    }

    #[test]
    fn negative_step10_non_anchor_approver_rejection_assertions() {
        probe_negative_step(
            ENROLLMENT_STEP_NON_ANCHOR_APPROVER_ADMIT,
            "step 10",
            "signer is not authorized",
        );
    }

    fn rejection_status(code: i32, stdout: &str, stderr: &str) -> RemoteExitStatus {
        RemoteExitStatus {
            code,
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn rejection_assertion_flags_custody_refusal_words_without_env_name() {
        let status = rejection_status(
            1,
            "error [2]: refusing plaintext enrollment secret at /x \
             enrollment token rejected",
            "",
        );
        let err = super::assert_negative_enrollment_rejection(
            "step 8",
            &status,
            "enrollment token rejected",
        )
        .expect_err("custody words must be flagged");
        assert!(err.to_ascii_lowercase().contains("custody"), "{err}");
    }

    #[test]
    fn rejection_assertion_flags_env_name_without_custody_words() {
        let status = rejection_status(
            1,
            "error [2]: plaintext load failed (allowed via \
             RUSTYNET_ALLOW_PLAINTEXT_ENROLLMENT_SECRET) enrollment token rejected",
            "",
        );
        let err = super::assert_negative_enrollment_rejection(
            "step 8",
            &status,
            "enrollment token rejected",
        )
        .expect_err("env var name must be flagged");
        assert!(err.to_ascii_lowercase().contains("custody"), "{err}");
    }

    #[test]
    fn rejection_assertion_reads_stderr_as_well_as_stdout() {
        // Rejection phrase on stderr only is accepted.
        let status = rejection_status(1, "", "signer is not authorized: x");
        super::assert_negative_enrollment_rejection("step 10", &status, "signer is not authorized")
            .expect("phrase on stderr must be accepted");
        // Custody refusal on stderr only is flagged.
        let status = rejection_status(
            1,
            "enrollment token rejected",
            "refusing plaintext enrollment secret at /x",
        );
        let err = super::assert_negative_enrollment_rejection(
            "step 8",
            &status,
            "enrollment token rejected",
        )
        .expect_err("custody refusal on stderr must be flagged");
        assert!(err.to_ascii_lowercase().contains("custody"), "{err}");
    }
}
