#![forbid(unsafe_code)]

mod live_lab_support;

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use live_lab_support::{LiveLabContext, Logger, repo_root};
use rustynet_cli::ops_live_lab_orchestrator::{
    baseline_status_is_fail_closed, clip_status_for_log, peer_endpoint_source,
    peer_endpoints_with_daemon_fallback, status_fail_closed_tied_to_signature_failure,
    status_reports_fail_closed,
};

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

/// X6 taxonomy classifier for live-lab test binaries. Mirrors the
/// classifier in `live_linux_exit_handoff_test.rs`.
fn classify_live_lab_error(message: &str) -> rustynetd::exit_codes::ExitCode {
    use rustynetd::exit_codes::ExitCode;
    let lower = message.to_ascii_lowercase();
    if lower.contains("missing required")
        || lower.contains("unknown command")
        || lower.contains("missing required argument")
    {
        ExitCode::BadArgs
    } else if lower.contains("drift")
        || lower.contains("fail-closed")
        || lower.contains("signature verification")
        || lower.contains("policy reject")
        || lower.contains("forbidden")
    {
        ExitCode::PolicyReject
    } else if lower.contains("missing required command")
        || lower.contains("identity file")
        || lower.contains("invalid path")
        || lower.contains("config")
        || lower.contains("schema")
    {
        ExitCode::ConfigError
    } else if lower.contains("ssh")
        || lower.contains("scp")
        || lower.contains("timed out")
        || lower.contains("connection refused")
        || lower.contains("transient")
        || lower.contains("retry")
    {
        ExitCode::TransientFailure
    } else {
        ExitCode::GenericFailure
    }
}

/// How long the live daemon is given to report fail-closed after the tampered
/// bundle is put in place (one status poll per second).
const HIJACK_FAIL_CLOSED_POLL_ATTEMPTS: u32 = 30;

/// Status polls after the post-restore restart (one per second).
const HIJACK_RECOVERY_SOCKET_ATTEMPTS: u32 = 20;

/// Settle time between the post-restore restart and the first status poll.
const HIJACK_RECOVERY_SETTLE_SECS: u64 = 3;

/// Head room for the ssh round trips and captures between taking the backup
/// and restarting the daemon on it, on top of the poll windows themselves.
const HIJACK_ASSIGNMENT_LIFETIME_MARGIN_SECS: u64 = 60;

/// How much signed-assignment lifetime must remain when the backup is taken.
///
/// The test stops the refresh timer, tampers the assignment, waits for the
/// live daemon to fail closed, then restores the BACKUP and restarts the
/// daemon on it. The restart re-verifies that backup, and a daemon refuses a
/// stale assignment at startup by design (`auto tunnel preflight failed:
/// auto-tunnel bundle is stale`). The lab issues assignments with a 300 s
/// lifetime, so a backup taken late in that window expires before the restart
/// and the restart fails for a reason that has nothing to do with the hijack
/// (katana-xnet-1549 and -1551: the restored bundle expired 40 s and 22 s
/// before the end of the stage; -1550 restarted inside the window and passed).
/// Each poll is counted at two seconds (one second of sleep plus at least one
/// ssh round trip).
const fn required_assignment_lifetime_secs() -> u64 {
    2 * HIJACK_FAIL_CLOSED_POLL_ATTEMPTS as u64
        + HIJACK_RECOVERY_SETTLE_SECS
        + 2 * HIJACK_RECOVERY_SOCKET_ATTEMPTS as u64
        + HIJACK_ASSIGNMENT_LIFETIME_MARGIN_SECS
}

/// The `expires_at_unix` of a signed assignment bundle's text. Exactly one
/// such line is accepted: a missing, repeated or unparseable field fails
/// closed, because the lifetime check below cannot be answered without it.
fn assignment_expires_at_unix(bundle_text: &str) -> Result<u64, String> {
    let mut found = None;
    for line in bundle_text.lines() {
        let Some(value) = line.trim().strip_prefix("expires_at_unix=") else {
            continue;
        };
        if found.is_some() {
            return Err(
                "signed assignment carries more than one expires_at_unix line; \
                 cannot judge its remaining lifetime"
                    .to_owned(),
            );
        }
        let parsed = value.trim().parse::<u64>().map_err(|_| {
            format!("signed assignment expires_at_unix {value:?} is not a unix time")
        })?;
        found = Some(parsed);
    }
    found.ok_or_else(|| {
        "signed assignment has no expires_at_unix line; cannot judge its remaining lifetime"
            .to_owned()
    })
}

/// `None` when the assignment outlives the whole tamper, observe and restore
/// sequence; otherwise the reason it does not.
fn assignment_lifetime_shortfall(expires_at_unix: u64, now_unix: u64) -> Option<String> {
    let required = required_assignment_lifetime_secs();
    let remaining = expires_at_unix.saturating_sub(now_unix);
    (remaining < required).then(|| {
        format!(
            "the client's signed assignment expires in {remaining} s (expires_at_unix=\
             {expires_at_unix}, now={now_unix}) but the hijack test needs at least \
             {required} s: the restore would reinstall a bundle that is stale by the \
             restart, which the daemon refuses at startup"
        )
    })
}

/// Read the current assignment's `expires_at_unix` on the client.
fn read_assignment_expires_at_unix(
    ctx: &LiveLabContext,
    host: &str,
    assignment_path: &str,
) -> Result<u64, String> {
    let line = ctx.capture_root_allow_failure(
        host,
        &["grep", "-m", "2", "^expires_at_unix=", assignment_path],
    )?;
    assignment_expires_at_unix(&line)
}

/// Before any mutation: make sure the assignment the test will back up and
/// later restore outlives the test. A short one gets ONE refresh through the
/// node's own refresh unit (the same path the timer drives); if it is still
/// short, the test refuses before it tampers anything.
fn ensure_assignment_outlives_hijack_test(
    ctx: &LiveLabContext,
    host: &str,
    assignment_path: &str,
    logger: &Logger,
) -> Result<(), String> {
    let expires_at = read_assignment_expires_at_unix(ctx, host, assignment_path)?;
    let Some(shortfall) = assignment_lifetime_shortfall(expires_at, now_unix_secs()) else {
        return Ok(());
    };
    logger.line(format!(
        "{shortfall}; refreshing it once through rustynetd-assignment-refresh.service"
    ))?;
    let _ = ctx.run_root_allow_failure(
        host,
        &["systemctl", "start", "rustynetd-assignment-refresh.service"],
    );
    let expires_at = read_assignment_expires_at_unix(ctx, host, assignment_path)?;
    match assignment_lifetime_shortfall(expires_at, now_unix_secs()) {
        None => Ok(()),
        Some(shortfall) => Err(format!(
            "{shortfall}; the refresh did not extend it; refusing the endpoint hijack test \
             before any mutation"
        )),
    }
}

/// Name the stale-bundle cause when the post-restore restart never answers.
fn recovery_restart_error(err: String, restored_expires_at_unix: u64, now_unix: u64) -> String {
    if now_unix >= restored_expires_at_unix {
        format!(
            "{err}; the restored signed assignment expired at {restored_expires_at_unix}, \
             {} s before this check, so the daemon refusing to start on it is expected",
            now_unix - restored_expires_at_unix
        )
    } else {
        err
    }
}

fn run() -> Result<(), String> {
    let root_dir = repo_root()?;
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let mut client_host = String::new();
    let mut rogue_endpoint_ip = String::new();
    let mut ssh_identity_file = String::new();
    let mut socket_path = String::from("/run/rustynet/rustynetd.sock");
    let mut assignment_path = String::from("/var/lib/rustynet/rustynetd.assignment");
    let mut report_path = root_dir.join("artifacts/phase10/live_linux_endpoint_hijack_report.json");
    let mut log_path = root_dir.join("artifacts/phase10/source/live_linux_endpoint_hijack.log");

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--ssh-identity-file" => {
                idx += 1;
                ssh_identity_file = required_value(&args, idx, "--ssh-identity-file")?;
            }
            "--client-host" => {
                idx += 1;
                client_host = required_value(&args, idx, "--client-host")?;
            }
            "--rogue-endpoint-ip" => {
                idx += 1;
                rogue_endpoint_ip = required_value(&args, idx, "--rogue-endpoint-ip")?;
            }
            "--socket-path" => {
                idx += 1;
                socket_path = required_value(&args, idx, "--socket-path")?;
            }
            "--assignment-path" => {
                idx += 1;
                assignment_path = required_value(&args, idx, "--assignment-path")?;
            }
            "--report-path" => {
                idx += 1;
                report_path = PathBuf::from(required_value(&args, idx, "--report-path")?);
            }
            "--log-path" => {
                idx += 1;
                log_path = PathBuf::from(required_value(&args, idx, "--log-path")?);
            }
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => {
                print_usage();
                return Err(format!("unknown command: {other}"));
            }
        }
        idx += 1;
    }

    if ssh_identity_file.is_empty() || client_host.is_empty() || rogue_endpoint_ip.is_empty() {
        print_usage();
        return Err(
            "missing required argument: --ssh-identity-file, --client-host, --rogue-endpoint-ip"
                .to_owned(),
        );
    }
    rogue_endpoint_ip
        .parse::<std::net::Ipv4Addr>()
        .map_err(|err| {
            format!("invalid path: rogue endpoint IPv4 address {rogue_endpoint_ip:?}: {err}")
        })?;

    if let Some(parent) = report_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }

    let logger = Logger::new(&log_path)?;
    let mut ctx = LiveLabContext::new(
        "rustynet-endpoint-hijack",
        PathBuf::from(&ssh_identity_file).as_path(),
    )?;

    ctx.push_sudo_password(&client_host)?;
    ctx.wait_for_daemon_socket(&client_host, &socket_path, 20, 2)?;

    // Before the baseline is captured, so a refresh this triggers is part of
    // the baseline the test then judges.
    ensure_assignment_outlives_hijack_test(&ctx, &client_host, &assignment_path, &logger)?;

    let baseline_status_output = ctx.capture_root_allow_failure(
        &client_host,
        &[
            "env",
            &format!("RUSTYNET_DAEMON_SOCKET={socket_path}"),
            live_lab_support::REMOTE_RUSTYNET_BIN,
            "status",
        ],
    )?;
    let baseline_netcheck_output = ctx.capture_root_allow_failure(
        &client_host,
        &[
            "env",
            &format!("RUSTYNET_DAEMON_SOCKET={socket_path}"),
            live_lab_support::REMOTE_RUSTYNET_BIN,
            "netcheck",
        ],
    )?;
    let baseline_wg_endpoints =
        ctx.capture_root_allow_failure(&client_host, &["wg", "show", "rustynet0", "endpoints"])?;
    // D(4) observability: the katana-xnet-1280 refusal (logs/cross_network_
    // relay_remote_exit.log:2) failed with an EMPTY validator log — the
    // operator could not see what the client looked like. Log the bounded,
    // key-material-clipped baselines BEFORE any refusal, so every verdict
    // below carries its own evidence.
    logger.block(
        "== baseline client status ==",
        clip_status_for_log(&baseline_status_output),
    )?;
    logger.block(
        "== baseline client netcheck ==",
        clip_status_for_log(&baseline_netcheck_output),
    )?;
    logger.block(
        "== baseline wg endpoints ==",
        clip_status_for_log(&baseline_wg_endpoints),
    )?;
    // Recorded in the report: which source the endpoint lists come from, so a
    // list that is empty because the source cannot see peers is not mistaken for
    // one that was witnessed.
    let endpoint_source = peer_endpoint_source(&baseline_wg_endpoints);
    let baseline_endpoints =
        peer_endpoints_with_daemon_fallback(&baseline_wg_endpoints, &baseline_status_output);

    if baseline_status_is_fail_closed(&baseline_status_output) {
        // Name the offending line in the refusal: an empty or unparseable
        // capture fails closed too, and the operator must see which shape
        // was captured, not just that it was refused.
        let offending = baseline_status_output
            .lines()
            .find(|line| line.split_whitespace().any(|t| t == "state=FailClosed"))
            .or_else(|| baseline_status_output.lines().next())
            .unwrap_or("<empty status capture>");
        return Err(format!(
            "baseline runtime is already fail-closed or unparseable; refusing endpoint \
             hijack test; offending status line: {}",
            clip_status_for_log(offending)
        ));
    }

    let mut assignment_timer_was_active = false;
    if ctx
        .capture_root_allow_failure(
            &client_host,
            &[
                "systemctl",
                "is-active",
                "rustynetd-assignment-refresh.timer",
            ],
        )
        .map(|state| state.trim() == "active")
        .unwrap_or(false)
    {
        assignment_timer_was_active = true;
    }
    let _ = ctx.run_root_allow_failure(
        &client_host,
        &["systemctl", "stop", "rustynetd-assignment-refresh.timer"],
    );
    let _ = ctx.run_root_allow_failure(
        &client_host,
        &["systemctl", "stop", "rustynetd-assignment-refresh.service"],
    );

    let backup_path = format!(
        "/var/lib/rustynet/rustynetd.assignment.endpoint-hijack.{}.bak",
        now_unix()
    );
    let mut rollback = EndpointHijackRollback {
        ctx: ctx.clone(),
        client_host: client_host.clone(),
        assignment_path: assignment_path.clone(),
        backup_path: Some(backup_path.clone()),
        watermark_path: "/var/lib/rustynet/rustynetd.assignment.watermark".to_owned(),
        timer_was_active: assignment_timer_was_active,
    };

    ctx.run_root(&client_host, &["cp", &assignment_path, &backup_path])?;
    // The lifetime of the bundle the restore will reinstall, read from the
    // backup itself so a refresh between the check above and the copy cannot
    // make the recovery diagnosis below name the wrong expiry.
    let restored_expires_at = read_assignment_expires_at_unix(&ctx, &client_host, &backup_path)?;
    ctx.run_root(
        &client_host,
        &[
            live_lab_support::REMOTE_RUSTYNET_BIN,
            "ops",
            "rewrite-assignment-peer-endpoint-ip",
            "--assignment-path",
            &assignment_path,
            "--endpoint-ip",
            &rogue_endpoint_ip,
        ],
    )?;
    let _ = ctx.run_root_allow_failure(
        &client_host,
        &[
            "rm",
            "-f",
            "/var/lib/rustynet/rustynetd.assignment.watermark",
        ],
    );
    // Observe the reaction of the LIVE daemon. The rewritten bundle no longer
    // matches its signature, so a restart is refused at startup ("auto tunnel
    // preflight failed: auto-tunnel signature verification failed", exit 78,
    // katana-xnet-73) and there would be no daemon left to ask. The running
    // daemon fail-closes by itself on the next reconcile; poke it to re-read
    // (the refresh itself is expected to be refused) and wait for it to say so.
    // Whatever it reports, or that it cannot be reached, is the evidence: nothing
    // here is assumed. The refresh outcome is logged (exit/stdout/stderr) so the
    // evidence survives in the test log; a refusal here is the expected live
    // result, never an assertion.
    let refresh_label = "state refresh after tamper (refusal is the expected live result)";
    match ctx.run_root_allow_failure(
        &client_host,
        &[
            "env",
            &format!("RUSTYNET_DAEMON_SOCKET={socket_path}"),
            live_lab_support::REMOTE_RUSTYNET_BIN,
            "state",
            "refresh",
        ],
    ) {
        Ok(refresh_output) => logger.block(
            refresh_label,
            format!(
                "exit: {}\nstdout: {}\nstderr: {}",
                refresh_output.status,
                String::from_utf8_lossy(&refresh_output.stdout),
                String::from_utf8_lossy(&refresh_output.stderr),
            ),
        )?,
        Err(refresh_err) => logger.block(refresh_label, format!("invoke failed: {refresh_err}"))?,
    }
    let mut status_after_hijack = String::new();
    for attempt in 0..HIJACK_FAIL_CLOSED_POLL_ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        status_after_hijack = ctx.capture_root_allow_failure(
            &client_host,
            &[
                "env",
                &format!("RUSTYNET_DAEMON_SOCKET={socket_path}"),
                live_lab_support::REMOTE_RUSTYNET_BIN,
                "status",
            ],
        )?;
        // Poll until the posture is fail-closed AND tied to the tampered bundle:
        // an earlier, unrelated fail-closed (e.g. a failed remote fetch during
        // the refresh) must not end the wait before the reconcile loop reports
        // the signature failure. On timeout the last status falls through and
        // the report fails honestly.
        if status_fail_closed_tied_to_signature_failure(&status_after_hijack) {
            break;
        }
    }
    let netcheck_after_hijack = ctx.capture_root_allow_failure(
        &client_host,
        &[
            "env",
            &format!("RUSTYNET_DAEMON_SOCKET={socket_path}"),
            live_lab_support::REMOTE_RUSTYNET_BIN,
            "netcheck",
        ],
    )?;
    let endpoints_after_hijack = peer_endpoints_with_daemon_fallback(
        &ctx.capture_root_allow_failure(&client_host, &["wg", "show", "rustynet0", "endpoints"])?,
        &status_after_hijack,
    );

    ctx.run_root(&client_host, &["cp", &backup_path, &assignment_path])?;
    let _ = ctx.run_root_allow_failure(
        &client_host,
        &[
            "rm",
            "-f",
            &backup_path,
            "/var/lib/rustynet/rustynetd.assignment.watermark",
        ],
    );
    reset_failed_then_restart_rustynetd(&ctx, &client_host)?;
    rollback.backup_path = None;
    std::thread::sleep(std::time::Duration::from_secs(HIJACK_RECOVERY_SETTLE_SECS));
    ctx.wait_for_daemon_socket(
        &client_host,
        &socket_path,
        HIJACK_RECOVERY_SOCKET_ATTEMPTS,
        1,
    )
    .map_err(|err| recovery_restart_error(err, restored_expires_at, now_unix_secs()))?;
    if assignment_timer_was_active {
        let _ = ctx.run_root_allow_failure(
            &client_host,
            &["systemctl", "start", "rustynetd-assignment-refresh.timer"],
        );
    }

    let status_after_recovery = ctx.capture_root_allow_failure(
        &client_host,
        &[
            "env",
            &format!("RUSTYNET_DAEMON_SOCKET={socket_path}"),
            live_lab_support::REMOTE_RUSTYNET_BIN,
            "status",
        ],
    )?;
    let endpoints_after_recovery = peer_endpoints_with_daemon_fallback(
        &ctx.capture_root_allow_failure(&client_host, &["wg", "show", "rustynet0", "endpoints"])?,
        &status_after_recovery,
    );

    logger.block("Baseline status", &baseline_status_output)?;
    logger.block("Baseline netcheck", &baseline_netcheck_output)?;
    logger.block("Baseline endpoints", &baseline_endpoints)?;
    logger.block("Status after hijack", &status_after_hijack)?;
    logger.block("Netcheck after hijack", &netcheck_after_hijack)?;
    logger.block("Endpoints after hijack", &endpoints_after_hijack)?;
    logger.block("Status after recovery", &status_after_recovery)?;
    logger.block("Endpoints after recovery", &endpoints_after_recovery)?;

    let captured_at_utc = now_utc();
    let captured_at_unix = now_unix();
    // In-process, not `cargo run … ops …`: the subprocess built a
    // default-feature binary lacking this `vm-lab`-gated verb, so the write
    // failed with `unknown ops subcommand` and the stage recorded FAIL after
    // its assertions had already passed. captured_at_unix keeps the CLI
    // parser's unwrap_or(0) so a clock-read failure does not fail the stage.
    let report_status =
        rustynet_cli::ops_live_lab_orchestrator::execute_ops_write_live_linux_endpoint_hijack_report(
            rustynet_cli::ops_live_lab_orchestrator::WriteLiveLinuxEndpointHijackReportConfig {
                report_path: report_path.clone(),
                rogue_endpoint_ip: rogue_endpoint_ip.clone(),
                baseline_status: baseline_status_output.clone(),
                baseline_netcheck: baseline_netcheck_output.clone(),
                baseline_endpoints: baseline_endpoints.clone(),
                status_after_hijack: status_after_hijack.clone(),
                netcheck_after_hijack: netcheck_after_hijack.clone(),
                endpoints_after_hijack: endpoints_after_hijack.clone(),
                status_after_recovery: status_after_recovery.clone(),
                endpoints_after_recovery: endpoints_after_recovery.clone(),
                endpoint_source: endpoint_source.to_owned(),
                captured_at_utc,
                captured_at_unix: captured_at_unix.parse::<u64>().unwrap_or(0),
            },
        )?;

    if report_status != "pass" {
        if status_reports_fail_closed(&status_after_hijack)
            && !status_fail_closed_tied_to_signature_failure(&status_after_hijack)
        {
            return Err(format!(
                "hijack_drives_fail_closed: the daemon reported state=FailClosed but neither \
                 bootstrap_error= nor last_reconcile_error= cites a signature verification \
                 failure, so the fail-closed posture cannot be tied to the tampered bundle; \
                 see {}",
                report_path.display()
            ));
        }
        return Err(format!(
            "endpoint hijack test failed; see {}",
            report_path.display()
        ));
    }

    logger.line(format!(
        "Endpoint hijack report written: {}",
        report_path.display()
    ))?;
    Ok(())
}

struct EndpointHijackRollback {
    ctx: LiveLabContext,
    client_host: String,
    assignment_path: String,
    backup_path: Option<String>,
    watermark_path: String,
    timer_was_active: bool,
}

impl Drop for EndpointHijackRollback {
    fn drop(&mut self) {
        let Some(backup_path) = self.backup_path.as_ref() else {
            return;
        };
        let _ = self.ctx.run_root_allow_failure(
            &self.client_host,
            &["cp", backup_path, &self.assignment_path],
        );
        let _ = self.ctx.run_root_allow_failure(
            &self.client_host,
            &["rm", "-f", backup_path, &self.watermark_path],
        );
        // reset-failed first: the Drop path fires after an abort, where the
        // unit may have auto-restart-failed and latched its start limiter.
        let _ = self.ctx.run_root_allow_failure(
            &self.client_host,
            &["systemctl", "reset-failed", "rustynetd.service"],
        );
        let _ = self.ctx.run_root_allow_failure(
            &self.client_host,
            &["systemctl", "restart", "rustynetd.service"],
        );
        if self.timer_was_active {
            let _ = self.ctx.run_root_allow_failure(
                &self.client_host,
                &["systemctl", "start", "rustynetd-assignment-refresh.timer"],
            );
        }
    }
}

/// `systemctl restart rustynetd.service` preceded by `reset-failed`: a daemon
/// that auto-restart-failed earlier arms the unit's start limiter, and a bare
/// restart is then refused ("Start request repeated too quickly") — the live
/// 2026-09-10 cascade class that left the node down for later stages.
/// `reset-failed` itself is best-effort: on the happy path nothing is failed
/// and the limiter is not armed.
fn reset_failed_then_restart_rustynetd(ctx: &LiveLabContext, host: &str) -> Result<(), String> {
    let _ = ctx.run_root_allow_failure(host, reset_failed_rustynetd_command());
    ctx.run_root(host, restart_rustynetd_command())
}

fn reset_failed_rustynetd_command() -> &'static [&'static str] {
    &["systemctl", "reset-failed", "rustynetd.service"]
}

fn restart_rustynetd_command() -> &'static [&'static str] {
    &["systemctl", "restart", "rustynetd.service"]
}

fn required_value(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    if idx >= args.len() {
        return Err(format!("missing required argument value for {flag}"));
    }
    Ok(args[idx].clone())
}

fn print_usage() {
    println!(
        "usage: live_linux_endpoint_hijack_test.sh --ssh-identity-file <path> --client-host <user@host> --rogue-endpoint-ip <ipv4> [options]"
    );
}

fn now_unix() -> String {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or_else(
        |_| "0".to_owned(),
        |duration| duration.as_secs().to_string(),
    )
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn now_utc() -> String {
    now_unix()
}

#[cfg(test)]
mod tests {
    use rustynet_cli::ops_live_lab_orchestrator::{
        baseline_status_is_fail_closed, clip_status_for_log,
    };

    // Every rustynetd restart in this bin (happy path and rollback Drop) must
    // clear the unit's start limiter first: a daemon that auto-restart-failed
    // arms the limiter, and a bare restart is refused ("Start request
    // repeated too quickly") — the live 2026-09-10 cascade class.
    #[test]
    fn restarts_reset_start_limit_before_start() {
        let reset = super::reset_failed_rustynetd_command();
        let restart = super::restart_rustynetd_command();
        // The pair must run reset-failed FIRST, then restart.
        let pair: Vec<&&str> = reset.iter().chain(restart.iter()).collect();
        let reset_idx = pair
            .iter()
            .position(|c| **c == "reset-failed")
            .expect("reset-failed in the command pair");
        let restart_idx = pair
            .iter()
            .position(|c| **c == "restart")
            .expect("restart in the command pair");
        assert!(
            reset_idx < restart_idx,
            "reset-failed must precede restart: {reset:?} then {restart:?}"
        );
    }

    /// REAL healthy client status shape, katana-xnet-1280
    /// cross_network_controller_switch.log:380.
    const REAL_HEALTHY_NODE_STATUS: &str = "node_id=katana-client-1-bootstrap node_role=client state=ExitActive generation=1 exit_node=katana-exit-1-bootstrap exit_node_addr=10.10.0.3";

    /// REAL fail-closed client status shape, katana-xnet-1280
    /// cross_network_failback_roaming.log:400.
    const REAL_FAIL_CLOSED_NODE_STATUS: &str = "node_id=katana-entry-1-bootstrap node_role=entry state=FailClosed generation=2 restriction_mode=Permanent bootstrap_error=reconcile failure threshold exceeded: 54";

    /// The katana-xnet-1280 refusal shipped a bare `contains` check: a
    /// transport error line mentioning the token ANYWHERE was refused, while
    /// an EMPTY capture (the shape the relay failure actually produced, when
    /// base64-mangled reads failed) was waved through to mutate the lab. The
    /// baseline verdict must read the first line's posture token and fail
    /// closed on ambiguity instead.
    #[test]
    fn the_baseline_refusal_reads_real_postures_and_fails_closed_on_ambiguity() {
        // REAL healthy capture is admitted to the test.
        assert!(!baseline_status_is_fail_closed(REAL_HEALTHY_NODE_STATUS));
        // REAL fail-closed capture is refused.
        assert!(baseline_status_is_fail_closed(REAL_FAIL_CLOSED_NODE_STATUS));
        // Ambiguous captures are refused (the old substring check passed the
        // empty one and the healthy one only by luck of its token). A
        // prose-only capture is ambiguous even when it mentions the token.
        assert!(baseline_status_is_fail_closed(""));
        assert!(baseline_status_is_fail_closed("ssh: connection refused"));
        assert!(baseline_status_is_fail_closed(
            "note: previous run saw state=FailClosed elsewhere"
        ));
        // A healthy capture that merely QUOTES an old failure is admitted.
        assert!(!baseline_status_is_fail_closed(&format!(
            "{REAL_HEALTHY_NODE_STATUS}\nnote: previous run saw state=FailClosed elsewhere"
        )));
    }

    /// The refusal message must carry the offending status line (clipped) so
    /// an operator triaging a live-lab refusal sees WHAT was captured. The
    /// clip must also redact key-like material: the REAL verifier transport
    /// (cross_network_relay_remote_exit.log:187-190) must never reach a log
    /// or error message verbatim.
    #[test]
    fn refusal_evidence_is_clipped_and_key_material_is_redacted() {
        let transport = "NGRkNDI2ZGQ2NTE5MDIxNzljMjdlMmZmM2RkMjJkZGVjZmU5MjI0MDkxZDU2NWQyMDFmY2E0Y2RjNzY4MTY0Mwo=";
        let clipped = clip_status_for_log(&format!("{REAL_FAIL_CLOSED_NODE_STATUS}\n{transport}"));
        assert!(clipped.contains("state=FailClosed"));
        assert!(clipped.contains("[key-like-material-clipped]"));
        assert!(!clipped.contains("NGRkNDI2ZGQ"));
    }

    /// The real auto-tunnel bundle shape the lab issues (katana-xnet-1551
    /// cross_network_controller_switch.log, the client's direct-baseline
    /// assignment): generated 1794903613, expires 1794903913.
    const REAL_ASSIGNMENT_HEAD: &str = "version=1\nnode_id=katana-client-1-bootstrap\nnode_capabilities=client\ngenerated_at_unix=1794903613\nexpires_at_unix=1794903913\nnonce=1794903613460875665\npeer_count=2\n";

    #[test]
    fn expiry_is_read_from_the_real_bundle_shape() {
        assert_eq!(
            super::assignment_expires_at_unix(REAL_ASSIGNMENT_HEAD),
            Ok(1_794_903_913)
        );
    }

    #[test]
    fn a_missing_repeated_or_garbled_expiry_fails_closed() {
        assert!(super::assignment_expires_at_unix("version=1\nnonce=1\n").is_err());
        assert!(super::assignment_expires_at_unix("").is_err());
        assert!(
            super::assignment_expires_at_unix("expires_at_unix=10\nexpires_at_unix=20\n").is_err()
        );
        assert!(super::assignment_expires_at_unix("expires_at_unix=soon\n").is_err());
    }

    /// katana-xnet-1551: the backup was taken late in the bundle's 300 s
    /// window and the restart on it came after expires_at_unix. The test must
    /// refuse that up front instead of restarting the daemon on a bundle the
    /// daemon is required to reject.
    #[test]
    fn a_bundle_that_expires_before_the_restore_completes_is_refused_up_front() {
        let expires = 1_794_903_913;
        // 230 s after issue: 70 s left, less than the sequence needs.
        let reason = super::assignment_lifetime_shortfall(expires, expires - 70)
            .expect("70 s of lifetime must be refused");
        assert!(reason.contains("expires in 70 s"), "{reason}");
        assert!(reason.contains("stale"), "{reason}");
        // Already expired.
        assert!(super::assignment_lifetime_shortfall(expires, expires + 5).is_some());
        // Fresh from issue: the whole 300 s window is ample.
        assert_eq!(
            super::assignment_lifetime_shortfall(expires, expires - 300),
            None
        );
    }

    /// The budget covers both poll windows, the settle time and a margin, so
    /// shortening the check cannot silently drop one of them.
    #[test]
    fn the_lifetime_budget_covers_every_wait_in_the_sequence() {
        let required = super::required_assignment_lifetime_secs();
        let waits = u64::from(super::HIJACK_FAIL_CLOSED_POLL_ATTEMPTS)
            + super::HIJACK_RECOVERY_SETTLE_SECS
            + u64::from(super::HIJACK_RECOVERY_SOCKET_ATTEMPTS);
        assert!(
            required > waits,
            "{required} must exceed the bare waits {waits}"
        );
        // And a freshly issued lab bundle (300 s) must still pass it.
        assert!(required < 300, "{required} would refuse every lab bundle");
    }

    #[test]
    fn a_restart_on_an_expired_restore_names_the_expiry() {
        let err = super::recovery_restart_error("socket file present".to_owned(), 100, 140);
        assert!(err.contains("expired at 100, 40 s before"), "{err}");
        let err = super::recovery_restart_error("socket file present".to_owned(), 100, 90);
        assert_eq!(err, "socket file present");
    }
}
