#![allow(dead_code)]
//! Cross-OS role-validation primitives for the standard orchestrator.
//!
//! Each submodule folds a formerly Linux-only role-lifecycle test bin
//! into a platform-agnostic check driven through the orchestrator's
//! hardened [`RemoteShellHost`](crate::vm_lab::orchestrator::remote_shell)
//! seam, so the standard orchestrator's role-validation stages run the
//! same proof on Linux, macOS, and Windows.
//!
//! The `anchor` submodule validates the anchor capability-advertisement
//! surface (cross-OS); `relay` validates the relay service lifecycle.

pub mod admin_issue;
pub mod anchor;
pub mod authenticode;
pub mod blind_exit;
pub mod blind_exit_dataplane;
pub mod dns_failclosed;
pub mod exit_demotion_residue;
pub mod exit_dns_failclosed;
pub mod exit_egress_leak_witness;
pub mod exit_nat_lifecycle;
pub mod gossip_convergence;
pub mod identity_challenge;
pub mod ipv6_leak;
pub mod key_custody;
pub mod mesh_status;
pub mod peer_direct_not_via_exit;
pub mod relay;
pub mod runtime_acls;
pub mod secrets_not_in_logs_eval;
pub mod security_audit;
pub mod service_hardening;
pub mod signed_state_rollback_eval;

use crate::vm_lab::orchestrator::remote_shell::RemoteShellHost;

/// Shared fail-closed exit-status gate for the `<platform>-*-check`
/// role-validation wrappers: a non-zero daemon exit must fail the check even
/// when stdout still parses as a report. If the evaluator rejects the report,
/// its error (the drift reasons) surfaces — that is the more actionable
/// message; a non-zero exit with a PASSING report is unproducible by the real
/// producer, so it fails with an explicit exit-status message instead of
/// being forgiven.
pub(crate) fn require_daemon_success(
    exit_code: i32,
    subcommand: &str,
    alias: &str,
    stdout: &str,
    evaluate: impl FnOnce(&str) -> Result<String, String>,
) -> Result<(), String> {
    if exit_code == 0 {
        return evaluate(stdout).map(|_| ());
    }
    match evaluate(stdout) {
        Err(eval_err) => Err(format!(
            "`{subcommand}` on {alias} exited non-zero (code {exit_code}; the daemon uses \
             exit 78 to signal drift): {eval_err}"
        )),
        Ok(_) => Err(format!(
            "`{subcommand}` on {alias} exited non-zero (code {exit_code}) while emitting a \
             passing report; failing closed"
        )),
    }
}

/// Discover exactly one generation-rotated nftables table (`prefix<N>`) in a
/// fixed family. Zero tables makes active-state proof vacuous; multiple tables
/// means stale security-sensitive residue. Both fail closed.
pub(crate) fn discover_single_generated_nft_table(
    shell: &dyn RemoteShellHost,
    family: &str,
    prefix: &str,
    label: &str,
) -> Result<String, String> {
    let out = shell
        .run_argv(&["sudo", "-n", "nft", "list", "tables"], &[], &[])
        .map_err(|err| format!("discover {label} failed: {err}"))?;
    if out.code != 0 {
        return Err(format!(
            "discover {label} exited {}; refusing vacuous proof",
            out.code
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut tables: Vec<String> = stdout
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next() != Some("table") || fields.next() != Some(family) {
                return None;
            }
            let name = fields.next()?;
            let generation = name.strip_prefix(prefix)?;
            if generation.is_empty() || !generation.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(name.to_owned())
        })
        .collect();
    tables.sort();
    tables.dedup();
    match tables.as_slice() {
        [table] => Ok(table.clone()),
        [] => Err(format!(
            "active node has no generation-rotated {label}; anti-vacuous guard failed"
        )),
        _ => Err(format!(
            "active node has multiple generation-rotated {label} tables (residual state): {}",
            tables.join(", ")
        )),
    }
}

/// Detect the default egress interface from `ip route show default`.
pub(super) fn detect_linux_egress_interface(shell: &dyn RemoteShellHost) -> Result<String, String> {
    let out = shell
        .run_argv(&["ip", "route", "show", "default"], &[], &[])
        .map_err(|err| format!("failed to query default route for egress interface: {err}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(pos) = parts.iter().position(|p| *p == "dev")
            && let Some(iface) = parts.get(pos + 1)
        {
            return Ok(iface.to_string());
        }
    }
    Err("default egress interface not found in `ip route show default` output".to_owned())
}

#[cfg(test)]
mod generated_nft_table_tests {
    use super::*;
    use crate::vm_lab::orchestrator::remote_shell::{MockShellHost, RemoteExitStatus};

    fn exit_ok(stdout: &str) -> RemoteExitStatus {
        RemoteExitStatus {
            code: 0,
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    #[test]
    fn discovers_exact_family_prefix_and_numeric_generation() {
        let mock = MockShellHost::new();
        let argv = ["sudo", "-n", "nft", "list", "tables"];
        mock.program_run_response(
            &argv,
            exit_ok(
                "table inet rustynet_g12_dns\ntable inet rustynet_g12\n\
                 table ip rustynet_nat_g12\n",
            ),
        );
        assert_eq!(
            discover_single_generated_nft_table(&mock, "inet", "rustynet_g", "killswitch",)
                .unwrap(),
            "rustynet_g12"
        );
    }

    #[test]
    fn rejects_zero_or_multiple_matches() {
        let argv = ["sudo", "-n", "nft", "list", "tables"];
        let none = MockShellHost::new();
        none.program_run_response(&argv, exit_ok("table inet rustynet_boot\n"));
        assert!(discover_single_generated_nft_table(&none, "ip", "rustynet_nat_g", "NAT").is_err());

        let multiple = MockShellHost::new();
        multiple.program_run_response(
            &argv,
            exit_ok("table ip rustynet_nat_g2\ntable ip rustynet_nat_g9\n"),
        );
        let err = discover_single_generated_nft_table(&multiple, "ip", "rustynet_nat_g", "NAT")
            .unwrap_err();
        assert!(err.contains("multiple") && err.contains("residual state"));
    }

    fn require_daemon_success_drift_evaluate(report: &str) -> Result<String, String> {
        if report.contains("overall_ok\": false") {
            Err(format!("drift detected in {report}"))
        } else {
            Ok(format!("accepted {report}"))
        }
    }

    // Mutation targeted: without the exit-code gate the evaluator's Ok would
    // return success for a daemon that exited non-zero while claiming a
    // passing report.
    #[test]
    fn require_daemon_success_rejects_non_zero_exit_with_passing_report() {
        let err = require_daemon_success(3, "linux-key-custody-check", "deb-1", "clean", |s| {
            require_daemon_success_drift_evaluate(s)
        })
        .expect_err("a non-zero exit with a passing report must fail closed");
        assert!(
            err.contains("exited non-zero (code 3)") && err.contains("passing report"),
            "should name the exit code and the passing report, got: {err}"
        );
    }

    // Mutation targeted: without the drift-surfacing branch the drift report
    // (evaluator error) would be replaced by a generic exit-status message,
    // losing the actionable reasons.
    #[test]
    fn require_daemon_success_surfaces_drift_reasons_with_exit_code_note() {
        let dirty_report = r#"{"overall_ok": false}"#;
        let err =
            require_daemon_success(78, "linux-key-custody-check", "deb-1", dirty_report, |s| {
                require_daemon_success_drift_evaluate(s)
            })
            .expect_err("a non-zero exit with a failing report must surface the drift");
        assert!(
            err.contains("exited non-zero (code 78; the daemon uses exit 78 to signal drift)")
                && err.contains("drift detected in"),
            "should name the exit code, the drift taxonomy, and the drift reason, got: {err}"
        );
    }
}
