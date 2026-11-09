//! Tests for the shared scenario contract: the fail-closed `Checks` ledger and
//! the `ScenarioOutcome` a scenario hands back to the stage.
//!
//! The remote-command helpers and `netcheck` predicates land with the first
//! scenario that drives a lab guest; they are deliberately absent here rather
//! than carried unused.

use super::*;

// ───────────────────────────── Checks ledger ─────────────────────────────

#[test]
fn an_unrecorded_check_reads_as_fail() {
    let checks = Checks::new();
    assert_eq!(checks.verdict("never_recorded"), Verdict::Fail);
    assert!(!checks.passed("never_recorded"));
}

#[test]
fn declare_seeds_the_fail_closed_default_and_fixes_report_order() {
    let mut checks = Checks::new();
    checks.declare(&["alpha", "beta", "gamma"]);
    assert_eq!(
        checks.as_report_args(),
        vec!["alpha=fail", "beta=fail", "gamma=fail"]
    );
}

#[test]
fn recording_upgrades_a_declared_check_in_place_without_reordering() {
    let mut checks = Checks::new();
    checks.declare(&["alpha", "beta", "gamma"]);
    checks.record("beta", Verdict::Pass);
    assert_eq!(
        checks.as_report_args(),
        vec!["alpha=fail", "beta=pass", "gamma=fail"]
    );
    assert_eq!(checks.len(), 3, "re-recording must not append a duplicate");
}

#[test]
fn recording_can_downgrade_a_check_back_to_fail() {
    let mut checks = Checks::new();
    checks.record("alpha", Verdict::Pass);
    checks.record("alpha", Verdict::Fail);
    assert!(!checks.passed("alpha"));
}

#[test]
fn all_passed_is_false_when_any_named_check_is_absent() {
    let mut checks = Checks::new();
    checks.record("alpha", Verdict::Pass);
    assert!(checks.all_passed(&["alpha"]));
    assert!(
        !checks.all_passed(&["alpha", "missing"]),
        "an absent check must not read as passing"
    );
}

#[test]
fn record_bool_maps_false_to_fail() {
    let mut checks = Checks::new();
    checks.record_bool("alpha", false);
    checks.record_bool("beta", true);
    assert_eq!(checks.as_report_args(), vec!["alpha=fail", "beta=pass"]);
}

// ───────────────────────────── outcomes ─────────────────────────────

#[test]
fn a_failed_outcome_carries_the_summary_and_is_not_a_pass() {
    let mut checks = Checks::new();
    checks.declare(&["alpha"]);
    let outcome = ScenarioOutcome::failed(checks, "something did not pass");
    assert!(!outcome.is_pass());
    assert_eq!(outcome.failure_summary, "something did not pass");
}

#[test]
fn a_passing_outcome_has_an_empty_summary() {
    let outcome = ScenarioOutcome::passed(Checks::new());
    assert!(outcome.is_pass());
    assert_eq!(outcome.failure_summary, "");
}

// ───────────────────── remote command failure text ─────────────────────

/// The `rustynet` CLI prints `error [code]: ...` on STDOUT. A message built from
/// stderr alone read "failed on the remote host: " with nothing after it, which
/// hid the real `apply-role-coupling` failure of every cross-network failback
/// run from katana-xnet-60 to -150.
#[test]
fn a_failed_remote_command_reports_the_cli_error_that_lands_on_stdout() {
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;
    let cli_error = "error [generic_failure (1)]: forced local assignment refresh failed: \
                     systemctl start rustynetd-assignment-refresh.service failed with status exit status: 1";
    let runner = MockLeafRunner {
        fail_on: vec![0],
        stdout_for: vec![(0, format!("{cli_error}\n  hint: unclassified failure\n"))],
        ..MockLeafRunner::default()
    };
    let err = capture_root(&runner, &["rustynet", "ops", "apply-role-coupling"])
        .expect_err("a non-zero exit must fail closed");
    assert!(
        err.contains("forced local assignment refresh failed"),
        "the CLI's stdout error must reach the stage message: {err}"
    );
    assert!(!err.ends_with("failed on the remote host: "), "{err}");
}

#[test]
fn a_failed_remote_command_keeps_stderr_and_marks_total_silence() {
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;
    let with_stderr = MockLeafRunner {
        fail_on: vec![0],
        failure_stderr: "ssh: connect to host failed\n".to_owned(),
        ..MockLeafRunner::default()
    };
    let err = capture_root(&with_stderr, &["true"]).expect_err("must fail");
    assert!(err.ends_with("ssh: connect to host failed"), "{err}");

    let silent = MockLeafRunner {
        fail_on: vec![0],
        ..MockLeafRunner::default()
    };
    let err = capture_root(&silent, &["true"]).expect_err("must fail");
    assert!(err.contains("no output on stdout or stderr"), "{err}");

    // Both streams: stderr first, stdout appended and clipped.
    let long_stdout = "x".repeat(5_000);
    let both = MockLeafRunner {
        fail_on: vec![0],
        failure_stderr: "boom".to_owned(),
        stdout_for: vec![(0, long_stdout)],
        ..MockLeafRunner::default()
    };
    let err = capture_root(&both, &["true"]).expect_err("must fail");
    assert!(err.contains("boom (stdout: xxx"), "{err}");
    assert!(err.ends_with("...)"), "a long stdout is clipped: {err}");
    assert!(err.len() < 1_500, "stdout must be capped: {}", err.len());
}

// ─────────────────────── netcheck health predicates ───────────────────────

#[test]
fn signed_state_is_unhealthy_when_the_positive_clause_is_absent() {
    // The trap this predicate exists to avoid: a netcheck line that simply
    // omits `traversal_error` satisfies every NEGATIVE clause (no alarm state
    // is critical/error/missing) while proving nothing at all. Absence must not
    // read as health.
    assert!(!signed_state_healthy("path_mode=direct_active"));
    assert!(!signed_state_healthy(
        "traversal_alarm_state=ok dns_alarm_state=ok"
    ));
    assert!(signed_state_healthy(
        "traversal_alarm_state=ok dns_alarm_state=ok traversal_error=none"
    ));
}

#[test]
fn signed_state_is_unhealthy_for_every_bad_alarm_state() {
    for state in ["critical", "error", "missing"] {
        for field in ["traversal_alarm_state", "dns_alarm_state"] {
            let line = format!("{field}={state} traversal_error=none");
            assert!(
                !signed_state_healthy(&line),
                "{field}={state} must not read as healthy"
            );
        }
    }
}

#[test]
fn a_proven_path_needs_both_the_mode_and_the_liveness_proof() {
    // `path_mode` alone is the daemon's INTENT; only `path_live_proven=true`
    // says traffic actually crossed. Accepting the first without the second is
    // the whole failure this suite exists to catch.
    assert!(!path_proven_direct("path_mode=direct_active"));
    assert!(!path_proven_direct("path_live_proven=true"));
    assert!(path_proven_direct(
        "path_mode=direct_active path_live_proven=true"
    ));
    assert!(!path_proven_relay(
        "path_mode=direct_active path_live_proven=true"
    ));
}

#[test]
fn a_relay_path_needs_a_live_session_on_top_of_a_proven_relay_path() {
    // The relay scenario requires three independent clauses. `relay_active` is
    // the daemon's choice, `path_live_proven` says a path was proven, and only
    // `relay_session_state=live` says the relay session itself is carrying
    // traffic. A session that is merely negotiating satisfies the first two.
    let negotiating = "path_mode=relay_active path_live_proven=true relay_session_state=pending";
    assert!(path_proven_relay(negotiating));
    assert!(
        !relay_session_live(negotiating),
        "a pending relay session must not read as live"
    );

    let live = "path_mode=relay_active path_live_proven=true relay_session_state=live";
    assert!(path_proven_relay(live) && relay_session_live(live));

    // An omitted field is not a live session.
    assert!(!relay_session_live(
        "path_mode=relay_active path_live_proven=true"
    ));
}

#[test]
fn the_two_remote_exit_scenarios_agree_on_their_shared_check_names() {
    // Both reports carry the same two bypass conclusions and the same topology
    // heuristic. If one scenario renamed its check, the cross-network report
    // validator would start reading a field the other never writes.
    for shared in [
        "remote_exit_no_underlay_leak",
        "remote_exit_server_ip_bypass_is_narrow",
        "cross_network_topology_heuristic",
        "no_plaintext_passphrase_files",
        "client_route_via_rustynet0",
    ] {
        assert!(
            direct_remote_exit::CHECKS.contains(&shared),
            "direct remote exit must emit {shared}"
        );
        assert!(
            relay_remote_exit::CHECKS.contains(&shared),
            "relay remote exit must emit {shared}"
        );
    }
}

#[test]
fn each_remote_exit_scenario_leads_its_report_with_its_own_aggregate() {
    // The report spec's `required_checks` reads the aggregate first, so the
    // emission order is load-bearing rather than cosmetic.
    assert_eq!(
        direct_remote_exit::CHECKS.first(),
        Some(&"direct_remote_exit_success")
    );
    assert_eq!(
        relay_remote_exit::CHECKS.first(),
        Some(&"relay_remote_exit_success")
    );
}

// ─────────────────────── provisioning helpers ───────────────────────

#[test]
fn remote_src_dir_matches_the_shell_for_root_and_for_a_normal_user() {
    assert_eq!(
        provisioning::remote_src_dir("root").expect("root is a valid user"),
        "/root/Rustynet"
    );
    assert_eq!(
        provisioning::remote_src_dir("debian").expect("debian is a valid user"),
        "/home/debian/Rustynet"
    );
}

#[test]
fn remote_src_dir_refuses_a_user_that_would_escape_the_path() {
    // The value becomes a `--src-dir` argument; a separator or an
    // option-looking value would change which directory is enforced.
    for bad in ["../root", "a/b", "-oProxyCommand=x", ""] {
        assert!(
            provisioning::remote_src_dir(bad).is_err(),
            "{bad:?} must be rejected before it reaches argv"
        );
    }
}

// ───────────────── direct remote-exit bypass aggregation ─────────────────

fn bypass(values: &[&str]) -> remote_exit_common::BypassVerdicts {
    let owned: Vec<String> = values.iter().map(|value| (*value).to_owned()).collect();
    remote_exit_common::bypass_verdicts(&owned)
}

#[test]
fn both_bypass_conclusions_hold_when_every_check_passed() {
    let verdicts = bypass(&["pass", "pass", "pass", "pass"]);
    assert!(verdicts.no_underlay_leak);
    assert!(verdicts.bypass_is_narrow);
}

#[test]
fn the_shared_service_block_check_gates_both_conclusions() {
    // Index 1 (`probe_service_blocked_from_client`) appears in both
    // conjunctions, so losing it must lose both — that is what distinguishes
    // "traffic uses the tunnel" from "traffic can ONLY use the tunnel".
    let verdicts = bypass(&["pass", "fail", "pass", "pass"]);
    assert!(!verdicts.no_underlay_leak);
    assert!(!verdicts.bypass_is_narrow);
}

#[test]
fn the_two_bypass_conclusions_are_independent_where_they_do_not_overlap() {
    // A leaking route (index 0) is not the same finding as a broad bypass.
    let leaking = bypass(&["fail", "pass", "pass", "pass"]);
    assert!(!leaking.no_underlay_leak);
    assert!(leaking.bypass_is_narrow);

    // ...and a broad bypass (index 3) is not the same finding as a leak.
    let broad = bypass(&["pass", "pass", "pass", "fail"]);
    assert!(broad.no_underlay_leak);
    assert!(!broad.bypass_is_narrow);
}

#[test]
fn a_truncated_bypass_report_cannot_produce_a_pass() {
    // A report carrying fewer checks than were asked for must read every
    // missing index as fail, never as absent-and-therefore-fine.
    for truncated in [
        vec!["pass"],
        vec!["pass", "pass"],
        vec!["pass", "pass", "pass"],
    ] {
        let verdicts = bypass(&truncated);
        assert!(
            !verdicts.bypass_is_narrow,
            "{truncated:?} must not prove a narrow bypass"
        );
    }
    assert!(!bypass(&[]).no_underlay_leak);
}

// ───────────────────── backend-neutral endpoint capture ─────────────────────

#[test]
fn wg_show_endpoints_parser_accepts_the_tab_and_space_spellings() {
    // The spelling the kernel tool actually prints: `<pubkey>\t<host:port>`.
    assert_eq!(
        parse_wg_show_endpoints(
            "AbCdEf0123=\t192.168.0.10:51820\n0123456789=\t192.168.0.11:51820\n"
        ),
        vec!["192.168.0.10:51820", "192.168.0.11:51820"]
    );
    // A whitespace-separated spelling stays readable.
    assert_eq!(
        parse_wg_show_endpoints("key1 10.0.0.1:40000\nkey2 [2001:db8::1]:51820\n"),
        vec!["10.0.0.1:40000", "[2001:db8::1]:51820"]
    );
    // Empty/absent output contributes nothing — the caller fails named.
    assert!(parse_wg_show_endpoints("").is_empty());
    assert!(parse_wg_show_endpoints("key-without-endpoint\n\n").is_empty());
}

#[test]
fn daemon_managed_peer_endpoints_parser_reads_the_status_field() {
    // The daemon status line spelling: `node_id/addr:port` joined by `+`,
    // with `node_id/none` for a peer without an endpoint.
    let status_line = "node_id=client-1 node_role=client managed_peer_endpoints_error=none \
managed_peer_endpoints=exit-1/192.168.0.20:51820+relay-1/192.168.0.21:40001 path_mode=direct_active";
    assert_eq!(
        parse_daemon_managed_peer_endpoints(status_line),
        vec!["192.168.0.20:51820", "192.168.0.21:40001"]
    );
    // `none` entries and a wholly-empty field contribute nothing.
    assert_eq!(
        parse_daemon_managed_peer_endpoints("managed_peer_endpoints=exit-1/none+relay-1/none"),
        Vec::<String>::new()
    );
    assert!(
        parse_daemon_managed_peer_endpoints("managed_peer_endpoints=none path_mode=x").is_empty()
    );
    assert!(parse_daemon_managed_peer_endpoints("node_id=only").is_empty());
    // The `_error` sibling field must never be mistaken for the data field.
    assert!(parse_daemon_managed_peer_endpoints("managed_peer_endpoints_error=boom").is_empty());
}

#[test]
fn capture_peer_endpoints_falls_back_to_the_daemon_when_wg_yields_none() {
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    // A userspace-boringtun guest: `wg show` prints nothing (or the tool is
    // absent → non-zero exit, tolerated), but the daemon status line names
    // the endpoints.
    let runner = MockLeafRunner {
        stdout_by_match: vec![(
            "status".to_owned(),
            "node_id=c managed_peer_endpoints=exit-1/10.0.0.9:51820".to_owned(),
        )],
        ..MockLeafRunner::default()
    };
    let endpoints = capture_peer_endpoints(&runner).expect("daemon fallback must supply endpoints");
    assert_eq!(endpoints, "10.0.0.9:51820");
}

#[test]
fn capture_peer_endpoints_errors_named_when_neither_source_yields_endpoints() {
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    // Both sources answer successfully but carry no endpoints: the helper
    // must return a NAMED error, never an empty capture.
    let runner = MockLeafRunner::default();
    let err = capture_peer_endpoints(&runner).expect_err("empty capture must be a named error");
    assert!(err.contains("peer endpoints unavailable"), "{err}");
    assert!(err.contains("wg show rustynet0 endpoints"), "{err}");
    assert!(err.contains("managed_peer_endpoints"), "{err}");
}

// `wg show` renders a peer without an endpoint as `(none)`; it must not be
// mistaken for an endpoint (review XNETREV).
#[test]
fn parse_wg_show_endpoints_drops_none_placeholders() {
    let out = "AAAA=\t(none)\nBBBB=\t203.0.113.7:51820\n";
    assert_eq!(
        super::parse_wg_show_endpoints(out),
        vec!["203.0.113.7:51820".to_owned()]
    );
}

// ───────────────────── daemon-socket readiness wait ─────────────────────
//
// katana-xnet-148: after `systemctl restart` the OLD socket file lingers on
// disk until the new daemon binds, so a `test -S`-only wait passes while the
// next IPC call dies with `connect … failed: Connection refused`. The wait
// must therefore ROUND-TRIP `rustynet status` through the socket, under ONE
// shared attempts budget.

use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

fn readiness_argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

fn readiness_status_call_count(runner: &MockLeafRunner) -> usize {
    runner
        .recorded()
        .iter()
        .filter(|argv| argv.iter().any(|part| part == "status"))
        .count()
}

/// Exact argv pins: the cheap `test -S` file check first, then the IPC round
/// trip `timeout 15 env RUSTYNET_DAEMON_SOCKET=<socket> <binary> status`
/// (guest coreutils `timeout` bounds one round trip; the runner sudo-wraps
/// every root argv like it wraps all the others).
#[test]
fn daemon_socket_wait_probes_the_file_then_round_trips_status() {
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    let runner = MockLeafRunner::default();
    wait_for_daemon_socket_with(&runner, 2, std::time::Duration::ZERO)
        .expect("an always-answering daemon must pass the wait");
    assert_eq!(
        runner.recorded(),
        vec![
            readiness_argv(&["sudo", "-n", "test", "-S", DAEMON_SOCKET]),
            readiness_argv(&[
                "sudo",
                "-n",
                "timeout",
                "15",
                "env",
                "RUSTYNET_DAEMON_SOCKET=/run/rustynet/rustynetd.sock",
                "rustynet",
                "status",
            ]),
        ],
        "file probe then timeout-bounded status round trip, exactly one of each on the happy path"
    );
}

/// Stale-socket window: the file is present from the first probe, but the
/// first two status round trips hit Connection refused; the third succeeds —
/// the wait must return Ok on exactly that probe, not restart the budget.
#[test]
fn daemon_socket_wait_succeeds_once_the_daemon_answers_status() {
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    let runner = MockLeafRunner {
        fail_on: vec![1, 3],
        failure_stderr: "connect /run/rustynet/rustynetd.sock failed: Connection refused"
            .to_owned(),
        ..MockLeafRunner::default()
    };
    wait_for_daemon_socket_with(&runner, 4, std::time::Duration::ZERO)
        .expect("the daemon answers on the third status probe");
    assert_eq!(
        runner.recorded().len(),
        6,
        "three file probes + three status round trips, one shared budget"
    );
    assert_eq!(
        readiness_status_call_count(&runner),
        3,
        "the status round trip must run every iteration until it succeeds"
    );
}

/// A daemon that never answers must exhaust the ONE shared budget (exactly
/// `attempts` round trips, not `attempts` per stage) and the error must name
/// the status stage, the budget, and carry the guest's stderr.
#[test]
fn daemon_socket_wait_names_the_status_stage_when_the_daemon_never_answers() {
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    let runner = MockLeafRunner {
        fail_on: vec![1, 3, 5],
        failure_stderr: "connect /run/rustynet/rustynetd.sock failed: Connection refused"
            .to_owned(),
        ..MockLeafRunner::default()
    };
    let err = wait_for_daemon_socket_with(&runner, 3, std::time::Duration::ZERO)
        .expect_err("a daemon that never answers must fail the wait");
    assert!(
        err.contains("socket file present but the daemon did not answer status"),
        "the failed stage must be named: {err}"
    );
    assert!(
        err.contains("after 3 attempts"),
        "the attempts budget must be named: {err}"
    );
    assert!(
        err.contains("Connection refused"),
        "the guest's own stderr must be carried: {err}"
    );
    assert_eq!(
        runner.recorded().len(),
        6,
        "one shared budget: 3 file probes + 3 status round trips"
    );
    assert_eq!(readiness_status_call_count(&runner), 3);
}

/// While the socket file is absent no IPC round trip may be issued, and the
/// error must name the file stage.
#[test]
fn daemon_socket_wait_names_the_file_stage_and_skips_status_until_the_socket_appears() {
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    // The status probe never runs while the file is absent, so every call IS
    // a file probe: fail the first `attempts` calls outright.
    let runner = MockLeafRunner {
        fail_on: vec![0, 1, 2],
        failure_stderr: "test: /run/rustynet/rustynetd.sock: No such file or directory".to_owned(),
        ..MockLeafRunner::default()
    };
    let err = wait_for_daemon_socket_with(&runner, 3, std::time::Duration::ZERO)
        .expect_err("a socket that never appears must fail the wait");
    assert!(
        err.contains("socket file never appeared"),
        "the failed stage must be named: {err}"
    );
    assert!(
        err.contains("after 3 attempts"),
        "the attempts budget must be named: {err}"
    );
    assert_eq!(
        runner.recorded().len(),
        3,
        "only file probes run while the socket file is absent"
    );
    assert_eq!(
        readiness_status_call_count(&runner),
        0,
        "no IPC round trip may be issued while the socket file is absent"
    );
}

// ───────────────── entry-posture evidence (katana-xnet-1280 follow-up) ─────────────────

#[test]
fn filtered_entry_posture_journal_keeps_only_diagnostic_lines_and_caps_bytes() {
    let raw = concat!(
        "systemd[1]: Started rustynet daemon service\n",
        "daemon reconcile attempt 655 failed: threshold exceeded\n",
        "bypass route bookkeeping pinned 198.18.10.4 to rustynet-vx0\n",
        "kernel: route get verdict local 198.18.10.4 dev lo table local\n",
        "a noise line without any diagnostic keyword\n",
    );
    let kept = filtered_entry_posture_journal(raw, 4096);
    assert!(
        kept.contains("daemon reconcile attempt 655 failed"),
        "reconcile lines must be kept: {kept}"
    );
    assert!(
        kept.contains("bypass route bookkeeping"),
        "bypass lines must be kept: {kept}"
    );
    assert!(
        kept.contains("route get verdict local 198.18.10.4"),
        "route lines must be kept: {kept}"
    );
    assert!(
        !kept.contains("Started rustynet daemon"),
        "unrelated journal lines must be dropped: {kept}"
    );
    assert!(
        !kept.contains("noise line"),
        "unrelated journal lines must be dropped: {kept}"
    );

    let capped = filtered_entry_posture_journal(raw, 64);
    let marker_len = "...excerpt truncated at the byte cap...\n".len();
    assert!(
        capped.len() <= 64 + marker_len,
        "the excerpt must respect the byte cap ({} bytes): {capped}",
        capped.len()
    );
    assert!(
        capped.contains("truncated at the byte cap"),
        "a capped excerpt must say so: {capped}"
    );
}

#[test]
fn the_entry_posture_journal_keyword_list_is_pinned_to_the_diagnostic_surface() {
    // The reconcile/bypass/route surface is the review-pinned contract:
    // katana-xnet-1280's `ip route get ... local 198.18.10.4` verdict lived
    // in exactly these three journal families. Editing the list silently
    // widens or narrows the evidence artifact, so the list itself is pinned,
    // not just its behaviour.
    assert_eq!(
        ENTRY_POSTURE_JOURNAL_KEYWORDS,
        ["reconcile", "bypass", "route"]
    );
    for keyword in ENTRY_POSTURE_JOURNAL_KEYWORDS {
        let kept = filtered_entry_posture_journal(&format!("note {keyword} mid-line\n"), 4096);
        assert!(
            kept.contains(keyword),
            "a line carrying the pinned keyword {keyword} must be kept: {kept}"
        );
    }
    let dropped = filtered_entry_posture_journal("no diagnostic surface here\n", 4096);
    assert!(
        dropped.is_empty(),
        "a line without any pinned keyword must be dropped: {dropped}"
    );
}

#[test]
fn entry_posture_evidence_survives_total_transport_failure_and_still_writes() {
    use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::{
        HostCall, RecordingHost,
    };
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    // Every probe fails at the transport layer: the evidence artifact must
    // still be written, with every section marked unavailable — the capture
    // may never fail or change a verdict (katana-xnet-1280 follow-up).
    let entry_runner = MockLeafRunner {
        transport_error_on: (0..=16).collect(),
        ..MockLeafRunner::default()
    };
    let host = RecordingHost::default();
    let lab = provisioning::LabContext {
        ssh_identity_file: std::path::PathBuf::from("/tmp/rn-test-id_ed25519"),
        ssh_allow_cidrs: "192.168.122.0/24".to_owned(),
        artifact_dir: std::path::PathBuf::from("/tmp/rn-test-entry-posture-artifacts"),
        client_ssh_target: "user@client".to_owned(),
        exit_ssh_target: "user@exit".to_owned(),
        relay_ssh_target: Some("user@relay".to_owned()),
        probe_ssh_target: None,
        client_network_id: "net-client".to_owned(),
        exit_network_id: "net-exit".to_owned(),
        relay_network_id: Some("net-relay".to_owned()),
        client_src_dir: "/srv/rustynet-client".to_owned(),
        exit_src_dir: "/srv/rustynet-exit".to_owned(),
        relay_src_dir: Some("/srv/rustynet-relay".to_owned()),
        time_scale: provisioning::TimeScale::Collapsed,
    };
    let entry = ScenarioNode::new(&entry_runner, "katana-entry-1-bootstrap", "192.168.122.99");

    capture_entry_posture_evidence(
        &host,
        &lab,
        &entry,
        "198.18.10.4:4500",
        "minted_relay_spec",
        ENTRY_POSTURE_CAPTURE_ENFORCED,
    );

    let writes: Vec<(std::path::PathBuf, String)> = host
        .recorded()
        .into_iter()
        .filter_map(|call| match call {
            HostCall::WriteArtifact { path, contents } => Some((path, contents)),
            _ => None,
        })
        .collect();
    assert_eq!(writes.len(), 1, "exactly one evidence artifact: {writes:?}");
    let (path, contents) = &writes[0];
    let expected_enforced_name =
        format!("{ENTRY_POSTURE_EVIDENCE_FILE_PREFIX}{ENTRY_POSTURE_CAPTURE_ENFORCED}.txt");
    assert!(
        path.to_string_lossy()
            .ends_with(expected_enforced_name.as_str()),
        "artifact must be named after the capture point: {path:?}"
    );
    for needle in [
        "capture_point=relay_stage_enforced",
        "node_id=katana-entry-1-bootstrap",
        "## status",
        "## bundle_hashes",
        "## relay_candidate_lines_in_installed_traversal",
        "## route_get_towards_relay_transport",
        "## journal_recent_reconcile_bypass_route",
    ] {
        assert!(
            contents.contains(needle),
            "missing section {needle} in: {contents}"
        );
    }
    assert!(
        contents.matches("unavailable: ").count() >= 5,
        "every failed probe must be recorded as an unavailable section: {contents}"
    );
}

#[test]
fn entry_posture_evidence_write_failure_is_surfaced_as_a_note_not_swallowed() {
    use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::RecordingHost;
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    // Review note M5: the capture must never fail the scenario, but a failed
    // artifact write must reach the caller as a note naming the capture
    // point — the old `let _ =` discarded it silently.
    let entry_runner = MockLeafRunner::default();
    let mut host = RecordingHost::default();
    let lab = provisioning::LabContext {
        ssh_identity_file: std::path::PathBuf::from("/tmp/rn-test-id_ed25519"),
        ssh_allow_cidrs: "192.168.122.0/24".to_owned(),
        artifact_dir: std::path::PathBuf::from("/tmp/rn-test-entry-posture-artifacts"),
        client_ssh_target: "user@client".to_owned(),
        exit_ssh_target: "user@exit".to_owned(),
        relay_ssh_target: Some("user@relay".to_owned()),
        probe_ssh_target: None,
        client_network_id: "net-client".to_owned(),
        exit_network_id: "net-exit".to_owned(),
        relay_network_id: Some("net-relay".to_owned()),
        client_src_dir: "/srv/rustynet-client".to_owned(),
        exit_src_dir: "/srv/rustynet-exit".to_owned(),
        relay_src_dir: Some("/srv/rustynet-relay".to_owned()),
        time_scale: provisioning::TimeScale::Collapsed,
    };
    host.artifact_write_errors.push(lab.artifact(&format!(
        "{ENTRY_POSTURE_EVIDENCE_FILE_PREFIX}{ENTRY_POSTURE_CAPTURE_TRAVERSAL_INSTALLED}.txt"
    )));
    let entry = ScenarioNode::new(&entry_runner, "katana-entry-1-bootstrap", "192.168.122.99");

    let note = capture_entry_posture_evidence(
        &host,
        &lab,
        &entry,
        "198.18.10.4:4500",
        "minted_relay_spec",
        ENTRY_POSTURE_CAPTURE_TRAVERSAL_INSTALLED,
    );

    let note = note.expect("a failed evidence write must be surfaced as a note");
    assert!(
        note.contains("entry-posture evidence write failed at relay_stage_traversal_installed"),
        "the note must name the capture point: {note}"
    );
    assert!(
        note.contains("mock: cannot write"),
        "the underlying error must survive into the note: {note}"
    );
}

#[test]
fn entry_posture_evidence_records_probe_output_and_filters_the_journal() {
    use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::{
        HostCall, RecordingHost,
    };
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    // A journal run well past the excerpt byte cap: the evidence artifact
    // must stay bounded even when the guest's journal is not.
    let oversized_reconcile_run: String = (0..300)
        .map(|i| format!("daemon reconcile attempt {i} failed on the entry path\n"))
        .collect();
    let entry_runner = MockLeafRunner {
        stdout_by_match: vec![
            (
                "rustynet status".to_owned(),
                "node_id=katana-entry-1-bootstrap node_role=admin state=FailClosed \
                 restriction_mode=Permanent"
                    .to_owned(),
            ),
            (
                "sha256sum".to_owned(),
                "aaa111  /var/lib/rustynet/rustynetd.traversal\n\
                 bbb222  /var/lib/rustynet/rustynetd.assignment"
                    .to_owned(),
            ),
            (
                "grep relay".to_owned(),
                "type=relay relay_label=relay-local endpoint=198.18.10.4:4500".to_owned(),
            ),
            (
                "route get".to_owned(),
                "local 198.18.10.4 dev lo table local src 198.18.10.4".to_owned(),
            ),
            (
                "journalctl".to_owned(),
                concat!(
                    "systemd[1]: Started rustynet daemon service\n",
                    "daemon reconcile attempt 655 failed\n",
                    "noise without keywords\n",
                    "bypass route re-pinned to rustynet-vx0\n",
                )
                .to_owned()
                    + &oversized_reconcile_run,
            ),
        ],
        ..MockLeafRunner::default()
    };
    let host = RecordingHost::default();
    let lab = provisioning::LabContext {
        ssh_identity_file: std::path::PathBuf::from("/tmp/rn-test-id_ed25519"),
        ssh_allow_cidrs: "192.168.122.0/24".to_owned(),
        artifact_dir: std::path::PathBuf::from("/tmp/rn-test-entry-posture-artifacts"),
        client_ssh_target: "user@client".to_owned(),
        exit_ssh_target: "user@exit".to_owned(),
        relay_ssh_target: Some("user@relay".to_owned()),
        probe_ssh_target: None,
        client_network_id: "net-client".to_owned(),
        exit_network_id: "net-exit".to_owned(),
        relay_network_id: Some("net-relay".to_owned()),
        client_src_dir: "/srv/rustynet-client".to_owned(),
        exit_src_dir: "/srv/rustynet-exit".to_owned(),
        relay_src_dir: Some("/srv/rustynet-relay".to_owned()),
        time_scale: provisioning::TimeScale::Collapsed,
    };
    let entry = ScenarioNode::new(&entry_runner, "katana-entry-1-bootstrap", "192.168.122.99");

    capture_entry_posture_evidence(
        &host,
        &lab,
        &entry,
        "198.18.10.4:4500",
        "minted_relay_spec",
        ENTRY_POSTURE_CAPTURE_TRAVERSAL_INSTALLED,
    );

    let writes: Vec<(std::path::PathBuf, String)> = host
        .recorded()
        .into_iter()
        .filter_map(|call| match call {
            HostCall::WriteArtifact { path, contents } => Some((path, contents)),
            _ => None,
        })
        .collect();
    assert_eq!(writes.len(), 1, "exactly one evidence artifact: {writes:?}");
    let (path, contents) = &writes[0];
    assert_eq!(
        path.file_name().and_then(|name| name.to_str()),
        Some("cross_network_entry_posture_evidence_relay_stage_traversal_installed.txt"),
        "the evidence artifact basename is a pinned contract"
    );
    assert!(
        contents.contains("state=FailClosed"),
        "the daemon's own status line must be captured verbatim: {contents}"
    );
    assert!(
        contents.contains("aaa111  /var/lib/rustynet/rustynetd.traversal"),
        "bundle hashes must be captured: {contents}"
    );
    assert!(
        contents.contains("type=relay relay_label=relay-local"),
        "relay-candidate lines of the installed traversal must be captured: {contents}"
    );
    assert!(
        contents.contains("route get verdict") || contents.contains("local 198.18.10.4 dev lo"),
        "the kernel route decision must be captured: {contents}"
    );
    assert!(
        contents.contains("daemon reconcile attempt 655 failed"),
        "the journal excerpt must keep reconcile lines: {contents}"
    );
    assert!(
        contents.contains("bypass route re-pinned"),
        "the journal excerpt must keep bypass lines: {contents}"
    );
    assert!(
        !contents.contains("Started rustynet daemon service")
            && !contents.contains("noise without keywords"),
        "the journal excerpt must drop non-diagnostic lines: {contents}"
    );
    assert!(
        !contents.contains("unavailable: "),
        "a healthy transport must record no unavailable sections: {contents}"
    );
    // The journal excerpt is capped (ENTRY_POSTURE_JOURNAL_MAX_BYTES = 8 KiB):
    // a 12 KB diagnostic run must not blow the artifact past the cap plus the
    // other bounded sections' slack.
    assert!(
        contents.len() <= 10 * 1024,
        "the journal excerpt must stay bounded: {} bytes",
        contents.len()
    );
}

#[test]
fn the_entry_posture_journal_bounds_are_pinned_literals() {
    // Review note L3: the read bound and the excerpt byte cap are operator
    // contracts (the artifact must stay greppable, the guest read bounded),
    // not incidental numbers — pin both.
    assert_eq!(ENTRY_POSTURE_JOURNAL_MAX_LINES, 2000);
    assert_eq!(ENTRY_POSTURE_JOURNAL_MAX_BYTES, 8 * 1024);
}

#[test]
fn the_entry_posture_journal_strips_control_bytes_but_keeps_tabs() {
    // ANSI escapes, CR overwrites and DEL bytes must not survive into the
    // evidence artifact; a keyword behind an escape prefix must still be
    // found; tabs (the journalctl column separator) survive.
    let raw = "Nov 08 10:00:00 h rustynetd[1]: \u{1b}[31mreconcile\u{1b}[0m denied route=5\n\
               bypass\tchecker ready\n\
               route \u{7f}gate closed\n\
               over\u{0d}route written twice\n\
               unrelated noise\n";
    let kept = filtered_entry_posture_journal(raw, ENTRY_POSTURE_JOURNAL_MAX_BYTES);
    let lines: Vec<&str> = kept.lines().collect();
    assert_eq!(lines.len(), 4, "three diagnostic lines survive: {kept:?}");
    assert!(!kept.contains('\u{1b}'), "ANSI escapes stripped: {kept:?}");
    assert!(!kept.contains('\u{7f}'), "DEL bytes stripped: {kept:?}");
    assert!(!kept.contains('\u{0d}'), "CR stripped: {kept:?}");
    assert!(
        kept.contains("reconcile") && kept.contains("denied route=5"),
        "keyword behind an escape prefix still matched, cleaned: {kept:?}"
    );
    assert!(
        kept.contains("bypass\tchecker ready"),
        "tabs are kept verbatim: {kept:?}"
    );
    assert!(
        kept.contains("route gate closed") && kept.contains("overroute written twice"),
        "the DEL/CR lines survive with the control bytes removed: {kept:?}"
    );
}

#[test]
fn the_entry_posture_journal_read_is_bounded_by_lines_on_the_guest() {
    use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::RecordingHost;
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    // Review note L3: the byte cap bounds what we KEEP; `journalctl --lines`
    // must bound what we READ, so the argv itself carries the bound.
    let entry_runner = MockLeafRunner::default();
    let host = RecordingHost::default();
    let lab = provisioning::LabContext {
        ssh_identity_file: std::path::PathBuf::from("/tmp/rn-test-id_ed25519"),
        ssh_allow_cidrs: "192.168.122.0/24".to_owned(),
        artifact_dir: std::path::PathBuf::from("/tmp/rn-test-entry-posture-artifacts"),
        client_ssh_target: "user@client".to_owned(),
        exit_ssh_target: "user@exit".to_owned(),
        relay_ssh_target: Some("user@relay".to_owned()),
        probe_ssh_target: None,
        client_network_id: "net-client".to_owned(),
        exit_network_id: "net-exit".to_owned(),
        relay_network_id: Some("net-relay".to_owned()),
        client_src_dir: "/srv/rustynet-client".to_owned(),
        exit_src_dir: "/srv/rustynet-exit".to_owned(),
        relay_src_dir: Some("/srv/rustynet-relay".to_owned()),
        time_scale: provisioning::TimeScale::Collapsed,
    };
    let entry = ScenarioNode::new(&entry_runner, "katana-entry-1-bootstrap", "192.168.122.99");

    let note = capture_entry_posture_evidence(
        &host,
        &lab,
        &entry,
        "198.18.10.4:4500",
        "minted_relay_spec",
        ENTRY_POSTURE_CAPTURE_ENFORCED,
    );
    assert!(note.is_none(), "a passing write yields no note: {note:?}");

    let runner_calls = entry_runner.recorded();
    let journal_call = runner_calls
        .iter()
        .map(|call| call.as_slice())
        .find(|call| call.contains(&"journalctl".to_owned()))
        .expect("the capture must read the daemon journal");
    let lines_at = journal_call
        .iter()
        .position(|arg| arg == "--lines")
        .unwrap_or_else(|| panic!("journalctl read must be bounded by --lines: {journal_call:?}"));
    let bound = journal_call
        .get(lines_at + 1)
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or_else(|| panic!("--lines must carry a numeric bound: {journal_call:?}"));
    assert_eq!(
        bound, ENTRY_POSTURE_JOURNAL_MAX_LINES,
        "the argv bound must be the pinned constant"
    );
}
