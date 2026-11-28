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

/// katana-xnet-1470: a log excerpt over the byte cap must keep the NEWEST
/// lines. MUTANT: keep the head (the old behaviour) and this test fails.
#[test]
fn filtered_evidence_tail_keeps_the_newest_lines_under_the_cap() {
    let raw: String = (0..200)
        .map(|n| format!("relay line number {n:03}\n"))
        .collect();
    // Under the cap: everything, in order, no marker.
    let all = filtered_evidence_tail(&raw, &["relay"], 1 << 20);
    assert_eq!(all, raw);
    // Over the cap: marker first, then a contiguous run that ENDS with the
    // last line and does not contain the first.
    let cap = 400;
    let tail = filtered_evidence_tail(&raw, &["relay"], cap);
    assert!(tail.len() <= cap, "{} > {cap}", tail.len());
    assert!(tail.starts_with("...older lines dropped at the byte cap...\n"));
    assert!(tail.ends_with("relay line number 199\n"), "{tail}");
    assert!(!tail.contains("relay line number 000"));
    let kept: Vec<&str> = tail.lines().skip(1).collect();
    assert!(kept.len() >= 10, "{}", kept.len());
    for pair in kept.windows(2) {
        let number = |line: &str| line.rsplit(' ').next().and_then(|n| n.parse::<u32>().ok());
        assert_eq!(
            number(pair[0]).map(|n| n + 1),
            number(pair[1]),
            "contiguous"
        );
    }
    // The keyword filter and the control-character strip still apply.
    assert_eq!(
        filtered_evidence_tail("plain\n\u{1b}[31mrelay red\u{1b}[0m\n", &["relay"], 100),
        "[31mrelay red[0m\n"
    );
    assert_eq!(filtered_evidence_tail("plain only\n", &["relay"], 100), "");
}

/// Each keyword of the relay-failure excerpt keeps a line on its own, and a
/// line with none of them is dropped (review finding, round 1 LOW-2: a
/// mutated keyword survived because the only kept test line also matched
/// "relay"). MUTANT: change or remove any one keyword and this test fails.
#[test]
fn relay_session_failure_keywords_each_keep_a_line_on_their_own() {
    assert_eq!(
        RELAY_SESSION_FAILURE_KEYWORDS,
        ["relay", "Relay", "traversal", "restricted", "fail", "error"]
    );
    // One line per keyword, built so that it contains that keyword and no
    // other one of the six.
    let lines = [
        ("relay", "x relay y"),
        ("Relay", "x Relay y"),
        ("traversal", "x traversal y"),
        ("restricted", "x restricted y"),
        ("fail", "x fail y"),
        ("error", "x error y"),
    ];
    for (keyword, line) in lines {
        for other in RELAY_SESSION_FAILURE_KEYWORDS {
            assert_eq!(
                line.contains(other),
                other == keyword,
                "test line for {keyword} must match only {keyword}, not {other}"
            );
        }
        let raw = format!("plain housekeeping\n{line}\nanother plain one");
        let kept = filtered_evidence_lines(
            &raw,
            &RELAY_SESSION_FAILURE_KEYWORDS,
            RELAY_SESSION_FAILURE_EXCERPT_MAX_BYTES,
        );
        assert_eq!(kept, format!("{line}\n"), "keyword {keyword}");
    }
    assert_eq!(
        filtered_evidence_lines(
            "plain housekeeping\nnothing to see",
            &RELAY_SESSION_FAILURE_KEYWORDS,
            RELAY_SESSION_FAILURE_EXCERPT_MAX_BYTES,
        ),
        ""
    );
}

#[test]
fn relay_session_failure_evidence_reads_all_three_nodes_and_never_fails() {
    use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::{
        HostCall, RecordingHost,
    };
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    // katana-xnet-1463: the stage had no daemon or relay log, so the reason
    // the relay sessions failed could not be read. The capture must read the
    // two spool holders and the relay node, keep the relay lines, and write
    // one artifact.
    let journal = "Nov 13 14:04:01 n rustynetd[1]: reconcile ok\n\
Nov 13 14:04:02 n rustynetd[1]: relay session establishment failed for peer p via 198.18.10.4:4500: relay hello timed out\n\
Nov 13 14:04:03 n rustynetd[1]: unrelated housekeeping line";
    let holder = || {
        MockLeafRunner {
        stdout_by_match: vec![
            ("journalctl -u rustynetd".to_owned(), journal.to_owned()),
            (
                "ls -1".to_owned(),
                "1794578571-02-00.relay-token".to_owned(),
            ),
            (
                "ip rule show".to_owned(),
                "32766:\tfrom all lookup main".to_owned(),
            ),
            (
                "addr show".to_owned(),
                "3: rustynet-vx0    inet 198.18.20.2/16 brd 198.18.255.255 scope global secondary rustynet-vx0".to_owned(),
            ),
            (
                "ip -4 route get".to_owned(),
                "198.18.10.4 dev rustynet-vx0 src 198.18.20.2 uid 0".to_owned(),
            ),
        ],
        ..MockLeafRunner::default()
    }
    };
    let (exit_runner, client_runner) = (holder(), holder());
    let relay_runner = MockLeafRunner {
        stdout_by_match: vec![
            (
                "journalctl -u rustynet-relay".to_owned(),
                "relay: hello rejected: bad token".to_owned(),
            ),
            ("ss -H -ulnp".to_owned(), "UNCONN 0 0 0.0.0.0:4500".to_owned()),
            (
                "ip rule show".to_owned(),
                "10000:\tfrom all lookup 51820".to_owned(),
            ),
            (
                "ip -4 route show table 51820".to_owned(),
                "default dev rustynet0 scope link".to_owned(),
            ),
            (
                "ip -4 route get".to_owned(),
                "198.18.20.2 from 198.18.10.4 dev rustynet0 uid 0".to_owned(),
            ),
            (
                "nft list ruleset".to_owned(),
                "table inet rustynet_g1 {\n chain killswitch {\n  type filter hook output priority 0; policy drop;\n  udp dport 51820 accept\n  udp sport 4500 accept\n }\n}".to_owned(),
            ),
        ],
        ..MockLeafRunner::default()
    };
    let host = RecordingHost::default();
    let lab = provisioning::LabContext {
        ssh_identity_file: std::path::PathBuf::from("/tmp/rn-test-id_ed25519"),
        ssh_allow_cidrs: "192.168.122.0/24".to_owned(),
        artifact_dir: std::path::PathBuf::from("/tmp/rn-test-relay-failure-artifacts"),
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
    let exit = ScenarioNode::new(&exit_runner, "lab-exit", "192.168.123.2");
    let client = ScenarioNode::new(&client_runner, "lab-client", "192.168.122.2");
    let relay = ScenarioNode::new(&relay_runner, "lab-relay", "192.168.122.3");

    let note = capture_relay_session_failure_evidence(
        &host,
        &lab,
        &[("exit", &exit), ("client", &client)],
        &relay,
        &exit,
        "198.18.10.4:4500",
    );
    assert_eq!(note, None);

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
    assert!(
        path.to_string_lossy()
            .ends_with(RELAY_SESSION_FAILURE_EVIDENCE_FILE)
    );
    for needle in [
        "relay_transport_endpoint=198.18.10.4:4500",
        "## exit (lab-exit) status",
        "## client (lab-client) status",
        "relay hello timed out",
        "1794578571-02-00.relay-token",
        "## relay (lab-relay) status",
        "## exit daemon journal (last 120 lines, unfiltered)",
        "## client UDP listeners",
        "## relay nft ruleset (complete, head kept at the byte cap)",
        "udp dport 51820 accept",
        "## relay conntrack entries for the relay port",
        "## exit daemon unit state",
        "## client packets on the relay control port (headers only, passive)",
        "## relay packets on the relay control port (headers only, passive)",
        "## exit ip rules (policy routing)",
        "## client ip rules (policy routing)",
        "## relay ip rules (policy routing)",
        "## relay routing table 51820 (IPv4)",
        "## exit route to the relay control address",
        "## client route to the relay control address",
        "## relay route to the exit transit alias",
        "## exit hello-time packets on the relay control port (headers only)",
        "## client hello-time packets on the relay control port (headers only)",
        "## relay hello-time packets on the relay control port (headers only)",
        "198.18.20.2 from 198.18.10.4 dev rustynet0 uid 0",
        "10000:\tfrom all lookup 51820",
        "default dev rustynet0 scope link",
        "relay: hello rejected: bad token",
        "0.0.0.0:4500",
        "policy drop",
        "udp sport 4500 accept",
    ] {
        assert!(contents.contains(needle), "missing {needle} in: {contents}");
    }
    // Filtered: lines without a keyword are not copied, and the nft excerpt
    // keeps only the lines that decide the relay port.
    // (The unfiltered journal tail is a separate section and keeps every
    // line; the keyword excerpt must not.)
    let keyword_excerpt = contents
        .split("## exit daemon journal (relay/traversal lines)")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("exit keyword excerpt section");
    assert!(keyword_excerpt.contains("relay hello timed out"));
    assert!(!keyword_excerpt.contains("unrelated housekeeping line"));
    let filtered_nft = contents
        .split("## relay nft ruleset (policy, drop and relay-port lines)")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("filtered nft section");
    assert!(!filtered_nft.contains("udp dport 51820 accept"));
    // Read-only on every node: no command that writes, restarts or deletes.
    // And bounded: every probe runs under `timeout`, so a hung guest command
    // cannot hold back the baseline restore that follows the capture.
    let bound = format!("timeout {RELAY_SESSION_FAILURE_PROBE_TIMEOUT_SECS} ");
    let pcap_bound = format!("timeout {RELAY_SESSION_FAILURE_PCAP_SECS} tcpdump ");
    for runner in [&exit_runner, &client_runner, &relay_runner] {
        let calls = runner.calls.lock().expect("calls");
        assert!(!calls.is_empty(), "every node is probed");
        for call in calls.iter() {
            let joined = call.join(" ");
            assert!(
                joined.contains(&bound) || joined.contains(&pcap_bound),
                "unbounded probe: {joined}"
            );
            if joined.contains("tcpdump") {
                // Headers only, passive, bounded in packets: no payload byte
                // (a session token is payload) can reach the artifact.
                for required in [" -s 42 ", " -p ", " -c 40 ", " udp port 4500"] {
                    assert!(
                        format!("{joined} ").contains(required),
                        "packet view must carry `{required}`: {joined}"
                    );
                }
                assert!(!joined.contains(" -w "), "no capture file: {joined}");
                assert!(
                    !joined.contains(" -X") && !joined.contains(" -A"),
                    "{joined}"
                );
            }
            for forbidden in [
                " rm ",
                "systemctl restart",
                "systemctl stop",
                " mv ",
                "install ",
            ] {
                assert!(!joined.contains(forbidden), "mutating probe: {joined}");
            }
        }
    }

    // Total transport failure on every node: still one artifact, every
    // section marked unavailable, still no error.
    let dead = || MockLeafRunner {
        transport_error_on: (0..=32).collect(),
        ..MockLeafRunner::default()
    };
    let (dead_exit, dead_client, dead_relay) = (dead(), dead(), dead());
    let host = RecordingHost::default();
    let exit = ScenarioNode::new(&dead_exit, "lab-exit", "192.168.123.2");
    let client = ScenarioNode::new(&dead_client, "lab-client", "192.168.122.2");
    let relay = ScenarioNode::new(&dead_relay, "lab-relay", "192.168.122.3");
    assert_eq!(
        capture_relay_session_failure_evidence(
            &host,
            &lab,
            &[("exit", &exit), ("client", &client)],
            &relay,
            &exit,
            "198.18.10.4:4500",
        ),
        None
    );
    let unavailable: usize = host
        .recorded()
        .into_iter()
        .filter_map(|call| match call {
            HostCall::WriteArtifact { contents, .. } => {
                Some(contents.matches("unavailable: ").count())
            }
            _ => None,
        })
        .sum();
    assert_eq!(
        unavailable, 32,
        "11 sections per spool holder + 10 for the relay (its route-to-the-exit-alias section \
         reads `not found`, not `unavailable`, when the exit cannot be asked)"
    );
    let dead_text: String = host
        .recorded()
        .into_iter()
        .filter_map(|call| match call {
            HostCall::WriteArtifact { contents, .. } => Some(contents),
            _ => None,
        })
        .collect();
    assert!(
        dead_text.contains("exit transit alias not found: "),
        "{dead_text}"
    );
}

/// One run of the relay-failure evidence capture with three recording
/// runners whose `ip` answers carry a marker per node, so a test can tell
/// WHICH node's output landed under which heading.
struct RelayFailureCaptureRun {
    exit_calls: Vec<String>,
    client_calls: Vec<String>,
    relay_calls: Vec<String>,
    artifact: String,
}

impl RelayFailureCaptureRun {
    /// The text of one `## heading` section of the evidence artifact.
    fn section(&self, heading: &str) -> String {
        self.artifact
            .split(&format!("## {heading}\n"))
            .nth(1)
            .and_then(|rest| rest.split("\n## ").next())
            .unwrap_or_else(|| panic!("no section `{heading}` in: {}", self.artifact))
            .to_owned()
    }
}

/// `ip -o -4 addr show` of an exit that holds one transit alias.
const EXIT_ADDR_SHOW_ONE_ALIAS: &str = concat!(
    "2: ens3    inet 192.168.123.2/24 brd 192.168.123.255 scope global ens3\n",
    "3: rustynet-vx0    inet 198.18.20.2/16 brd 198.18.255.255 scope global secondary rustynet-vx0\n",
);

fn relay_failure_capture_run() -> RelayFailureCaptureRun {
    relay_failure_capture_run_with_exit_addresses(EXIT_ADDR_SHOW_ONE_ALIAS)
}

/// As [`relay_failure_capture_run`], with the exit's `ip -o -4 addr show`
/// answer scripted: the exit's transit alias is read from it.
fn relay_failure_capture_run_with_exit_addresses(exit_addr_show: &str) -> RelayFailureCaptureRun {
    relay_failure_capture_run_custom(exit_addr_show, "", "", "")
}

/// As [`relay_failure_capture_run`], with the text of the daemon journal, the
/// daemon's own log (both answered by the exit and the client) and the relay
/// service's journal scripted.
fn relay_failure_capture_run_with_logs(
    daemon_journal: &str,
    daemon_log: &str,
    relay_journal: &str,
) -> RelayFailureCaptureRun {
    relay_failure_capture_run_custom(
        EXIT_ADDR_SHOW_ONE_ALIAS,
        daemon_journal,
        daemon_log,
        relay_journal,
    )
}

fn relay_failure_capture_run_custom(
    exit_addr_show: &str,
    daemon_journal: &str,
    daemon_log: &str,
    relay_journal: &str,
) -> RelayFailureCaptureRun {
    use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::{
        HostCall, RecordingHost,
    };
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    let node_runner = |rules_marker: &str,
                       route_marker: &str,
                       addr_show: &str,
                       hello_marker: &str| MockLeafRunner {
        stdout_by_match: vec![
            ("ip rule show".to_owned(), rules_marker.to_owned()),
            ("ip -4 route get".to_owned(), route_marker.to_owned()),
            ("addr show".to_owned(), addr_show.to_owned()),
            ("rn_relay_hello_view".to_owned(), hello_marker.to_owned()),
            (
                "journalctl -u rustynetd".to_owned(),
                daemon_journal.to_owned(),
            ),
            ("rustynetd.log".to_owned(), daemon_log.to_owned()),
        ],
        ..MockLeafRunner::default()
    };
    let exit_runner = node_runner(
        "EXIT-IP-RULES-MARKER",
        "EXIT-ROUTE-GET-MARKER",
        exit_addr_show,
        "EXIT-HELLO-VIEW-MARKER",
    );
    let client_runner = node_runner(
        "CLIENT-IP-RULES-MARKER",
        "CLIENT-ROUTE-GET-MARKER",
        "",
        "CLIENT-HELLO-VIEW-MARKER",
    );
    let relay_runner = MockLeafRunner {
        stdout_by_match: vec![
            (
                "ip rule show".to_owned(),
                "RELAY-IP-RULES-MARKER".to_owned(),
            ),
            (
                "ip -4 route show table 51820".to_owned(),
                "RELAY-ROUTE-TABLE-MARKER".to_owned(),
            ),
            (
                "ip -4 route get".to_owned(),
                "RELAY-ROUTE-GET-MARKER".to_owned(),
            ),
            (
                "rn_relay_hello_view".to_owned(),
                "RELAY-HELLO-VIEW-MARKER".to_owned(),
            ),
            (
                "journalctl -u rustynet-relay".to_owned(),
                relay_journal.to_owned(),
            ),
        ],
        ..MockLeafRunner::default()
    };
    let host = RecordingHost::default();
    let lab = provisioning::LabContext {
        ssh_identity_file: std::path::PathBuf::from("/tmp/rn-test-id_ed25519"),
        ssh_allow_cidrs: "192.168.122.0/24".to_owned(),
        artifact_dir: std::path::PathBuf::from("/tmp/rn-test-relay-failure-artifacts"),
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
    let exit = ScenarioNode::new(&exit_runner, "lab-exit", "192.168.123.2");
    let client = ScenarioNode::new(&client_runner, "lab-client", "192.168.122.2");
    let relay = ScenarioNode::new(&relay_runner, "lab-relay", "192.168.122.3");
    assert_eq!(
        capture_relay_session_failure_evidence(
            &host,
            &lab,
            &[("exit", &exit), ("client", &client)],
            &relay,
            &exit,
            "198.18.10.4:4500",
        ),
        None
    );
    let artifact = host
        .recorded()
        .into_iter()
        .find_map(|call| match call {
            HostCall::WriteArtifact { contents, .. } => Some(contents),
            _ => None,
        })
        .expect("one evidence artifact");
    let joined = |runner: &MockLeafRunner| -> Vec<String> {
        runner
            .calls
            .lock()
            .expect("calls")
            .iter()
            .map(|call| call.join(" "))
            .collect()
    };
    RelayFailureCaptureRun {
        exit_calls: joined(&exit_runner),
        client_calls: joined(&client_runner),
        relay_calls: joined(&relay_runner),
        artifact,
    }
}

/// How many times `commands` holds exactly `command`.
fn times_run(commands: &[String], command: &str) -> usize {
    commands.iter().filter(|c| c.as_str() == command).count()
}

/// The position of the first call that contains `needle`.
fn position_of(commands: &[String], needle: &str) -> usize {
    commands
        .iter()
        .position(|c| c.contains(needle))
        .unwrap_or_else(|| panic!("no call contains `{needle}` in {commands:?}"))
}

/// katana-xnet-1470 diagnosis: the relay host's policy rules at the moment a
/// relay session fails. Exactly one bounded, read-only `ip rule show` on the
/// relay host, its output under its own heading, read before the slow
/// packet view. MUTANTS: another verb, no `timeout`, the call dropped, the
/// output under the wrong heading or from the wrong node, or the call moved
/// behind the packet view.
#[test]
fn relay_failure_evidence_reads_the_relay_hosts_policy_rules() {
    let run = relay_failure_capture_run();
    assert_eq!(
        times_run(&run.relay_calls, "sudo -n timeout 20 ip rule show"),
        1,
        "relay calls: {:?}",
        run.relay_calls
    );
    let section = run.section("relay ip rules (policy routing)");
    assert!(section.contains("RELAY-IP-RULES-MARKER"), "{section}");
    assert!(!section.contains("EXIT-IP-RULES-MARKER"), "{section}");
    assert!(
        position_of(&run.relay_calls, "ip rule show") < position_of(&run.relay_calls, "tcpdump"),
        "the rules are read before the packet view: {:?}",
        run.relay_calls
    );
}

/// katana-xnet-1470 diagnosis: the relay host's IPv4 routes of table 51820,
/// the table rule 10000 sends everything into. MUTANTS: another verb, the
/// `-4` dropped, another table, no `timeout`, the call dropped, the output
/// under the wrong heading, or the call moved behind the packet view.
#[test]
fn relay_failure_evidence_reads_the_relay_hosts_routing_table_51820() {
    let run = relay_failure_capture_run();
    assert_eq!(
        times_run(
            &run.relay_calls,
            "sudo -n timeout 20 ip -4 route show table 51820"
        ),
        1,
        "relay calls: {:?}",
        run.relay_calls
    );
    let section = run.section("relay routing table 51820 (IPv4)");
    assert!(section.contains("RELAY-ROUTE-TABLE-MARKER"), "{section}");
    assert!(
        position_of(&run.relay_calls, "ip -4 route show table 51820")
            < position_of(&run.relay_calls, "tcpdump"),
        "the table is read before the packet view: {:?}",
        run.relay_calls
    );
}

/// katana-xnet-1470 diagnosis: the exit's policy rules (they were not
/// captured at the failure). The same bounded `ip rule show` runs on the
/// client, which is the other spool holder, because both come from one loop.
/// MUTANTS: another verb, no `timeout`, the call dropped, the output under
/// the wrong heading or from the wrong node, or the call moved behind the
/// packet view.
#[test]
fn relay_failure_evidence_reads_the_exit_and_client_policy_rules() {
    let run = relay_failure_capture_run();
    for (calls, heading, marker, other) in [
        (
            &run.exit_calls,
            "exit ip rules (policy routing)",
            "EXIT-IP-RULES-MARKER",
            "CLIENT-IP-RULES-MARKER",
        ),
        (
            &run.client_calls,
            "client ip rules (policy routing)",
            "CLIENT-IP-RULES-MARKER",
            "EXIT-IP-RULES-MARKER",
        ),
    ] {
        assert_eq!(
            times_run(calls, "sudo -n timeout 20 ip rule show"),
            1,
            "{heading}: calls {calls:?}"
        );
        let section = run.section(heading);
        assert!(section.contains(marker), "{heading}: {section}");
        assert!(!section.contains(other), "{heading}: {section}");
        assert!(
            position_of(calls, "ip rule show") < position_of(calls, "tcpdump"),
            "{heading}: the rules are read before the packet view: {calls:?}"
        );
    }
}

/// katana-xnet-1471: which device a hello to the relay leaves on, asked of
/// the kernel with the daemon's own source port, on the two spool holders. One
/// bounded, read-only `ip -4 route get` per holder with the exact selectors,
/// its output under its own heading and from its own node, read before the
/// slow packet view. MUTANTS: another verb, no `timeout`, not run, the
/// `ipproto` or a port dropped, wrong heading, the wrong node asked, or the
/// call moved behind the packet view.
#[test]
fn relay_failure_evidence_reads_the_route_to_the_relay_control_address() {
    let run = relay_failure_capture_run();
    let command =
        "sudo -n timeout 20 ip -4 route get 198.18.10.4 ipproto udp sport 51820 dport 4500";
    for (calls, heading, marker, other) in [
        (
            &run.exit_calls,
            "exit route to the relay control address",
            "EXIT-ROUTE-GET-MARKER",
            "CLIENT-ROUTE-GET-MARKER",
        ),
        (
            &run.client_calls,
            "client route to the relay control address",
            "CLIENT-ROUTE-GET-MARKER",
            "EXIT-ROUTE-GET-MARKER",
        ),
    ] {
        assert_eq!(times_run(calls, command), 1, "{heading}: calls {calls:?}");
        let section = run.section(heading);
        assert!(section.contains(marker), "{heading}: {section}");
        assert!(!section.contains(other), "{heading}: {section}");
        assert!(
            position_of(calls, "ip -4 route get") < position_of(calls, "tcpdump"),
            "{heading}: the lookup runs before the packet view: {calls:?}"
        );
    }
    // The relay host does not ask for a route to itself.
    assert_eq!(
        run.relay_calls
            .iter()
            .filter(|c| c.contains("route get 198.18.10.4"))
            .count(),
        0,
        "relay calls: {:?}",
        run.relay_calls
    );
}

/// katana-xnet-1471: which device the relay's answer to the exit leaves on.
/// The exit's transit alias is READ from the exit (one more bounded
/// `ip -o -4 addr show` there), and the relay host then runs exactly one
/// `ip -4 route get <alias> from <relay control address> ipproto udp sport
/// <relay port> dport 51820`. MUTANTS: another verb, no `timeout`, not run,
/// `from` / `ipproto` / a port dropped or swapped, wrong heading, output from
/// the wrong node, the alias read from the wrong node or not at all, or the
/// call moved behind the packet view.
#[test]
fn relay_failure_evidence_reads_the_relays_route_to_the_exit_transit_alias() {
    let run = relay_failure_capture_run();
    let command = "sudo -n timeout 20 ip -4 route get 198.18.20.2 from 198.18.10.4 ipproto udp sport 4500 dport 51820";
    assert_eq!(
        times_run(&run.relay_calls, command),
        1,
        "relay calls: {:?}",
        run.relay_calls
    );
    let section = run.section("relay route to the exit transit alias");
    assert!(section.contains("RELAY-ROUTE-GET-MARKER"), "{section}");
    assert!(!section.contains("EXIT-ROUTE-GET-MARKER"), "{section}");
    assert!(
        position_of(&run.relay_calls, "from 198.18.10.4")
            < position_of(&run.relay_calls, "tcpdump"),
        "the lookup runs before the packet view: {:?}",
        run.relay_calls
    );
    // The alias came from the exit's own address listing, asked once, bounded.
    assert_eq!(
        times_run(&run.exit_calls, "sudo -n timeout 20 ip -o -4 addr show"),
        1,
        "exit calls: {:?}",
        run.exit_calls
    );
    assert_eq!(
        run.relay_calls
            .iter()
            .filter(|c| c.contains("addr show"))
            .count(),
        0,
        "the relay is not asked for the exit's address: {:?}",
        run.relay_calls
    );
}

/// katana-xnet-1471: the exit's alias is never guessed. With no 198.18.0.0/15
/// address, with two of them, or with an exit that cannot be asked, the
/// section says `exit transit alias not found` and the relay host runs NO
/// route lookup toward an exit address; every other section is still written.
/// MUTANTS: the lookup runs anyway (with an empty, the first or a made-up
/// address), or the section is missing.
#[test]
fn relay_failure_evidence_says_when_the_exit_transit_alias_is_not_found() {
    let none = "2: ens3    inet 192.168.123.2/24 brd 192.168.123.255 scope global ens3\n";
    let two = concat!(
        "3: rustynet-vx0    inet 198.18.20.2/16 brd 198.18.255.255 scope global secondary rustynet-vx0\n",
        "3: rustynet-vx0    inet 198.18.20.3/16 brd 198.18.255.255 scope global secondary rustynet-vx0\n",
    );
    for (label, listing) in [("no alias", none), ("two aliases", two), ("empty", "")] {
        let run = relay_failure_capture_run_with_exit_addresses(listing);
        let section = run.section("relay route to the exit transit alias");
        assert!(
            section.starts_with("exit transit alias not found"),
            "{label}: {section}"
        );
        assert!(
            !section.contains("RELAY-ROUTE-GET-MARKER"),
            "{label}: {section}"
        );
        assert_eq!(
            run.relay_calls
                .iter()
                .filter(|c| c.contains("route get"))
                .count(),
            0,
            "{label}: no route lookup toward an unknown address: {:?}",
            run.relay_calls
        );
        // The rest of the evidence is unaffected.
        assert!(run.artifact.contains("## relay routing table 51820 (IPv4)"));
        assert!(
            run.artifact
                .contains("## relay packets on the relay control port (headers only, passive)")
        );
    }
}

/// katana-xnet-1471: a lookup the kernel refuses is an answer, so a failed
/// `ip route get` is written WITH the kernel's message (an empty section would
/// read as "nothing happened"). MUTANT: the message is dropped.
#[test]
fn relay_failure_evidence_carries_the_kernels_message_for_a_refused_route_lookup() {
    use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::{
        HostCall, RecordingHost,
    };
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    // Call 0 on the client is its status, then journal, log, journal tail,
    // listeners, unit state, ip rules, and call 7 is the route lookup.
    let client_runner = MockLeafRunner {
        fail_on: vec![7],
        failure_stderr: "RTNETLINK answers: Network is unreachable".to_owned(),
        ..MockLeafRunner::default()
    };
    let exit_runner = MockLeafRunner::default();
    let relay_runner = MockLeafRunner::default();
    let host = RecordingHost::default();
    let lab = provisioning::LabContext {
        ssh_identity_file: std::path::PathBuf::from("/tmp/rn-test-id_ed25519"),
        ssh_allow_cidrs: "192.168.122.0/24".to_owned(),
        artifact_dir: std::path::PathBuf::from("/tmp/rn-test-relay-failure-artifacts"),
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
    let exit = ScenarioNode::new(&exit_runner, "lab-exit", "192.168.123.2");
    let client = ScenarioNode::new(&client_runner, "lab-client", "192.168.122.2");
    let relay = ScenarioNode::new(&relay_runner, "lab-relay", "192.168.122.3");
    assert_eq!(
        capture_relay_session_failure_evidence(
            &host,
            &lab,
            &[("exit", &exit), ("client", &client)],
            &relay,
            &exit,
            "198.18.10.4:4500",
        ),
        None
    );
    let artifact = host
        .recorded()
        .into_iter()
        .find_map(|call| match call {
            HostCall::WriteArtifact { contents, .. } => Some(contents),
            _ => None,
        })
        .expect("one evidence artifact");
    let client_calls: Vec<String> = client_runner
        .calls
        .lock()
        .expect("calls")
        .iter()
        .map(|call| call.join(" "))
        .collect();
    assert!(
        client_calls[7].contains("ip -4 route get 198.18.10.4"),
        "call 7 is the route lookup: {client_calls:?}"
    );
    let section = artifact
        .split("## client route to the relay control address\n")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("client route section");
    assert!(
        section.contains("route lookup failed")
            && section.contains("RTNETLINK answers: Network is unreachable"),
        "{section}"
    );
}

/// The exact script the hello-time packet view is read with.
const HELLO_VIEW_READ_SCRIPT_GOLDEN: &str = r#"if [ -f "$1" ]; then tail -n "$2" -- "$1"; else echo "hello-time packet file not present (the start step did not run or failed)"; fi"#;

/// The exact script the hello-time packet view is started with.
const HELLO_VIEW_START_SCRIPT_GOLDEN_SC: &str = r#"umask 077; set -C; rm -f -- "$1"; if ! command -v tcpdump >/dev/null 2>&1; then echo "tcpdump is not installed on this node" > "$1"; exit 0; fi; nohup timeout "$3" tcpdump -i any -p -nn -q -l -s 42 -c "$4" udp port "$2" > "$1" 2>&1 < /dev/null &"#;

/// katana-xnet-1471: what the hello-time packet view saw is read on every node
/// at the failure: one bounded `sh -c` of the fixed read script on each node
/// (exit, client, relay) with the file and the line count as argv, its output
/// under its own heading and from its own node, read before the slow packet
/// view. MUTANTS: another script, no `timeout`, a node not read, wrong
/// heading, the wrong node's output, the file or the line count changed, the
/// read moved behind the packet view.
#[test]
fn relay_failure_evidence_reads_the_hello_time_packet_view_on_every_node() {
    let run = relay_failure_capture_run();
    let command = format!(
        "sudo -n timeout 20 sh -c {HELLO_VIEW_READ_SCRIPT_GOLDEN} sh /tmp/rn_relay_hello_view.txt 600"
    );
    for (calls, heading, marker) in [
        (
            &run.exit_calls,
            "exit hello-time packets on the relay control port (headers only)",
            "EXIT-HELLO-VIEW-MARKER",
        ),
        (
            &run.client_calls,
            "client hello-time packets on the relay control port (headers only)",
            "CLIENT-HELLO-VIEW-MARKER",
        ),
        (
            &run.relay_calls,
            "relay hello-time packets on the relay control port (headers only)",
            "RELAY-HELLO-VIEW-MARKER",
        ),
    ] {
        assert_eq!(times_run(calls, &command), 1, "{heading}: calls {calls:?}");
        let section = run.section(heading);
        assert!(section.contains(marker), "{heading}: {section}");
        for other in [
            "EXIT-HELLO-VIEW-MARKER",
            "CLIENT-HELLO-VIEW-MARKER",
            "RELAY-HELLO-VIEW-MARKER",
        ] {
            assert!(
                other == marker || !section.contains(other),
                "{heading}: another node's output under this heading: {section}"
            );
        }
        assert!(
            position_of(calls, "rn_relay_hello_view") < position_of(calls, "tcpdump"),
            "{heading}: read before the packet view: {calls:?}"
        );
    }
}

/// The hello-time packet view is started with ONE exact command: a detached,
/// bounded, passive, header-only `tcpdump` of the relay control port, written
/// by root under `umask 077` to its own file. MUTANTS: any flag of the
/// capture changed (`-s 42` dropped = payload bytes; `-w`, `-X`, `-A`
/// added; no `-p`; no `timeout`; no `-c`), the redirects or the background
/// `&` dropped (the ssh call would block), the file mode or the noclobber
/// guard dropped, another argument order.
#[test]
fn relay_hello_view_start_is_one_exact_detached_bounded_header_only_command() {
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;
    let runner = MockLeafRunner::default();
    start_relay_hello_view(&runner, "4500").expect("the start succeeds");
    let calls = runner.recorded();
    assert_eq!(calls.len(), 1, "one ssh call: {calls:?}");
    assert_eq!(
        calls[0].join(" "),
        format!(
            "sudo -n sh -c {HELLO_VIEW_START_SCRIPT_GOLDEN_SC} sh /tmp/rn_relay_hello_view.txt 4500 150 600"
        )
    );
    // The same fact, by the properties that matter.
    let script = RELAY_HELLO_VIEW_START_SCRIPT;
    assert_eq!(script, HELLO_VIEW_START_SCRIPT_GOLDEN_SC);
    for required in [
        "umask 077;",
        "set -C;",
        " -s 42 ",
        " -p ",
        "timeout \"$3\"",
        " -c \"$4\" ",
        "> \"$1\" 2>&1 < /dev/null &",
    ] {
        assert!(script.contains(required), "missing `{required}`: {script}");
    }
    for forbidden in [" -w ", " -X", " -A", " -vv", "--"] {
        assert!(
            !script.replace("rm -f --", "").contains(forbidden),
            "forbidden `{forbidden}`: {script}"
        );
    }
    assert!(script.ends_with('&'), "detached: {script}");
}

/// A start that cannot run (transport failure) or exits non-zero is an `Err`
/// for the caller to turn into a note: it never panics and never succeeds.
#[test]
fn relay_hello_view_start_reports_a_failed_start_as_an_error() {
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;
    let transport = MockLeafRunner {
        transport_error_on: vec![0],
        ..MockLeafRunner::default()
    };
    let err = start_relay_hello_view(&transport, "4500").expect_err("transport failure");
    assert!(err.contains("transport failure"), "{err}");
    let refused = MockLeafRunner {
        fail_on: vec![0],
        failure_stderr: "refused".to_owned(),
        ..MockLeafRunner::default()
    };
    let err = start_relay_hello_view(&refused, "4500").expect_err("non-zero exit");
    assert!(err.contains("failure status"), "{err}");
}

/// The relay control port is the endpoint's port, with the service default
/// when the endpoint carries none.
#[test]
fn relay_endpoint_port_is_the_endpoints_port() {
    assert_eq!(relay_endpoint_port("198.18.10.4:4500"), "4500");
    assert_eq!(relay_endpoint_port("198.18.10.4:4501"), "4501");
    assert_eq!(relay_endpoint_port("198.18.10.4"), "4500");
}

/// `count` numbered journal-style lines of about 100 bytes, every one with the
/// keyword `relay`.
fn numbered_relay_lines(count: usize) -> String {
    (0..count)
        .map(|index| {
            format!(
                "Nov 14 12:44:01 n rustynetd[1]: relay line {index:04} hello timed out waiting for the challenge xxxxxxxxxxxx\n"
            )
        })
        .collect()
}

/// The number in a `... N lines dropped between the first H and the newest ...`
/// marker line, and H.
fn parse_head_tail_marker(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("... ")?;
    let (dropped, rest) = rest.split_once(" lines dropped between the first ")?;
    let (head, rest) = rest.split_once(" and the newest ...")?;
    if !rest.is_empty() {
        return None;
    }
    Some((dropped.parse().ok()?, head.parse().ok()?))
}

/// katana-xnet-1471: a log excerpt over the cap keeps the FIRST 60 filtered
/// lines verbatim, then ONE marker with the exact number of lines dropped,
/// then the newest lines that fit, and never exceeds the cap. MUTANTS: 59 or
/// 61 head lines, no head, no tail, no marker, a marker count off by one, the
/// tail not filled, the cap exceeded.
#[test]
fn head_and_tail_keeps_the_first_60_lines_the_newest_ones_and_one_exact_marker() {
    let raw = numbered_relay_lines(400);
    let input: Vec<&str> = raw.lines().collect();
    let cap = RELAY_SESSION_FAILURE_EXCERPT_MAX_BYTES;
    let out = filtered_evidence_head_and_tail(&raw, &["relay"], cap, 60);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(&lines[..60], &input[..60], "the first 60 lines, verbatim");
    let (dropped, head) = parse_head_tail_marker(lines[60]).expect("the marker follows the head");
    assert_eq!(head, 60);
    let tail = &lines[61..];
    assert!(!tail.is_empty());
    assert_eq!(
        tail,
        &input[input.len() - tail.len()..],
        "the tail is the newest lines, in order, the last input line last"
    );
    assert_eq!(dropped, 400 - 60 - tail.len(), "the marker count is exact");
    assert_eq!(
        out.matches("lines dropped between").count(),
        1,
        "exactly one marker"
    );
    assert!(out.len() <= cap, "{} > {cap}", out.len());
    // The tail is as long as the cap allows: one more older line would not fit.
    let one_more = input[input.len() - tail.len() - 1].len() + 1;
    assert!(out.len() + one_more > cap, "the tail leaves room unused");
}

/// When everything fits in the cap nothing is dropped and there is no marker,
/// including exactly at the cap; one byte over it there is one.
#[test]
fn head_and_tail_has_no_marker_when_the_lines_fit() {
    let raw = numbered_relay_lines(100);
    let total: usize = raw.lines().map(|line| line.len() + 1).sum();
    let out = filtered_evidence_head_and_tail(&raw, &["relay"], total, 60);
    assert_eq!(
        out, raw,
        "all lines, unchanged, no marker, exactly at the cap"
    );
    let out = filtered_evidence_head_and_tail(&raw, &["relay"], total + 1000, 60);
    assert_eq!(out, raw);
    let over = filtered_evidence_head_and_tail(&raw, &["relay"], total - 1, 60);
    assert_eq!(over.matches("lines dropped between").count(), 1);
    assert!(over.len() < total);
}

/// 60 long lines must not take the whole cap: the head is limited to three
/// quarters of it, the marker says how many head lines were really kept, and
/// the newest lines still get the rest. MUTANT: the head not limited.
#[test]
fn head_and_tail_limits_the_head_to_three_quarters_of_the_cap_for_long_lines() {
    let raw: String = (0..100)
        .map(|index| format!("relay {index:04} {}\n", "x".repeat(289)))
        .collect();
    let input: Vec<&str> = raw.lines().collect();
    assert_eq!(input[0].len(), 300);
    let cap = RELAY_SESSION_FAILURE_EXCERPT_MAX_BYTES;
    let out = filtered_evidence_head_and_tail(&raw, &["relay"], cap, 60);
    let lines: Vec<&str> = out.lines().collect();
    // 9216 / 301 = 30 whole lines.
    assert_eq!(&lines[..30], &input[..30]);
    let (dropped, head) = parse_head_tail_marker(lines[30]).expect("marker after 30 lines");
    assert_eq!(head, 30);
    let tail = &lines[31..];
    // (12288 - 30 * 301 - the 62-byte marker) / 301 = 10 whole lines.
    assert_eq!(tail.len(), 10, "the newest lines get the rest of the cap");
    assert_eq!(tail, &input[input.len() - tail.len()..]);
    assert_eq!(dropped, 100 - 30 - tail.len());
    assert!(out.len() <= cap);
}

/// The cap holds for every size mix, including caps too small for any head.
#[test]
fn head_and_tail_never_exceeds_the_cap() {
    for cap in [120, 200, 500, 1024, 4096, 12 * 1024] {
        for count in [30, 100, 400, 1500] {
            let raw = numbered_relay_lines(count);
            let out = filtered_evidence_head_and_tail(&raw, &["relay"], cap, 60);
            assert!(out.len() <= cap, "cap {cap}, {count} lines: {}", out.len());
        }
    }
}

/// The filter is the tail variant's: only keyword lines, control bytes
/// stripped (tabs kept).
#[test]
fn head_and_tail_filters_and_strips_like_the_tail_variant() {
    let raw = "relay a\u{1b}[31m\nplain housekeeping\nrelay\tb\r\n";
    let out = filtered_evidence_head_and_tail(raw, &["relay"], 4096, 60);
    assert_eq!(out, "relay a[31m\nrelay\tb\n");
}

/// katana-xnet-1471: the three journal sections of the failure evidence (the
/// daemon's relay/traversal journal lines, the daemon's own log lines, the
/// relay service's journal) keep the first 60 lines, one marker and the newest
/// lines; the unfiltered last-lines journal keeps the newest lines only, as
/// before ("collapse nothing else"). MUTANTS: a section still tail-only, the
/// head count, the unfiltered section changed.
#[test]
fn relay_failure_evidence_keeps_the_first_journal_lines_in_the_three_journal_sections() {
    let big = numbered_relay_lines(300);
    let input: Vec<&str> = big.lines().collect();
    let run = relay_failure_capture_run_with_logs(&big, &big, &big);
    for heading in [
        "exit daemon journal (relay/traversal lines)",
        "client daemon journal (relay/traversal lines)",
        "exit daemon log (relay/traversal lines)",
        "client daemon log (relay/traversal lines)",
        "relay service journal",
    ] {
        let section = run.section(heading);
        let lines: Vec<&str> = section.lines().collect();
        assert_eq!(&lines[..60], &input[..60], "{heading}: the first 60 lines");
        let (dropped, head) =
            parse_head_tail_marker(lines[60]).unwrap_or_else(|| panic!("{heading}: {section}"));
        assert_eq!(head, 60, "{heading}");
        let tail = &lines[61..];
        assert_eq!(
            tail.last(),
            input.last(),
            "{heading}: the newest line is kept"
        );
        assert_eq!(dropped, 300 - 60 - tail.len(), "{heading}: exact count");
        assert!(
            section.len() <= RELAY_SESSION_FAILURE_EXCERPT_MAX_BYTES + 1,
            "{heading}: cap"
        );
    }
    // The unfiltered last-lines journal is untouched: newest lines only.
    let unfiltered = run.section("exit daemon journal (last 120 lines, unfiltered)");
    assert!(
        unfiltered.starts_with("...older lines dropped at the byte cap...\n"),
        "{unfiltered}"
    );
    assert!(
        !unfiltered.contains("lines dropped between"),
        "{unfiltered}"
    );
    assert!(!unfiltered.contains("relay line 0000"), "{unfiltered}");
}
