//! `cross_network_traversal_adversarial` — ported from
//! `scripts/e2e/live_linux_cross_network_traversal_adversarial_test.sh` (268 ln).
//!
//! # What this scenario proves
//!
//! That a cross-network topology rejects *forged* traversal state and refuses
//! to widen its control surface, across three independent evidence sources:
//!
//! 1. **Signed-traversal tamper/replay rejection** — three `rustynetd` gates
//!    run as required tests: a forged/stale/wrong-signer/nonce-replay gate, a
//!    tampered-signature-and-replay bundle-load gate, and a fail-closed
//!    `netcheck` gate against a forged traversal hint. All three must pass for
//!    the forged/stale/replayed trio of checks to pass — the shell set all
//!    three from a single combined status, and that coupling is preserved
//!    exactly rather than split into three independent verdicts.
//! 2. **Rogue-endpoint hijack denial** — the `endpoint_hijack` sibling
//!    validator must show the hijack drove the daemon fail-closed, the rogue
//!    endpoint was never adopted, and recovery kept rejecting it.
//! 3. **Control-surface exposure** — the `control_surface_exposure` sibling
//!    validator must show daemon and helper sockets secure and the remote
//!    underlay DNS probe blocked (the shipped aggregates), AND — with the
//!    opt-in `--expected-listener-set` flag (N12) — the exact per-node
//!    expected listener set from the sibling's expected-set report: the DNS
//!    resolver exactly once, the userspace WireGuard socket at the
//!    daemon-reported address, the overlay gossip bind while gossip is active,
//!    the loopback anchor pull on anchor-capable nodes, and NOTHING else
//!    (unknown backend or unparsable evidence fails closed). The two legacy
//!    aggregate keys (`no_rustynet_tcp_listeners`,
//!    `rustynet_udp_loopback_only`) are no longer read here: they fail every
//!    healthy userspace-backend node by construction and cannot tell a
//!    healthy node from a leak (CS4 header). The report contents are
//!    necessary AND so is a zero exit of the sibling: reports alone never
//!    pass the check.
//!
//! # Checks dropped as structurally guaranteed
//!
//! Beyond the four common to every scenario (see the module docs), this port
//! drops one more:
//!
//! * **`live_lab_push_sudo_password` on all three hosts.** Its job was to prove
//!   passwordless sudo before the first privileged command. Every remote call
//!   here goes through `SudoRunner`'s `sudo -n`, which fails closed on exactly
//!   the condition the pre-check existed to detect, and reports the guest's own
//!   stderr rather than a generic pre-flight message. Keeping it would be a
//!   second, weaker copy of a check the transport already makes.
//!
//! The SSH trust summary is written, but it records what is actually true of
//! this run rather than the shell's own ad-hoc pinning — see
//! [`write_trust_summary`](super::remote_exit_common::write_trust_summary). It
//! could not simply be dropped: the report validator lists it in
//! `required_pass_source_artifacts`, so a report without it cannot pass.

use std::path::{Path, PathBuf};

use super::host::{ScenarioHost, all_pass};
use super::remote_exit_common::write_trust_summary;
use super::{Checks, DAEMON_SOCKET, ScenarioOutcome, Verdict};
use crate::ops_control_surface_expected_set;
use crate::ops_live_lab_orchestrator::{baseline_status_is_fail_closed, clip_status_for_log};

/// The scenario name used in fail-closed errors and the report suite field.
pub const SUITE: &str = "cross_network_traversal_adversarial";

/// The three `rustynetd` required tests that together prove signed-traversal
/// forgery, staleness and replay are rejected.
pub const TRAVERSAL_GATE_TESTS: &[&str] = &[
    "daemon::tests::traversal_adversarial_gate_rejects_forged_stale_wrong_signer_and_nonce_replay",
    "daemon::tests::load_traversal_bundle_rejects_tampered_signature_and_replay",
    "daemon::tests::daemon_runtime_netcheck_rejects_forged_traversal_hint_fail_closed",
];

/// The crate those gates live in.
pub const TRAVERSAL_GATE_CRATE: &str = "rustynetd";

/// Sibling validator proving a rogue endpoint cannot be adopted.
pub const ENDPOINT_HIJACK_BIN: &str = "live_linux_endpoint_hijack_test";
/// Sibling validator proving the control surface stays closed.
pub const CONTROL_SURFACE_BIN: &str = "live_linux_control_surface_exposure_test";

/// Checks read out of the endpoint-hijack report, in the shell's order.
pub const ENDPOINT_HIJACK_CHECKS: &[&str] = &[
    "hijack_drives_fail_closed",
    "rogue_endpoint_not_adopted",
    "recovery_keeps_rogue_endpoint_rejected",
];

/// Shipped aggregate checks read out of the PRIMARY control-surface report,
/// in the shell's order. The two legacy listener aggregate keys
/// (`no_rustynet_tcp_listeners`, `rustynet_udp_loopback_only`) are
/// deliberately NOT here: they reject the daemon's own userspace WireGuard
/// and gossip sockets on every healthy userspace-backend node, and N12
/// redefines this gate with the CS4 exact expected-listener-set check read
/// from the expected-set report instead
/// ([`CONTROL_SURFACE_EXPECTED_SET_CHECKS`]). The shipped report, the
/// orchestrator computations and the security-audit workflows are unchanged.
pub const CONTROL_SURFACE_SHIPPED_CHECKS: &[&str] = &[
    "all_daemon_sockets_secure",
    "all_helper_sockets_secure",
    "remote_underlay_dns_probe_blocked",
];

/// The CS4 expected-listener-set aggregate, read from the EXPECTED-SET report
/// the sibling writes next to the primary one when invoked with
/// `--expected-listener-set`. The stage requires every value `"pass"`, which
/// stays stricter than the binary's own gate (its shipped-check half tolerates
/// a skipped remote-DNS probe; this stage does not).
pub const CONTROL_SURFACE_EXPECTED_SET_CHECKS: &[&str] =
    &[ops_control_surface_expected_set::EXPECTED_SET_AGGREGATE_KEY];

/// The documentation-range address the shell defaulted `--rogue-endpoint-ip`
/// to. RFC 5737 TEST-NET-3, so a misconfigured run cannot hijack toward a real
/// host.
pub const DEFAULT_ROGUE_ENDPOINT_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 44);

/// Check names, declared in the order the report lists them.
const CHECK_FORGED: &str = "forged_traversal_rejected";
const CHECK_STALE: &str = "stale_traversal_rejected";
const CHECK_REPLAYED: &str = "replayed_traversal_rejected";
const CHECK_ROGUE: &str = "rogue_endpoint_rejected";
const CHECK_CONTROL_SURFACE: &str = "control_surface_exposure_blocked";

const ALL_CHECKS: &[&str] = &[
    CHECK_FORGED,
    CHECK_STALE,
    CHECK_REPLAYED,
    CHECK_ROGUE,
    CHECK_CONTROL_SURFACE,
];

/// Paths this scenario asks its siblings to write, derived from the stage's
/// artifact directory exactly as the shell derived them from `dirname
/// "$REPORT_PATH"`.
pub struct TraversalAdversarialPaths {
    pub endpoint_report: PathBuf,
    pub endpoint_log: PathBuf,
    pub control_report: PathBuf,
    /// The CS4 expected-listener-set report the sibling writes next to the
    /// primary one when given `--expected-listener-set`
    /// (`with_extension("expected_set.json")`, live_linux_control_surface_exposure_test.rs).
    pub control_expected_report: PathBuf,
    pub control_log: PathBuf,
    /// Where the three `rustynetd` gates' combined output is appended. The
    /// report validator requires this file for a pass, which is why the gate
    /// runner takes a log path rather than discarding the output.
    pub local_tests_log: PathBuf,
    /// The ssh trust summary the report validator requires for a pass.
    pub trust_summary: PathBuf,
}

impl TraversalAdversarialPaths {
    pub fn in_dir(artifact_dir: &Path) -> Self {
        Self {
            endpoint_report: artifact_dir
                .join("cross_network_traversal_adversarial_endpoint_hijack_report.json"),
            endpoint_log: artifact_dir
                .join("cross_network_traversal_adversarial_endpoint_hijack.log"),
            control_report: artifact_dir
                .join("cross_network_traversal_adversarial_control_surface_report.json"),
            control_expected_report: artifact_dir.join(
                "cross_network_traversal_adversarial_control_surface_report.expected_set.json",
            ),
            control_log: artifact_dir
                .join("cross_network_traversal_adversarial_control_surface.log"),
            local_tests_log: artifact_dir
                .join("cross_network_traversal_adversarial_local_tests.log"),
            trust_summary: artifact_dir
                .join("cross_network_traversal_adversarial_ssh_trust_summary.txt"),
        }
    }
}

/// Everything this scenario needs that is not a remote runner. The hosts are
/// SSH targets because the two sibling validators take `--*-host` arguments and
/// drive their own transport; this scenario runs no remote commands itself.
pub struct TraversalAdversarialInputs<'a> {
    pub ssh_identity_file: &'a Path,
    pub client_host: &'a str,
    pub exit_host: &'a str,
    pub probe_host: &'a str,
    pub rogue_endpoint_ip: std::net::Ipv4Addr,
    pub artifact_dir: &'a Path,
    /// Re-mint and install the client's and exit's signed direct baseline
    /// through the scenarios' existing signer seam (the exit issues, the
    /// guests install; `direct_remote_exit::restore_direct_baseline`), called
    /// immediately before the live checks. The baseline this stage inherits
    /// was minted by an EARLIER stage with the lab's 300 s assignment
    /// lifetime; the gate tests and sibling builds in front of the live checks
    /// take minutes, and katana-xnet-1549, -1551 and -1552 reached the hijack
    /// after that assignment had expired (1552: the client was already
    /// FailClosed at the hijack baseline). Lengthening nothing, this hands the
    /// hijack a bundle minted moments before it.
    pub refresh_signed_baseline: &'a dyn Fn() -> Result<(), String>,
}

/// Run the scenario.
///
/// Returns a [`ScenarioOutcome`] on every path — including the two
/// "sibling failed before emitting evidence" paths and the refusal to run on
/// top of stale evidence, which the shell reached via `return 1` and which
/// are fail-closed here for the same reason: with no report (or no way to
/// know whose report it is) there is nothing to assert on, and an
/// unassertable run must not read as a pass.
pub fn run(host: &dyn ScenarioHost, inputs: &TraversalAdversarialInputs<'_>) -> ScenarioOutcome {
    let mut checks = Checks::new();
    checks.declare(ALL_CHECKS);

    let paths = TraversalAdversarialPaths::in_dir(inputs.artifact_dir);

    // The shell wrote the trust summary before doing any work, and the report
    // spec requires it for a pass, so a scenario that cannot write its own
    // evidence fails before it starts making claims rather than after.
    if let Err(err) = write_trust_summary(
        host,
        &paths.trust_summary,
        SUITE,
        &[
            ("client-host", inputs.client_host),
            ("exit-host", inputs.exit_host),
            ("probe-host", inputs.probe_host),
        ],
    ) {
        return ScenarioOutcome::failed(checks, err);
    }

    // ── 0. stale evidence ──────────────────────────────────────────────────
    //
    // All three reports the stage reads below have FIXED names in the
    // artifact directory, which every NAT profile of the stage shares and a
    // rerun reuses, and `report_exists` proves existence, not freshness.
    // Left in place, a passing report from an earlier profile or run stands
    // in for evidence this run's validator never wrote — it need not even
    // have finished. Remove all three before anything else runs, so a report
    // read below was necessarily written by the validator invoked in this
    // run. All three, not only the control-surface pair: the endpoint-hijack
    // report is judged from its contents the same way, and which of its
    // reports a sibling writes first is its own business. A host that cannot
    // clear them fails the stage HERE, before a gate runs or the lab is
    // touched: stale evidence that cannot be removed cannot be told from
    // fresh evidence later.
    for (stale, kind) in [
        (&paths.endpoint_report, "endpoint-hijack"),
        (&paths.control_report, "control-surface"),
        (&paths.control_expected_report, "control-surface"),
    ] {
        if let Err(err) = host.remove_report(stale) {
            return ScenarioOutcome::failed(
                checks,
                format!("removing stale {kind} evidence failed: {err}"),
            );
        }
    }

    // ── 1. signed traversal tamper and replay regression tests ──────────────
    //
    // The shell ran all three unconditionally (via `&&`, so it short-circuited
    // on the first failure) and set the forged/stale/replayed trio only if the
    // combined status was zero. Short-circuiting is preserved: a later gate
    // adds no information once an earlier one has failed the trio.
    let mut gates_passed = true;
    for test_name in TRAVERSAL_GATE_TESTS {
        match host.run_required_test(TRAVERSAL_GATE_CRATE, test_name, &paths.local_tests_log) {
            Ok(true) => {}
            Ok(false) => {
                gates_passed = false;
                break;
            }
            Err(err) => {
                return ScenarioOutcome::failed(
                    checks,
                    format!("running signed traversal tamper and replay regression tests: {err}"),
                );
            }
        }
    }
    if gates_passed {
        checks.record(CHECK_FORGED, Verdict::Pass);
        checks.record(CHECK_STALE, Verdict::Pass);
        checks.record(CHECK_REPLAYED, Verdict::Pass);
    }

    // ── freshness: build both siblings, THEN re-mint the signed baseline ────
    //
    // The sibling builds come first so their compile time is spent before the
    // fresh bundles' lifetime starts, not inside it. A failure of either step
    // fails the stage closed: without fresh signed state the live checks
    // below would measure an expiry, not the property they claim.
    for bin in [ENDPOINT_HIJACK_BIN, CONTROL_SURFACE_BIN] {
        if let Err(err) = host.build_validator_bin(bin) {
            return ScenarioOutcome::failed(
                checks,
                format!("building sibling validator {bin} before the live checks: {err}"),
            );
        }
    }
    if let Err(err) = (inputs.refresh_signed_baseline)() {
        return ScenarioOutcome::failed(
            checks,
            format!("re-minting the signed direct baseline before the live hijack test: {err}"),
        );
    }

    // ── 2. live rogue-endpoint hijack denial ────────────────────────────────
    //
    // D(4) pre-check, katana-xnet-1280: the hijack validator refused with an
    // EMPTY log (its own refusal carried no captured status), so the stage's
    // evidence could not say what the client looked like. Ask the client for
    // its status FIRST, over the same ssh transport the validator will use,
    // and refuse here — before any mutation — when the baseline is fail-closed
    // or unparseable. The captured text is clipped and key-material is
    // redacted before it reaches the failure summary. Never skipped, never
    // inferred: a host that cannot answer fails the stage closed.
    let client_baseline = host.capture_node_status(inputs.client_host, DAEMON_SOCKET);
    match client_baseline.as_deref() {
        Ok(status) if !baseline_status_is_fail_closed(status) => {}
        Ok(status) => {
            return ScenarioOutcome::failed(
                checks,
                format!(
                    "client {} is already fail-closed or unparseable before the endpoint \
                     hijack test; refusing to mutate the lab; captured status: {}",
                    inputs.client_host,
                    clip_status_for_log(status)
                ),
            );
        }
        Err(err) => {
            return ScenarioOutcome::failed(
                checks,
                format!("checking the client baseline before the endpoint hijack test: {err}"),
            );
        }
    }
    let rogue_ip = inputs.rogue_endpoint_ip.to_string();
    let identity = path_arg(inputs.ssh_identity_file);
    let endpoint_report_arg = path_arg(&paths.endpoint_report);
    let endpoint_log_arg = path_arg(&paths.endpoint_log);
    let endpoint_args = [
        "--ssh-identity-file",
        identity.as_str(),
        "--client-host",
        inputs.client_host,
        "--rogue-endpoint-ip",
        rogue_ip.as_str(),
        "--report-path",
        endpoint_report_arg.as_str(),
        "--log-path",
        endpoint_log_arg.as_str(),
    ];
    let endpoint_ran = match host.run_validator_bin(ENDPOINT_HIJACK_BIN, &endpoint_args) {
        Ok(succeeded) => succeeded,
        Err(err) => {
            return ScenarioOutcome::failed(
                checks,
                format!("running live rogue-endpoint hijack denial test: {err}"),
            );
        }
    };
    if !endpoint_ran && !host.report_exists(&paths.endpoint_report) {
        return ScenarioOutcome::failed(
            checks,
            "endpoint hijack validator failed before emitting evidence",
        );
    }
    match host.read_report_checks(&paths.endpoint_report, ENDPOINT_HIJACK_CHECKS) {
        Ok(values) => checks.record_bool(CHECK_ROGUE, all_pass(&values)),
        Err(err) => {
            return ScenarioOutcome::failed(
                checks,
                format!("reading endpoint hijack evidence failed: {err}"),
            );
        }
    }

    // ── 3. live control-surface exposure validation ─────────────────────────
    //
    // N12: the sibling is invoked with the opt-in `--expected-listener-set`
    // flag, so it evaluates AND writes the CS4 expected-listener-set report
    // next to the primary one and gates its own exit status on the
    // conjunction. The stage decides from REPORT CONTENTS first: it requires
    // the three shipped aggregates from the primary report AND the
    // expected-set aggregate from the expected-set report, failing closed on
    // any missing report or missing key (a missing key reads as "fail"
    // through `read_report_checks`). The exit status is an ADDITIONAL
    // necessary condition, never a substitute: the check passes only when
    // the sibling also exited zero (see `control_ran` below).
    let control_report_arg = path_arg(&paths.control_report);
    let control_log_arg = path_arg(&paths.control_log);
    let control_args = [
        "--ssh-identity-file",
        identity.as_str(),
        "--exit-host",
        inputs.exit_host,
        "--client-host",
        inputs.client_host,
        "--probe-host",
        inputs.probe_host,
        // N12: opt-in exact expected-listener-set check (CS4). CLI flag only;
        // there is deliberately no environment-variable switch.
        "--expected-listener-set",
        "--report-path",
        control_report_arg.as_str(),
        "--log-path",
        control_log_arg.as_str(),
    ];
    let control_ran = match host.run_validator_bin(CONTROL_SURFACE_BIN, &control_args) {
        Ok(succeeded) => succeeded,
        Err(err) => {
            return ScenarioOutcome::failed(
                checks,
                format!("running live control-surface exposure validation: {err}"),
            );
        }
    };
    if !control_ran && !host.report_exists(&paths.control_report) {
        return ScenarioOutcome::failed(
            checks,
            "control-surface exposure validator failed before emitting evidence",
        );
    }
    // Fail closed when the expected-set report is missing: an old binary that
    // ignores the flag, a validator that died before writing it, or a dropped
    // flag must all fail the stage rather than read as a pass.
    if !host.report_exists(&paths.control_expected_report) {
        return ScenarioOutcome::failed(
            checks,
            "control-surface expected-listener-set report missing (CS4 flag not honoured or validator died before emitting it)",
        );
    }
    let shipped =
        match host.read_report_checks(&paths.control_report, CONTROL_SURFACE_SHIPPED_CHECKS) {
            Ok(v) => v,
            Err(err) => {
                return ScenarioOutcome::failed(
                    checks,
                    format!("reading control-surface evidence failed: {err}"),
                );
            }
        };
    let expected = match host.read_report_checks(
        &paths.control_expected_report,
        CONTROL_SURFACE_EXPECTED_SET_CHECKS,
    ) {
        Ok(v) => v,
        Err(err) => {
            return ScenarioOutcome::failed(
                checks,
                format!("reading control-surface expected-set evidence failed: {err}"),
            );
        }
    };
    // With `--expected-listener-set` the sibling exits zero only when its own
    // conjunction (shipped gate AND expected set) passed, so a non-zero exit
    // can never be a pass: the reports on disk (left by an earlier run in a
    // reused report directory, or written before the sibling failed on its
    // last step) must not stand in for this invocation's verdict.
    checks.record_bool(
        CHECK_CONTROL_SURFACE,
        control_ran && all_pass(&shipped) && all_pass(&expected),
    );

    // ── final gates, in the shell's order ───────────────────────────────────
    if !checks.passed(CHECK_FORGED) {
        return ScenarioOutcome::failed(
            checks,
            "forged/stale/replayed traversal rejection evidence did not pass",
        );
    }
    if !checks.passed(CHECK_ROGUE) {
        return ScenarioOutcome::failed(
            checks,
            "rogue endpoint hijack denial evidence did not pass",
        );
    }
    if !checks.passed(CHECK_CONTROL_SURFACE) {
        return ScenarioOutcome::failed(checks, "control-surface exposure evidence did not pass");
    }

    let source_artifacts = vec![
        path_arg(&paths.endpoint_report),
        path_arg(&paths.control_report),
        path_arg(&paths.control_expected_report),
        path_arg(&paths.trust_summary),
    ];
    let log_artifacts = vec![
        path_arg(&paths.local_tests_log),
        path_arg(&paths.endpoint_log),
        path_arg(&paths.control_log),
    ];
    let mut outcome = ScenarioOutcome::passed(checks);
    outcome.source_artifacts = source_artifacts;
    outcome.log_artifacts = log_artifacts;
    outcome
}

/// Render a path for argv. Lossy conversion is acceptable here and nowhere
/// else: these paths are orchestrator-derived (a report dir joined with a fixed
/// literal), never guest-supplied, so there is no untrusted content to mangle.
fn path_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// True when `values` are all `"pass"` — re-exported spelling used by the
/// tests to build fixtures without importing the host module.
#[cfg(test)]
fn pass_values(count: usize) -> Vec<String> {
    vec![super::host::CHECK_PASS.to_owned(); count]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::{
        HostCall, RecordingHost,
    };
    use std::collections::BTreeMap;

    fn artifact_dir() -> PathBuf {
        PathBuf::from("/tmp/rustynet-cn3-tests")
    }

    /// REAL healthy client status shape, katana-xnet-1280
    /// cross_network_controller_switch.log:380: the baseline pre-check asks
    /// for this before the hijack sibling runs, and every host that is not
    /// testing the pre-check itself scripts this healthy capture.
    const REAL_HEALTHY_CLIENT_STATUS: &str = "node_id=katana-client-1-bootstrap node_role=client state=ExitActive generation=1 exit_node=katana-exit-1-bootstrap exit_node_addr=10.10.0.3";

    fn real_healthy_client_status() -> BTreeMap<String, String> {
        BTreeMap::from([(
            "debian@client-host".to_owned(),
            REAL_HEALTHY_CLIENT_STATUS.to_owned(),
        )])
    }

    /// REAL fail-closed client status shape, katana-xnet-1280
    /// cross_network_failback_roaming.log:400: a client left in this posture
    /// by an earlier stage must be REFUSED before the hijack sibling mutates
    /// the lab, and the refusal must carry the captured status (clipped), not
    /// an empty validator log.
    #[test]
    fn a_real_fail_closed_client_is_refused_before_the_hijack_sibling_runs() {
        let mut host = healthy_host();
        host.node_status_by_target.insert(
            "debian@client-host".to_owned(),
            "node_id=katana-client-1-bootstrap node_role=client state=FailClosed generation=2 restriction_mode=Permanent bootstrap_error=reconcile failure threshold exceeded: 54".to_owned(),
        );
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert!(
            outcome.failure_summary.contains("already fail-closed"),
            "summary: {}",
            outcome.failure_summary
        );
        assert!(
            outcome.failure_summary.contains("state=FailClosed"),
            "the refusal must carry the captured status: {}",
            outcome.failure_summary
        );
        // The refusal happens BEFORE the sibling validator: no hijack bin
        // call, no mutation of the lab.
        assert!(
            !host
                .recorded()
                .iter()
                .any(|call| matches!(call, HostCall::ValidatorBin { bin, .. } if bin == ENDPOINT_HIJACK_BIN)),
            "the hijack sibling must never be launched on a fail-closed baseline"
        );
    }

    /// A client whose status cannot be captured at all (empty script, ssh
    /// failure shape) fails the stage closed: no capture, no mutation.
    #[test]
    fn a_client_whose_status_cannot_be_captured_fails_before_the_hijack_sibling_runs() {
        let host = healthy_host();
        // healthy_host() scripts only debian@client-host; simulate a host
        // that cannot answer by removing the scripted capture.
        let host = RecordingHost {
            node_status_by_target: BTreeMap::new(),
            ..host
        };
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert!(
            outcome
                .failure_summary
                .contains("checking the client baseline before the endpoint hijack test"),
            "summary: {}",
            outcome.failure_summary
        );
        assert!(!host.recorded().iter().any(
            |call| matches!(call, HostCall::ValidatorBin { bin, .. } if bin == ENDPOINT_HIJACK_BIN)
        ),);
    }

    fn paths() -> TraversalAdversarialPaths {
        TraversalAdversarialPaths::in_dir(&artifact_dir())
    }

    fn inputs<'a>(identity: &'a Path, dir: &'a Path) -> TraversalAdversarialInputs<'a> {
        TraversalAdversarialInputs {
            ssh_identity_file: identity,
            client_host: "debian@client-host",
            exit_host: "debian@exit-host",
            probe_host: "debian@probe-host",
            rogue_endpoint_ip: DEFAULT_ROGUE_ENDPOINT_IP,
            artifact_dir: dir,
            refresh_signed_baseline: &fresh_baseline_ok,
        }
    }

    fn fresh_baseline_ok() -> Result<(), String> {
        Ok(())
    }

    /// The re-mint must come AFTER the gate tests and both sibling builds
    /// (whose minutes would otherwise eat the fresh bundles' lifetime) and
    /// BEFORE the hijack sibling, with nothing slow in between.
    #[test]
    fn the_signed_baseline_is_reminted_after_the_slow_steps_and_right_before_the_hijack() {
        let host = healthy_host();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let reminted_at = std::cell::Cell::new(None);
        let refresh = || {
            reminted_at.set(Some(host.recorded().len()));
            Ok(())
        };
        let mut adversarial = inputs(&identity, &dir);
        adversarial.refresh_signed_baseline = &refresh;
        let outcome = run(&host, &adversarial);
        assert!(outcome.is_pass(), "summary: {}", outcome.failure_summary);

        let calls = host.recorded();
        let at = reminted_at.get().expect("the baseline must be re-minted");
        let hijack = calls
            .iter()
            .position(|call| matches!(call, HostCall::ValidatorBin { bin, .. } if bin == ENDPOINT_HIJACK_BIN))
            .expect("the hijack sibling runs");
        assert_eq!(
            at, hijack,
            "nothing may run between the re-mint and the hijack: {calls:?}"
        );
        for (idx, call) in calls.iter().enumerate() {
            if matches!(
                call,
                HostCall::RequiredTest { .. } | HostCall::BuildValidatorBin { .. }
            ) {
                assert!(idx < at, "slow step {call:?} ran after the re-mint");
            }
        }
        for bin in [ENDPOINT_HIJACK_BIN, CONTROL_SURFACE_BIN] {
            assert!(
                calls
                    .iter()
                    .any(|call| matches!(call, HostCall::BuildValidatorBin { bin: b } if b == bin)),
                "{bin} must be built before the re-mint"
            );
        }
    }

    #[test]
    fn a_failed_remint_fails_the_stage_before_any_live_mutation() {
        let host = healthy_host();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let refuse = || Err("exit could not issue".to_owned());
        let mut adversarial = inputs(&identity, &dir);
        adversarial.refresh_signed_baseline = &refuse;
        let outcome = run(&host, &adversarial);
        assert!(!outcome.is_pass());
        assert!(
            outcome
                .failure_summary
                .starts_with("re-minting the signed direct baseline before the live hijack test:"),
            "got: {}",
            outcome.failure_summary
        );
        assert!(
            !host
                .recorded()
                .iter()
                .any(|call| matches!(call, HostCall::ValidatorBin { .. })),
            "no sibling may run on a stale baseline"
        );
    }

    #[test]
    fn a_sibling_that_cannot_be_built_fails_closed_before_the_remint() {
        let mut host = healthy_host();
        host.build_errors.push(CONTROL_SURFACE_BIN.to_owned());
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let reminted = std::cell::Cell::new(false);
        let refresh = || {
            reminted.set(true);
            Ok(())
        };
        let mut adversarial = inputs(&identity, &dir);
        adversarial.refresh_signed_baseline = &refresh;
        let outcome = run(&host, &adversarial);
        assert!(!outcome.is_pass());
        assert!(
            outcome
                .failure_summary
                .starts_with("building sibling validator"),
            "got: {}",
            outcome.failure_summary
        );
        assert!(!reminted.get(), "no re-mint before the siblings are built");
    }

    /// A host where every gate and both siblings pass with full evidence.
    fn healthy_host() -> RecordingHost {
        let p = paths();
        let mut report_checks = BTreeMap::new();
        report_checks.insert(p.endpoint_report.clone(), pass_values(3));
        // N12: the shipped aggregates are the 3 keys the stage still reads
        // from the primary report; the legacy listener keys are gone from the
        // stage's read list (a healthy userspace node FAILS them there).
        report_checks.insert(p.control_report.clone(), pass_values(3));
        report_checks.insert(p.control_expected_report.clone(), pass_values(1));
        RecordingHost {
            existing_reports: vec![
                p.endpoint_report,
                p.control_report,
                p.control_expected_report,
            ],
            report_checks,
            node_status_by_target: real_healthy_client_status(),
            ..RecordingHost::default()
        }
    }

    #[test]
    fn passes_when_gates_and_both_siblings_report_full_evidence() {
        let host = healthy_host();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(outcome.is_pass(), "summary: {}", outcome.failure_summary);
        assert_eq!(outcome.failure_summary, "");
        for name in ALL_CHECKS {
            assert!(outcome.checks.passed(name), "{name} should pass");
        }
        // Report order is the shell's emission order and report consumers read
        // it positionally, so it is part of the contract.
        assert_eq!(
            outcome.checks.as_report_args(),
            vec![
                "forged_traversal_rejected=pass",
                "stale_traversal_rejected=pass",
                "replayed_traversal_rejected=pass",
                "rogue_endpoint_rejected=pass",
                "control_surface_exposure_blocked=pass",
            ]
        );
    }

    #[test]
    fn runs_all_three_traversal_gates_against_the_daemon_crate() {
        let host = healthy_host();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let _ = run(&host, &inputs(&identity, &dir));

        let gate_calls: Vec<String> = host
            .recorded()
            .into_iter()
            .filter_map(|call| match call {
                HostCall::RequiredTest {
                    crate_name,
                    test_name,
                    log_path,
                } => {
                    assert_eq!(crate_name, TRAVERSAL_GATE_CRATE);
                    // Every gate appends to the one log the report declares.
                    assert_eq!(log_path, paths().local_tests_log);
                    Some(test_name)
                }
                _ => None,
            })
            .collect();
        assert_eq!(gate_calls, TRAVERSAL_GATE_TESTS.to_vec());
    }

    #[test]
    fn a_failing_traversal_gate_fails_the_whole_forged_stale_replayed_trio() {
        let mut host = healthy_host();
        host.required_test_results
            .insert(TRAVERSAL_GATE_TESTS[1].to_owned(), false);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "forged/stale/replayed traversal rejection evidence did not pass"
        );
        // All three fail together: the shell coupled them to one combined status.
        assert!(!outcome.checks.passed(CHECK_FORGED));
        assert!(!outcome.checks.passed(CHECK_STALE));
        assert!(!outcome.checks.passed(CHECK_REPLAYED));
    }

    #[test]
    fn a_failing_gate_short_circuits_the_remaining_gates() {
        let mut host = healthy_host();
        host.required_test_results
            .insert(TRAVERSAL_GATE_TESTS[0].to_owned(), false);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let _ = run(&host, &inputs(&identity, &dir));

        let gate_count = host
            .recorded()
            .iter()
            .filter(|call| matches!(call, HostCall::RequiredTest { .. }))
            .count();
        assert_eq!(
            gate_count, 1,
            "later gates add nothing once the trio failed"
        );
    }

    #[test]
    fn a_gate_that_cannot_run_fails_closed_rather_than_reading_as_a_pass() {
        let mut host = healthy_host();
        host.required_test_errors
            .push(TRAVERSAL_GATE_TESTS[0].to_owned());
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert!(
            outcome
                .failure_summary
                .starts_with("running signed traversal tamper and replay regression tests:"),
            "got: {}",
            outcome.failure_summary
        );
        assert!(!outcome.checks.passed(CHECK_FORGED));
    }

    #[test]
    fn endpoint_hijack_failing_without_evidence_fails_closed() {
        let p = paths();
        let mut report_checks = BTreeMap::new();
        report_checks.insert(p.control_report.clone(), pass_values(3));
        report_checks.insert(p.control_expected_report.clone(), pass_values(1));
        let mut validator_results = BTreeMap::new();
        validator_results.insert(ENDPOINT_HIJACK_BIN.to_owned(), false);
        let host = RecordingHost {
            // endpoint report deliberately absent
            existing_reports: vec![p.control_report, p.control_expected_report],
            report_checks,
            validator_results,
            node_status_by_target: real_healthy_client_status(),
            ..RecordingHost::default()
        };
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "endpoint hijack validator failed before emitting evidence"
        );
    }

    #[test]
    fn endpoint_hijack_failing_with_evidence_still_reads_its_checks() {
        // The shell deliberately continued when the sibling exited non-zero but
        // left a report: the report is the evidence, not the exit status.
        let p = paths();
        let mut report_checks = BTreeMap::new();
        report_checks.insert(p.endpoint_report.clone(), pass_values(3));
        report_checks.insert(p.control_report.clone(), pass_values(3));
        report_checks.insert(p.control_expected_report.clone(), pass_values(1));
        let mut validator_results = BTreeMap::new();
        validator_results.insert(ENDPOINT_HIJACK_BIN.to_owned(), false);
        let host = RecordingHost {
            existing_reports: vec![
                p.endpoint_report,
                p.control_report,
                p.control_expected_report,
            ],
            report_checks,
            validator_results,
            node_status_by_target: real_healthy_client_status(),
            ..RecordingHost::default()
        };
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(outcome.is_pass(), "summary: {}", outcome.failure_summary);
        assert!(outcome.checks.passed(CHECK_ROGUE));
    }

    #[test]
    fn a_partially_passing_endpoint_report_does_not_pass_the_rogue_check() {
        let p = paths();
        let mut report_checks = BTreeMap::new();
        report_checks.insert(
            p.endpoint_report.clone(),
            vec!["pass".to_owned(), "fail".to_owned(), "pass".to_owned()],
        );
        report_checks.insert(p.control_report.clone(), pass_values(3));
        report_checks.insert(p.control_expected_report.clone(), pass_values(1));
        let host = RecordingHost {
            existing_reports: vec![
                p.endpoint_report,
                p.control_report,
                p.control_expected_report,
            ],
            report_checks,
            node_status_by_target: real_healthy_client_status(),
            ..RecordingHost::default()
        };
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "rogue endpoint hijack denial evidence did not pass"
        );
    }

    #[test]
    fn a_report_missing_a_check_reads_as_fail_not_as_absent() {
        let p = paths();
        let mut report_checks = BTreeMap::new();
        // Only two of the three endpoint checks are present.
        report_checks.insert(
            p.endpoint_report.clone(),
            vec!["pass".to_owned(), "pass".to_owned()],
        );
        report_checks.insert(p.control_report.clone(), pass_values(3));
        report_checks.insert(p.control_expected_report.clone(), pass_values(1));
        let host = RecordingHost {
            existing_reports: vec![
                p.endpoint_report,
                p.control_report,
                p.control_expected_report,
            ],
            report_checks,
            node_status_by_target: real_healthy_client_status(),
            ..RecordingHost::default()
        };
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "rogue endpoint hijack denial evidence did not pass"
        );
    }

    #[test]
    fn control_surface_failing_without_evidence_fails_closed() {
        let p = paths();
        let mut report_checks = BTreeMap::new();
        report_checks.insert(p.endpoint_report.clone(), pass_values(3));
        let mut validator_results = BTreeMap::new();
        validator_results.insert(CONTROL_SURFACE_BIN.to_owned(), false);
        let host = RecordingHost {
            existing_reports: vec![p.endpoint_report],
            report_checks,
            validator_results,
            node_status_by_target: real_healthy_client_status(),
            ..RecordingHost::default()
        };
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "control-surface exposure validator failed before emitting evidence"
        );

        // T-W6 (N12): the primary report exists — written by THIS run — but
        // the expected-set report is absent and the binary exited non-zero.
        // The exit status is not consulted and the primary is not sufficient:
        // the missing expected-set evidence is what fails the stage.
        let mut host = healthy_host();
        host.validator_results
            .insert(CONTROL_SURFACE_BIN.to_owned(), false);
        host.validator_written_reports.insert(
            CONTROL_SURFACE_BIN.to_owned(),
            vec![p.control_report.clone()],
        );
        let outcome = run(&host, &inputs(&identity, &dir));
        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "control-surface expected-listener-set report missing (CS4 flag not honoured or validator died before emitting it)"
        );
        // The verdict was never recorded as a pass.
        assert!(!outcome.checks.passed(CHECK_CONTROL_SURFACE));
    }

    /// Follow-up to N12 (review MEDIUM-1): both control-surface reports have
    /// fixed names in the one artifact directory every NAT profile of the
    /// stage shares, and `report_exists` proves existence, not freshness. A
    /// passing pair left by an earlier profile or run must not stand in for
    /// evidence the validator did not write this time: the stage removes both
    /// before it runs anything, so a validator that writes nothing leaves no
    /// primary report and the stage fails exactly as it would on an empty
    /// directory.
    #[test]
    fn a_stale_control_surface_pair_cannot_stand_in_for_this_run_s_reports() {
        let mut host = healthy_host();
        // This run's validator died before writing either report.
        host.validator_written_reports
            .insert(CONTROL_SURFACE_BIN.to_owned(), Vec::new());
        host.validator_results
            .insert(CONTROL_SURFACE_BIN.to_owned(), false);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(
            !outcome.is_pass(),
            "stale reports must not pass the stage: {}",
            outcome.failure_summary
        );
        assert_eq!(
            outcome.failure_summary,
            "control-surface exposure validator failed before emitting evidence"
        );
        assert!(!outcome.checks.passed(CHECK_CONTROL_SURFACE));
    }

    /// The exit status is not the evidence either: a validator that exits
    /// zero without writing anything owns no reports, however many are lying
    /// around from before.
    #[test]
    fn a_validator_that_exits_zero_without_writing_cannot_borrow_a_stale_report() {
        let mut host = healthy_host();
        host.validator_written_reports
            .insert(CONTROL_SURFACE_BIN.to_owned(), Vec::new());
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass(), "summary: {}", outcome.failure_summary);
        assert!(
            outcome
                .failure_summary
                .contains("expected-listener-set report missing"),
            "summary: {}",
            outcome.failure_summary
        );
        assert!(!outcome.checks.passed(CHECK_CONTROL_SURFACE));
    }

    /// The realistic shape: an old binary honours `--report-path` but not
    /// `--expected-listener-set`, so it writes a FRESH primary report and
    /// exits zero. The stale expected-set report must not complete the pair.
    #[test]
    fn a_fresh_primary_report_does_not_lend_freshness_to_a_stale_expected_set_report() {
        let mut host = healthy_host();
        host.validator_written_reports.insert(
            CONTROL_SURFACE_BIN.to_owned(),
            vec![paths().control_report.clone()],
        );
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass(), "summary: {}", outcome.failure_summary);
        assert!(
            outcome
                .failure_summary
                .contains("expected-listener-set report missing"),
            "summary: {}",
            outcome.failure_summary
        );
        assert!(!outcome.checks.passed(CHECK_CONTROL_SURFACE));
    }

    /// A host that cannot clear the stale reports cannot later tell stale
    /// from fresh, so the stage refuses before any gate runs, before a
    /// sibling is built or run, and before the lab is touched — whichever of
    /// the three reports is the one it cannot remove. The refusal names the
    /// kind of evidence it could not clear.
    #[test]
    fn a_stale_report_that_cannot_be_removed_fails_the_stage_before_anything_runs() {
        let p = paths();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        for (stuck, kind) in [
            (&p.endpoint_report, "endpoint-hijack"),
            (&p.control_report, "control-surface"),
            (&p.control_expected_report, "control-surface"),
        ] {
            let mut host = healthy_host();
            host.report_remove_errors.push(stuck.clone());
            let outcome = run(&host, &inputs(&identity, &dir));

            assert!(!outcome.is_pass(), "got: {}", outcome.failure_summary);
            assert!(
                outcome
                    .failure_summary
                    .starts_with(&format!("removing stale {kind} evidence failed:")),
                "got: {}",
                outcome.failure_summary
            );
            assert!(
                outcome
                    .failure_summary
                    .contains(&stuck.display().to_string()),
                "the refusal must name the report: {}",
                outcome.failure_summary
            );
            assert!(!outcome.checks.passed(CHECK_CONTROL_SURFACE));
            let calls = host.recorded();
            assert!(
                calls.iter().all(|call| matches!(
                    call,
                    HostCall::WriteArtifact { .. } | HostCall::RemoveReport { .. }
                )),
                "no gate, build or validator may run: {calls:?}"
            );
        }
    }

    /// Placement: all three stale reports go right after the trust summary
    /// (the first evidence) and before the first gate, in the order the stage
    /// reads them, and nothing else is removed.
    #[test]
    fn the_stale_reports_are_removed_before_anything_else_runs() {
        let p = paths();
        let host = healthy_host();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));
        assert!(outcome.is_pass(), "summary: {}", outcome.failure_summary);

        let calls = host.recorded();
        assert!(
            matches!(&calls[0], HostCall::WriteArtifact { path, .. } if path == &p.trust_summary),
            "the trust summary is still written first: {calls:?}"
        );
        let removed = removed_reports(&calls);
        assert_eq!(
            removed,
            vec![
                p.endpoint_report.as_path(),
                p.control_report.as_path(),
                p.control_expected_report.as_path(),
            ],
            "exactly the three reports the stage reads, in reading order"
        );
        assert!(
            (1..=3).all(|index| matches!(calls.get(index), Some(HostCall::RemoveReport { .. }))),
            "the removals come right after the trust summary: {calls:?}"
        );
        assert!(
            matches!(calls.get(4), Some(HostCall::RequiredTest { .. })),
            "and before the first gate: {calls:?}"
        );
    }

    /// The removal must not be conditioned on the stage's own existence
    /// probe: `remove_report` treats "already gone" as success, and a call
    /// that is skipped because the report was absent at the probe lets a
    /// report that appears between the probe and the validator run stand in
    /// for this run's evidence.
    #[test]
    fn a_host_without_leftover_reports_is_still_asked_to_remove_them() {
        let p = paths();
        let mut host = healthy_host();
        host.existing_reports.retain(|path| {
            path != &p.endpoint_report
                && path != &p.control_report
                && path != &p.control_expected_report
        });
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));
        // The mock validator writes nothing, so the stage cannot pass here;
        // what matters is that all three removals were still requested.
        assert!(!outcome.is_pass());
        let calls = host.recorded();
        assert_eq!(
            removed_reports(&calls),
            vec![
                p.endpoint_report.as_path(),
                p.control_report.as_path(),
                p.control_expected_report.as_path(),
            ],
            "all three reports are removed even when none is on disk"
        );
        assert!(
            (1..=3).all(|index| matches!(calls.get(index), Some(HostCall::RemoveReport { .. }))),
            "right after the trust summary: {calls:?}"
        );
    }

    fn removed_reports(calls: &[HostCall]) -> Vec<&Path> {
        calls
            .iter()
            .filter_map(|call| match call {
                HostCall::RemoveReport { report_path } => Some(report_path.as_path()),
                _ => None,
            })
            .collect()
    }

    /// The endpoint-hijack report has the same fixed name and sits in the
    /// same shared, reused artifact directory as the two control-surface
    /// reports, so it has the same exposure: a passing report left by an
    /// earlier run must not stand in for a validator that died before
    /// writing anything. `report_exists` proves existence, not freshness, so
    /// the stale report has to be gone before the sibling runs.
    #[test]
    fn a_stale_endpoint_hijack_report_cannot_stand_in_for_a_dead_validator() {
        let mut host = healthy_host();
        host.validator_written_reports
            .insert(ENDPOINT_HIJACK_BIN.to_owned(), Vec::new());
        host.validator_results
            .insert(ENDPOINT_HIJACK_BIN.to_owned(), false);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass(), "summary: {}", outcome.failure_summary);
        assert_eq!(
            outcome.failure_summary,
            "endpoint hijack validator failed before emitting evidence"
        );
        assert!(!outcome.checks.passed(CHECK_ROGUE));
        let calls = host.recorded();
        assert!(
            !calls.iter().any(|call| matches!(
                call,
                HostCall::ReadReport { report_path, .. } if report_path == &paths().endpoint_report
            )),
            "the stale endpoint-hijack report must never be read: {calls:?}"
        );
    }

    /// T-W1 (N12): the stage always passes `--expected-listener-set`, so the
    /// expected-set report must exist. A validator that ignores the flag (old
    /// binary, dropped argv, crash before the write) leaves it absent and the
    /// stage must fail closed — including when the primary report exists and
    /// the binary even exited zero, because the report contents, not the exit
    /// status, are the evidence.
    #[test]
    fn dropping_the_cs4_flag_fails_the_stage_closed() {
        let p = paths();
        let mut host = healthy_host();
        host.existing_reports
            .retain(|path| path != &p.control_expected_report);
        host.report_checks.remove(&p.control_expected_report);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert!(
            outcome
                .failure_summary
                .contains("expected-listener-set report missing"),
            "summary: {}",
            outcome.failure_summary
        );
        // The verdict was never recorded as a pass.
        assert!(!outcome.checks.passed(CHECK_CONTROL_SURFACE));

        // Same refusal when the binary ALSO exited non-zero (its exit status
        // is not consulted; the missing report is what fails the stage).
        let mut host = healthy_host();
        host.existing_reports
            .retain(|path| path != &p.control_expected_report);
        host.report_checks.remove(&p.control_expected_report);
        host.validator_results
            .insert(CONTROL_SURFACE_BIN.to_owned(), false);
        let outcome = run(&host, &inputs(&identity, &dir));
        assert!(!outcome.is_pass());
        assert!(
            outcome
                .failure_summary
                .contains("expected-listener-set report missing"),
            "summary: {}",
            outcome.failure_summary
        );
    }

    /// T-W2 (N12): an unreadable expected-set report fails closed on the
    /// read, never defaults to a pass.
    #[test]
    fn an_unreadable_expected_set_report_fails_closed() {
        let mut host = healthy_host();
        host.report_read_errors
            .push(paths().control_expected_report);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert!(
            outcome
                .failure_summary
                .starts_with("reading control-surface expected-set evidence failed:"),
            "got: {}",
            outcome.failure_summary
        );
    }

    /// T-W2b (N12): an expected-set report that does not carry the aggregate
    /// key reads as "fail" (never absent) and fails the stage at the gate.
    #[test]
    fn an_expected_set_report_without_the_aggregate_key_fails_closed() {
        let mut host = healthy_host();
        // Expected report present but its checks vector is empty: the mock
        // (and the real reader) fill missing keys with "fail".
        host.report_checks
            .insert(paths().control_expected_report, vec![]);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "control-surface exposure evidence did not pass"
        );
        assert!(!outcome.checks.passed(CHECK_CONTROL_SURFACE));
    }

    /// T-W3 (N12): a failing expected-set aggregate fails the stage even
    /// though every shipped key in the PRIMARY report passes — proving the
    /// conjunct is read from the EXPECTED-SET report, not from the primary.
    #[test]
    fn the_expected_aggregate_is_read_from_the_expected_set_report_path() {
        let mut host = healthy_host();
        host.report_checks
            .insert(paths().control_expected_report, vec!["fail".to_owned()]);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "control-surface exposure evidence did not pass"
        );
    }

    /// T-W4 (N12): a shipped daemon-socket aggregate failure fails the stage
    /// even with a perfect expected set — the conjunction is symmetric; a
    /// perfect listener set must not mask a shipped-check failure (mirrors
    /// `a_bad_socket_mode_fails_the_gate_even_with_a_perfect_listener_set`).
    #[test]
    fn a_shipped_socket_failure_fails_the_stage_even_with_a_perfect_expected_set() {
        let mut host = healthy_host();
        // Primary: daemon aggregate fail, helper and remote-DNS pass.
        host.report_checks.insert(
            paths().control_report,
            vec!["fail".to_owned(), "pass".to_owned(), "pass".to_owned()],
        );
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "control-surface exposure evidence did not pass"
        );
        assert!(!outcome.checks.passed(CHECK_CONTROL_SURFACE));
    }

    /// T-W5 (N12): a SKIPPED remote underlay DNS probe fails the stage. The
    /// binary's own gate tolerates "skipped"; the stage requires "pass", the
    /// shipped strictness. Activation must not weaken this.
    #[test]
    fn a_skipped_remote_dns_probe_still_fails_the_stage() {
        let mut host = healthy_host();
        host.report_checks.insert(
            paths().control_report,
            vec!["pass".to_owned(), "pass".to_owned(), "skipped".to_owned()],
        );
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "control-surface exposure evidence did not pass"
        );
    }

    #[test]
    fn a_partially_passing_control_surface_report_fails_that_check() {
        let p = paths();
        let mut report_checks = BTreeMap::new();
        report_checks.insert(p.endpoint_report.clone(), pass_values(3));
        // The stage's shipped read is the 3-key list; the third key
        // (remote_underlay_dns_probe_blocked) failing fails the stage even
        // with a perfect expected set.
        report_checks.insert(
            p.control_report.clone(),
            vec!["pass".to_owned(), "pass".to_owned(), "fail".to_owned()],
        );
        report_checks.insert(p.control_expected_report.clone(), pass_values(1));
        let host = RecordingHost {
            existing_reports: vec![
                p.endpoint_report,
                p.control_report,
                p.control_expected_report,
            ],
            report_checks,
            node_status_by_target: real_healthy_client_status(),
            ..RecordingHost::default()
        };
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert_eq!(
            outcome.failure_summary,
            "control-surface exposure evidence did not pass"
        );
    }

    #[test]
    fn a_non_zero_validator_exit_cannot_pass_on_fresh_reports() {
        // Fresh, fully passing reports from this run, but the sibling did not
        // exit zero. With `--expected-listener-set` the sibling returns Ok
        // only when its own conjunction (shipped gate AND expected set)
        // passed, so a zero exit is a necessary condition of every
        // legitimate pass: the reports alone must not carry the check.
        let mut host = healthy_host();
        host.validator_results
            .insert(CONTROL_SURFACE_BIN.to_owned(), false);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass(), "stage passed on reports alone");
        assert!(!outcome.checks.passed(CHECK_CONTROL_SURFACE));
        assert!(outcome.checks.passed(CHECK_ROGUE));
        assert_eq!(
            outcome.failure_summary,
            "control-surface exposure evidence did not pass"
        );
    }

    #[test]
    fn siblings_are_invoked_argv_only_with_the_shell_s_flag_set() {
        let host = healthy_host();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let _ = run(&host, &inputs(&identity, &dir));

        let p = paths();
        let bins: Vec<(String, Vec<String>)> = host
            .recorded()
            .into_iter()
            .filter_map(|call| match call {
                HostCall::ValidatorBin { bin, args } => Some((bin, args)),
                _ => None,
            })
            .collect();
        assert_eq!(bins.len(), 2);

        assert_eq!(bins[0].0, ENDPOINT_HIJACK_BIN);
        assert_eq!(
            bins[0].1,
            vec![
                "--ssh-identity-file",
                "/home/op/.ssh/id",
                "--client-host",
                "debian@client-host",
                "--rogue-endpoint-ip",
                "203.0.113.44",
                "--report-path",
                p.endpoint_report.to_str().expect("utf8 path"),
                "--log-path",
                p.endpoint_log.to_str().expect("utf8 path"),
            ]
        );

        assert_eq!(bins[1].0, CONTROL_SURFACE_BIN);
        assert_eq!(
            bins[1].1,
            vec![
                "--ssh-identity-file",
                "/home/op/.ssh/id",
                "--exit-host",
                "debian@exit-host",
                "--client-host",
                "debian@client-host",
                "--probe-host",
                "debian@probe-host",
                // N12: the opt-in CS4 flag is part of the argv contract.
                "--expected-listener-set",
                "--report-path",
                p.control_report.to_str().expect("utf8 path"),
                "--log-path",
                p.control_log.to_str().expect("utf8 path"),
            ]
        );
    }

    #[test]
    fn a_sibling_that_cannot_be_launched_fails_closed() {
        let mut host = healthy_host();
        host.validator_errors.push(ENDPOINT_HIJACK_BIN.to_owned());
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert!(
            outcome
                .failure_summary
                .starts_with("running live rogue-endpoint hijack denial test:"),
            "got: {}",
            outcome.failure_summary
        );
    }

    #[test]
    fn an_unreadable_report_fails_closed_rather_than_defaulting_to_pass() {
        let p = paths();
        let mut host = healthy_host();
        host.report_read_errors.push(p.endpoint_report);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert!(
            outcome
                .failure_summary
                .starts_with("reading endpoint hijack evidence failed:"),
            "got: {}",
            outcome.failure_summary
        );
    }

    #[test]
    fn every_check_defaults_to_fail_before_any_evidence_is_gathered() {
        let mut checks = Checks::new();
        checks.declare(ALL_CHECKS);
        for name in ALL_CHECKS {
            assert!(!checks.passed(name), "{name} must default to fail");
        }
        assert_eq!(checks.len(), 5);
    }

    #[test]
    fn a_pass_declares_every_artifact_the_report_validator_requires() {
        // The endpoint report, primary control report, CS4 expected-set
        // report and trust summary are declared as source artifacts; the
        // first three names the report validator REQUIRES for this suite in
        // `ops_cross_network_reports` (the expected-set report is declared
        // beyond that requirement, as measured evidence of the N12 gate). A
        // pass that omits a required one produces a report that fails its own
        // schema validation, so the declaration is a correctness requirement
        // rather than bookkeeping.
        let host = healthy_host();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));
        assert!(outcome.is_pass(), "summary: {}", outcome.failure_summary);

        let p = paths();
        for required in [
            &p.endpoint_report,
            &p.control_report,
            &p.control_expected_report,
            &p.trust_summary,
        ] {
            let rendered = path_arg(required);
            assert!(
                outcome.source_artifacts.contains(&rendered),
                "source artifacts must name {rendered}"
            );
        }
        for required in [&p.local_tests_log, &p.endpoint_log, &p.control_log] {
            let rendered = path_arg(required);
            assert!(
                outcome.log_artifacts.contains(&rendered),
                "log artifacts must name {rendered}"
            );
        }
    }

    #[test]
    fn the_trust_summary_is_written_before_any_evidence_is_gathered() {
        // The report validator reads the summary's contents, so it must exist;
        // writing it first means a scenario that cannot produce its own evidence
        // fails before it starts making claims.
        let host = healthy_host();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let _ = run(&host, &inputs(&identity, &dir));

        let recorded = host.recorded();
        let first = recorded.first().expect("at least one recorded call");
        match first {
            HostCall::WriteArtifact { path, contents } => {
                assert_eq!(*path, paths().trust_summary);
                assert!(
                    contents.contains("target[2].target=debian@probe-host"),
                    "{contents}"
                );
                assert!(contents.contains("all_targets_pinned=true"), "{contents}");
            }
            other => panic!("expected the trust summary write first, got {other:?}"),
        }
    }

    #[test]
    fn a_trust_summary_that_cannot_be_written_fails_the_scenario_closed() {
        let mut host = healthy_host();
        host.artifact_write_errors.push(paths().trust_summary);
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));

        assert!(!outcome.is_pass());
        assert!(
            outcome
                .failure_summary
                .starts_with("writing ssh trust summary:"),
            "got: {}",
            outcome.failure_summary
        );
    }

    #[test]
    fn artifact_paths_match_the_shell_s_derived_names() {
        let p = TraversalAdversarialPaths::in_dir(Path::new("/reports/stage"));
        assert_eq!(
            p.endpoint_report,
            PathBuf::from(
                "/reports/stage/cross_network_traversal_adversarial_endpoint_hijack_report.json"
            )
        );
        assert_eq!(
            p.control_report,
            PathBuf::from(
                "/reports/stage/cross_network_traversal_adversarial_control_surface_report.json"
            )
        );
        // N12: the sibling derives the expected-set name from the primary
        // report via `with_extension("expected_set.json")`; the stage's
        // derived name must stay byte-identical to what the sibling writes.
        assert_eq!(
            p.control_expected_report,
            PathBuf::from(
                "/reports/stage/cross_network_traversal_adversarial_control_surface_report.expected_set.json"
            )
        );
        assert_eq!(
            p.control_report.with_extension("expected_set.json"),
            p.control_expected_report,
            "the stage path must equal the sibling's derived path"
        );
    }

    // ── ported reviewer tests ──────────────────────────────────────────────

    /// Only the exact spelling `"pass"` passes the expected-set aggregate. The
    /// reader hands the stage whatever string the report carries, so a
    /// near-miss spelling, `"skipped"`, a boolean spelling or an empty value
    /// must each fail the check — the stage tolerates a skipped value for the
    /// remote DNS probe only, never for the expected-set aggregate.
    #[test]
    fn only_the_exact_pass_spelling_of_the_expected_aggregate_passes() {
        let p = paths();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        for value in [
            "PASS", "Pass", " pass", "pass ", "skipped", "true", "", "passed",
        ] {
            let mut host = healthy_host();
            host.report_checks
                .insert(p.control_expected_report.clone(), vec![value.to_owned()]);
            let outcome = run(&host, &inputs(&identity, &dir));
            assert!(
                !outcome.is_pass(),
                "value {value:?} passed the stage: {}",
                outcome.failure_summary
            );
            assert!(
                !outcome.checks.passed(CHECK_CONTROL_SURFACE),
                "value {value:?} passed the check"
            );
        }
        let host = healthy_host();
        let outcome = run(&host, &inputs(&identity, &dir));
        assert!(outcome.is_pass(), "summary: {}", outcome.failure_summary);
    }

    /// Each report is read with exactly its own key list. The names are
    /// spelled out literally here, not taken from the stage's constants: a
    /// misspelled key in the stage's list reads as `"fail"` on the real host
    /// (the reader substitutes the default for a missing key), so the lists
    /// the stage asks for are pinned, report by report, and nothing is read
    /// twice or with another report's keys.
    #[test]
    fn the_stage_reads_each_report_with_its_own_key_list() {
        let p = paths();
        let host = healthy_host();
        let dir = artifact_dir();
        let identity = PathBuf::from("/home/op/.ssh/id");
        let outcome = run(&host, &inputs(&identity, &dir));
        assert!(outcome.is_pass(), "summary: {}", outcome.failure_summary);

        let reads: Vec<(PathBuf, Vec<String>)> = host
            .recorded()
            .into_iter()
            .filter_map(|call| match call {
                HostCall::ReadReport {
                    report_path,
                    checks,
                } => Some((report_path, checks)),
                _ => None,
            })
            .collect();
        assert_eq!(
            reads,
            vec![
                (
                    p.endpoint_report.clone(),
                    vec![
                        "hijack_drives_fail_closed".to_owned(),
                        "rogue_endpoint_not_adopted".to_owned(),
                        "recovery_keeps_rogue_endpoint_rejected".to_owned(),
                    ],
                ),
                (
                    p.control_report.clone(),
                    vec![
                        "all_daemon_sockets_secure".to_owned(),
                        "all_helper_sockets_secure".to_owned(),
                        "remote_underlay_dns_probe_blocked".to_owned(),
                    ],
                ),
                (
                    p.control_expected_report.clone(),
                    vec!["expected_listener_set_all_hosts".to_owned()],
                ),
            ],
            "one read per report, each with its own key list, in stage order"
        );
    }

    /// Write `body` to a real file and read it back the way the stage does in
    /// the lab: through `LocalScenarioHost`, the production reader, with the
    /// stage's own key list.
    fn read_expected_report_on_disk(
        dir: &Path,
        name: &str,
        body: &str,
    ) -> Result<Vec<String>, String> {
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write the report fixture");
        ScenarioHost::read_report_checks(
            &LocalScenarioHost::new(dir.to_path_buf()),
            &path,
            CONTROL_SURFACE_EXPECTED_SET_CHECKS,
        )
    }

    /// The real reader over real expected-set report files. The mock returns
    /// whatever a test scripted, so only this can show what a malformed,
    /// misspelled, wrongly typed or unreadable report does to the stage's
    /// check: never a pass, and an error for anything it cannot parse.
    #[test]
    fn the_real_reader_never_turns_a_malformed_expected_report_into_a_pass() {
        let dir = disk_dir("expected-shapes");
        let ok = |name: &str, body: &str| {
            read_expected_report_on_disk(&dir, name, body).expect("the report is readable")
        };
        // the sibling's own writer: one passing host passes, a failing host
        // in the list fails (its reason text contains "pass" and must not leak
        // into the aggregate), and no hosts at all is not a pass
        let opts = ExpectedSetOptions {
            expect_gossip_scope_table: false,
        };
        let pass_host = HostVerdict {
            label: "client".to_owned(),
            pass: true,
            reasons: Vec::new(),
            probe: "skipped".to_owned(),
        };
        let good = render_report(std::slice::from_ref(&pass_host), "127.0.0.1:53535", opts, 1);
        assert!(all_pass(&ok("good.json", &good.to_string())));
        let bad = render_report(
            &[
                pass_host,
                HostVerdict {
                    label: "exit".to_owned(),
                    pass: false,
                    reasons: vec!["unexpected rustynetd listener: pass pass".to_owned()],
                    probe: "pass".to_owned(),
                },
            ],
            "127.0.0.1:53535",
            opts,
            1,
        );
        assert!(
            !all_pass(&ok("bad.json", &bad.to_string())),
            "a failing host's reason text leaked into the aggregate"
        );
        let empty = render_report(&[], "127.0.0.1:53535", opts, 1);
        assert!(!all_pass(&ok("empty.json", &empty.to_string())));

        // shapes that must never read as a pass
        for (name, body) in [
            (
                "misspelled",
                r#"{"status":"pass","checks":{"expected_listener_set_all_host":"pass"}}"#,
            ),
            (
                "bool",
                r#"{"status":"pass","checks":{"expected_listener_set_all_hosts":true}}"#,
            ),
            (
                "nested",
                r#"{"status":"pass","hosts":{"checks":{"expected_listener_set_all_hosts":"pass"}}}"#,
            ),
            ("status_only", r#"{"status":"pass"}"#),
            (
                "checks_array",
                r#"{"status":"pass","checks":["expected_listener_set_all_hosts"]}"#,
            ),
            (
                "upper",
                r#"{"status":"pass","checks":{"expected_listener_set_all_hosts":"PASS"}}"#,
            ),
        ] {
            let values = ok(name, body);
            assert!(!all_pass(&values), "{name} read as a pass: {values:?}");
        }

        // shapes the reader cannot parse are an error, never a default
        for (name, body) in [
            ("empty_file", ""),
            ("not_json", "pass"),
            ("array", r#"["pass"]"#),
        ] {
            let result = read_expected_report_on_disk(&dir, name, body);
            assert!(result.is_err(), "{name} read as a value: {:?}", result.ok());
        }

        // DOCUMENTED, not a writer-reachable shape: the stage decides from the
        // aggregate alone and does not read the expected report's `status`. A
        // hand-made report that disagrees with itself therefore reads as its
        // aggregate says. The writer ties both to one verdict, and with
        // `--expected-listener-set` the sibling exits non-zero unless its own
        // conjunction passed.
        let values = ok(
            "disagree",
            r#"{"status":"fail","checks":{"expected_listener_set_all_hosts":"pass"}}"#,
        );
        assert!(all_pass(&values), "{values:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── real-filesystem tests ──────────────────────────────────────────────
    //
    // `RecordingHost` answers a read with the values a test scripted without
    // looking at whether a file exists, so it cannot show what the stage does
    // with a report that is MISSING from the directory. `DiskHost` keeps the
    // scripted gates and validators but routes every file operation through
    // `LocalScenarioHost`, the host the lab runs.

    use crate::ops_control_surface_expected_set::{ExpectedSetOptions, HostVerdict, render_report};
    use crate::ops_cross_network_reports::{
        GenerateCrossNetworkRemoteExitReportConfig, WriteCrossNetworkSoakMonitorSummaryConfig,
    };
    use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::{
        LocalScenarioHost, PinnedKnownHosts, SshTrustProbe,
    };
    use std::sync::Mutex;

    /// A fresh directory under the system temp dir, as host.rs does for its
    /// own removal tests. Every test removes it again when it is done.
    fn disk_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustynet-traversal-adversarial-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// A report body whose status and every listed check read `"pass"`.
    fn passing_report(keys: &[&str]) -> String {
        let checks: serde_json::Map<String, serde_json::Value> = keys
            .iter()
            .map(|key| {
                (
                    (*key).to_owned(),
                    serde_json::Value::String("pass".to_owned()),
                )
            })
            .collect();
        serde_json::json!({ "status": "pass", "checks": checks }).to_string()
    }

    /// Like [`passing_report`], with the last listed check carried as `blank`
    /// instead of `"pass"`.
    fn passing_report_with_a_blank_last_check(keys: &[&str], blank: &str) -> String {
        let mut checks: serde_json::Map<String, serde_json::Value> = keys
            .iter()
            .map(|key| {
                (
                    (*key).to_owned(),
                    serde_json::Value::String("pass".to_owned()),
                )
            })
            .collect();
        let last = keys.last().expect("at least one check").to_string();
        checks.insert(last, serde_json::Value::String(blank.to_owned()));
        serde_json::json!({ "status": "pass", "checks": checks }).to_string()
    }

    /// What a healthy run of each sibling validator leaves behind, keyed by
    /// the validator's binary name.
    fn passing_reports(p: &TraversalAdversarialPaths) -> Vec<(String, Vec<(PathBuf, String)>)> {
        vec![
            (
                ENDPOINT_HIJACK_BIN.to_owned(),
                vec![(
                    p.endpoint_report.clone(),
                    passing_report(ENDPOINT_HIJACK_CHECKS),
                )],
            ),
            (
                CONTROL_SURFACE_BIN.to_owned(),
                vec![
                    (
                        p.control_report.clone(),
                        passing_report(CONTROL_SURFACE_SHIPPED_CHECKS),
                    ),
                    (
                        p.control_expected_report.clone(),
                        passing_report(CONTROL_SURFACE_EXPECTED_SET_CHECKS),
                    ),
                ],
            ),
        ]
    }

    /// The file names of the three reports the stage reads.
    fn report_file_names(p: &TraversalAdversarialPaths) -> Vec<String> {
        [
            &p.endpoint_report,
            &p.control_report,
            &p.control_expected_report,
        ]
        .iter()
        .map(|path| {
            path.file_name()
                .expect("report path has a file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect()
    }

    /// A real directory driven by scripted validators. Every file operation
    /// goes through `LocalScenarioHost`; the gate tests, the builds, the SSH
    /// probes and the node status capture come from a `RecordingHost`. A
    /// validator run reports the exit status scripted for it and writes the
    /// files scripted for it, and records which files were in the directory
    /// the moment it started.
    struct DiskHost {
        disk: LocalScenarioHost,
        script: RecordingHost,
        dir: PathBuf,
        validator_writes: BTreeMap<String, Vec<(PathBuf, String)>>,
        listing_at_validator_start: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl DiskHost {
        fn new(dir: &Path) -> Self {
            Self {
                disk: LocalScenarioHost::new(dir.to_path_buf()),
                script: RecordingHost {
                    node_status_by_target: real_healthy_client_status(),
                    ..RecordingHost::default()
                },
                dir: dir.to_path_buf(),
                validator_writes: passing_reports(&TraversalAdversarialPaths::in_dir(dir))
                    .into_iter()
                    .collect(),
                listing_at_validator_start: Mutex::new(Vec::new()),
            }
        }

        /// The entries in the artifact directory right now, sorted by name.
        fn names_on_disk(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.dir)
                .expect("read the artifact dir")
                .map(|entry| {
                    entry
                        .expect("dir entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            names
        }

        /// Puts every scripted report on disk as a leftover of an earlier run.
        fn seed_all_reports(&self) {
            for writes in self.validator_writes.values() {
                for (path, body) in writes {
                    std::fs::write(path, body).expect("seed the stale report");
                }
            }
        }
    }

    impl ScenarioHost for DiskHost {
        fn run_required_test(
            &self,
            crate_name: &str,
            test_name: &str,
            log_path: &Path,
        ) -> Result<bool, String> {
            self.script
                .run_required_test(crate_name, test_name, log_path)
        }

        fn run_validator_bin(&self, bin: &str, args: &[&str]) -> Result<bool, String> {
            self.listing_at_validator_start
                .lock()
                .expect("listing lock")
                .push((bin.to_owned(), self.names_on_disk()));
            let ran = self.script.run_validator_bin(bin, args)?;
            let writes = self.validator_writes.get(bin).cloned().unwrap_or_default();
            for (path, body) in &writes {
                self.disk.write_artifact(path, body)?;
            }
            Ok(ran)
        }

        fn build_validator_bin(&self, bin: &str) -> Result<(), String> {
            self.script.build_validator_bin(bin)
        }

        fn report_exists(&self, report_path: &Path) -> bool {
            self.disk.report_exists(report_path)
        }

        fn read_report_status(&self, report_path: &Path) -> Result<String, String> {
            self.disk.read_report_status(report_path)
        }

        fn read_report_checks(
            &self,
            report_path: &Path,
            checks: &[&str],
        ) -> Result<Vec<String>, String> {
            self.disk.read_report_checks(report_path, checks)
        }

        fn write_artifact(&self, path: &Path, contents: &str) -> Result<(), String> {
            self.disk.write_artifact(path, contents)
        }

        fn write_report(
            &self,
            config: GenerateCrossNetworkRemoteExitReportConfig,
        ) -> Result<(), String> {
            self.disk.write_report(config)
        }

        fn write_soak_monitor_summary(
            &self,
            config: WriteCrossNetworkSoakMonitorSummaryConfig,
        ) -> Result<(), String> {
            self.disk.write_soak_monitor_summary(config)
        }

        fn remove_report(&self, report_path: &Path) -> Result<(), String> {
            self.disk.remove_report(report_path)
        }

        fn pinned_known_hosts(&self) -> Result<PinnedKnownHosts, String> {
            self.script.pinned_known_hosts()
        }

        fn probe_ssh_target(&self, target: &str) -> Result<SshTrustProbe, String> {
            self.script.probe_ssh_target(target)
        }

        fn capture_node_status(&self, target: &str, socket_path: &str) -> Result<String, String> {
            self.script.capture_node_status(target, socket_path)
        }
    }

    fn disk_inputs(dir: &Path) -> TraversalAdversarialInputs<'_> {
        inputs(Path::new("/home/op/.ssh/id"), dir)
    }

    /// The control for the fail-closed tests below: on a real directory, with
    /// both siblings writing fresh passing reports, the stage passes and the
    /// three reports exist afterwards.
    #[test]
    fn the_stage_passes_on_a_real_directory_when_both_siblings_write_passing_reports() {
        let dir = disk_dir("disk-pass");
        let p = TraversalAdversarialPaths::in_dir(&dir);
        let host = DiskHost::new(&dir);
        let outcome = run(&host, &disk_inputs(&dir));
        let after = host.names_on_disk();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(outcome.is_pass(), "summary: {}", outcome.failure_summary);
        let names = report_file_names(&p);
        for name in &names {
            assert!(after.contains(name), "{name} was not written: {after:?}");
        }
    }

    /// A validator that wrote only the expected-set report and exited zero.
    /// With a zero exit the stage does not apply its "failed before emitting
    /// evidence" test, so the read of the missing primary report is the only
    /// thing between this run and a pass — and on the real host that read is
    /// an error, never a default value.
    #[test]
    fn a_primary_report_missing_on_disk_fails_closed_even_when_the_validator_exits_zero() {
        let dir = disk_dir("disk-primary-missing");
        let p = TraversalAdversarialPaths::in_dir(&dir);
        let mut host = DiskHost::new(&dir);
        host.validator_writes.insert(
            CONTROL_SURFACE_BIN.to_owned(),
            vec![(
                p.control_expected_report.clone(),
                passing_report(CONTROL_SURFACE_EXPECTED_SET_CHECKS),
            )],
        );
        let outcome = run(&host, &disk_inputs(&dir));
        let _ = std::fs::remove_dir_all(&dir);

        assert!(!outcome.is_pass());
        assert!(
            outcome.checks.passed(CHECK_ROGUE),
            "the endpoint report was fresh and passing"
        );
        assert!(!outcome.checks.passed(CHECK_CONTROL_SURFACE));
        assert!(
            outcome
                .failure_summary
                .starts_with("reading control-surface evidence failed:"),
            "summary: {}",
            outcome.failure_summary
        );
        assert!(
            outcome.failure_summary.contains("read report failed"),
            "summary: {}",
            outcome.failure_summary
        );
    }

    /// The same for the endpoint-hijack report: written by nothing, validator
    /// exit zero, read refused.
    #[test]
    fn an_endpoint_report_missing_on_disk_fails_closed_even_when_the_validator_exits_zero() {
        let dir = disk_dir("disk-endpoint-missing");
        let mut host = DiskHost::new(&dir);
        host.validator_writes
            .insert(ENDPOINT_HIJACK_BIN.to_owned(), Vec::new());
        let outcome = run(&host, &disk_inputs(&dir));
        let _ = std::fs::remove_dir_all(&dir);

        assert!(!outcome.is_pass());
        assert!(!outcome.checks.passed(CHECK_ROGUE));
        assert!(
            outcome
                .failure_summary
                .starts_with("reading endpoint hijack evidence failed:"),
            "summary: {}",
            outcome.failure_summary
        );
        assert!(
            outcome.failure_summary.contains("read report failed"),
            "summary: {}",
            outcome.failure_summary
        );
    }

    /// A stale endpoint-hijack report is on disk and the validator dies
    /// without writing one. The stale file must be gone before the validator
    /// starts, so nothing is left to stand in for the evidence this run did
    /// not produce.
    #[test]
    fn a_stale_endpoint_hijack_report_on_disk_is_gone_before_the_validator_runs() {
        let dir = disk_dir("disk-stale-endpoint");
        let p = TraversalAdversarialPaths::in_dir(&dir);
        let mut host = DiskHost::new(&dir);
        host.seed_all_reports();
        host.validator_writes
            .insert(ENDPOINT_HIJACK_BIN.to_owned(), Vec::new());
        host.script
            .validator_results
            .insert(ENDPOINT_HIJACK_BIN.to_owned(), false);
        let outcome = run(&host, &disk_inputs(&dir));
        let after = host.names_on_disk();
        let listings = host
            .listing_at_validator_start
            .into_inner()
            .expect("listing lock");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            outcome.failure_summary,
            "endpoint hijack validator failed before emitting evidence"
        );
        assert!(!outcome.checks.passed(CHECK_ROGUE));
        assert_eq!(listings.len(), 1, "only the endpoint validator ran");
        assert_eq!(listings[0].0, ENDPOINT_HIJACK_BIN);
        let names = report_file_names(&p);
        for name in &names {
            assert!(
                !listings[0].1.contains(name),
                "stale {name} was still on disk when the validator started: {:?}",
                listings[0].1
            );
            assert!(!after.contains(name), "stale {name} survived the run");
        }
    }

    /// Both control-surface reports are stale on disk and the validator dies
    /// without writing. They must be gone before that validator starts (the
    /// fresh endpoint report from this run is still there), so the stage
    /// refuses instead of grading the earlier run's reports.
    #[test]
    fn stale_control_surface_reports_on_disk_are_gone_before_the_validator_runs() {
        let dir = disk_dir("disk-stale-control");
        let p = TraversalAdversarialPaths::in_dir(&dir);
        let mut host = DiskHost::new(&dir);
        host.seed_all_reports();
        host.validator_writes
            .insert(CONTROL_SURFACE_BIN.to_owned(), Vec::new());
        host.script
            .validator_results
            .insert(CONTROL_SURFACE_BIN.to_owned(), false);
        let outcome = run(&host, &disk_inputs(&dir));
        let after = host.names_on_disk();
        let listings = host
            .listing_at_validator_start
            .into_inner()
            .expect("listing lock");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            outcome.failure_summary,
            "control-surface exposure validator failed before emitting evidence"
        );
        assert!(outcome.checks.passed(CHECK_ROGUE));
        assert_eq!(listings.len(), 2, "both validators ran");
        assert_eq!(listings[1].0, CONTROL_SURFACE_BIN);
        let endpoint = report_file_names(&p)
            .into_iter()
            .next()
            .expect("endpoint report name");
        assert!(
            listings[1].1.contains(&endpoint),
            "this run's endpoint report: {:?}",
            listings[1].1
        );
        for path in [&p.control_report, &p.control_expected_report] {
            let name = path
                .file_name()
                .expect("report name")
                .to_string_lossy()
                .into_owned();
            assert!(
                !listings[1].1.iter().any(|entry| entry == &name),
                "stale {name} was still on disk when the validator started: {:?}",
                listings[1].1
            );
            assert!(
                !after.iter().any(|entry| entry == &name),
                "stale {name} survived the run: {after:?}"
            );
        }
    }

    /// A check carried as a blank string is not a pass. The reader prints one
    /// line per requested check and the real host drops blank lines before
    /// padding the answer back to the requested length, so a blank LAST check
    /// reaches the stage as whatever that padding says. On disk it must read
    /// `"fail"`, in each of the three reports.
    #[test]
    fn a_blank_check_value_on_disk_reads_as_fail_in_any_of_the_three_reports() {
        for blank in ["", "   "] {
            for (bin, which, keys, check, summary) in [
                (
                    ENDPOINT_HIJACK_BIN,
                    0,
                    ENDPOINT_HIJACK_CHECKS,
                    CHECK_ROGUE,
                    "rogue endpoint hijack denial evidence did not pass",
                ),
                (
                    CONTROL_SURFACE_BIN,
                    1,
                    CONTROL_SURFACE_SHIPPED_CHECKS,
                    CHECK_CONTROL_SURFACE,
                    "control-surface exposure evidence did not pass",
                ),
                (
                    CONTROL_SURFACE_BIN,
                    2,
                    CONTROL_SURFACE_EXPECTED_SET_CHECKS,
                    CHECK_CONTROL_SURFACE,
                    "control-surface exposure evidence did not pass",
                ),
            ] {
                let dir = disk_dir("disk-blank-check");
                let p = TraversalAdversarialPaths::in_dir(&dir);
                let report = [
                    &p.endpoint_report,
                    &p.control_report,
                    &p.control_expected_report,
                ][which];
                let mut host = DiskHost::new(&dir);
                for (path, body) in host
                    .validator_writes
                    .get_mut(bin)
                    .expect("the validator writes reports")
                {
                    if path == report {
                        *body = passing_report_with_a_blank_last_check(keys, blank);
                    }
                }
                let outcome = run(&host, &disk_inputs(&dir));
                let _ = std::fs::remove_dir_all(&dir);

                assert!(
                    !outcome.is_pass(),
                    "a blank {blank:?} last check in {} passed the stage",
                    report.display()
                );
                assert_eq!(outcome.failure_summary, summary);
                assert!(
                    !outcome.checks.passed(check),
                    "{check} passed on a blank value"
                );
            }
        }
    }

    /// A report path that cannot be removed — a directory sits where the
    /// report should be — stops the stage before any gate, build, validator
    /// run or read, whichever of the three reports is blocked.
    #[test]
    fn a_stale_report_that_cannot_be_removed_on_disk_fails_the_stage_before_anything_runs() {
        let dir = disk_dir("disk-removal-refused");
        let p = TraversalAdversarialPaths::in_dir(&dir);
        for (path, kind) in [
            (&p.endpoint_report, "endpoint-hijack"),
            (&p.control_report, "control-surface"),
            (&p.control_expected_report, "control-surface"),
        ] {
            std::fs::create_dir_all(path).expect("directory in the way of the report");
            let host = DiskHost::new(&dir);
            let outcome = run(&host, &disk_inputs(&dir));
            std::fs::remove_dir(path).expect("clear the way for the next round");

            assert!(
                !outcome.is_pass(),
                "{kind} report at {path:?} was not refused"
            );
            assert!(
                outcome
                    .failure_summary
                    .starts_with(&format!("removing stale {kind} evidence failed:")),
                "summary: {}",
                outcome.failure_summary
            );
            assert!(
                outcome
                    .failure_summary
                    .contains(&path.display().to_string()),
                "summary: {}",
                outcome.failure_summary
            );
            assert!(
                host.script.recorded().iter().all(|call| !matches!(
                    call,
                    HostCall::RequiredTest { .. }
                        | HostCall::BuildValidatorBin { .. }
                        | HostCall::ValidatorBin { .. }
                        | HostCall::ReadReport { .. }
                )),
                "the stage went on after the refused removal"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
