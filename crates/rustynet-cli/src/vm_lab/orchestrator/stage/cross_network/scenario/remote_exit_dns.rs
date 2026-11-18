//! `cross_network_remote_exit_dns`, ported from
//! `scripts/e2e/live_linux_cross_network_remote_exit_dns_test.sh` (329 ln).
//!
//! # What this proves
//!
//! That managed DNS keeps working — and keeps failing closed — for a client
//! whose traffic leaves through an exit on a *different underlay prefix*.
//!
//! The two halves are separate checks because they are separate properties.
//! `managed_dns_resolution_success` says the split-DNS runtime is up and
//! answering the names it should; `remote_exit_dns_fail_closed` says it refuses
//! the ones it should — an unauthorised query, a stale signed bundle — and then
//! recovers when a valid bundle is restored. A resolver that answers everything
//! satisfies the first and fails the second, which is exactly the failure this
//! scenario exists to catch.
//!
//! # Composition
//!
//! Two children, in order: [`direct_remote_exit`](super::direct_remote_exit)
//! establishes the cross-network exit path, and the `live_linux_managed_dns_test`
//! sibling binary then validates DNS *on that path*. The first is a Rust call
//! now; the second is still a process, for the reason recorded on
//! [`ScenarioHost`](super::host::ScenarioHost) — it is one of four validators
//! ported ahead of CN-3 whose logic lives in `main()`, and lifting those is a
//! separate change.
//!
//! # An index shift the port removes
//!
//! The shell read each child's evidence with `--include-status`, which prepends
//! the report's status to the results and shifts every check index by one. Both
//! reads here are indexed from zero and the status is fetched separately, so a
//! check can no longer be read as the status or vice versa.
//!
//! # Checks the shell performed that are now structural
//!
//! The ones common to every scenario (see the module docs), plus `live_lab_init`
//! / `live_lab_push_sudo_password` on both hosts. Both children drive their own
//! transport; the one remote command this scenario issues itself is the single
//! read of the client's peer table after the second child (below), so it is
//! still the one ported scenario that never builds a `NetLeafRunner` of its own.
//!
//! # The managed-DNS child must leave the peers where the baseline put them
//!
//! The managed-DNS child re-issues the mesh's signed traversal bundles and
//! restarts both daemons several times, and a daemon takes the WireGuard
//! endpoint it dials for a peer from the bundle installed last. Before the
//! child was told which endpoints the mesh was provisioned on it wrote the
//! address each ssh target resolves to — the management address. On the flat
//! `baseline_lan` those are the same address, so nothing showed. Under a NAT
//! profile the baseline provisions the routed overlay addresses behind the site
//! routers, so the child's bundles moved every peer onto the management path,
//! the WireGuard datagrams stopped crossing the routers, and the NAT witness
//! found no conntrack entry for the WireGuard port and refused the cell
//! (`C9 flow ... no conntrack entry for its WireGuard port`, lenovo-lab-1020 and
//! katana-xnet-1571, `full_cone`). The refusal was correct; the stage was
//! validating DNS on a different path from the one it claimed.
//!
//! Two guards keep that from recurring. The child is passed the endpoints the
//! baseline used (`--signer-endpoint-addr` / `--client-endpoint-addr`), and
//! after the child this scenario reads the client's peer table and requires the
//! exit's provisioned endpoint to still be in it
//! (`remote_exit_endpoint_preserved`). The second is a check, not a repair: a
//! child that ever moves the peers again fails this stage with the endpoint it
//! found instead of surfacing as a witness refusal.
//!
//! The report's required `managed_dns_resolution_success` reads `fail` too when
//! the guard fails: DNS was not validated on the path the cell names, and the
//! report generator refuses a `fail` report in which every required check
//! passes (the guard's own check is not a required one), which would bury the
//! guard's message under "status=fail requires at least one required check to
//! fail". The verdict still names the child's own results first.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::baseline::{self, BaselinePaths, BaselineScenario};
use super::host::{CHECK_PASS, ScenarioHost, all_pass};
use super::provisioning::{self, LabContext, during};
use super::remote_exit_common::write_trust_summary;
use super::{Checks, ScenarioInputs, ScenarioNode, ScenarioOutcome, capture_peer_endpoints};

/// The scenario name used in fail-closed errors and the report suite field.
pub const SUITE: &str = "cross_network_remote_exit_dns";

/// The report's check names, in the shell's emission order.
pub const CHECKS: &[&str] = &[
    "managed_dns_resolution_success",
    "remote_exit_dns_fail_closed",
    "remote_exit_no_underlay_leak",
    "cross_network_topology_heuristic",
    "direct_remote_exit_ready",
    "managed_dns_child_ready",
    // Not in the shell: added with the endpoint guard (module docs), last so the
    // shell's emission order is untouched.
    "remote_exit_endpoint_preserved",
];

/// The checks read out of the managed-DNS child's report, in the shell's order.
///
/// The split below indexes into this list, so the two cannot drift.
pub const MANAGED_DNS_CHECKS: &[&str] = &[
    // 0..=5 — the resolution half.
    "dns_inspect_valid",
    "managed_dns_service_active",
    "resolvectl_split_dns_configured",
    "loopback_resolver_answers_managed_name",
    "systemd_resolved_answers_managed_name",
    "alias_resolves_to_expected_ip",
    // 6..=8 — the fail-closed half.
    "non_managed_query_refused",
    "stale_bundle_fail_closed",
    "valid_bundle_restored",
];

/// How many of [`MANAGED_DNS_CHECKS`] belong to the resolution half. The
/// remainder are the fail-closed half.
const RESOLUTION_CHECK_COUNT: usize = 6;

/// The shell's `--zone-name` default.
pub const DEFAULT_ZONE_NAME: &str = "rustynet";
/// The shell's `--dns-interface` default.
pub const DEFAULT_DNS_INTERFACE: &str = super::TUNNEL_INTERFACE;
/// The shell's `--dns-bind-addr` default: loopback only, so the managed
/// resolver is never reachable off-box.
pub const DEFAULT_DNS_BIND_ADDR: &str = "127.0.0.1:53535";

/// How many times the client's peer table is read after the managed-DNS child,
/// and how far apart. The first read normally settles it; the rest only absorb a
/// daemon that was restarted moments ago and has not answered with its peers
/// yet. A peer that is really on another endpoint stays there, so the retries
/// delay that verdict by `(ATTEMPTS - 1) * PAUSE` and never change it.
const ENDPOINT_CHECK_ATTEMPTS: u32 = 3;
const ENDPOINT_CHECK_PAUSE: Duration = Duration::from_secs(2);

/// Artifact basename of the composed direct baseline's report.
const BASELINE_REPORT_FILE: &str = "cross_network_remote_exit_dns_direct_remote_exit_report.json";
/// Artifact basename of the composed direct baseline's log.
const BASELINE_LOG_FILE: &str = "cross_network_remote_exit_dns_direct_remote_exit.log";
/// Artifact basename of the managed-DNS child's report.
const MANAGED_DNS_REPORT_FILE: &str = "cross_network_remote_exit_dns_managed_dns_report.json";
/// Artifact basename of the managed-DNS child's log.
const MANAGED_DNS_LOG_FILE: &str = "cross_network_remote_exit_dns_managed_dns.log";
/// Artifact basename of the ssh trust summary.
const TRUST_SUMMARY_FILE: &str = "cross_network_remote_exit_dns_ssh_trust_summary.txt";

/// The managed-DNS child's inputs that the shell exposed as flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteExitDnsOptions {
    pub zone_name: String,
    pub dns_interface: String,
    pub dns_bind_addr: String,
}

impl Default for RemoteExitDnsOptions {
    fn default() -> Self {
        Self {
            zone_name: DEFAULT_ZONE_NAME.to_owned(),
            dns_interface: DEFAULT_DNS_INTERFACE.to_owned(),
            dns_bind_addr: DEFAULT_DNS_BIND_ADDR.to_owned(),
        }
    }
}

impl RemoteExitDnsOptions {
    /// Validate each value before it can reach the child's argv.
    pub fn validate(&self) -> Result<(), String> {
        provisioning::validate_argv_value("zone name", &self.zone_name)?;
        provisioning::validate_argv_value("dns interface", &self.dns_interface)?;
        provisioning::validate_argv_value("dns bind address", &self.dns_bind_addr)
    }
}

/// Run the remote-exit DNS scenario.
pub fn run(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    options: &RemoteExitDnsOptions,
) -> ScenarioOutcome {
    let mut checks = Checks::new();
    checks.declare(CHECKS);

    let paths = Paths::in_dir(&lab.artifact_dir);
    let source_artifacts = vec![
        baseline::path_arg(&paths.baseline_report),
        baseline::path_arg(&paths.managed_dns_report),
        baseline::path_arg(&paths.trust_summary),
    ];
    let log_artifacts = vec![
        baseline::path_arg(&paths.baseline_log),
        baseline::path_arg(&paths.managed_dns_log),
    ];

    let mut baseline_composed = false;
    let mut outcome = match execute(
        host,
        inputs,
        lab,
        options,
        &paths,
        &mut checks,
        &mut baseline_composed,
    ) {
        Ok(()) => ScenarioOutcome::passed(checks),
        Err(summary) => ScenarioOutcome::failed(checks, summary),
    };
    outcome.source_artifacts = source_artifacts;
    outcome.log_artifacts = log_artifacts;
    // The managed-DNS scenario takes no client netcheck of its own (its one
    // remote read is the peer table after the second child), so it has no
    // netcheck line; its path evidence is the direct baseline's. The shell
    // passed `--path-evidence-report "$DIRECT_REPORT_PATH"` for exactly this and
    // the port dropped it, so every passing run failed to write its report
    // ("path_evidence must be present for pass reports", katana-xnet-73).
    // Named only once `baseline::compose` has returned Ok: that is the point at
    // which THIS run (over)wrote the baseline report, so a run that failed
    // before it (bad options, trust summary) can never adopt the evidence of an
    // earlier run that left a file in a reused artifact directory.
    if baseline_composed {
        outcome = outcome.with_path_evidence_report(baseline::path_arg(&paths.baseline_report));
    }
    outcome
}

/// The five artifact paths this scenario derives from the stage's artifact
/// directory, exactly as the shell derived them from `dirname "$REPORT_PATH"`.
pub struct Paths {
    pub baseline_report: PathBuf,
    pub baseline_log: PathBuf,
    pub managed_dns_report: PathBuf,
    pub managed_dns_log: PathBuf,
    pub trust_summary: PathBuf,
}

impl Paths {
    pub fn in_dir(artifact_dir: &Path) -> Self {
        Self {
            baseline_report: artifact_dir.join(BASELINE_REPORT_FILE),
            baseline_log: artifact_dir.join(BASELINE_LOG_FILE),
            managed_dns_report: artifact_dir.join(MANAGED_DNS_REPORT_FILE),
            managed_dns_log: artifact_dir.join(MANAGED_DNS_LOG_FILE),
            trust_summary: artifact_dir.join(TRUST_SUMMARY_FILE),
        }
    }
}

fn execute(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    options: &RemoteExitDnsOptions,
    paths: &Paths,
    checks: &mut Checks,
    baseline_composed: &mut bool,
) -> Result<(), String> {
    options.validate()?;
    validate_endpoint_inputs(inputs)?;

    let phase = "verifying pinned host-key and passwordless-sudo prerequisites";
    during(
        phase,
        write_trust_summary(
            host,
            &paths.trust_summary,
            SUITE,
            &[
                ("client-host", lab.client_ssh_target.as_str()),
                ("exit-host", lab.exit_ssh_target.as_str()),
            ],
        ),
    )?;

    // ── child 1: the cross-network exit path ──
    let phase = "bootstrapping direct remote-exit path for DNS validation";
    let baseline = baseline::compose(
        host,
        inputs,
        lab,
        BaselineScenario::Direct,
        &BaselinePaths {
            report_path: paths.baseline_report.as_path(),
            log_path: paths.baseline_log.as_path(),
        },
        phase,
    )?;
    *baseline_composed = true;

    // Note the fold differs from the node-switch scenario's, which reads the
    // same three fields: there, leak resistance is folded INTO readiness; here
    // it is its own reported check, because this scenario's own conclusion is
    // about DNS and the leak result has to survive into the report separately.
    checks.record_bool(
        "direct_remote_exit_ready",
        baseline.succeeded() && baseline.passed(BaselineScenario::Direct.success_check()),
    );
    checks.record_bool(
        "remote_exit_no_underlay_leak",
        baseline.passed("remote_exit_no_underlay_leak"),
    );
    checks.record_bool(
        "cross_network_topology_heuristic",
        baseline.passed("cross_network_topology_heuristic"),
    );
    if !checks.passed("direct_remote_exit_ready") {
        return Err(
            "direct remote-exit child validator did not prove a secure cross-network remote-exit \
             path"
                .to_owned(),
        );
    }

    // ── child 2: managed DNS, on that path ──
    let evidence = run_managed_dns_child(host, inputs, lab, options, paths)?;
    // The child re-issued the mesh's traversal bundles and restarted both
    // daemons: prove the client still dials the exit where the baseline put it
    // before concluding anything about "DNS on that path" (module docs).
    let endpoint_held = peer_endpoint_held(
        &inputs.client,
        &inputs.exit,
        ENDPOINT_CHECK_ATTEMPTS,
        ENDPOINT_CHECK_PAUSE,
    );
    conclude(checks, &evidence, endpoint_held)
}

/// Record the second child's results and reach the verdict. Split out of
/// [`execute`] so the verdict order — including where the endpoint guard sits —
/// is testable without a lab.
fn conclude(
    checks: &mut Checks,
    evidence: &ManagedDnsEvidence,
    endpoint_held: Result<(), String>,
) -> Result<(), String> {
    // Zero-indexed, because the status is no longer prepended — see the module
    // docs. `all_pass` on an empty slice is false, so a report that yielded
    // nothing cannot pass either half.
    let (resolution, fail_closed) = split_managed_dns_checks(&evidence.checks);
    let resolution_ok = all_pass(resolution);
    let endpoint_ok = endpoint_held.is_ok();
    checks.record_bool("managed_dns_child_ready", evidence.status == CHECK_PASS);
    // The report's required `managed_dns_resolution_success` says DNS resolved on
    // the remote-exit client. A child that moved the peers off the provisioned
    // endpoint did not validate DNS on that path, so the check cannot read pass.
    // The report generator also refuses a `fail` report in which every required
    // check passes, so without this the guard's own failure would surface as
    // "status=fail requires at least one required check to fail" and its message
    // would be lost. The verdict below still names the child's own result first.
    checks.record_bool(
        "managed_dns_resolution_success",
        resolution_ok && endpoint_ok,
    );
    checks.record_bool("remote_exit_dns_fail_closed", all_pass(fail_closed));
    checks.record_bool("remote_exit_endpoint_preserved", endpoint_ok);

    // ── verdict, in the shell's order ──
    //
    // The shell also required the child's process exit status here. That is the
    // same fact as its report status — the child writes `status` from the
    // outcome of the run whose exit code it then returns — so the two clauses
    // collapse into the one check above rather than being checked twice.
    if !checks.passed("managed_dns_child_ready") {
        return Err(
            "managed DNS child validator did not produce a passing managed DNS runtime".to_owned(),
        );
    }
    if !resolution_ok {
        return Err("managed DNS did not resolve securely on the remote-exit client".to_owned());
    }
    if !checks.passed("remote_exit_dns_fail_closed") {
        return Err(
            "managed DNS did not fail closed under stale or unauthorized queries on the \
             remote-exit client"
                .to_owned(),
        );
    }
    if !checks.passed("remote_exit_no_underlay_leak") {
        return Err("remote-exit DNS path could not prove underlay leak resistance".to_owned());
    }
    if !checks.passed("cross_network_topology_heuristic") {
        return Err(
            "client and exit underlay topology did not credibly prove a cross-network claim"
                .to_owned(),
        );
    }
    // Last, so every verdict the shell reached keeps its place and message; a run
    // that passed all of the above now also has to show the path it validated DNS
    // on is still the one the baseline proved.
    if let Err(why) = endpoint_held {
        return Err(format!(
            "managed DNS validation left the client off the exit endpoint the direct baseline \
             provisioned, so DNS was not validated on the remote-exit path: {why}"
        ));
    }
    Ok(())
}

/// The client must still dial the exit on the endpoint the direct baseline
/// provisioned ([`ScenarioNode::wireguard_endpoint`]).
///
/// The read is [`capture_peer_endpoints`] on the client: the same source and the
/// same spelling the baseline's own endpoint assertion used, one endpoint per
/// line. A line must equal the expected endpoint — a substring would let
/// `10.172.20.20.2:51820` pass for `172.20.20.2:51820`. A capture that fails is
/// a failed check, never a pass.
fn peer_endpoint_held(
    client: &ScenarioNode<'_>,
    exit: &ScenarioNode<'_>,
    attempts: u32,
    pause: Duration,
) -> Result<(), String> {
    let expected = exit.wireguard_endpoint();
    let attempts = attempts.max(1);
    let mut last = String::new();
    for attempt in 1..=attempts {
        match capture_peer_endpoints(client.runner) {
            Ok(endpoints) if endpoints.lines().any(|line| line.trim() == expected) => {
                return Ok(());
            }
            Ok(endpoints) => {
                last = format!(
                    "the client's peer table is [{}], not the provisioned exit endpoint {expected}",
                    endpoints.lines().collect::<Vec<_>>().join(", ")
                );
            }
            Err(err) => last = err,
        }
        if attempt < attempts {
            std::thread::sleep(pause);
        }
    }
    Err(last)
}

/// The endpoints the child is told to put in the traversal bundles go into a
/// `NODES_SPEC` entry on the signer, so they are held to the spec-field rules
/// before they can reach its argv.
fn validate_endpoint_inputs(inputs: &ScenarioInputs<'_>) -> Result<(), String> {
    provisioning::validate_spec_field("exit endpoint address", &inputs.exit.address)?;
    provisioning::validate_spec_field("client endpoint address", &inputs.client.address)
}

/// What the managed-DNS child reported.
#[derive(Debug)]
struct ManagedDnsEvidence {
    status: String,
    checks: Vec<String>,
}

/// Run the managed-DNS child and read its evidence.
fn run_managed_dns_child(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    options: &RemoteExitDnsOptions,
    paths: &Paths,
) -> Result<ManagedDnsEvidence, String> {
    let phase = "running managed DNS validation on the remote-exit client";
    let identity = provisioning::path_arg(&lab.ssh_identity_file);
    let report_arg = provisioning::path_arg(&paths.managed_dns_report);
    let log_arg = provisioning::path_arg(&paths.managed_dns_log);
    // The EXIT is the signer: it holds the assignment signing secret in this
    // topology, so it is the node that can issue the signed DNS zone the client
    // then has to verify.
    let args = [
        "--ssh-identity-file",
        identity.as_str(),
        "--signer-host",
        lab.exit_ssh_target.as_str(),
        "--client-host",
        lab.client_ssh_target.as_str(),
        "--signer-node-id",
        inputs.exit.node_id.as_str(),
        "--client-node-id",
        inputs.client.node_id.as_str(),
        // The endpoints the mesh was provisioned on. The child re-issues the
        // traversal bundles and, told nothing, would write each ssh target's own
        // address — the management path, behind the NAT routers (module docs).
        "--signer-endpoint-addr",
        inputs.exit.address.as_str(),
        "--client-endpoint-addr",
        inputs.client.address.as_str(),
        "--ssh-allow-cidrs",
        lab.ssh_allow_cidrs.as_str(),
        "--zone-name",
        options.zone_name.as_str(),
        "--dns-interface",
        options.dns_interface.as_str(),
        "--dns-bind-addr",
        options.dns_bind_addr.as_str(),
        "--report-path",
        report_arg.as_str(),
        "--log-path",
        log_arg.as_str(),
    ];
    let ran = during(
        phase,
        host.run_validator_bin(provisioning::BIN_MANAGED_DNS, &args),
    )?;
    if !ran && !host.report_exists(&paths.managed_dns_report) {
        return Err("managed DNS child validator failed before emitting evidence".to_owned());
    }
    Ok(ManagedDnsEvidence {
        status: during(phase, host.read_report_status(&paths.managed_dns_report))?,
        checks: during(
            phase,
            host.read_report_checks(&paths.managed_dns_report, MANAGED_DNS_CHECKS),
        )?,
    })
}

/// Split the child's results into the resolution half and the fail-closed half.
///
/// `min` keeps a short read from panicking; `read_report_checks` already pads
/// to the requested length, so this only matters if that contract ever changes,
/// and a short slice reads as fail either way.
fn split_managed_dns_checks(managed: &[String]) -> (&[String], &[String]) {
    managed.split_at(RESOLUTION_CHECK_COUNT.min(managed.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_lab::orchestrator::stage::cross_network::scenario::host::recording::{
        HostCall, RecordingHost,
    };
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::NatProfileId;
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;
    use std::collections::BTreeMap;

    fn nat_profile() -> NatProfileId {
        NatProfileId::parse("baseline_lan").expect("baseline_lan is a known NAT profile")
    }

    #[test]
    fn the_managed_dns_check_split_covers_every_check_it_reads() {
        // The two halves must partition the list: a check in neither would be
        // read from the child's report and then silently discarded.
        assert_eq!(MANAGED_DNS_CHECKS.len(), 9);
        assert!(RESOLUTION_CHECK_COUNT < MANAGED_DNS_CHECKS.len());
        let (resolution, fail_closed) = MANAGED_DNS_CHECKS.split_at(RESOLUTION_CHECK_COUNT);
        assert_eq!(resolution.len(), 6);
        assert_eq!(
            fail_closed,
            [
                "non_managed_query_refused",
                "stale_bundle_fail_closed",
                "valid_bundle_restored"
            ]
        );
    }

    fn values(count: usize, verdict: &str) -> Vec<String> {
        vec![verdict.to_owned(); count]
    }

    fn host_with(managed: Vec<String>) -> RecordingHost {
        let paths = Paths::in_dir(Path::new("/tmp/rustynet-cn3-tests"));
        let mut report_checks = BTreeMap::new();
        report_checks.insert(paths.managed_dns_report.clone(), managed);
        RecordingHost {
            existing_reports: vec![paths.managed_dns_report, paths.baseline_report],
            report_checks,
            ..RecordingHost::default()
        }
    }

    /// Fold the managed-DNS results exactly as `execute` does, without needing
    /// a lab: the split and the two `all_pass` calls are the whole conclusion.
    fn fold(managed: &[String]) -> (bool, bool) {
        let (resolution, fail_closed) = split_managed_dns_checks(managed);
        (all_pass(resolution), all_pass(fail_closed))
    }

    #[test]
    fn a_fully_passing_child_report_passes_both_halves() {
        let (resolution, fail_closed) = fold(&values(9, CHECK_PASS));
        assert!(resolution);
        assert!(fail_closed);
    }

    #[test]
    fn a_resolver_that_answers_everything_passes_resolution_and_fails_fail_closed() {
        // The failure this scenario exists to catch: DNS is up and answering,
        // but it does not refuse what it should.
        let mut managed = values(9, CHECK_PASS);
        managed[6] = "fail".to_owned(); // non_managed_query_refused
        let (resolution, fail_closed) = fold(&managed);
        assert!(resolution, "the resolution half is unaffected");
        assert!(!fail_closed);
    }

    #[test]
    fn a_broken_resolver_fails_only_the_resolution_half() {
        let mut managed = values(9, CHECK_PASS);
        managed[3] = "fail".to_owned(); // loopback_resolver_answers_managed_name
        let (resolution, fail_closed) = fold(&managed);
        assert!(!resolution);
        assert!(
            fail_closed,
            "refusing what it should is a separate property"
        );
    }

    #[test]
    fn a_truncated_child_report_cannot_pass_either_half() {
        // `read_report_checks` pads short answers with "fail", so this is
        // belt-and-braces — but a slice that lost its fail-closed half entirely
        // must not pass it vacuously, which is what `all_pass` on an empty
        // slice would otherwise do.
        for len in [0, 3, 6] {
            let (resolution, fail_closed) = fold(&values(len, CHECK_PASS));
            assert!(
                !(resolution && fail_closed),
                "{len} values must not prove both halves"
            );
        }
        let (_, fail_closed) = fold(&values(6, CHECK_PASS));
        assert!(
            !fail_closed,
            "an absent fail-closed half is not a passing one"
        );
    }

    fn dns_inputs<'a>(
        client_runner: &'a MockLeafRunner,
        exit_runner: &'a MockLeafRunner,
    ) -> ScenarioInputs<'a> {
        ScenarioInputs {
            client: super::super::ScenarioNode::new(client_runner, "client-1", "192.168.18.40"),
            exit: super::super::ScenarioNode::new(exit_runner, "exit-1", "192.168.19.40"),
            relay: None,
            probe: None,
            nat_profile: nat_profile(),
            impairment_profile: "none".to_owned(),
        }
    }

    /// katana-xnet-73: a passing managed-DNS run failed to WRITE its report
    /// ("path_evidence must be present for pass reports") because this scenario
    /// has no netcheck of its own and the port dropped the shell's
    /// `--path-evidence-report <direct baseline report>`. Once the baseline has
    /// been composed in THIS run the outcome names its report; the file is also
    /// the spec's required child artifact, so the two cannot drift.
    #[test]
    fn a_composed_baseline_is_named_as_the_path_evidence() {
        let host = host_with(values(9, CHECK_PASS));
        let lab = super::super::node_network_switch::test_support::lab("/tmp/rustynet-cn3-tests");
        let (client_runner, exit_runner) = (MockLeafRunner::default(), MockLeafRunner::default());
        let inputs = dns_inputs(&client_runner, &exit_runner);
        // Empty mock runners make the direct baseline FAIL, but it is still
        // composed (its report is written on every path), so the adopted evidence
        // is the baseline report of this run.
        let outcome = run(&host, &inputs, &lab, &RemoteExitDnsOptions::default());
        assert!(!outcome.is_pass());
        let expected = baseline::path_arg(&Paths::in_dir(&lab.artifact_dir).baseline_report);
        assert_eq!(
            outcome.path_evidence_report.as_deref(),
            Some(expected.as_str())
        );
        assert!(
            expected.ends_with("cross_network_remote_exit_dns_direct_remote_exit_report.json"),
            "{expected}"
        );
        assert!(outcome.source_artifacts.contains(&expected));
    }

    /// P11 review nit A: a run that failed BEFORE the baseline was composed must
    /// not adopt whatever an earlier run left at the baseline report path.
    #[test]
    fn a_run_that_never_composed_the_baseline_adopts_no_path_evidence() {
        let host = host_with(values(9, CHECK_PASS));
        let lab = super::super::node_network_switch::test_support::lab("/tmp/rustynet-cn3-tests");
        let (client_runner, exit_runner) = (MockLeafRunner::default(), MockLeafRunner::default());
        let inputs = dns_inputs(&client_runner, &exit_runner);
        let bad = RemoteExitDnsOptions {
            zone_name: "-oProxyCommand".to_owned(),
            ..RemoteExitDnsOptions::default()
        };
        let outcome = run(&host, &inputs, &lab, &bad);
        assert!(!outcome.is_pass());
        assert_eq!(outcome.path_evidence_report, None);
    }

    #[test]
    fn the_managed_dns_child_is_invoked_argv_only_with_the_shells_flag_set() {
        let host = host_with(values(9, CHECK_PASS));
        let lab = super::super::node_network_switch::test_support::lab("/tmp/rustynet-cn3-tests");
        let options = RemoteExitDnsOptions::default();
        let paths = Paths::in_dir(&lab.artifact_dir);

        let client_runner = MockLeafRunner::default();
        let exit_runner = MockLeafRunner::default();
        let inputs = ScenarioInputs {
            client: super::super::ScenarioNode::new(&client_runner, "client-1", "192.168.18.40"),
            exit: super::super::ScenarioNode::new(&exit_runner, "exit-1", "192.168.19.40"),
            relay: None,
            probe: None,
            nat_profile: nat_profile(),
            impairment_profile: "none".to_owned(),
        };
        let evidence = run_managed_dns_child(&host, &inputs, &lab, &options, &paths)
            .expect("the child ran and left evidence");
        assert_eq!(evidence.status, CHECK_PASS);
        assert_eq!(evidence.checks.len(), MANAGED_DNS_CHECKS.len());

        let managed = host
            .recorded()
            .into_iter()
            .find_map(|call| match call {
                HostCall::ValidatorBin { bin, args } if bin == provisioning::BIN_MANAGED_DNS => {
                    Some(args)
                }
                _ => None,
            })
            .expect("the managed DNS child must be invoked");
        assert_eq!(
            managed,
            vec![
                "--ssh-identity-file",
                "/home/op/.ssh/id",
                // The exit signs: it holds the signing secret in this topology.
                "--signer-host",
                "debian@exit-host",
                "--client-host",
                "debian@client-host",
                "--signer-node-id",
                "exit-1",
                "--client-node-id",
                "client-1",
                // The endpoints the mesh was provisioned on: the exit (signer)
                // and the client, in that order, NOT the ssh targets.
                "--signer-endpoint-addr",
                "192.168.19.40",
                "--client-endpoint-addr",
                "192.168.18.40",
                "--ssh-allow-cidrs",
                "192.168.18.0/24",
                "--zone-name",
                "rustynet",
                "--dns-interface",
                "rustynet0",
                "--dns-bind-addr",
                "127.0.0.1:53535",
                "--report-path",
                "/tmp/rustynet-cn3-tests/cross_network_remote_exit_dns_managed_dns_report.json",
                "--log-path",
                "/tmp/rustynet-cn3-tests/cross_network_remote_exit_dns_managed_dns.log",
            ]
        );
        // No remote command was issued by this scenario itself — both children
        // drive their own transport.
        assert!(client_runner.recorded().is_empty());
        assert!(exit_runner.recorded().is_empty());
    }

    #[test]
    fn a_child_that_failed_without_leaving_evidence_fails_closed() {
        let paths = Paths::in_dir(Path::new("/tmp/rustynet-cn3-tests"));
        let mut validator_results = BTreeMap::new();
        validator_results.insert(provisioning::BIN_MANAGED_DNS.to_owned(), false);
        let host = RecordingHost {
            // The managed-DNS report is deliberately absent.
            existing_reports: Vec::new(),
            validator_results,
            ..RecordingHost::default()
        };
        let lab = super::super::node_network_switch::test_support::lab("/tmp/rustynet-cn3-tests");
        let client_runner = MockLeafRunner::default();
        let exit_runner = MockLeafRunner::default();
        let inputs = ScenarioInputs {
            client: super::super::ScenarioNode::new(&client_runner, "client-1", "192.168.18.40"),
            exit: super::super::ScenarioNode::new(&exit_runner, "exit-1", "192.168.19.40"),
            relay: None,
            probe: None,
            nat_profile: nat_profile(),
            impairment_profile: "none".to_owned(),
        };
        let err = run_managed_dns_child(
            &host,
            &inputs,
            &lab,
            &RemoteExitDnsOptions::default(),
            &paths,
        )
        .expect_err("no report means nothing to assert on");
        assert_eq!(
            err,
            "managed DNS child validator failed before emitting evidence"
        );
    }

    #[test]
    fn a_child_that_failed_but_left_evidence_is_still_read() {
        // The shell deliberately continued here: the report is the evidence,
        // not the exit status, and reading it is how the scenario reports WHICH
        // DNS property broke.
        let mut host = host_with(values(9, CHECK_PASS));
        let mut validator_results = BTreeMap::new();
        validator_results.insert(provisioning::BIN_MANAGED_DNS.to_owned(), false);
        host.validator_results = validator_results;
        let paths = Paths::in_dir(Path::new("/tmp/rustynet-cn3-tests"));
        let lab = super::super::node_network_switch::test_support::lab("/tmp/rustynet-cn3-tests");
        let client_runner = MockLeafRunner::default();
        let exit_runner = MockLeafRunner::default();
        let inputs = ScenarioInputs {
            client: super::super::ScenarioNode::new(&client_runner, "client-1", "192.168.18.40"),
            exit: super::super::ScenarioNode::new(&exit_runner, "exit-1", "192.168.19.40"),
            relay: None,
            probe: None,
            nat_profile: nat_profile(),
            impairment_profile: "none".to_owned(),
        };
        let evidence = run_managed_dns_child(
            &host,
            &inputs,
            &lab,
            &RemoteExitDnsOptions::default(),
            &paths,
        )
        .expect("a failing child that left a report is assertable");
        assert_eq!(evidence.checks.len(), MANAGED_DNS_CHECKS.len());
    }

    #[test]
    fn the_status_is_read_separately_from_the_checks() {
        // The shell's `--include-status` prepended the status and shifted every
        // check index by one. Two calls means a check can never be read as the
        // status, or the status as a check.
        let host = host_with(values(9, CHECK_PASS));
        let paths = Paths::in_dir(Path::new("/tmp/rustynet-cn3-tests"));
        let status = host
            .read_report_status(&paths.managed_dns_report)
            .expect("status");
        assert_eq!(status, CHECK_PASS);
        let read = host
            .read_report_checks(&paths.managed_dns_report, MANAGED_DNS_CHECKS)
            .expect("checks");
        assert_eq!(read.len(), MANAGED_DNS_CHECKS.len());
        assert_eq!(
            read[0], CHECK_PASS,
            "index 0 is the FIRST check, not the status"
        );
    }

    #[test]
    fn the_dns_bind_address_stays_on_loopback() {
        // A managed resolver reachable off-box would answer for names the
        // scenario is asserting are only resolvable through the tunnel.
        let options = RemoteExitDnsOptions::default();
        assert!(options.dns_bind_addr.starts_with("127.0.0.1:"));
        assert_eq!(options.dns_interface, super::super::TUNNEL_INTERFACE);
        options.validate().expect("the defaults must be valid argv");
    }

    #[test]
    fn an_option_that_could_be_read_as_a_flag_is_rejected_before_argv() {
        let hostile = RemoteExitDnsOptions {
            zone_name: "-oProxyCommand=x".to_owned(),
            ..RemoteExitDnsOptions::default()
        };
        assert!(hostile.validate().is_err());
        let empty = RemoteExitDnsOptions {
            dns_interface: String::new(),
            ..RemoteExitDnsOptions::default()
        };
        assert!(empty.validate().is_err());
    }

    // ── The managed-DNS child must leave the peers where the baseline put them
    //    (lenovo-lab-1020 and katana-xnet-1571, full_cone). ───────────────────

    /// The value that follows `flag` in a recorded argv.
    fn flag_value(argv: &[String], flag: &str) -> String {
        let at = argv
            .iter()
            .position(|arg| arg == flag)
            .unwrap_or_else(|| panic!("{flag} is missing from {argv:?}"));
        argv[at + 1].clone()
    }

    /// Under a NAT profile the baseline provisions the routed overlay addresses,
    /// and the child must be told THOSE, not the ssh targets' addresses it would
    /// otherwise write into the traversal bundles it re-issues. The signer is the
    /// exit. MUTATIONS caught: the flags dropped (the lab-1020 defect), signer and
    /// client swapped, the ssh-target host passed instead of the node address.
    #[test]
    fn the_child_is_told_the_routed_endpoints_the_baseline_provisioned() {
        let host = host_with(values(9, CHECK_PASS));
        let lab = super::super::node_network_switch::test_support::lab("/tmp/rustynet-cn3-tests");
        let paths = Paths::in_dir(&lab.artifact_dir);
        let (client_runner, exit_runner) = (MockLeafRunner::default(), MockLeafRunner::default());
        let inputs = ScenarioInputs {
            client: super::super::ScenarioNode::new(&client_runner, "client-1", "172.20.10.2"),
            exit: super::super::ScenarioNode::new(&exit_runner, "exit-1", "172.20.20.2"),
            relay: None,
            probe: None,
            nat_profile: nat_profile(),
            impairment_profile: "none".to_owned(),
        };
        run_managed_dns_child(
            &host,
            &inputs,
            &lab,
            &RemoteExitDnsOptions::default(),
            &paths,
        )
        .expect("the child ran and left evidence");
        let managed = host
            .recorded()
            .into_iter()
            .find_map(|call| match call {
                HostCall::ValidatorBin { bin, args } if bin == provisioning::BIN_MANAGED_DNS => {
                    Some(args)
                }
                _ => None,
            })
            .expect("the managed DNS child must be invoked");
        assert_eq!(
            flag_value(&managed, "--signer-endpoint-addr"),
            "172.20.20.2"
        );
        assert_eq!(
            flag_value(&managed, "--client-endpoint-addr"),
            "172.20.10.2"
        );
        // The ssh targets stay what they were: where to SSH, not what to dial.
        assert_eq!(flag_value(&managed, "--signer-host"), lab.exit_ssh_target);
        assert_eq!(flag_value(&managed, "--client-host"), lab.client_ssh_target);
    }

    /// An endpoint address that could be read as a flag, is empty, or carries a
    /// spec delimiter is refused before the first command: it would reach the
    /// child's argv and a `NODES_SPEC` entry on the signer. MUTATIONS caught: the
    /// up-front validation dropped, either node's address left unchecked.
    #[test]
    fn a_hostile_endpoint_address_is_refused_before_any_command() {
        let lab = super::super::node_network_switch::test_support::lab("/tmp/rustynet-cn3-tests");
        for bad in ["-oProxyCommand=x", "", "10.0.0.1;evil", "10.0.0.1|evil"] {
            for hostile_exit in [true, false] {
                let host = host_with(values(9, CHECK_PASS));
                let (client_runner, exit_runner) =
                    (MockLeafRunner::default(), MockLeafRunner::default());
                let mut inputs = dns_inputs(&client_runner, &exit_runner);
                if hostile_exit {
                    inputs.exit.address = bad.to_owned();
                } else {
                    inputs.client.address = bad.to_owned();
                }
                let outcome = run(&host, &inputs, &lab, &RemoteExitDnsOptions::default());
                assert!(!outcome.is_pass(), "{bad:?} must not pass");
                let which = if hostile_exit { "exit" } else { "client" };
                assert!(
                    outcome
                        .failure_summary
                        .contains(&format!("{which} endpoint address")),
                    "{bad:?}: {}",
                    outcome.failure_summary
                );
                assert!(
                    host.recorded().is_empty(),
                    "{bad:?}: no host call may precede the refusal"
                );
                assert!(client_runner.recorded().is_empty());
                assert!(exit_runner.recorded().is_empty());
            }
        }
    }

    /// A client whose `wg show` lists the exit's provisioned endpoint.
    fn runner_dialling(endpoint: &str) -> MockLeafRunner {
        MockLeafRunner {
            stdout_by_match: vec![("wg show".to_owned(), format!("PEERKEY=\t{endpoint}\n"))],
            ..MockLeafRunner::default()
        }
    }

    /// How many `rustynet status` / `wg show` reads the runner served.
    fn reads_of(runner: &MockLeafRunner, needle: &str) -> usize {
        runner
            .recorded()
            .iter()
            .filter(|argv| argv.join(" ").contains(needle))
            .count()
    }

    fn exit_at<'a>(runner: &'a MockLeafRunner, address: &str) -> ScenarioNode<'a> {
        ScenarioNode::new(runner, "exit-1", address)
    }

    /// The healthy case: the client's peer table still holds the exit's
    /// provisioned endpoint after the child. MUTATIONS caught: a guard that
    /// always fails, one that looks at the wrong node's endpoint.
    #[test]
    fn a_client_still_dialling_the_provisioned_exit_endpoint_passes() {
        let client = runner_dialling("172.20.20.2:51820");
        let exit = MockLeafRunner::default();
        peer_endpoint_held(
            &ScenarioNode::new(&client, "client-1", "172.20.10.2"),
            &exit_at(&exit, "172.20.20.2"),
            1,
            Duration::ZERO,
        )
        .expect("the provisioned exit endpoint is in the client's peer table");
        assert_eq!(reads_of(&client, "wg show"), 1);
        assert!(
            exit.recorded().is_empty(),
            "only the client's table is read"
        );
    }

    /// The lenovo-lab-1020 / katana-xnet-1571 state: after the child the client
    /// dials the exit's MANAGEMENT address, behind no router. The failure says
    /// what the client dials. MUTATIONS caught: the guard removed or inverted, a
    /// failure that names nothing.
    #[test]
    fn a_client_moved_onto_the_management_address_fails_and_names_it() {
        let client = runner_dialling("192.168.122.31:51820");
        let exit = MockLeafRunner::default();
        let err = peer_endpoint_held(
            &ScenarioNode::new(&client, "client-1", "172.20.10.2"),
            &exit_at(&exit, "172.20.20.2"),
            1,
            Duration::ZERO,
        )
        .expect_err("a client on the management address is off the NAT path");
        assert!(err.contains("192.168.122.31:51820"), "{err}");
        assert!(err.contains("172.20.20.2:51820"), "{err}");
    }

    /// The comparison is whole-line: an endpoint that merely ends with the
    /// expected one is another host. MUTATIONS caught: a substring `contains`.
    #[test]
    fn an_endpoint_that_only_ends_with_the_expected_one_is_not_it() {
        let client = runner_dialling("110.0.0.9:51820");
        let exit = MockLeafRunner::default();
        peer_endpoint_held(
            &ScenarioNode::new(&client, "client-1", "10.0.0.1"),
            &exit_at(&exit, "10.0.0.9"),
            1,
            Duration::ZERO,
        )
        .expect_err("110.0.0.9 is not 10.0.0.9");
    }

    /// A peer table that cannot be read is a failed check carrying the capture's
    /// own named error, never a pass. MUTATIONS caught: an unreadable table
    /// treated as "nothing moved".
    #[test]
    fn an_unreadable_peer_table_fails_closed() {
        let client = MockLeafRunner::default();
        let exit = MockLeafRunner::default();
        let err = peer_endpoint_held(
            &ScenarioNode::new(&client, "client-1", "172.20.10.2"),
            &exit_at(&exit, "172.20.20.2"),
            1,
            Duration::ZERO,
        )
        .expect_err("no endpoints at all is not a pass");
        assert!(err.contains("peer endpoints unavailable"), "{err}");
    }

    /// A daemon restarted moments ago may answer without its peers once: the
    /// second read settles it. MUTATIONS caught: no retry at all, a retry that
    /// keeps the first answer.
    #[test]
    fn a_daemon_that_answers_late_is_given_another_read() {
        let client = MockLeafRunner {
            stdout_seq_by_match: vec![(
                "status".to_owned(),
                vec![
                    "node_id=c state=ExitActive managed_peer_endpoints=none".to_owned(),
                    "node_id=c state=ExitActive managed_peer_endpoints=exit-1/172.20.20.2:51820"
                        .to_owned(),
                ],
            )],
            ..MockLeafRunner::default()
        };
        let exit = MockLeafRunner::default();
        peer_endpoint_held(
            &ScenarioNode::new(&client, "client-1", "172.20.10.2"),
            &exit_at(&exit, "172.20.20.2"),
            3,
            Duration::ZERO,
        )
        .expect("the second read shows the provisioned endpoint");
        assert_eq!(reads_of(&client, "status"), 2, "stops at the first pass");
    }

    /// A peer that really moved stays moved: every attempt is spent, no more and
    /// no fewer, and the verdict is the failure. MUTATIONS caught: an off-by-one
    /// attempt count, an early give-up, an unbounded loop, the last read ignored.
    #[test]
    fn a_peer_that_stays_moved_uses_every_attempt_and_fails() {
        let client = runner_dialling("192.168.122.31:51820");
        let exit = MockLeafRunner::default();
        peer_endpoint_held(
            &ScenarioNode::new(&client, "client-1", "172.20.10.2"),
            &exit_at(&exit, "172.20.20.2"),
            3,
            Duration::ZERO,
        )
        .expect_err("a persistent move fails");
        assert_eq!(reads_of(&client, "wg show"), 3);
    }

    /// Zero attempts still reads once: a configuration of 0 must not turn the
    /// guard into a vacuous pass. MUTATIONS caught: dropping the `.max(1)`.
    #[test]
    fn zero_attempts_still_read_the_peer_table_once() {
        let client = runner_dialling("192.168.122.31:51820");
        let exit = MockLeafRunner::default();
        peer_endpoint_held(
            &ScenarioNode::new(&client, "client-1", "172.20.10.2"),
            &exit_at(&exit, "172.20.20.2"),
            0,
            Duration::ZERO,
        )
        .expect_err("0 attempts must not pass");
        assert_eq!(reads_of(&client, "wg show"), 1);
    }

    /// A client can hold several peers (a relay, an aux node): the exit's
    /// provisioned endpoint only has to be one of them. MUTATIONS caught: a
    /// guard that wants every endpoint in the table to be the exit's.
    #[test]
    fn the_exit_endpoint_may_be_one_of_several_peers() {
        let client = MockLeafRunner {
            stdout_by_match: vec![(
                "wg show".to_owned(),
                "RELAYKEY=\t172.20.30.2:51820\nEXITKEY=\t172.20.20.2:51820\n".to_owned(),
            )],
            ..MockLeafRunner::default()
        };
        let exit = MockLeafRunner::default();
        peer_endpoint_held(
            &ScenarioNode::new(&client, "client-1", "172.20.10.2"),
            &exit_at(&exit, "172.20.20.2"),
            1,
            Duration::ZERO,
        )
        .expect("one of the client's peers is the provisioned exit endpoint");
    }

    /// When none of the client's peers is the exit's provisioned endpoint the
    /// failure lists every endpoint the table holds, so the operator sees where
    /// the client really dials. MUTATIONS caught: a failure that names only the
    /// first endpoint.
    #[test]
    fn a_failure_lists_every_endpoint_the_client_holds() {
        let client = MockLeafRunner {
            stdout_by_match: vec![(
                "wg show".to_owned(),
                "RELAYKEY=\t172.20.30.2:51820\nOTHERKEY=\t192.168.122.31:51820\n".to_owned(),
            )],
            ..MockLeafRunner::default()
        };
        let exit = MockLeafRunner::default();
        let err = peer_endpoint_held(
            &ScenarioNode::new(&client, "client-1", "172.20.10.2"),
            &exit_at(&exit, "172.20.20.2"),
            1,
            Duration::ZERO,
        )
        .expect_err("neither peer is the provisioned exit endpoint");
        assert!(err.contains("172.20.30.2:51820"), "{err}");
        assert!(err.contains("192.168.122.31:51820"), "{err}");
        assert!(err.contains("172.20.20.2:51820"), "{err}");
    }

    /// The reads are spaced by the pause: a retry exists for a daemon that has
    /// not answered yet, and back-to-back reads would give it no time. The bound
    /// is a lower one, which `thread::sleep` guarantees, so a loaded machine
    /// cannot flake it. MUTATIONS caught: the pause dropped.
    #[test]
    fn the_reads_are_spaced_by_the_pause() {
        let client = runner_dialling("192.168.122.31:51820");
        let exit = MockLeafRunner::default();
        let pause = Duration::from_millis(40);
        let started = std::time::Instant::now();
        peer_endpoint_held(
            &ScenarioNode::new(&client, "client-1", "172.20.10.2"),
            &exit_at(&exit, "172.20.20.2"),
            3,
            pause,
        )
        .expect_err("a persistent move fails");
        // Three reads leave two gaps.
        assert!(
            started.elapsed() >= pause * 2,
            "two pauses between three reads, took {:?}",
            started.elapsed()
        );
        assert_eq!(reads_of(&client, "wg show"), 3);
    }

    /// The production retry budget stays short and bounded: it only absorbs a
    /// daemon that is still answering, and must not become a way to wait out a
    /// real move. MUTATIONS caught: a budget raised without a decision.
    #[test]
    fn the_endpoint_check_budget_is_a_few_seconds() {
        assert_eq!(ENDPOINT_CHECK_ATTEMPTS, 3);
        assert_eq!(ENDPOINT_CHECK_PAUSE, Duration::from_secs(2));
    }

    /// Checks for a run whose baseline child proved the path: the three checks
    /// `execute` records from it before the second child runs.
    fn checks_after_a_proven_baseline() -> Checks {
        let mut checks = Checks::new();
        checks.declare(CHECKS);
        checks.record_bool("direct_remote_exit_ready", true);
        checks.record_bool("remote_exit_no_underlay_leak", true);
        checks.record_bool("cross_network_topology_heuristic", true);
        checks
    }

    fn evidence_of(status: &str, managed: Vec<String>) -> ManagedDnsEvidence {
        ManagedDnsEvidence {
            status: status.to_owned(),
            checks: managed,
        }
    }

    fn moved() -> Result<(), String> {
        Err(
            "the client's peer table is [192.168.122.31:51820], not the provisioned exit \
             endpoint 172.20.20.2:51820"
                .to_owned(),
        )
    }

    /// Every DNS check passes and the endpoint is held: the stage passes and the
    /// report carries the endpoint check as a pass. MUTATIONS caught: the check
    /// never recorded, recorded inverted.
    #[test]
    fn a_passing_child_on_the_provisioned_endpoint_concludes_ok() {
        let mut checks = checks_after_a_proven_baseline();
        conclude(
            &mut checks,
            &evidence_of(CHECK_PASS, values(9, CHECK_PASS)),
            Ok(()),
        )
        .expect("everything held");
        for name in CHECKS {
            assert!(checks.passed(name), "{name} must be pass");
        }
    }

    /// The defect itself, at the verdict: a child whose every DNS check passed
    /// but which left the client off the provisioned endpoint fails the stage,
    /// says why, and the endpoint check fails with it, and so does the report's
    /// required resolution check (a failing report needs a failing required
    /// check). MUTATIONS caught: the guard's verdict ignored, its message lost
    /// behind the resolution message, the required check left passing.
    #[test]
    fn a_child_that_moved_the_peers_fails_the_stage_even_with_every_dns_check_passing() {
        let mut checks = checks_after_a_proven_baseline();
        let err = conclude(
            &mut checks,
            &evidence_of(CHECK_PASS, values(9, CHECK_PASS)),
            moved(),
        )
        .expect_err("a moved endpoint must fail the stage");
        assert!(
            err.contains("left the client off the exit endpoint"),
            "{err}"
        );
        assert!(err.contains("192.168.122.31:51820"), "{err}");
        assert!(!checks.passed("remote_exit_endpoint_preserved"));
        assert!(
            !checks.passed("managed_dns_resolution_success"),
            "DNS was not validated on the provisioned path"
        );
        for other in [
            "managed_dns_child_ready",
            "remote_exit_dns_fail_closed",
            "direct_remote_exit_ready",
        ] {
            assert!(checks.passed(other), "{other} is independent of the guard");
        }
    }

    /// The guard comes LAST: every verdict the shell reached keeps its message
    /// when the endpoint also moved, so existing triage reads unchanged.
    /// MUTATIONS caught: the guard moved earlier in the chain, any one of the five
    /// earlier conditions removed.
    #[test]
    fn every_earlier_verdict_keeps_its_message_when_the_endpoint_also_moved() {
        // (what is broken, the message fragment that verdict has always carried)
        let cases: [(&str, &str); 5] = [
            (
                "child_status",
                "did not produce a passing managed DNS runtime",
            ),
            ("resolution", "did not resolve securely"),
            ("fail_closed", "did not fail closed"),
            ("leak", "underlay leak resistance"),
            ("topology", "did not credibly prove a cross-network claim"),
        ];
        for (broken, fragment) in cases {
            let mut checks = checks_after_a_proven_baseline();
            let mut managed = values(9, CHECK_PASS);
            let mut status = CHECK_PASS;
            match broken {
                "child_status" => status = "fail",
                "resolution" => managed[3] = "fail".to_owned(),
                "fail_closed" => managed[6] = "fail".to_owned(),
                "leak" => checks.record_bool("remote_exit_no_underlay_leak", false),
                "topology" => checks.record_bool("cross_network_topology_heuristic", false),
                other => panic!("unknown case {other}"),
            }
            let err = conclude(&mut checks, &evidence_of(status, managed), moved())
                .expect_err("something is broken");
            assert!(err.contains(fragment), "{broken}: {err}");
            assert!(
                !err.contains("left the client off"),
                "{broken}: the earlier verdict must win: {err}"
            );
            assert!(
                !checks.passed("remote_exit_endpoint_preserved"),
                "{broken}: the guard still records its own result"
            );
        }
    }

    /// A scratch directory unique to one call, removed on drop.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "rustynet-dns-guard-{tag}-{}-{nanos}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("create the scratch directory");
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Hand `checks` to the real report generator as a failing run of this suite.
    fn generate_fail_report(checks: &Checks, summary: &str, tag: &str) -> Result<String, String> {
        let dir = Scratch::new(tag);
        let source = dir.0.join("source.log");
        std::fs::write(&source, "source\n").expect("write the source artifact");
        crate::ops_cross_network_reports::execute_ops_generate_cross_network_remote_exit_report(
            crate::ops_cross_network_reports::GenerateCrossNetworkRemoteExitReportConfig {
                suite: "cross_network_remote_exit_dns".to_owned(),
                report_path: dir.0.join("report.json"),
                log_path: dir.0.join("report.log"),
                status: "fail".to_owned(),
                failure_summary: summary.to_owned(),
                environment: "unit_test".to_owned(),
                implementation_state: "live_measured_validator".to_owned(),
                source_artifacts: vec![source],
                log_artifacts: Vec::new(),
                client_host: Some("client-host".to_owned()),
                exit_host: Some("exit-host".to_owned()),
                relay_host: None,
                probe_host: None,
                client_network_id: Some("client-net".to_owned()),
                exit_network_id: Some("exit-net".to_owned()),
                relay_network_id: None,
                nat_profile: "baseline_lan".to_owned(),
                impairment_profile: "none".to_owned(),
                check_overrides: checks.as_report_args(),
                path_status_line: None,
                path_evidence_report: None,
                entry_status_line: None,
                entry_status_uncaptured_reason: None,
                evidence_notes: Vec::new(),
                nat_enforcement: None,
            },
        )
    }

    /// The guard's failure must be a report the generator accepts, so the stage
    /// says why instead of "writing the report failed". The generator refuses a
    /// `fail` report in which every required check passes; the second half pins
    /// that rule, which is why the guard also fails the required resolution
    /// check. MUTATIONS caught: the resolution check left independent of the
    /// guard.
    #[test]
    fn a_moved_endpoint_failure_is_a_report_the_generator_accepts() {
        let mut checks = checks_after_a_proven_baseline();
        let err = conclude(
            &mut checks,
            &evidence_of(CHECK_PASS, values(9, CHECK_PASS)),
            moved(),
        )
        .expect_err("a moved endpoint must fail the stage");
        let written = generate_fail_report(&checks, &err, "moved")
            .expect("a failing run with a failing required check is a valid report");
        assert!(written.contains("status=fail"), "{written}");

        // The shape the fold replaces: only the guard's own, non-required check fails.
        let mut only_guard = checks_after_a_proven_baseline();
        for name in [
            "managed_dns_child_ready",
            "managed_dns_resolution_success",
            "remote_exit_dns_fail_closed",
        ] {
            only_guard.record_bool(name, true);
        }
        only_guard.record_bool("remote_exit_endpoint_preserved", false);
        let refused = generate_fail_report(&only_guard, &err, "only-guard")
            .expect_err("every required check passing makes a fail report invalid");
        assert!(
            refused.contains("requires at least one required check to fail"),
            "{refused}"
        );
    }

    /// A run that never reached the guard (it stopped earlier) reports the
    /// endpoint check as FAILED, not absent: a check that was not reached has not
    /// passed. MUTATIONS caught: the check missing from `CHECKS`.
    #[test]
    fn a_run_that_stopped_before_the_guard_reports_it_as_failed() {
        let host = host_with(values(9, CHECK_PASS));
        let lab = super::super::node_network_switch::test_support::lab("/tmp/rustynet-cn3-tests");
        let (client_runner, exit_runner) = (MockLeafRunner::default(), MockLeafRunner::default());
        let inputs = dns_inputs(&client_runner, &exit_runner);
        let outcome = run(&host, &inputs, &lab, &RemoteExitDnsOptions::default());
        assert!(!outcome.is_pass());
        assert!(
            outcome
                .checks
                .as_report_args()
                .contains(&"remote_exit_endpoint_preserved=fail".to_owned()),
            "{:?}",
            outcome.checks.as_report_args()
        );
        assert_eq!(CHECKS.len(), 7);
        assert_eq!(
            CHECKS.last().copied(),
            Some("remote_exit_endpoint_preserved"),
            "added after the shell's six, so their order is untouched"
        );
    }

    /// `execute` wiring (it needs a live lab): the guard reads the client's peer
    /// table AFTER the second child and its result reaches the verdict. MUTATIONS
    /// caught: the guard moved before the child (it would read the baseline's
    /// state), its result dropped, the verdict inlined back without it, the guard
    /// pointed at the exit's table, the budget replaced by literals.
    #[test]
    fn execute_reads_the_peer_table_after_the_child_and_hands_it_to_the_verdict() {
        let production =
            crate::vm_lab::implementation_source_slice(include_str!("remote_exit_dns.rs"))
                .expect("the implementation slice of this file");
        let execute = &production[production.find("\nfn execute(").expect("execute exists")
            ..production.find("\nfn conclude(").expect("conclude exists")];
        let child = execute
            .find("run_managed_dns_child(host, inputs, lab, options, paths)")
            .expect("the second child runs in execute");
        let guard = execute
            .find("peer_endpoint_held(")
            .expect("the guard runs in execute");
        let verdict = execute
            .find("conclude(checks, &evidence, endpoint_held)")
            .expect("the verdict receives the guard's result");
        assert!(
            child < guard && guard < verdict,
            "child, then guard, then verdict"
        );
        // The guard reads the CLIENT's table for the EXIT's endpoint, with the
        // production budget. Whitespace-insensitive, so rustfmt cannot break it.
        let call: String = execute[guard..]
            .split(");")
            .next()
            .expect("the guard call ends")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        assert_eq!(
            call.trim_end_matches(','),
            "peer_endpoint_held(&inputs.client,&inputs.exit,ENDPOINT_CHECK_ATTEMPTS,ENDPOINT_CHECK_PAUSE"
        );
        assert_eq!(production.matches("peer_endpoint_held(").count(), 2);
        assert!(production.contains("validate_endpoint_inputs(inputs)?;"));
    }
}
