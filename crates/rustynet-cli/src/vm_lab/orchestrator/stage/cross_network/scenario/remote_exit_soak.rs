//! `cross_network_remote_exit_soak`, ported from
//! `scripts/e2e/live_linux_cross_network_remote_exit_soak_test.sh` (629 ln).
//!
//! # What this proves
//!
//! That a cross-network direct remote-exit path stays *the same path* for a
//! sustained period — not merely that it works at the start and end.
//!
//! The distinction is the whole scenario. A path that flapped to the relay and
//! back would satisfy a before/after check perfectly, so the aggregate here
//! demands that **every** sample was `direct_active`, that there were **zero**
//! path transitions, and that the relay, fail-closed and other-path sample
//! counts are all zero. It also requires a leak-resistance and bypass-narrowness
//! result from *both* before and after the soak, because a path that was narrow
//! at the start and broad at the end has not been stable.
//!
//! # Wall clock and test time
//!
//! The soak is long-running by design: it samples every
//! [`DEFAULT_SAMPLE_INTERVAL_SECS`] seconds until
//! [`DEFAULT_SOAK_DURATION_SECS`] have elapsed, and `elapsed >= duration` is
//! itself one of the stability clauses. That makes a naive
//! [`TimeScale::Collapsed`](super::provisioning::TimeScale::Collapsed) run
//! wrong in two ways at once: zero-length sleeps would spin the loop against a
//! real deadline, and the real elapsed time would then fail the duration clause
//! that the compressed run is supposed to preserve.
//!
//! [`SoakClock`] resolves both. Under `Real` it is the wall clock and the sleeps
//! are real. Under `Collapsed` it is a *virtual* clock that advances by exactly
//! one sample interval per sample and never sleeps — so the sample count, the
//! deadline comparison, the elapsed-time clause and every counter come out
//! identical to a real run of the same length, in no time at all. Live
//! semantics are unchanged; only the waiting is.
//!
//! # Checks the shell performed that are now structural
//!
//! The ones common to every scenario (see the module docs), plus `live_lab_init`
//! / `live_lab_push_sudo_password` on both hosts and
//! `live_lab_resolved_target_address`.
//!
//! New drops, specific to this scenario: the two soak tunables
//! (`--soak-duration-secs`, `--soak-sample-interval-secs`) are typed fields on
//! [`SoakOptions`], whose constructor rejects a zero duration and a zero
//! interval.
//!
//! # There is no failing-sample tolerance
//!
//! The shell's two failure allowances (`--soak-max-consecutive-failures`,
//! `--soak-max-failing-samples`, default 2) were dead: every failure reason
//! increments a counter the stability verdict requires to be exactly zero, so
//! the *first* failing sample already decides FAIL and a larger allowance
//! could never change the verdict. They are gone (owner decision
//! 2026-11-02: delete stale dead code), and because a FAIL is final the soak
//! stops at the first failing sample rather than sampling on.

use std::path::{Path, PathBuf};

use crate::ops_cross_network_reports::WriteCrossNetworkSoakMonitorSummaryConfig;

use super::baseline::{self, BaselinePaths, BaselineScenario};
use super::endpoint_switch::unix_now;
use super::host::ScenarioHost;
use super::node_network_switch::squeeze;
use super::provisioning::{self, LabContext, TimeScale, during};
use super::remote_exit_common::{
    BYPASS_CHECKS, BypassRun, run_bypass_validator, write_trust_summary,
};
use super::{
    Checks, ScenarioInputs, ScenarioNode, ScenarioOutcome, Verdict, capture_peer_endpoints,
    client_exit_selected, netcheck, no_plaintext_passphrase_check, route_via_rustynet, status,
    wait_for_daemon_socket,
};

/// The scenario name used in fail-closed errors and the report suite field.
pub const SUITE: &str = "cross_network_remote_exit_soak";

/// The report's check names, in the shell's emission order.
pub const CHECKS: &[&str] = &[
    "long_soak_stable",
    "remote_exit_no_underlay_leak",
    "remote_exit_server_ip_bypass_is_narrow",
    "cross_network_topology_heuristic",
    "direct_remote_exit_ready",
    "post_soak_bypass_ready",
    "no_plaintext_passphrase_files",
];

/// The shell's `--soak-duration-secs` default.
pub const DEFAULT_SOAK_DURATION_SECS: u64 = 120;
/// The shell's `--soak-sample-interval-secs` default.
pub const DEFAULT_SAMPLE_INTERVAL_SECS: u64 = 5;

/// The `path_mode` a healthy soak sample reports.
const PATH_MODE_DIRECT: &str = "direct_active";
/// The `path_mode` that means the client fell back to the relay.
const PATH_MODE_RELAY: &str = "relay_active";
/// The only acceptable `transport_socket_identity_state`.
const AUTHORITATIVE_TRANSPORT: &str = "authoritative_backend_shared_transport";
/// The value every "no problem" reason field carries.
const REASON_NONE: &str = "none";

/// Artifact basename of the composed direct baseline's report.
const BASELINE_REPORT_FILE: &str = "cross_network_remote_exit_soak_direct_remote_exit_report.json";
/// Artifact basename of the composed direct baseline's log.
const BASELINE_LOG_FILE: &str = "cross_network_remote_exit_soak_direct_remote_exit.log";
/// Artifact basename of the post-soak bypass validator's report.
const BYPASS_REPORT_FILE: &str = "cross_network_remote_exit_soak_server_ip_bypass_report.json";
/// Artifact basename of the post-soak bypass validator's log.
const BYPASS_LOG_FILE: &str = "cross_network_remote_exit_soak_server_ip_bypass.log";
/// Artifact basename of the per-sample soak transcript.
const MONITOR_LOG_FILE: &str = "cross_network_remote_exit_soak_monitor.log";
/// Artifact basename of the machine-readable monitor summary.
const MONITOR_SUMMARY_FILE: &str = "cross_network_remote_exit_soak_monitor_summary.json";
/// Artifact basename of the ssh trust summary.
const TRUST_SUMMARY_FILE: &str = "cross_network_remote_exit_soak_ssh_trust_summary.txt";
/// Artifact basename of the per-minute relay-token journal (P-003 diagnostic).
const RELAY_TOKEN_JOURNAL_FILE: &str = "cross_network_remote_exit_soak_relay_token_journal.log";

/// The scenario's two tunables. The shell's two failure allowances were dead
/// — the first failing sample decides FAIL regardless of them — and are not
/// carried here; see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoakOptions {
    duration_secs: u64,
    sample_interval_secs: u64,
}

impl Default for SoakOptions {
    fn default() -> Self {
        Self {
            duration_secs: DEFAULT_SOAK_DURATION_SECS,
            sample_interval_secs: DEFAULT_SAMPLE_INTERVAL_SECS,
        }
    }
}

impl SoakOptions {
    /// A zero duration or interval is rejected.
    pub fn new(duration_secs: u64, sample_interval_secs: u64) -> Result<Self, String> {
        if duration_secs == 0 {
            return Err("soak duration seconds must be a positive integer".to_owned());
        }
        if sample_interval_secs == 0 {
            return Err("soak sample interval seconds must be a positive integer".to_owned());
        }
        Ok(Self {
            duration_secs,
            sample_interval_secs,
        })
    }

    pub fn duration_secs(self) -> u64 {
        self.duration_secs
    }

    pub fn sample_interval_secs(self) -> u64 {
        self.sample_interval_secs
    }
}

/// The soak loop's notion of time.
///
/// See the module docs for why this exists rather than the loop simply calling
/// [`LabContext::sleep`](super::provisioning::LabContext::sleep): the soak's
/// stability verdict *reads* elapsed time, so collapsing the waits without also
/// collapsing the clock would change the answer rather than only the runtime.
pub struct SoakClock {
    scale: TimeScale,
    started_unix: u64,
    /// Only used under [`TimeScale::Collapsed`]: seconds of virtual time that
    /// have "passed".
    virtual_elapsed_secs: u64,
}

impl SoakClock {
    pub fn start(scale: TimeScale) -> Self {
        Self {
            scale,
            started_unix: unix_now(),
            virtual_elapsed_secs: 0,
        }
    }

    pub fn started_unix(&self) -> u64 {
        self.started_unix
    }

    /// The current time, real or virtual.
    pub fn now(&self) -> u64 {
        match self.scale {
            TimeScale::Real => unix_now(),
            TimeScale::Collapsed => self.started_unix.saturating_add(self.virtual_elapsed_secs),
        }
    }

    /// Seconds since the soak began. Saturating rather than wrapping: a clock
    /// that moved backwards reads as zero elapsed, which fails the duration
    /// clause instead of overflowing into a passing one.
    pub fn elapsed_secs(&self) -> u64 {
        self.now().saturating_sub(self.started_unix)
    }

    /// Wait one sample interval — really under `Real`, virtually under
    /// `Collapsed`.
    pub fn tick(&mut self, interval_secs: u64) {
        match self.scale {
            TimeScale::Real => {
                std::thread::sleep(std::time::Duration::from_secs(interval_secs));
            }
            TimeScale::Collapsed => {
                self.virtual_elapsed_secs = self.virtual_elapsed_secs.saturating_add(interval_secs);
            }
        }
    }
}

/// Run the remote-exit soak scenario.
pub fn run(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    options: SoakOptions,
) -> ScenarioOutcome {
    let mut checks = Checks::new();
    checks.declare(CHECKS);
    let mut path_status_line = None;

    let paths = Paths::in_dir(&lab.artifact_dir);
    let source_artifacts = vec![
        baseline::path_arg(&paths.baseline_report),
        baseline::path_arg(&paths.bypass_report),
        baseline::path_arg(&paths.monitor_summary),
        baseline::path_arg(&paths.trust_summary),
    ];
    let log_artifacts = vec![
        baseline::path_arg(&paths.baseline_log),
        baseline::path_arg(&paths.bypass_log),
        baseline::path_arg(&paths.monitor_log),
        baseline::path_arg(&paths.relay_token_journal),
    ];

    let mut outcome = match execute(
        host,
        inputs,
        lab,
        options,
        &paths,
        &mut checks,
        &mut path_status_line,
    ) {
        Ok(()) => ScenarioOutcome::passed(checks),
        Err(summary) => ScenarioOutcome::failed(checks, summary),
    };
    if let Some(line) = path_status_line {
        outcome = outcome.with_path_status_line(line);
    }
    outcome.source_artifacts = source_artifacts;
    outcome.log_artifacts = log_artifacts;
    outcome
}

/// The artifact paths this scenario derives from the stage's artifact directory.
pub struct Paths {
    pub baseline_report: PathBuf,
    pub baseline_log: PathBuf,
    pub bypass_report: PathBuf,
    pub bypass_log: PathBuf,
    pub monitor_log: PathBuf,
    pub monitor_summary: PathBuf,
    pub trust_summary: PathBuf,
    pub relay_token_journal: PathBuf,
}

impl Paths {
    pub fn in_dir(artifact_dir: &Path) -> Self {
        Self {
            baseline_report: artifact_dir.join(BASELINE_REPORT_FILE),
            baseline_log: artifact_dir.join(BASELINE_LOG_FILE),
            bypass_report: artifact_dir.join(BYPASS_REPORT_FILE),
            bypass_log: artifact_dir.join(BYPASS_LOG_FILE),
            monitor_log: artifact_dir.join(MONITOR_LOG_FILE),
            monitor_summary: artifact_dir.join(MONITOR_SUMMARY_FILE),
            trust_summary: artifact_dir.join(TRUST_SUMMARY_FILE),
            relay_token_journal: artifact_dir.join(RELAY_TOKEN_JOURNAL_FILE),
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the shell's `main` is one linear sequence of phases and splitting it \
              would hide the order the evidence is gathered in, which is itself \
              load-bearing: the pre-soak bypass verdicts must be read before the \
              soak and the post-soak ones after it"
)]
fn execute(
    host: &dyn ScenarioHost,
    inputs: &ScenarioInputs<'_>,
    lab: &LabContext,
    options: SoakOptions,
    paths: &Paths,
    checks: &mut Checks,
    path_status_line: &mut Option<String>,
) -> Result<(), String> {
    let client = &inputs.client;
    let exit = &inputs.exit;

    // ── baseline, and the PRE-soak half of the leak/bypass evidence ──
    let phase = "bootstrapping direct remote-exit path before soak";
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
    checks.record_bool(
        "direct_remote_exit_ready",
        baseline.succeeded() && baseline.passed(BaselineScenario::Direct.success_check()),
    );
    checks.record_bool(
        "cross_network_topology_heuristic",
        baseline.passed("cross_network_topology_heuristic"),
    );
    let pre_leak_ok = baseline.passed("remote_exit_no_underlay_leak");
    let pre_bypass_ok = baseline.passed("remote_exit_server_ip_bypass_is_narrow");

    if !checks.passed("direct_remote_exit_ready") {
        return Err("direct remote-exit baseline failed; refusing soak claim".to_owned());
    }
    if !checks.passed("cross_network_topology_heuristic") {
        return Err(
            "direct remote-exit baseline did not prove a credible cross-network topology"
                .to_owned(),
        );
    }

    let phase = "initializing live runtime monitor for cross-network soak";
    write_trust_summary(
        host,
        &paths.trust_summary,
        SUITE,
        &[
            ("client-host", lab.client_ssh_target.as_str()),
            ("exit-host", lab.exit_ssh_target.as_str()),
        ],
    )?;
    during(phase, wait_for_daemon_socket(exit.runner))?;
    during(phase, wait_for_daemon_socket(client.runner))?;

    let client_plaintext_start = during(phase, no_plaintext_passphrase_check(client.runner))?;
    let exit_plaintext_start = during(phase, no_plaintext_passphrase_check(exit.runner))?;

    // ── the soak ──
    let phase = "soaking the cross-network remote-exit path";
    let soak = during(phase, soak_loop(client, exit, lab, options))?;

    let client_plaintext_end = during(phase, no_plaintext_passphrase_check(client.runner))?;
    let exit_plaintext_end = during(phase, no_plaintext_passphrase_check(exit.runner))?;
    checks.record_bool(
        "no_plaintext_passphrase_files",
        client_plaintext_start
            && exit_plaintext_start
            && client_plaintext_end
            && exit_plaintext_end,
    );

    // ── the POST-soak half ──
    let phase = "running post-soak leak and bypass verification";
    let verdicts = run_bypass_validator(
        host,
        lab,
        &BypassRun {
            report_path: paths.bypass_report.as_path(),
            log_path: paths.bypass_log.as_path(),
            probe_ssh_target: lab.exit_ssh_target.as_str(),
            probe_bind_ip: None,
            missing_evidence_summary: "post-soak server-IP bypass validator failed before emitting evidence",
            phase,
        },
    )?;
    let bypass_status = during(phase, host.read_report_status(&paths.bypass_report))?;
    checks.record_bool(
        "post_soak_bypass_ready",
        bypass_status == super::host::CHECK_PASS,
    );

    // Both halves, before AND after. A path that resisted a bypass at the start
    // and not at the end has not been stable, which is the only thing this
    // scenario claims.
    checks.record_bool(
        "remote_exit_no_underlay_leak",
        pre_leak_ok && verdicts.no_underlay_leak,
    );
    checks.record_bool(
        "remote_exit_server_ip_bypass_is_narrow",
        pre_bypass_ok && verdicts.bypass_is_narrow,
    );

    let phase = "capturing final live-path evidence after soak";
    *path_status_line = Some(during(phase, status(client.runner))?);

    // The shell also required the bypass child's process exit status here. That
    // is the same fact as its report status, already recorded above as
    // `post_soak_bypass_ready`, so it is not checked twice.
    checks.record_bool(
        "long_soak_stable",
        soak.is_stable(options) && checks.passed("no_plaintext_passphrase_files"),
    );

    during(
        phase,
        host.write_artifact(&paths.monitor_log, &soak.transcript),
    )?;
    // P-003 diagnostic, never part of the verdict: the relay tokens the client
    // spent per minute of soak. One netcheck read tells whether the client's
    // signed bundle offers a relay candidate at all; without one a flat
    // counter proves nothing, and the journal says so instead of reporting 0.
    let relay_candidates = netcheck(client.runner).ok().and_then(|line| {
        provisioning::extract_netcheck_value(&line, "relay_candidates")
            .and_then(|value| value.parse::<u64>().ok())
    });
    during(
        phase,
        host.write_artifact(
            &paths.relay_token_journal,
            &render_relay_token_journal(&soak.relay_token_readings, relay_candidates),
        ),
    )?;
    during(
        phase,
        host.write_soak_monitor_summary(soak.summary_config(
            &paths.monitor_summary,
            options,
            checks,
        )),
    )?;

    // ── verdict, in the shell's order ──
    if !checks.passed("cross_network_topology_heuristic") {
        return Err("soak path topology did not credibly prove a cross-network claim".to_owned());
    }
    if !checks.passed("direct_remote_exit_ready") {
        return Err("soak path did not preserve direct remote-exit bootstrap proof".to_owned());
    }
    if !checks.passed("post_soak_bypass_ready") {
        return Err(
            "soak path did not produce a passing post-soak server-IP bypass report".to_owned(),
        );
    }
    if !checks.passed("no_plaintext_passphrase_files") {
        return Err(
            "soak path detected plaintext passphrase material before or after soak".to_owned(),
        );
    }
    if !checks.passed("long_soak_stable") {
        return Err(soak.instability_summary());
    }
    if !checks.passed("remote_exit_no_underlay_leak") {
        return Err(
            "cross-network remote-exit soak could not prove underlay leak resistance before and \
             after soak"
                .to_owned(),
        );
    }
    if !checks.passed("remote_exit_server_ip_bypass_is_narrow") {
        return Err(
            "cross-network remote-exit soak server-IP bypass scope was broader than allowed"
                .to_owned(),
        );
    }
    Ok(())
}

/// Every counter the soak keeps, and the transcript it wrote.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SoakObservation {
    pub samples: u64,
    pub failing_samples: u64,
    pub max_consecutive_failures_observed: u64,
    pub elapsed_secs: u64,
    pub direct_samples: u64,
    pub relay_samples: u64,
    pub fail_closed_samples: u64,
    pub other_path_samples: u64,
    pub path_transition_count: u64,
    pub status_mismatch_samples: u64,
    pub route_mismatch_samples: u64,
    pub endpoint_mismatch_samples: u64,
    pub dns_alarm_bad_samples: u64,
    pub transport_identity_failures: u64,
    pub endpoint_change_events_start: u64,
    pub endpoint_change_events_end: u64,
    pub first_non_direct_reason: String,
    pub last_path_mode: String,
    pub last_path_reason: String,
    pub first_failure_reason: String,
    pub transcript: String,
    /// One relay-token reading per sample (P-003 diagnostic; not judged).
    pub relay_token_readings: Vec<RelayTokenReading>,
}

/// The relay-token fields of one soak sample's client status line. Each is
/// `None` when the daemon did not report it (an older build, a garbled line,
/// a failed status command): absence is kept apart from zero.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RelayTokenReading {
    pub elapsed_secs: u64,
    pub tokens_spent_total: Option<u64>,
    pub relay_session_configured: Option<bool>,
    pub direct_peers: Option<u64>,
}

impl RelayTokenReading {
    fn from_status(elapsed_secs: u64, status_line: &str) -> Self {
        let number = |key: &str| {
            provisioning::extract_netcheck_value(status_line, key)
                .and_then(|value| value.parse::<u64>().ok())
        };
        let configured =
            provisioning::extract_netcheck_value(status_line, "relay_session_configured").and_then(
                |value| match value.as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                },
            );
        Self {
            elapsed_secs,
            tokens_spent_total: number("relay_tokens_spent_total"),
            relay_session_configured: configured,
            direct_peers: number("traversal_probe_direct_peers"),
        }
    }
}

/// Seconds per journal bucket.
const RELAY_TOKEN_JOURNAL_BUCKET_SECS: u64 = 60;

/// Render the per-minute relay-token journal.
///
/// One line per minute of soak, then a `summary` line. A minute is
/// `observable=true` only when every sample in it reported the counter, the
/// client has a relay client configured, the client's signed bundle offers a
/// relay candidate (`relay_candidates`, read once from netcheck) and the
/// counter did not go backwards (a daemon restart). Anything else is
/// `observable=false` with the first reason, and the summary rate reads
/// `unmeasured` unless at least one minute was observable: a missing number is
/// never reported as a zero burn.
pub fn render_relay_token_journal(
    readings: &[RelayTokenReading],
    relay_candidates: Option<u64>,
) -> String {
    let mut out = String::new();
    let mut previous: Option<&RelayTokenReading> = None;
    let mut observed_secs: u64 = 0;
    let mut observed_delta: u64 = 0;
    let mut observable_minutes: u64 = 0;
    let mut direct_peers_max: u64 = 0;
    let mut first_reason: Option<&'static str> = None;
    let mut index = 0;
    while index < readings.len() {
        let minute = readings[index].elapsed_secs / RELAY_TOKEN_JOURNAL_BUCKET_SECS;
        let end = readings[index..]
            .iter()
            .position(|r| r.elapsed_secs / RELAY_TOKEN_JOURNAL_BUCKET_SECS != minute)
            .map_or(readings.len(), |offset| index + offset);
        let bucket = &readings[index..end];
        let start = previous.unwrap_or(&bucket[0]);
        let last = &bucket[bucket.len() - 1];
        let mut reason: Option<&'static str> = None;
        if relay_candidates.is_none() {
            reason = Some("relay_candidates_unknown");
        } else if relay_candidates == Some(0) {
            reason = Some("no_relay_candidate_in_bundle");
        }
        for reading in std::iter::once(start).chain(bucket.iter()) {
            if reason.is_some() {
                break;
            }
            if reading.tokens_spent_total.is_none() {
                reason = Some("token_counter_missing");
            } else if reading.relay_session_configured != Some(true) {
                reason = Some("relay_client_not_configured");
            }
        }
        let mut delta = None;
        if reason.is_none()
            && let (Some(from), Some(to)) = (start.tokens_spent_total, last.tokens_spent_total)
        {
            let monotonic = std::iter::once(start)
                .chain(bucket.iter())
                .zip(bucket.iter())
                .all(|(a, b)| b.tokens_spent_total >= a.tokens_spent_total);
            if monotonic {
                delta = Some(to - from);
            } else {
                reason = Some("token_counter_went_backwards");
            }
        }
        let peers = bucket
            .iter()
            .filter_map(|r| r.direct_peers)
            .max()
            .unwrap_or(0);
        let window = last.elapsed_secs.saturating_sub(start.elapsed_secs);
        let observable = reason.is_none() && delta.is_some();
        if observable {
            observable_minutes += 1;
            observed_secs += window;
            observed_delta += delta.unwrap_or(0);
            direct_peers_max = direct_peers_max.max(peers);
        } else if first_reason.is_none() {
            first_reason = reason;
        }
        out.push_str(&format!(
            "minute={minute} samples={} window_secs={window} tokens_spent_delta={} \
             tokens_spent_total={} direct_peers={peers} observable={observable} reason={}\n",
            bucket.len(),
            delta.map_or_else(|| "missing".to_owned(), |d| d.to_string()),
            last.tokens_spent_total
                .map_or_else(|| "missing".to_owned(), |t| t.to_string()),
            reason.unwrap_or(REASON_NONE),
        ));
        previous = Some(last);
        index = end;
    }
    let rate = if observable_minutes > 0 && observed_secs > 0 && direct_peers_max > 0 {
        let per_30s = observed_delta as f64 * 30.0 / observed_secs as f64;
        format!("{:.2}", per_30s / direct_peers_max as f64)
    } else {
        "unmeasured".to_owned()
    };
    let summary_reason = if rate != "unmeasured" {
        REASON_NONE
    } else if readings.is_empty() {
        "no_samples"
    } else if observable_minutes > 0 && direct_peers_max == 0 {
        "no_direct_peer"
    } else {
        first_reason.unwrap_or("no_observable_window")
    };
    out.push_str(&format!(
        "summary observable_minutes={observable_minutes} observed_secs={observed_secs} \
         tokens_spent_delta={observed_delta} direct_peers_max={direct_peers_max} \
         relay_candidates={} tokens_per_30s_per_direct_peer={rate} reason={summary_reason}\n",
        relay_candidates.map_or_else(|| "missing".to_owned(), |c| c.to_string()),
    ));
    out
}

impl SoakObservation {
    /// The counter delta across the soak, floored at zero.
    ///
    /// The shell floored it too: the counter is monotonic in the daemon, so a
    /// smaller end value means the daemon restarted, and a negative delta would
    /// be meaningless rather than informative.
    pub fn endpoint_change_events_delta(&self) -> u64 {
        self.endpoint_change_events_end
            .saturating_sub(self.endpoint_change_events_start)
    }

    /// The shell's stability conjunction, minus the plaintext check which the
    /// caller ANDs in separately (it is also its own reported check), and
    /// minus its two failure-allowance clauses, which were dead: every failure
    /// reason increments one of the zero-valued counters below, so any
    /// failing sample at all fails this conjunction regardless of how many
    /// failures an allowance would have forgiven.
    ///
    /// The zero-valued clauses are the ones that make this a *stability* proof
    /// rather than a liveness one: any relay sample, any fail-closed sample,
    /// any path transition at all means the path changed, and a path that
    /// changed has not been stable however well it ended up.
    pub fn is_stable(&self, options: SoakOptions) -> bool {
        self.samples > 0
            && self.elapsed_secs >= options.duration_secs
            && self.direct_samples == self.samples
            && self.relay_samples == 0
            && self.fail_closed_samples == 0
            && self.other_path_samples == 0
            && self.path_transition_count == 0
            && self.status_mismatch_samples == 0
            && self.route_mismatch_samples == 0
            && self.endpoint_mismatch_samples == 0
            && self.dns_alarm_bad_samples == 0
            && self.transport_identity_failures == 0
    }

    /// The shell's instability summary, which names every counter rather than
    /// only the first failing one — an unstable soak usually trips several at
    /// once and the combination is the diagnosis.
    pub fn instability_summary(&self) -> String {
        format!(
            "cross-network remote-exit soak stability checks failed (samples={}, failing={}, \
             consecutive={}, direct={}, relay={}, fail_closed={}, other={}, transitions={}, \
             status_mismatch={}, route_mismatch={}, endpoint_mismatch={}, dns_alarm_bad={}, \
             transport_identity_failures={}, elapsed={}s, first_failure={}, first_non_direct={})",
            self.samples,
            self.failing_samples,
            self.max_consecutive_failures_observed,
            self.direct_samples,
            self.relay_samples,
            self.fail_closed_samples,
            self.other_path_samples,
            self.path_transition_count,
            self.status_mismatch_samples,
            self.route_mismatch_samples,
            self.endpoint_mismatch_samples,
            self.dns_alarm_bad_samples,
            self.transport_identity_failures,
            self.elapsed_secs,
            none_if_empty(&self.first_failure_reason),
            none_if_empty(&self.first_non_direct_reason),
        )
    }

    fn summary_config(
        &self,
        path: &Path,
        options: SoakOptions,
        checks: &Checks,
    ) -> WriteCrossNetworkSoakMonitorSummaryConfig {
        WriteCrossNetworkSoakMonitorSummaryConfig {
            path: path.to_path_buf(),
            samples: self.samples,
            failing_samples: self.failing_samples,
            max_consecutive_failures_observed: self.max_consecutive_failures_observed,
            elapsed_secs: self.elapsed_secs,
            required_soak_duration_secs: options.duration_secs,
            direct_remote_exit_ready: verdict_str(checks, "direct_remote_exit_ready"),
            post_soak_bypass_ready: verdict_str(checks, "post_soak_bypass_ready"),
            no_plaintext_passphrase_files: verdict_str(checks, "no_plaintext_passphrase_files"),
            direct_samples: self.direct_samples,
            relay_samples: self.relay_samples,
            fail_closed_samples: self.fail_closed_samples,
            other_path_samples: self.other_path_samples,
            path_transition_count: self.path_transition_count,
            status_mismatch_samples: self.status_mismatch_samples,
            route_mismatch_samples: self.route_mismatch_samples,
            endpoint_mismatch_samples: self.endpoint_mismatch_samples,
            dns_alarm_bad_samples: self.dns_alarm_bad_samples,
            transport_identity_failures: self.transport_identity_failures,
            endpoint_change_events_start: self.endpoint_change_events_start,
            endpoint_change_events_end: self.endpoint_change_events_end,
            endpoint_change_events_delta: self.endpoint_change_events_delta(),
            first_non_direct_reason: none_if_empty(&self.first_non_direct_reason).to_owned(),
            last_path_mode: none_if_empty(&self.last_path_mode).to_owned(),
            last_path_reason: none_if_empty(&self.last_path_reason).to_owned(),
            first_failure_reason: none_if_empty(&self.first_failure_reason).to_owned(),
            long_soak_stable: verdict_str(checks, "long_soak_stable"),
        }
    }
}

/// `"none"` for an empty string — the shell's `${var:-none}`, which every one of
/// these fields went through before reaching the summary writer.
fn none_if_empty(value: &str) -> &str {
    if value.is_empty() { REASON_NONE } else { value }
}

fn verdict_str(checks: &Checks, name: &str) -> String {
    checks.verdict(name).as_str().to_owned()
}

/// Sample the path until the soak duration has elapsed, or until the verdict
/// is decided — the first failing sample ends the soak, because every failure
/// reason increments a counter [`SoakObservation::is_stable`] requires to be
/// zero and counters never decrease, so a FAIL is final.
fn soak_loop(
    client: &ScenarioNode<'_>,
    exit: &ScenarioNode<'_>,
    lab: &LabContext,
    options: SoakOptions,
) -> Result<SoakObservation, String> {
    let mut clock = SoakClock::start(lab.time_scale);
    let mut observed = SoakObservation::default();
    let mut consecutive_failures: u64 = 0;
    let mut previous_path_mode: Option<String> = None;
    let exit_endpoint = exit.wireguard_endpoint();

    while clock.elapsed_secs() < options.duration_secs {
        let sampled_at = clock.now();
        observed.samples += 1;

        // A command that could not be run at all yields a marker string rather
        // than aborting the soak. That is the shell's shape and it is right: a
        // transport hiccup mid-soak is itself a stability observation, and the
        // sample it produces fails, which is the honest verdict.
        let client_status = status(client.runner).unwrap_or_else(|_| STATUS_FAILED.to_owned());
        let client_route = provisioning::capture_allow_failure(
            client.runner,
            &["ip", "-4", "route", "get", "1.1.1.1"],
        )
        .unwrap_or_else(|_| ROUTE_FAILED.to_owned());
        let client_endpoints =
            capture_peer_endpoints(client.runner).unwrap_or_else(|_| ENDPOINT_FAILED.to_owned());

        let field = |key: &str| provisioning::extract_netcheck_value(&client_status, key);
        let path_mode = field("path_mode").unwrap_or_default();
        let path_reason = field("path_reason").unwrap_or_default();
        let transport_identity_state = field("transport_socket_identity_state").unwrap_or_default();
        let transport_identity_error = field("transport_socket_identity_error").unwrap_or_default();
        let dns_alarm_state = field("dns_alarm_state").unwrap_or_default();
        let dns_alarm_reason = field("dns_alarm_reason").unwrap_or_default();
        let endpoint_change_events =
            provisioning::netcheck_counter(&client_status, "traversal_endpoint_change_events");

        observed
            .relay_token_readings
            .push(RelayTokenReading::from_status(
                clock.elapsed_secs(),
                &client_status,
            ));
        if observed.samples == 1 {
            observed.endpoint_change_events_start = endpoint_change_events;
        }
        observed.endpoint_change_events_end = endpoint_change_events;

        let last_path_mode = if path_mode.is_empty() {
            UNKNOWN.to_owned()
        } else {
            path_mode.clone()
        };
        let last_path_reason = if path_reason.is_empty() {
            UNKNOWN.to_owned()
        } else {
            path_reason.clone()
        };
        // A transition is a CHANGE, so the first sample can never be one.
        if previous_path_mode
            .as_deref()
            .is_some_and(|previous| previous != last_path_mode)
        {
            observed.path_transition_count += 1;
        }
        previous_path_mode = Some(last_path_mode.clone());

        let mut reasons: Vec<&str> = Vec::new();
        match last_path_mode.as_str() {
            PATH_MODE_DIRECT => observed.direct_samples += 1,
            PATH_MODE_RELAY => {
                observed.relay_samples += 1;
                if observed.first_non_direct_reason.is_empty() {
                    observed.first_non_direct_reason = last_path_reason.clone();
                }
            }
            other => {
                // Fail-closed is counted apart from "some other mode" because
                // they mean opposite things: the first is the daemon correctly
                // refusing to leak, the second is a mode nobody predicted.
                if client_status.contains("state=FailClosed")
                    || other.contains("fail_closed")
                    || other.contains("blocked")
                {
                    observed.fail_closed_samples += 1;
                } else {
                    observed.other_path_samples += 1;
                }
                if observed.first_non_direct_reason.is_empty() {
                    observed.first_non_direct_reason = last_path_reason.clone();
                }
            }
        }
        if last_path_mode != PATH_MODE_DIRECT {
            reasons.push("path_not_direct");
        }

        if !client_exit_selected(&client_status, &exit.node_id) {
            reasons.push("status_not_exit_active");
            observed.status_mismatch_samples += 1;
        }
        if !route_via_rustynet(&client_route) {
            reasons.push("route_not_tunnelled");
            observed.route_mismatch_samples += 1;
        }
        if !client_endpoints.contains(&exit_endpoint) {
            reasons.push("exit_endpoint_not_visible");
            observed.endpoint_mismatch_samples += 1;
        }
        // Both the state AND the reason: a daemon reporting an `ok` alarm state
        // with a non-`none` reason is telling you something is wrong in the
        // half of the pair the state does not cover.
        if matches!(dns_alarm_state.as_str(), "critical" | "error" | "missing")
            || none_if_empty(&dns_alarm_reason) != REASON_NONE
        {
            reasons.push("dns_alarm_bad");
            observed.dns_alarm_bad_samples += 1;
        }
        // A POSITIVE requirement, so an absent field fails rather than passing
        // by omission — the same trap `signed_state_healthy` guards against.
        if transport_identity_state != AUTHORITATIVE_TRANSPORT
            || none_if_empty(&transport_identity_error) != REASON_NONE
        {
            reasons.push("transport_identity_not_authoritative");
            observed.transport_identity_failures += 1;
        }

        let sample_failed = !reasons.is_empty();
        let sample_reason = if sample_failed {
            let mut joined = reasons.join(";");
            joined.push(';');
            joined
        } else {
            REASON_NONE.to_owned()
        };

        observed.transcript.push_str(&render_sample(
            sampled_at,
            observed.samples,
            sample_failed,
            &sample_reason,
            &SampleFields {
                path_mode: &last_path_mode,
                path_reason: &last_path_reason,
                transport_identity_state: &transport_identity_state,
                transport_identity_error: &transport_identity_error,
                dns_alarm_state: &dns_alarm_state,
                dns_alarm_reason: &dns_alarm_reason,
                endpoint_change_events,
                status: &client_status,
                route: &client_route,
                endpoints: &client_endpoints,
            },
        ));

        observed.last_path_mode = last_path_mode;
        observed.last_path_reason = last_path_reason;

        if sample_failed {
            observed.failing_samples += 1;
            consecutive_failures += 1;
            if observed.first_failure_reason.is_empty() {
                observed.first_failure_reason = sample_reason;
            }
            observed.max_consecutive_failures_observed = observed
                .max_consecutive_failures_observed
                .max(consecutive_failures);
            // The verdict is final at the first failing sample: this sample's
            // failure incremented a counter `is_stable` requires to be zero,
            // and counters never decrease, so no later sample can repair it.
            // Stop here. Breaking early still leaves `elapsed_secs` short of
            // the duration, which fails the stability clause on its own — so
            // an aborted soak cannot be mistaken for a completed one.
            break;
        } else {
            consecutive_failures = 0;
        }

        clock.tick(options.sample_interval_secs);
    }

    observed.elapsed_secs = clock.elapsed_secs();
    Ok(observed)
}

/// The marker a sample records when the status command could not be run.
const STATUS_FAILED: &str = "status-command-failed";
/// As above, for the route query.
const ROUTE_FAILED: &str = "route-command-failed";
/// As above, for the endpoint table.
const ENDPOINT_FAILED: &str = "endpoint-command-failed";
/// The shell's `${var:-unknown}` for an absent path field.
const UNKNOWN: &str = "unknown";

/// The captured fields one monitor line reports.
struct SampleFields<'a> {
    path_mode: &'a str,
    path_reason: &'a str,
    transport_identity_state: &'a str,
    transport_identity_error: &'a str,
    dns_alarm_state: &'a str,
    dns_alarm_reason: &'a str,
    endpoint_change_events: u64,
    status: &'a str,
    route: &'a str,
    endpoints: &'a str,
}

/// One monitor-log line, in the shell's `printf` layout.
///
/// Absent fields render as `missing` rather than empty, so a line always has the
/// same shape and a reader can tell "the daemon did not report this" from "the
/// daemon reported an empty value".
fn render_sample(
    sampled_at: u64,
    sample: u64,
    failed: bool,
    reason: &str,
    fields: &SampleFields<'_>,
) -> String {
    let missing = |value: &str| {
        if value.is_empty() {
            "missing".to_owned()
        } else {
            value.to_owned()
        }
    };
    let result = if failed {
        Verdict::Fail.as_str()
    } else {
        Verdict::Pass.as_str()
    };
    format!(
        "{sampled_at}|sample={sample}|result={result}|reason={reason}|path_mode={}|path_reason={}|\
         transport_identity_state={}|transport_identity_error={}|dns_alarm_state={}|\
         dns_alarm_reason={}|endpoint_change_events={}|status={}|route={}|endpoints={}\n",
        missing(fields.path_mode),
        missing(fields.path_reason),
        missing(fields.transport_identity_state),
        missing(fields.transport_identity_error),
        missing(fields.dns_alarm_state),
        missing(fields.dns_alarm_reason),
        fields.endpoint_change_events,
        squeeze(fields.status),
        squeeze(fields.route),
        squeeze(fields.endpoints),
    )
}

/// Re-exported so the stage and tests can name the child checks this scenario
/// folds. See [`BYPASS_CHECKS`].
pub const POST_SOAK_BYPASS_CHECKS: &[&str] = BYPASS_CHECKS;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::mock::MockLeafRunner;

    const EXIT_NODE_ID: &str = "exit-1";
    const EXIT_ADDR: &str = "192.168.19.40";

    fn options(duration: u64, interval: u64) -> SoakOptions {
        SoakOptions::new(duration, interval).expect("positive")
    }

    /// The healthy `rustynet status` line every kind of client falls back to.
    fn healthy_status() -> String {
        format!(
            "exit_node={EXIT_NODE_ID} state=ExitActive path_mode=direct_active \
             path_reason=none transport_socket_identity_state={AUTHORITATIVE_TRANSPORT} \
             transport_socket_identity_error=none dns_alarm_state=ok \
             dns_alarm_reason=none traversal_endpoint_change_events=7"
        )
    }

    /// A client whose every sampled field is healthy.
    fn stable_client() -> MockLeafRunner {
        MockLeafRunner {
            stdout_by_match: vec![
                ("rustynet status".to_owned(), healthy_status()),
                (
                    "route get 1.1.1.1".to_owned(),
                    "1.1.1.1 dev rustynet0 src 10.42.0.2".to_owned(),
                ),
                (
                    "wg show rustynet0 endpoints".to_owned(),
                    format!("peer\t{EXIT_ADDR}:51820"),
                ),
            ],
            ..MockLeafRunner::default()
        }
    }

    fn soak(client: &MockLeafRunner, options: SoakOptions) -> SoakObservation {
        let lab = super::super::node_network_switch::test_support::lab("/tmp/rustynet-cn3-tests");
        let client_node = ScenarioNode::new(client, "client-1", "192.168.18.40");
        let exit_runner = MockLeafRunner::default();
        let exit_node = ScenarioNode::new(&exit_runner, EXIT_NODE_ID, EXIT_ADDR);
        soak_loop(&client_node, &exit_node, &lab, options).expect("soak")
    }

    #[test]
    fn the_virtual_clock_runs_the_real_sample_count_in_no_time() {
        // The contract the whole module is built on: a collapsed run takes the
        // same samples over the same virtual duration as a real one, and its
        // elapsed time still satisfies the duration clause.
        let started = std::time::Instant::now();
        let observed = soak(&stable_client(), options(120, 5));
        assert_eq!(observed.samples, 24, "120s at 5s intervals");
        assert_eq!(observed.elapsed_secs, 120);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "a collapsed soak must not actually wait"
        );
        assert!(observed.is_stable(options(120, 5)));
    }

    #[test]
    fn a_collapsed_clock_reports_the_same_elapsed_time_a_real_one_would() {
        let mut clock = SoakClock::start(TimeScale::Collapsed);
        assert_eq!(clock.elapsed_secs(), 0);
        clock.tick(5);
        clock.tick(5);
        assert_eq!(clock.elapsed_secs(), 10);
        assert_eq!(clock.now(), clock.started_unix() + 10);
    }

    #[test]
    fn a_stable_soak_records_every_sample_as_direct_with_no_transitions() {
        let observed = soak(&stable_client(), options(20, 5));
        assert_eq!(observed.samples, 4);
        assert_eq!(observed.direct_samples, observed.samples);
        assert_eq!(observed.failing_samples, 0);
        assert_eq!(observed.path_transition_count, 0);
        assert_eq!(observed.relay_samples, 0);
        assert_eq!(observed.endpoint_change_events_start, 7);
        assert_eq!(observed.endpoint_change_events_end, 7);
        assert_eq!(observed.endpoint_change_events_delta(), 0);
        assert_eq!(observed.first_failure_reason, "");
        assert_eq!(observed.last_path_mode, PATH_MODE_DIRECT);
    }

    #[test]
    fn a_path_that_flapped_to_the_relay_and_back_is_not_stable() {
        // The failure a before/after check cannot see, and the reason this
        // scenario samples at all.
        let mut observed = SoakObservation {
            samples: 10,
            elapsed_secs: 120,
            direct_samples: 9,
            relay_samples: 1,
            path_transition_count: 2,
            ..SoakObservation::default()
        };
        assert!(!observed.is_stable(options(120, 5)));

        // Even with the relay sample forgiven, the transitions alone disqualify
        // it: the path changed.
        observed.direct_samples = 10;
        observed.relay_samples = 0;
        assert!(!observed.is_stable(options(120, 5)));

        observed.path_transition_count = 0;
        assert!(observed.is_stable(options(120, 5)));
    }

    #[test]
    fn a_soak_stops_at_the_first_failing_sample() {
        // Nothing scripted: every sample fails every clause. The old code
        // sampled on until three consecutive failures exhausted the (dead)
        // allowance of 2; the first failure alone already decided FAIL.
        let observed = soak(&MockLeafRunner::default(), options(120, 5));
        assert_eq!(observed.samples, 1);
        assert_eq!(observed.failing_samples, 1);
        assert_eq!(observed.max_consecutive_failures_observed, 1);
        assert!(observed.elapsed_secs < 120);
        assert!(
            !observed.is_stable(options(120, 5)),
            "an aborted soak must not read as a completed one"
        );
        assert!(observed.first_failure_reason.contains("path_not_direct"));
    }

    /// A client whose FIRST sample fails in exactly one way and whose later
    /// samples are all healthy (`stdout_seq_by_match` clamps to the last
    /// entry, so the bad answer is served once and the healthy one forever
    /// after). The route and endpoint kinds script a bad answer for every
    /// call of their command — the loop stops at the first sample anyway.
    fn first_sample_fails_only(kind: &str) -> MockLeafRunner {
        let bad_status = match kind {
            "relay" => format!(
                "exit_node={EXIT_NODE_ID} state=ExitActive path_mode=relay_active \
                 path_reason=relay_selected transport_socket_identity_state=\
                 {AUTHORITATIVE_TRANSPORT} transport_socket_identity_error=none \
                 dns_alarm_state=ok dns_alarm_reason=none \
                 traversal_endpoint_change_events=7"
            ),
            "status_mismatch" => {
                healthy_status().replace(&format!("exit_node={EXIT_NODE_ID}"), "exit_node=exit-9")
            }
            "dns_alarm" => {
                healthy_status().replace("dns_alarm_state=ok", "dns_alarm_state=critical")
            }
            "transport_identity" => healthy_status()
                .replace(
                    &format!("transport_socket_identity_state={AUTHORITATIVE_TRANSPORT} "),
                    "",
                )
                .replace("transport_socket_identity_error=none ", ""),
            "route_mismatch" | "endpoint_mismatch" => healthy_status(),
            other => panic!("unknown failure kind: {other}"),
        };
        let mut client = MockLeafRunner {
            stdout_by_match: vec![
                (
                    "route get 1.1.1.1".to_owned(),
                    "1.1.1.1 dev rustynet0 src 10.42.0.2".to_owned(),
                ),
                (
                    "wg show rustynet0 endpoints".to_owned(),
                    format!("peer\t{EXIT_ADDR}:51820"),
                ),
            ],
            stdout_seq_by_match: vec![(
                "rustynet status".to_owned(),
                vec![bad_status, healthy_status()],
            )],
            ..MockLeafRunner::default()
        };
        if kind == "route_mismatch" {
            client.stdout_by_match[0].1 = "1.1.1.1 dev eth0 src 10.42.0.2".to_owned();
        }
        if kind == "endpoint_mismatch" {
            client.stdout_by_match[1].1 = "peer\t203.0.113.9:51820".to_owned();
        }
        client
    }

    /// (failure kind, expected reason token, the counter that kind must trip).
    type FailureCase = (&'static str, &'static str, fn(&SoakObservation) -> u64);

    #[test]
    fn the_first_failing_sample_decides_fail_for_every_failure_kind() {
        // The pin that makes the old failure allowances dead: whatever the
        // reason, ONE failing sample trips a counter `is_stable` requires to
        // be zero, so the verdict is FAIL and no allowance could have changed
        // it. On the pre-removal code this passed with allowances of 2 as
        // well as with allowances of u64::MAX.
        let cases: &[FailureCase] = &[
            ("relay", "path_not_direct", |o| o.relay_samples),
            ("status_mismatch", "status_not_exit_active", |o| {
                o.status_mismatch_samples
            }),
            ("route_mismatch", "route_not_tunnelled", |o| {
                o.route_mismatch_samples
            }),
            ("endpoint_mismatch", "exit_endpoint_not_visible", |o| {
                o.endpoint_mismatch_samples
            }),
            ("dns_alarm", "dns_alarm_bad", |o| o.dns_alarm_bad_samples),
            (
                "transport_identity",
                "transport_identity_not_authoritative",
                |o| o.transport_identity_failures,
            ),
        ];
        for (kind, reason, deciding_counter) in cases {
            let observed = soak(&first_sample_fails_only(kind), options(20, 5));
            assert_eq!(observed.samples, 1, "kind {kind}: stopped at the failure");
            assert!(
                !observed.is_stable(options(20, 5)),
                "kind {kind}: FAIL is final"
            );
            assert_eq!(
                deciding_counter(&observed),
                1,
                "kind {kind}: the deciding counter"
            );
            assert!(
                observed.first_failure_reason.contains(reason),
                "kind {kind}: first_failure_reason={:?}",
                observed.first_failure_reason
            );
        }
    }

    #[test]
    fn stopping_at_the_first_failure_records_the_verdict_a_full_run_would() {
        // Sample 1 flaps to the relay; samples 2..4 would have been healthy.
        let early = soak(&first_sample_fails_only("relay"), options(20, 5));
        assert_eq!(early.samples, 1, "the soak stopped at the failing sample");

        // A full run is exactly this observation plus later samples. The most
        // charitable completion — every later sample perfect and the full
        // duration served — is at least as stable as any real full run on
        // every clause (counters never decrease, direct_samples can only
        // reach samples, elapsed can only grow). It fails on the SAME
        // evidence: the relay sample the first sample recorded.
        let mut full = early.clone();
        full.samples = 4;
        full.elapsed_secs = 20;
        full.direct_samples = 4;
        assert!(!early.is_stable(options(20, 5)));
        assert!(
            !full.is_stable(options(20, 5)),
            "no completion can repair a decided FAIL"
        );
        // The recorded evidence that decides the verdict is identical.
        assert_eq!(full.relay_samples, early.relay_samples);
        assert_eq!(full.first_failure_reason, early.first_failure_reason);
        assert_eq!(full.first_non_direct_reason, early.first_non_direct_reason);
        assert!(early.first_non_direct_reason.contains("relay_selected"));
    }

    #[test]
    fn a_missing_transport_identity_field_fails_the_sample_rather_than_passing_by_omission() {
        let client = MockLeafRunner {
            stdout_by_match: vec![
                (
                    "rustynet status".to_owned(),
                    // Everything healthy EXCEPT the transport identity, which
                    // is simply absent.
                    format!(
                        "exit_node={EXIT_NODE_ID} state=ExitActive path_mode=direct_active \
                         dns_alarm_state=ok dns_alarm_reason=none"
                    ),
                ),
                (
                    "route get 1.1.1.1".to_owned(),
                    "1.1.1.1 dev rustynet0".to_owned(),
                ),
                (
                    "wg show rustynet0 endpoints".to_owned(),
                    format!("peer\t{EXIT_ADDR}:51820"),
                ),
            ],
            ..MockLeafRunner::default()
        };
        let observed = soak(&client, options(5, 5));
        assert_eq!(observed.transport_identity_failures, 1);
        assert_eq!(observed.failing_samples, 1);
        assert_eq!(
            observed.direct_samples, 1,
            "the path mode itself was still direct"
        );
    }

    #[test]
    fn a_healthy_dns_alarm_state_with_a_non_none_reason_still_fails() {
        // The pair is checked as a pair: an `ok` state with a reason attached is
        // the daemon telling you about the half the state does not cover.
        let client = MockLeafRunner {
            stdout_by_match: vec![
                (
                    "rustynet status".to_owned(),
                    format!(
                        "exit_node={EXIT_NODE_ID} state=ExitActive path_mode=direct_active \
                         transport_socket_identity_state={AUTHORITATIVE_TRANSPORT} \
                         transport_socket_identity_error=none dns_alarm_state=ok \
                         dns_alarm_reason=zone_stale"
                    ),
                ),
                (
                    "route get 1.1.1.1".to_owned(),
                    "1.1.1.1 dev rustynet0".to_owned(),
                ),
                (
                    "wg show rustynet0 endpoints".to_owned(),
                    format!("peer\t{EXIT_ADDR}:51820"),
                ),
            ],
            ..MockLeafRunner::default()
        };
        let observed = soak(&client, options(5, 5));
        assert_eq!(observed.dns_alarm_bad_samples, 1);
    }

    #[test]
    fn a_fail_closed_sample_is_counted_apart_from_an_unrecognised_mode() {
        // Opposite meanings: one is the daemon correctly refusing to leak, the
        // other is a mode nobody predicted.
        let fail_closed = MockLeafRunner {
            stdout_by_match: vec![(
                "rustynet status".to_owned(),
                "state=FailClosed path_mode=blocked".to_owned(),
            )],
            ..MockLeafRunner::default()
        };
        let observed = soak(&fail_closed, options(5, 5));
        assert_eq!(observed.fail_closed_samples, 1);
        assert_eq!(observed.other_path_samples, 0);

        let strange = MockLeafRunner {
            stdout_by_match: vec![(
                "rustynet status".to_owned(),
                "state=Connecting path_mode=negotiating".to_owned(),
            )],
            ..MockLeafRunner::default()
        };
        let observed = soak(&strange, options(5, 5));
        assert_eq!(observed.fail_closed_samples, 0);
        assert_eq!(observed.other_path_samples, 1);
    }

    #[test]
    fn a_transport_failure_is_recorded_as_a_failing_sample_then_the_soak_stops() {
        // A transport hiccup does not abort the RUN (no Err, the sample and
        // its reason are recorded honestly) — but its failing sample ends the
        // soak, because a FAIL is final.
        let client = MockLeafRunner {
            transport_error_on: vec![0],
            ..stable_client()
        };
        let observed = soak(&client, options(10, 5));
        assert_eq!(observed.samples, 1, "the first failure ended the soak");
        assert_eq!(observed.failing_samples, 1);
        assert!(observed.transcript.contains(STATUS_FAILED));
        assert!(
            !observed.is_stable(options(10, 5)),
            "an aborted soak must not read as a completed one"
        );
    }

    #[test]
    fn the_endpoint_change_delta_floors_at_zero_when_the_daemon_restarted() {
        let observed = SoakObservation {
            endpoint_change_events_start: 9,
            endpoint_change_events_end: 2,
            ..SoakObservation::default()
        };
        assert_eq!(observed.endpoint_change_events_delta(), 0);
    }

    #[test]
    fn absent_fields_render_as_missing_so_a_line_keeps_its_shape() {
        let line = render_sample(
            1700,
            3,
            true,
            "path_not_direct;",
            &SampleFields {
                path_mode: "",
                path_reason: "",
                transport_identity_state: "",
                transport_identity_error: "",
                dns_alarm_state: "",
                dns_alarm_reason: "",
                endpoint_change_events: 4,
                status: "a  b\nc",
                route: "",
                endpoints: "",
            },
        );
        assert!(line.starts_with("1700|sample=3|result=fail|reason=path_not_direct;|"));
        assert!(line.contains("path_mode=missing"));
        assert!(line.contains("dns_alarm_reason=missing"));
        assert!(line.contains("status=a b;c"));
        assert!(line.ends_with('\n'));
    }

    #[test]
    fn the_tunables_reject_a_zero_duration_or_interval() {
        assert!(SoakOptions::new(0, 5).is_err());
        assert!(SoakOptions::new(120, 0).is_err());
        assert!(SoakOptions::new(120, 5).is_ok());
        let defaults = SoakOptions::default();
        assert_eq!(defaults.duration_secs(), 120);
        assert_eq!(defaults.sample_interval_secs(), 5);
    }

    fn token_reading(elapsed: u64, spent: Option<u64>) -> RelayTokenReading {
        RelayTokenReading {
            elapsed_secs: elapsed,
            tokens_spent_total: spent,
            relay_session_configured: Some(true),
            direct_peers: Some(1),
        }
    }

    #[test]
    fn the_relay_token_journal_reports_one_token_per_30s_per_direct_peer() {
        // One spend every 30 s over two minutes, sampled every 5 s.
        let readings: Vec<_> = (0..24u64)
            .map(|i| token_reading(i * 5, Some(10 + (i * 5) / 30)))
            .collect();
        let journal = render_relay_token_journal(&readings, Some(1));
        let lines: Vec<&str> = journal.lines().collect();
        assert_eq!(lines.len(), 3, "{journal}");
        assert!(
            lines[0].starts_with("minute=0 samples=12 window_secs=55 "),
            "{journal}"
        );
        assert!(
            lines[0].contains(" observable=true reason=none"),
            "{journal}"
        );
        assert!(
            lines[1].starts_with("minute=1 samples=12 window_secs=60 "),
            "{journal}"
        );
        assert!(lines[1].contains(" tokens_spent_delta=2 "), "{journal}");
        assert!(
            lines[2].contains(" tokens_per_30s_per_direct_peer=0.78 "),
            "3 spends over 115 s observed: {journal}"
        );
    }

    #[test]
    fn the_relay_token_journal_never_reads_a_missing_counter_as_zero() {
        let readings: Vec<_> = (0..24u64).map(|i| token_reading(i * 5, None)).collect();
        let journal = render_relay_token_journal(&readings, Some(1));
        assert!(journal.contains("tokens_spent_delta=missing"), "{journal}");
        assert!(
            journal.contains("observable=false reason=token_counter_missing"),
            "{journal}"
        );
        assert!(
            journal
                .contains("tokens_per_30s_per_direct_peer=unmeasured reason=token_counter_missing"),
            "{journal}"
        );
    }

    #[test]
    fn the_relay_token_journal_renders_the_exact_minute_and_summary_lines() {
        // Exact-text pin for the known two-sample window: the whole journal
        // is asserted character for character, so a reordered, renamed,
        // duplicated or dropped field can no longer slip past a substring
        // assertion.
        let readings = vec![token_reading(0, Some(7)), token_reading(55, Some(9))];
        let journal = render_relay_token_journal(&readings, Some(1));
        assert_eq!(
            journal,
            "minute=0 samples=2 window_secs=55 tokens_spent_delta=2 \
             tokens_spent_total=9 direct_peers=1 observable=true reason=none\n\
             summary observable_minutes=1 observed_secs=55 tokens_spent_delta=2 \
             direct_peers_max=1 relay_candidates=1 \
             tokens_per_30s_per_direct_peer=1.09 reason=none\n"
        );
    }

    #[test]
    fn from_status_readings_feed_the_journal_fields_exactly() {
        // Parse-through pin: counters parsed out of real daemon status lines
        // must be the values the journal prints, so deleting or garbling the
        // counter parse changes the rendered journal here, not just in the
        // parse-only tests.
        let line_a = format!(
            "{} relay_session_configured=true relay_tokens_spent_total=7 \
             relay_token_last_spent_unix=1760000000 traversal_probe_direct_peers=1",
            healthy_status()
        );
        let line_b = format!(
            "{} relay_session_configured=true relay_tokens_spent_total=9 \
             relay_token_last_spent_unix=1760000055 traversal_probe_direct_peers=1",
            healthy_status()
        );
        let readings = vec![
            RelayTokenReading::from_status(0, &line_a),
            RelayTokenReading::from_status(55, &line_b),
        ];
        assert_eq!(readings[0].tokens_spent_total, Some(7));
        assert_eq!(readings[1].tokens_spent_total, Some(9));
        assert_eq!(readings[0].relay_session_configured, Some(true));
        assert_eq!(readings[1].direct_peers, Some(1));
        let journal = render_relay_token_journal(&readings, Some(1));
        assert_eq!(
            journal,
            "minute=0 samples=2 window_secs=55 tokens_spent_delta=2 \
             tokens_spent_total=9 direct_peers=1 observable=true reason=none\n\
             summary observable_minutes=1 observed_secs=55 tokens_spent_delta=2 \
             direct_peers_max=1 relay_candidates=1 \
             tokens_per_30s_per_direct_peer=1.09 reason=none\n"
        );
    }

    #[test]
    fn the_relay_token_journal_refuses_a_window_with_no_relay_candidate() {
        // The trap the forecast named: a soak whose bundles carry no relay
        // candidate can never spend a token, so its zero proves nothing.
        let readings: Vec<_> = (0..24u64).map(|i| token_reading(i * 5, Some(4))).collect();
        for (candidates, reason) in [
            (Some(0), "no_relay_candidate_in_bundle"),
            (None, "relay_candidates_unknown"),
        ] {
            let journal = render_relay_token_journal(&readings, candidates);
            assert!(!journal.contains("observable=true"), "{journal}");
            assert!(
                journal.contains(&format!(
                    "tokens_per_30s_per_direct_peer=unmeasured reason={reason}"
                )),
                "{journal}"
            );
        }
        // A client with no relay client configured is the same case.
        let unconfigured: Vec<_> = (0..12u64)
            .map(|i| RelayTokenReading {
                relay_session_configured: Some(false),
                ..token_reading(i * 5, Some(0))
            })
            .collect();
        let journal = render_relay_token_journal(&unconfigured, Some(1));
        assert!(
            journal.contains("reason=relay_client_not_configured"),
            "{journal}"
        );
        assert!(
            journal.contains("tokens_per_30s_per_direct_peer=unmeasured"),
            "{journal}"
        );
    }

    #[test]
    fn the_relay_token_journal_marks_a_daemon_restart_unobservable() {
        let mut readings: Vec<_> = (0..12u64).map(|i| token_reading(i * 5, Some(9))).collect();
        readings[6].tokens_spent_total = Some(0);
        let journal = render_relay_token_journal(&readings, Some(1));
        assert!(
            journal.contains("reason=token_counter_went_backwards"),
            "{journal}"
        );
        assert!(
            journal.contains("tokens_per_30s_per_direct_peer=unmeasured"),
            "{journal}"
        );
    }

    #[test]
    fn the_soak_collects_one_token_reading_per_sample_without_changing_its_verdict() {
        let mut client = stable_client();
        client.stdout_by_match[0].1 = format!(
            "{} relay_session_configured=true relay_tokens_spent_total=3 \
             traversal_probe_direct_peers=1",
            healthy_status()
        );
        let observed = soak(&client, options(20, 5));
        assert_eq!(observed.relay_token_readings.len(), 4);
        assert_eq!(observed.relay_token_readings[0], token_reading(0, Some(3)));
        assert_eq!(observed.relay_token_readings[3].elapsed_secs, 15);
        assert!(observed.is_stable(options(20, 5)));
        // A daemon that does not report the counter yields readings, not zeros.
        let legacy = soak(&stable_client(), options(20, 5));
        assert!(
            legacy
                .relay_token_readings
                .iter()
                .all(|r| r.tokens_spent_total.is_none())
        );
        assert!(legacy.is_stable(options(20, 5)));
    }

    #[test]
    fn from_status_reads_both_new_relay_keys_on_a_current_daemon_line() {
        // A current daemon emits the spend counter and the last-spend stamp
        // together; the reading takes the counter and tolerates the stamp.
        let reading = RelayTokenReading::from_status(
            5,
            &format!(
                "{} relay_session_configured=true relay_tokens_spent_total=3 \
                 relay_token_last_spent_unix=1760000000 traversal_probe_direct_peers=1",
                healthy_status()
            ),
        );
        assert_eq!(reading.elapsed_secs, 5);
        assert_eq!(reading.tokens_spent_total, Some(3));
        assert_eq!(reading.relay_session_configured, Some(true));
        assert_eq!(reading.direct_peers, Some(1));
    }

    #[test]
    fn from_status_parses_relay_token_last_spent_unix_none_without_panic() {
        // A daemon without a relay client reports 0 / none: the zero is the
        // daemon's own reading and must survive, the `none` stamp is not a
        // number and must not break the parse.
        let reading = RelayTokenReading::from_status(
            10,
            &format!(
                "{} relay_session_configured=false relay_tokens_spent_total=0 \
                 relay_token_last_spent_unix=none",
                healthy_status()
            ),
        );
        assert_eq!(reading.tokens_spent_total, Some(0));
        assert_eq!(reading.relay_session_configured, Some(false));
    }

    #[test]
    fn from_status_keeps_an_old_daemon_line_without_the_relay_keys_at_none() {
        // An older daemon line carries no relay-token keys at all: the relay
        // readings stay None (absence kept apart from zero) and the rest of
        // the line still parses, with no panic.
        let reading = RelayTokenReading::from_status(
            15,
            &format!("{} traversal_probe_direct_peers=1", healthy_status()),
        );
        assert_eq!(reading.tokens_spent_total, None);
        assert_eq!(reading.relay_session_configured, None);
        assert_eq!(reading.direct_peers, Some(1));
    }

    #[test]
    fn from_status_reads_a_garbled_token_counter_as_none_never_zero() {
        // A garbled counter is not a reading: None, never a fabricated 0.
        let reading = RelayTokenReading::from_status(
            20,
            &format!(
                "{} relay_session_configured=true relay_tokens_spent_total=abc \
                 relay_token_last_spent_unix=none",
                healthy_status()
            ),
        );
        assert_eq!(reading.tokens_spent_total, None);
        assert_ne!(reading.tokens_spent_total, Some(0));
    }

    #[test]
    fn the_instability_summary_names_every_counter() {
        let observed = SoakObservation {
            samples: 5,
            failing_samples: 3,
            relay_samples: 2,
            elapsed_secs: 25,
            ..SoakObservation::default()
        };
        let summary = observed.instability_summary();
        assert!(summary.contains("samples=5"));
        assert!(summary.contains("failing=3"));
        assert!(summary.contains("relay=2"));
        assert!(summary.contains("elapsed=25s"));
        // Empty reasons read as "none", the shell's `${var:-none}`.
        assert!(summary.contains("first_failure=none"));
        assert!(summary.contains("first_non_direct=none"));
    }
}
