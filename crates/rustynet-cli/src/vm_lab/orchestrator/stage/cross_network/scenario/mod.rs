//! CN-3 — the cross-network scenario validators, ported from the eight
//! `scripts/e2e/live_linux_cross_network_*_test.sh` shell validators onto the
//! CN-1 `NetLeafRunner` seam.
//!
//! # What changed, and why it is not a behaviour change
//!
//! Before CN-3 the orchestrator ran each scenario as
//! `cargo run --bin live_linux_cross_network_<scenario>_test -- …`, and that
//! binary was an eight-line shim that `exec`'d a bash script. Three process
//! boundaries — orchestrator → cargo → bin → bash — carried the same argv
//! through string interpolation at every hop. Each scenario is now a plain
//! Rust function called directly by the stage, and every remote command is an
//! argv vector handed to a `NetLeafRunner`; nothing is ever assembled by
//! substituting a value into a command string.
//!
//! # What the shell used to check that the orchestrator now guarantees
//!
//! Each ported scenario drops the checks its bash original had to perform
//! because it was reachable from a shell prompt with arbitrary arguments.
//! Those are enumerated per scenario, but four are common to all eight:
//!
//! * **Argument parsing, `usage`, required-flag and unknown-flag rejection.**
//!   The scenarios take typed inputs; there is no argv to
//!   misparse and no unknown flag to reject.
//! * **`--client-host` vs `--exit-host` distinctness** and **`--client-network-id`
//!   vs `--exit-network-id` distinctness.** The caller resolves hosts from
//!   distinct *role* slots via `CrossNetworkTopology::resolve`, and derives the
//!   network ids as `{network_id}-client` / `-exit` / `-relay`, so equality is
//!   unrepresentable rather than merely rejected.
//! * **`ops validate-ipv4-address` subprocess calls.** Addresses are
//!   [`std::net::Ipv4Addr`] by the time a scenario sees them; the parse is the
//!   validation.
//! * **`--nat-profile` / `--impairment-profile` non-empty guards.**
//!   `run_cross_network_stage` rejects empty profile lists before dispatch and
//!   `validate_cross_network_options` validates each entry.
//!
//! The `REPORT_WRITTEN` / `trap cleanup EXIT` dance is likewise gone: a
//! scenario returns a [`ScenarioOutcome`] describing every check, and the
//! caller writes exactly one report from it on every path, so "the validator
//! died before emitting evidence" is not a reachable state.

use std::fmt;

use super::substrate::{LeafOutput, NetLeafRunner};

// exercised by tests now; live failback_roaming wiring lands when the lab is
// up (GAP-3 §2.2)
#[cfg_attr(not(test), allow(dead_code))]
pub mod acl_deny_failover_verdict;
pub mod baseline;
pub mod controller_switch;
pub mod direct_remote_exit;
pub mod endpoint_switch;
pub mod failback_roaming;
pub mod host;
pub mod node_network_switch;
pub mod provisioning;
pub mod relay_remote_exit;
pub mod remote_exit_common;
pub mod remote_exit_dns;
pub mod remote_exit_soak;
pub mod traversal_adversarial;

// exercised by tests now; live traversal-hint replay stage wiring + the A8
// host capability land when the lab is up (GAP-4 §2.6/§5)
pub mod traversal_hint_wire_replay_eval;

// All eight scenarios are ported. The orchestrator calls each as a function,
// no `[[bin]]` shim or `.sh` remains for any of them, and `run_script_stage`'s
// `cargo run --bin` fan is deleted rather than merely unused.
//
// `scripts/e2e/live_lab_common.sh` SURVIVES, which is a deviation from the plan
// and is deliberate: it has two consumers outside this family. The macOS
// install adapter pins its cross-platform path helpers by content in
// `#[cfg(test)]` assertions, and `scripts/e2e/test_live_lab_ssh_windows.sh`
// sources it for the Windows SSH helpers. Both belong to the macOS/Windows
// parity track, not to CN-3, so the file dies with that track rather than this
// one. What CN-3 did remove is every cross-network *caller* of it.

/// Verdict of one named check inside a scenario report. The shell modelled
/// these as `CHECK_*` string variables holding `"pass"` / `"fail"`, defaulted
/// to `"fail"` at the top of the script so an early exit could not report a
/// check as passing. The enum keeps that fail-closed default structural: a
/// [`Checks`] entry does not exist until it is recorded, and
/// [`Checks::verdict`] answers `Fail` for anything never recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
}

impl Verdict {
    /// Map a boolean assertion into a verdict.
    pub fn from_bool(passed: bool) -> Self {
        if passed { Self::Pass } else { Self::Fail }
    }

    pub fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }

    /// The wire spelling the report generator expects in `--check name=value`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The ordered set of named checks a scenario emits. Order is the shell's
/// emission order, because the generated report lists checks in the order the
/// `--check` flags were passed and existing report consumers read them
/// positionally.
#[derive(Debug, Clone, Default)]
pub struct Checks {
    entries: Vec<(String, Verdict)>,
}

impl Checks {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `name`'s verdict. Re-recording the same name overwrites, which is
    /// how a scenario upgrades a default `Fail` once its evidence arrives.
    pub fn record(&mut self, name: &str, verdict: Verdict) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|(existing, _)| existing == name)
        {
            entry.1 = verdict;
        } else {
            self.entries.push((name.to_owned(), verdict));
        }
    }

    /// Record `name` from a boolean assertion.
    pub fn record_bool(&mut self, name: &str, passed: bool) {
        self.record(name, Verdict::from_bool(passed));
    }

    /// Declare `name` with the fail-closed default, mirroring the shell's
    /// `CHECK_X="fail"` initialisers. Declaring up front fixes the emission
    /// order even when a scenario returns before reaching the assertion.
    pub fn declare(&mut self, names: &[&str]) {
        for name in names {
            if !self.entries.iter().any(|(existing, _)| existing == name) {
                self.entries.push(((*name).to_owned(), Verdict::Fail));
            }
        }
    }

    /// The verdict for `name`; `Fail` when never recorded — a check that was
    /// never reached has not passed.
    pub fn verdict(&self, name: &str) -> Verdict {
        self.entries
            .iter()
            .find(|(existing, _)| existing == name)
            .map_or(Verdict::Fail, |(_, verdict)| *verdict)
    }

    /// Convenience for the common `verdict(name).is_pass()` gate.
    pub fn passed(&self, name: &str) -> bool {
        self.verdict(name).is_pass()
    }

    /// True when every named check passed.
    pub fn all_passed(&self, names: &[&str]) -> bool {
        names.iter().all(|name| self.passed(name))
    }

    /// The `name=value` strings the report generator consumes.
    pub fn as_report_args(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|(name, verdict)| format!("{name}={verdict}"))
            .collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, Verdict)> {
        self.entries
            .iter()
            .map(|(name, verdict)| (name.as_str(), *verdict))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

/// What a scenario proved, in the shape the report generator needs.
///
/// The shell carried this as three mutable globals (`FAILURE_SUMMARY`, the
/// `CHECK_*` set, and `PATH_STATUS_LINE`) plus an exit status, reconciled by an
/// `EXIT` trap. Returning it as one value means the caller cannot write a
/// report that disagrees with the scenario's own verdict.
#[derive(Debug, Clone)]
pub struct ScenarioOutcome {
    /// `pass` only when every check the scenario requires passed.
    pub status: Verdict,
    /// Empty on success. On failure this is the shell's `FAILURE_SUMMARY` at
    /// the point of the first unmet requirement — the operator-facing "what
    /// stopped this".
    pub failure_summary: String,
    pub checks: Checks,
    /// The client's `netcheck` line, recorded verbatim into the report as
    /// `--path-status-line` where the shell did so.
    pub path_status_line: Option<String>,
    /// A composed child's report whose `path_evidence` this scenario's report
    /// adopts, recorded as `--path-evidence-report`. For a scenario that has no
    /// client `netcheck` of its own (managed DNS runs no commands itself) the
    /// child baseline's evidence is the path evidence; the old shell passed its
    /// direct baseline report this way. `path_status_line`, when set, wins.
    pub path_evidence_report: Option<String>,
    /// The relay/entry node's own `rustynet status` line, verbatim, captured
    /// in the scenario's steady state (katana-xnet-1280 follow-up). The shell
    /// captured this on the entry but never wrote it into the report, so a
    /// stage that passed while the entry was already FailClosed Permanent
    /// left no trace of the posture that mattered. Recorded additively as the
    /// report's `entry_status`; never gates any verdict.
    pub entry_status_line: Option<String>,
    /// Why the entry status line is absent (review note L2): set when the
    /// scenario failed before the steady-state capture could record it, so
    /// the report's `entry_status` block can say `captured: false` with the
    /// reason instead of leaving the block's absence ambiguous. Additive
    /// evidence; never gates a verdict.
    pub entry_status_uncaptured_reason: Option<String>,
    /// Extra artifact paths the scenario produced, recorded as
    /// `--source-artifact`.
    pub source_artifacts: Vec<String>,
    /// Extra log paths, recorded as `--log-artifact`.
    pub log_artifacts: Vec<String>,
    /// Best-effort capture notes (review note M5): a scenario records here
    /// when an additive evidence artifact could not be written, so the gap
    /// itself reaches the report instead of vanishing into a discarded
    /// `Result`. Never gates a verdict.
    pub evidence_notes: Vec<String>,
}

impl ScenarioOutcome {
    /// A passing outcome carrying `checks`.
    pub fn passed(checks: Checks) -> Self {
        Self {
            status: Verdict::Pass,
            failure_summary: String::new(),
            checks,
            path_status_line: None,
            path_evidence_report: None,
            entry_status_line: None,
            entry_status_uncaptured_reason: None,
            source_artifacts: Vec::new(),
            log_artifacts: Vec::new(),
            evidence_notes: Vec::new(),
        }
    }

    /// A failing outcome. `summary` is the shell's `FAILURE_SUMMARY` for the
    /// requirement that was not met.
    pub fn failed(checks: Checks, summary: impl Into<String>) -> Self {
        Self {
            status: Verdict::Fail,
            failure_summary: summary.into(),
            checks,
            path_status_line: None,
            path_evidence_report: None,
            entry_status_line: None,
            entry_status_uncaptured_reason: None,
            source_artifacts: Vec::new(),
            log_artifacts: Vec::new(),
            evidence_notes: Vec::new(),
        }
    }

    pub fn with_path_status_line(mut self, line: impl Into<String>) -> Self {
        self.path_status_line = Some(line.into());
        self
    }

    /// Record the entry node's verbatim status line (additive evidence; the
    /// verdict is never consulted or changed).
    pub fn with_entry_status_line(mut self, line: impl Into<String>) -> Self {
        self.entry_status_line = Some(line.into());
        self
    }

    pub fn with_path_evidence_report(mut self, report: impl Into<String>) -> Self {
        self.path_evidence_report = Some(report.into());
        self
    }

    /// Record why the entry status line could not be captured (additive
    /// evidence only; the verdict is never consulted or changed).
    pub fn with_entry_status_uncaptured_reason(mut self, reason: impl Into<String>) -> Self {
        self.entry_status_uncaptured_reason = Some(reason.into());
        self
    }

    /// Record a best-effort capture note (additive evidence only; the verdict
    /// is never consulted or changed).
    pub fn with_evidence_note(mut self, note: impl Into<String>) -> Self {
        self.evidence_notes.push(note.into());
        self
    }

    pub fn is_pass(&self) -> bool {
        self.status.is_pass()
    }
}

/// Daemon control socket every Linux lab guest exposes. The shell spelled this
/// literal into a dozen `env RUSTYNET_DAEMON_SOCKET=…` prefixes.
pub const DAEMON_SOCKET: &str = "/run/rustynet/rustynetd.sock";

/// The `rustynet` CLI as installed on a lab guest.
pub const REMOTE_RUSTYNET_BIN: &str = "rustynet";

/// The WireGuard listen port every lab node uses.
pub const WIREGUARD_PORT: u16 = 51820;

/// One node's identity and reachability, as a scenario needs it.
pub struct ScenarioNode<'a> {
    /// Argv transport to the guest. Scenarios wrap this in a
    /// [`super::netns::SudoRunner`] for the commands the shell ran as `root`.
    pub runner: &'a dyn NetLeafRunner,
    /// The node id the signed assignment names.
    pub node_id: String,
    /// The underlay address peers dial, i.e. the shell's `CLIENT_ADDR` /
    /// `EXIT_ADDR` after the `--*-underlay-ip` override was applied.
    pub address: String,
}

impl<'a> ScenarioNode<'a> {
    pub fn new(
        runner: &'a dyn NetLeafRunner,
        node_id: impl Into<String>,
        address: impl Into<String>,
    ) -> Self {
        Self {
            runner,
            node_id: node_id.into(),
            address: address.into(),
        }
    }

    /// `host:51820` — the endpoint spelling `wg show … endpoints` prints and
    /// the shell grepped for.
    pub fn wireguard_endpoint(&self) -> String {
        format!("{}:{}", self.address, WIREGUARD_PORT)
    }
}

/// Everything a scenario needs, resolved once by the caller.
pub struct ScenarioInputs<'a> {
    pub client: ScenarioNode<'a>,
    pub exit: ScenarioNode<'a>,
    /// Present only for the scenarios whose shell original took `--relay-host`:
    /// relay remote-exit, failback roaming, and controller switch.
    pub relay: Option<ScenarioNode<'a>>,
    /// Present only for traversal-adversarial, whose shell took `--probe-host`.
    pub probe: Option<ScenarioNode<'a>>,
    /// The NAT profile this run is exercising, as the closed-vocabulary type
    /// CN-4 introduced. It stays typed through the scenario and is rendered to
    /// text only where the report schema demands a string, so an unknown
    /// profile is unrepresentable here rather than caught late on a guest.
    pub nat_profile: super::substrate::NatProfileId,
    /// NOT a NAT profile: the netem impairment name, whose vocabulary lives in
    /// [`netns::NetnsImpairment`](super::netns). Still a string, because the
    /// impairment is applied by a substrate that may not be netns.
    pub impairment_profile: String,
}

impl ScenarioInputs<'_> {
    /// The relay node, or a fail-closed error naming the scenario that needs
    /// one.
    pub fn require_relay(&self, scenario: &str) -> Result<&ScenarioNode<'_>, String> {
        self.relay
            .as_ref()
            .ok_or_else(|| format!("{scenario} requires a relay node but none was resolved"))
    }

    /// The probe node, or a fail-closed error. See [`Self::require_relay`].
    pub fn require_probe(&self, scenario: &str) -> Result<&ScenarioNode<'_>, String> {
        self.probe
            .as_ref()
            .ok_or_else(|| format!("{scenario} requires a probe node but none was resolved"))
    }
}

// ───────────────────────── remote command helpers ─────────────────────────

/// Run `argv` as root and return trimmed stdout, failing closed on both a
/// transport failure and a non-zero exit.
///
/// This is the shell's `live_lab_capture_root "$HOST" "root <cmd>"`, with one
/// deliberate difference: the shell built `<cmd>` by interpolating values into
/// a command string that `live_lab_rootify` then handed to a remote shell, so
/// every caller had to hand-quote. Here `argv` crosses the boundary as a
/// vector and the runner does the quoting once, centrally.
pub fn capture_root(runner: &dyn NetLeafRunner, argv: &[&str]) -> Result<String, String> {
    let output = root_output(runner, argv)?;
    if output.success {
        Ok(output.stdout.trim().to_owned())
    } else {
        Err(format!(
            "{argv:?} failed on the remote host: {}",
            remote_failure_detail(&output)
        ))
    }
}

/// How much of a failed remote command's stdout is carried into the error.
const REMOTE_FAILURE_STDOUT_CAP: usize = 1_000;

/// The text that explains a failed remote command.
///
/// The `rustynet` CLI prints its `error [code]: ...` line on STDOUT, not
/// stderr (`main.rs` `println!`). An stderr-only message therefore read
/// `... failed on the remote host: ` with nothing after it for every failing
/// `rustynet ops ...` call, which hid the real coupling error behind an empty
/// string in every cross-network failback run from katana-xnet-60 to -150. So:
/// stderr first, stdout appended (clipped), and an explicit marker when the
/// guest said nothing at all.
fn remote_failure_detail(output: &LeafOutput) -> String {
    let stderr = output.stderr.trim();
    let stdout = output.stdout.trim();
    let stdout_clip: String = stdout.chars().take(REMOTE_FAILURE_STDOUT_CAP).collect();
    let stdout_text = if stdout.chars().count() > REMOTE_FAILURE_STDOUT_CAP {
        format!("{stdout_clip}...")
    } else {
        stdout_clip
    };
    match (stderr.is_empty(), stdout_text.is_empty()) {
        (false, false) => format!("{stderr} (stdout: {stdout_text})"),
        (false, true) => stderr.to_owned(),
        (true, false) => stdout_text,
        (true, true) => "no output on stdout or stderr".to_owned(),
    }
}

/// As [`capture_root`], but a non-zero exit yields the captured stdout rather
/// than an error — the shell's `"<cmd> || true"` idiom, used where the absence
/// of output is itself the evidence (an empty `wg show … endpoints`, a missing
/// nft ruleset). A *transport* failure still fails closed: not being able to
/// ask is not the same as asking and getting nothing.
pub fn capture_root_allow_failure(
    runner: &dyn NetLeafRunner,
    argv: &[&str],
) -> Result<String, String> {
    Ok(root_output(runner, argv)?.stdout.trim().to_owned())
}

// ───────────── entry-posture evidence (katana-xnet-1280 follow-up) ─────────────

/// Byte cap for the filtered journal excerpt in the entry-posture evidence.
/// The artifact must stay a bounded, greppable snapshot — never a
/// multi-megabyte journal dump; the full journal lives on the guest.
pub(crate) const ENTRY_POSTURE_JOURNAL_MAX_BYTES: usize = 8 * 1024;

/// Line cap handed to `journalctl --lines` so the read itself is bounded
/// (review note L3): the byte cap below only bounds what we KEEP — without a
/// read bound, a chatty guest could stream megabytes through the capture
/// before the filter ever sees them.
pub(crate) const ENTRY_POSTURE_JOURNAL_MAX_LINES: usize = 2000;

/// Journal keywords an entry-posture excerpt keeps: the reconcile loop, the
/// bypass-route bookkeeping and the kernel route decisions are exactly the
/// surface a FailClosed entry diagnosis needs (katana-xnet-1280's `ip route
/// get ... local 198.18.10.4` verdict lived in all three).
pub(crate) const ENTRY_POSTURE_JOURNAL_KEYWORDS: [&str; 3] = ["reconcile", "bypass", "route"];

/// Artifact basename prefix of the entry-posture evidence snapshots; each
/// capture point appends its own suffix so the three snapshots never
/// overwrite each other.
pub(crate) const ENTRY_POSTURE_EVIDENCE_FILE_PREFIX: &str = "cross_network_entry_posture_evidence_";

/// Capture-point suffixes of the entry-posture evidence snapshots: after the
/// relay stage's traversal bundles are installed, after the relay stage's
/// role enforcement, and at the moment the failback/roaming scenario begins
/// its relay->direct transition.
pub(crate) const ENTRY_POSTURE_CAPTURE_TRAVERSAL_INSTALLED: &str =
    "relay_stage_traversal_installed";
pub(crate) const ENTRY_POSTURE_CAPTURE_ENFORCED: &str = "relay_stage_enforced";
pub(crate) const ENTRY_POSTURE_CAPTURE_FAILBACK_START: &str = "failback_start";

/// Keep only the reconcile/bypass/route lines of a raw `journalctl` excerpt,
/// byte-capped, with ASCII control bytes stripped. Pure, so the capture path
/// can never paste an unbounded, escape-littered or off-topic log into the
/// stage's evidence directory.
pub(crate) fn filtered_entry_posture_journal(raw: &str, max_bytes: usize) -> String {
    let mut kept = String::new();
    for line in raw.lines() {
        // Strip control bytes BEFORE matching or keeping (review note L3):
        // ANSI escapes and CR overwrites must not survive into evidence, and
        // a keyword hidden behind an escape prefix must still be found. Tabs
        // are kept — they are the journalctl/wg column separator.
        let cleaned: String = line
            .chars()
            .filter(|c| !c.is_ascii_control() || *c == '\t')
            .collect();
        if !ENTRY_POSTURE_JOURNAL_KEYWORDS
            .iter()
            .any(|keyword| cleaned.contains(keyword))
        {
            continue;
        }
        if kept.len() + cleaned.len() + 1 > max_bytes {
            kept.push_str("...excerpt truncated at the byte cap...\n");
            return kept;
        }
        kept.push_str(&cleaned);
        kept.push('\n');
    }
    kept
}

/// Capture the ENTRY node's posture into a stage artifact — WITHOUT ever
/// failing or changing the scenario's verdict.
///
/// katana-xnet-1280 went FailClosed Permanent on the entry node while the
/// relay stage itself reported PASS: the stage log alone could not answer
/// "what did the entry actually believe at that moment". This snapshot,
/// taken at named capture points, records: the daemon's own `status` line,
/// the sha256 of the installed assignment/traversal bundles, the
/// relay-candidate lines of the installed traversal wire, the kernel's route
/// decision towards the relay transport address, and a bounded
/// reconcile/bypass/route journal excerpt. Read-only and argv-only
/// throughout; every probe tolerates failure (`unavailable: …` in the
/// artifact) and even the artifact write itself is best-effort.
pub(crate) fn capture_entry_posture_evidence(
    host: &dyn host::ScenarioHost,
    lab: &provisioning::LabContext,
    entry: &ScenarioNode<'_>,
    relay_transport_endpoint: &str,
    relay_transport_endpoint_source: &str,
    capture_point: &str,
) -> Option<String> {
    let mut text = String::new();
    text.push_str(&format!("capture_point={capture_point}\n"));
    // Review note L4: WHERE the transport endpoint came from is itself
    // evidence — the failback snapshot falls back to the underlay address
    // when the transit alias cannot be read, and a reader must be able to
    // tell the two apart without decoding the route section.
    text.push_str(&format!(
        "relay_transport_endpoint_used={relay_transport_endpoint}\n"
    ));
    text.push_str(&format!(
        "relay_transport_endpoint_source={relay_transport_endpoint_source}\n"
    ));
    text.push_str(&format!("node_id={}\n\n", entry.node_id));
    let mut section = |name: &str, outcome: Result<String, String>| {
        text.push_str(&format!("## {name}\n"));
        match outcome {
            Ok(output) if output.is_empty() => text.push_str("(no output)\n"),
            Ok(output) => {
                text.push_str(&output);
                text.push('\n');
            }
            Err(err) => text.push_str(&format!("unavailable: {err}\n")),
        }
    };

    section(
        "status",
        rustynet_capture_allow_failure(entry.runner, &["status"]),
    );
    section(
        "bundle_hashes",
        capture_root_allow_failure(
            entry.runner,
            &[
                "sha256sum",
                provisioning::TRAVERSAL_BUNDLE_PATH,
                provisioning::ASSIGNMENT_BUNDLE_PATH,
            ],
        ),
    );
    section(
        "relay_candidate_lines_in_installed_traversal",
        capture_root_allow_failure(
            entry.runner,
            &["grep", "relay", provisioning::TRAVERSAL_BUNDLE_PATH],
        ),
    );
    // The host part of `ip:port`; a spec without the port separator is used
    // verbatim rather than guessed at.
    let route_target = relay_transport_endpoint
        .split_once(':')
        .map(|(host, _port)| host)
        .unwrap_or(relay_transport_endpoint);
    section(
        "route_get_towards_relay_transport",
        capture_root_allow_failure(entry.runner, &["ip", "-4", "route", "get", route_target]),
    );
    // Bound the READ itself, not just the kept excerpt (review note L3):
    // `journalctl --lines` keeps a chatty guest from streaming megabytes
    // through the capture before the filter ever sees them.
    let journal_line_bound = ENTRY_POSTURE_JOURNAL_MAX_LINES.to_string();
    let raw_journal = capture_root_allow_failure(
        entry.runner,
        &[
            "journalctl",
            "-u",
            "rustynetd",
            "--since",
            "10 minutes ago",
            "--lines",
            journal_line_bound.as_str(),
            "--no-pager",
        ],
    );
    section(
        "journal_recent_reconcile_bypass_route",
        raw_journal
            .map(|raw| filtered_entry_posture_journal(&raw, ENTRY_POSTURE_JOURNAL_MAX_BYTES)),
    );

    let artifact_path = lab.artifact(&format!(
        "{ENTRY_POSTURE_EVIDENCE_FILE_PREFIX}{capture_point}.txt"
    ));
    // Best-effort by contract: a failed write must never fail the scenario,
    // but it must not vanish either — the caller records the returned note as
    // additive report evidence so the gap itself is visible in the run's
    // artifacts (review note M5: the old `let _ =` swallowed it silently).
    match host.write_artifact(&artifact_path, &text) {
        Ok(()) => None,
        Err(err) => Some(format!(
            "entry-posture evidence write failed at {capture_point}: {err}"
        )),
    }
}

/// Run `argv` as root, discarding stdout, failing closed on a non-zero exit.
pub fn run_root(runner: &dyn NetLeafRunner, argv: &[&str]) -> Result<(), String> {
    capture_root(runner, argv).map(|_| ())
}

/// Run `argv` as root, tolerating a non-zero exit. Returns whether the command
/// itself succeeded, so a caller can record the attempt without failing on it.
pub fn run_root_allow_failure(runner: &dyn NetLeafRunner, argv: &[&str]) -> Result<bool, String> {
    Ok(root_output(runner, argv)?.success)
}

/// The shared root-execution primitive: compose `sudo -n` under the runner and
/// return the raw [`LeafOutput`] so each wrapper decides how to treat a
/// non-zero exit.
fn root_output(runner: &dyn NetLeafRunner, argv: &[&str]) -> Result<LeafOutput, String> {
    let sudo = super::netns::SudoRunner::new(runner);
    sudo.run(argv)
        .map_err(|err| format!("{argv:?}: transport failure: {err}"))
}

/// Run an `env VAR=… rustynet …` invocation as root against the daemon socket.
/// The shell wrote this as a literal
/// `root env RUSTYNET_DAEMON_SOCKET=/run/rustynet/rustynetd.sock rustynet …`
/// prefix in fourteen places.
pub fn rustynet_capture(runner: &dyn NetLeafRunner, args: &[&str]) -> Result<String, String> {
    let socket_assignment = format!("RUSTYNET_DAEMON_SOCKET={DAEMON_SOCKET}");
    let mut argv: Vec<&str> = vec!["env", socket_assignment.as_str(), REMOTE_RUSTYNET_BIN];
    argv.extend_from_slice(args);
    capture_root(runner, &argv)
}

/// As [`rustynet_capture`], tolerating a non-zero exit from the CLI itself.
pub fn rustynet_capture_allow_failure(
    runner: &dyn NetLeafRunner,
    args: &[&str],
) -> Result<String, String> {
    let socket_assignment = format!("RUSTYNET_DAEMON_SOCKET={DAEMON_SOCKET}");
    let mut argv: Vec<&str> = vec!["env", socket_assignment.as_str(), REMOTE_RUSTYNET_BIN];
    argv.extend_from_slice(args);
    capture_root_allow_failure(runner, &argv)
}

/// `rustynet status` on a node — the shell's `live_lab_status`.
pub fn status(runner: &dyn NetLeafRunner) -> Result<String, String> {
    rustynet_capture(runner, &["status"])
}

/// `rustynet netcheck` on a node.
pub fn netcheck(runner: &dyn NetLeafRunner) -> Result<String, String> {
    rustynet_capture(runner, &["netcheck"])
}

// ───────────────────────── peer-endpoint capture ─────────────────────────

/// Backend-neutral capture of a node's WireGuard peer endpoints, one
/// `host:port` endpoint per output line — the same spelling
/// [`ScenarioNode::wireguard_endpoint`] produces, so a caller's
/// `endpoints.contains(&peer.wireguard_endpoint())` works unchanged over
/// either source.
///
/// Two sources, tried in order:
///
/// 1. `wg show rustynet0 endpoints` — the kernel-WireGuard spelling: one
///    `<peer-public-key>\t<host:port>` line per peer.
/// 2. The daemon's own view: `rustynet status`, whose status line carries the
///    `managed_peer_endpoints=` field — entries are `node_id/addr:port`
///    joined by `+` (with `node_id/none` for a peer the daemon holds no
///    endpoint for), built by `managed_peer_endpoints_summary` and emitted in
///    the daemon's status response format (`crates/rustynetd/src/daemon.rs`,
///    status line `managed_peer_endpoints={} …`). That is the ONLY
///    daemon-side field carrying peer endpoints: the `netcheck` line reports
///    path/traversal health but no endpoint table, so it cannot substitute.
///    A userspace-boringtun guest owns a plain TUN device `wg` cannot see,
///    which is exactly the case source 2 exists for.
///
/// A named error when NEITHER source yields an endpoint. An empty capture is
/// never returned: callers grep this text as verdict evidence, and an empty
/// set would silently fail every check instead of saying why.
pub fn capture_peer_endpoints(runner: &dyn NetLeafRunner) -> Result<String, String> {
    // Source 1 tolerates a non-zero exit: a missing `wg` tool or a device the
    // tool cannot see is precisely the case source 2 covers. A *transport*
    // failure still fails closed (capture_root_allow_failure's contract).
    let wg_output = capture_root_allow_failure(runner, &["wg", "show", "rustynet0", "endpoints"])?;
    let wg_endpoints = parse_wg_show_endpoints(&wg_output);
    if !wg_endpoints.is_empty() {
        return Ok(wg_endpoints.join("\n"));
    }
    let status_line = status(runner)?;
    let daemon_endpoints = parse_daemon_managed_peer_endpoints(&status_line);
    if !daemon_endpoints.is_empty() {
        return Ok(daemon_endpoints.join("\n"));
    }
    Err(
        "peer endpoints unavailable: `wg show rustynet0 endpoints` yielded none AND the \
         daemon status line carries no managed_peer_endpoints entries (no peer has an \
         endpoint yet, or the daemon is unreachable)"
            .to_owned(),
    )
}

/// Parse `wg show <iface> endpoints` output — one
/// `<peer-public-key>\t<host:port>` line per peer — into the endpoint column.
/// Both the tab-separated spelling the tool prints and a plain
/// whitespace-separated spelling are accepted; lines without a second field
/// contribute nothing.
pub fn parse_wg_show_endpoints(output: &str) -> Vec<String> {
    let mut endpoints = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // `wg show <iface> endpoints` prints `<pubkey>\t(none)` for a peer with
        // no endpoint yet: that is "no datum", not an endpoint.
        if let Some(endpoint) = line.split_whitespace().nth(1)
            && endpoint != "(none)"
        {
            endpoints.push(endpoint.to_owned());
        }
    }
    endpoints
}

/// Parse the daemon `status` line's `managed_peer_endpoints=` field into
/// `host:port` endpoints. Entries are `node_id/addr:port` joined by `+`;
/// `node_id/none` records a peer the daemon holds no endpoint for and
/// contributes nothing. An absent or empty field yields an empty vec — the
/// caller turns that into a named error rather than an empty capture.
pub fn parse_daemon_managed_peer_endpoints(status_line: &str) -> Vec<String> {
    let mut endpoints = Vec::new();
    for field in status_line.split_whitespace() {
        let Some(value) = field.strip_prefix("managed_peer_endpoints=") else {
            continue;
        };
        for entry in value.split('+') {
            let Some((node_id, endpoint)) = entry.split_once('/') else {
                continue;
            };
            if node_id.is_empty() || endpoint.is_empty() || endpoint == "none" {
                continue;
            }
            endpoints.push(endpoint.to_owned());
        }
    }
    endpoints
}

/// Retry `argv` as root until it succeeds, up to `attempts` times, sleeping
/// `sleep` between tries. Mirrors `live_lab_retry_root`, including its final
/// behaviour: the last attempt's failure is the returned error, so the caller
/// sees the guest's own stderr rather than a generic "gave up".
pub fn retry_root(
    runner: &dyn NetLeafRunner,
    argv: &[&str],
    attempts: u32,
    sleep: std::time::Duration,
) -> Result<(), String> {
    let attempts = attempts.max(1);
    let mut last_error = String::new();
    for attempt in 1..=attempts {
        match root_output(runner, argv) {
            Ok(output) if output.success => return Ok(()),
            Ok(output) => last_error = output.stderr.trim().to_owned(),
            Err(err) => last_error = err,
        }
        if attempt < attempts {
            std::thread::sleep(sleep);
        }
    }
    Err(format!(
        "{argv:?} did not succeed after {attempts} attempts: {last_error}"
    ))
}

/// `live_lab_wait_for_daemon_socket`'s default attempt count.
pub const DAEMON_SOCKET_ATTEMPTS: u32 = 20;
/// `live_lab_wait_for_daemon_socket`'s default inter-attempt sleep.
pub const DAEMON_SOCKET_SLEEP_SECS: u64 = 2;

/// Guest-side wall-clock bound for ONE status round trip, enforced by the
/// guests' coreutils `timeout` in [`wait_for_daemon_socket_with`]: a daemon
/// that accepts but never answers must consume one attempt — `timeout` kills
/// it with exit 124, an ordinary failed root command — instead of hanging the
/// stage on the CLI's unbounded Unix IPC read (product-side read timeout is a
/// separate, not-yet-made decision).
pub const DAEMON_STATUS_PROBE_TIMEOUT_SECS: &str = "15";

/// Readiness core behind [`wait_for_daemon_socket`], parameterised for tests:
/// retry BOTH probes under ONE `attempts` budget. Each iteration checks the
/// socket file (cheap) and, only once it exists, runs the `status` round trip;
/// success is the round trip's exit 0 — whatever posture the daemon reports
/// (including fail-closed) is payload data, not a readiness failure. A
/// `test -S` check alone cannot prove readiness: after a `systemctl restart`
/// the OLD socket file lingers until the new daemon binds, so the next IPC
/// call hits `connect … failed: Connection refused` (katana-xnet-148). The
/// final error names the stage that was still failing when the budget ran out.
///
/// Wall-time note: once the socket file exists the status round trip runs on
/// EVERY iteration, so worst-case wall time grows by up to `attempts` extra
/// root round trips versus the old file-existence-only wait (20 attempts at
/// ~1–2 s per round trip ≈ +20–40 s per wait). The probe's
/// [`DAEMON_STATUS_PROBE_TIMEOUT_SECS`] bound keeps each round trip bounded in
/// the guest, so a wedged daemon consumes attempts like any other failure
/// instead of hanging the wait on an unbounded IPC read.
fn wait_for_daemon_socket_with(
    runner: &dyn NetLeafRunner,
    attempts: u32,
    sleep: std::time::Duration,
) -> Result<(), String> {
    let attempts = attempts.max(1);
    let socket_assignment = format!("RUSTYNET_DAEMON_SOCKET={DAEMON_SOCKET}");
    let status_argv: Vec<&str> = vec![
        "timeout",
        DAEMON_STATUS_PROBE_TIMEOUT_SECS,
        "env",
        socket_assignment.as_str(),
        REMOTE_RUSTYNET_BIN,
        "status",
    ];
    let mut file_stage = true;
    let mut last_error = String::from("no attempt completed");
    for attempt in 1..=attempts {
        let outcome: Result<(), String> = match run_root(runner, &["test", "-S", DAEMON_SOCKET]) {
            Ok(()) => match run_root(runner, &status_argv) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    file_stage = false;
                    Err(err)
                }
            },
            Err(err) => Err(err),
        };
        if let Err(err) = outcome {
            last_error = err;
        }
        if attempt < attempts {
            std::thread::sleep(sleep);
        }
    }
    let stage = if file_stage {
        format!("socket file never appeared after {attempts} attempts")
    } else {
        format!(
            "socket file present but the daemon did not answer status after {attempts} attempts"
        )
    };
    Err(format!("{stage}: {last_error}"))
}

/// Wait for the daemon control socket to be ANSWERED —
/// `live_lab_wait_for_daemon_socket` with its shell defaults of 20 attempts,
/// 2 seconds apart.
///
/// The shell branched here on a Windows named-pipe spelling of the socket path.
/// That branch is dropped: every cross-network scenario host is a Linux guest
/// (the stage resolves them from the Linux cross-network topology),
/// so the named-pipe arm was unreachable from these eight validators.
pub fn wait_for_daemon_socket(runner: &dyn NetLeafRunner) -> Result<(), String> {
    wait_for_daemon_socket_with(
        runner,
        DAEMON_SOCKET_ATTEMPTS,
        std::time::Duration::from_secs(DAEMON_SOCKET_SLEEP_SECS),
    )
}

/// The paths whose PRESENCE means the node holds plaintext passphrase
/// material — the exact literals the shell's
/// `live_lab_no_plaintext_passphrase_check` tested with `test ! -e`.
const PLAINTEXT_PASSPHRASE_PATHS: &[&str] = &[
    "/var/lib/rustynet/keys/wireguard.passphrase",
    "/etc/rustynet/wireguard.passphrase",
    "/etc/rustynet/signing_key_passphrase",
];

/// Assert a node stores no plaintext passphrase files — the shell's
/// `live_lab_no_plaintext_passphrase_check`.
///
/// There is NO `rustynet ops check-no-plaintext-passphrase-files` subcommand:
/// an earlier revision invented one, and the CLI's `bad_args` output behind
/// `capture_root_allow_failure` graded the check on captured error text
/// instead of the node's state. The real predicate is the bash-era one: none
/// of [`PLAINTEXT_PASSPHRASE_PATHS`] may exist. Each path is probed
/// argv-only with `test ! -e` (success = absent = clean), so a missing verb
/// is structurally impossible and a leftover file is a real `false`, not a
/// parse artifact.
pub fn no_plaintext_passphrase_check(runner: &dyn NetLeafRunner) -> Result<bool, String> {
    for path in PLAINTEXT_PASSPHRASE_PATHS {
        if !run_root_allow_failure(runner, &["test", "!", "-e", path])? {
            return Ok(false);
        }
    }
    Ok(true)
}

// ───────────────────────── netcheck predicates ─────────────────────────

/// The client proved a live, direct path: `netcheck` reports both
/// `path_mode=direct_active` and `path_live_proven=true`.
///
/// Both halves are required. `path_mode` alone is the daemon's *intent*; only
/// `path_live_proven=true` says traffic actually crossed it, which is the
/// distinction the cross-network suite exists to make.
pub fn path_proven_direct(netcheck_output: &str) -> bool {
    netcheck_output.contains("path_mode=direct_active")
        && netcheck_output.contains("path_live_proven=true")
}

/// The client proved a live path through the relay: `path_mode=relay_active`
/// and `path_live_proven=true`.
pub fn path_proven_relay(netcheck_output: &str) -> bool {
    netcheck_output.contains("path_mode=relay_active")
        && netcheck_output.contains("path_live_proven=true")
}

/// Alarm states that mean the signed traversal/DNS state is not healthy. The
/// shell enumerated these as a chain of negated glob matches; naming the set
/// once keeps the two call sites from drifting apart.
const UNHEALTHY_ALARM_STATES: &[&str] = &["critical", "error", "missing"];

/// Signed traversal and DNS state are healthy.
///
/// Mirrors the shell's compound condition exactly: no `traversal_alarm_state`
/// or `dns_alarm_state` in {critical, error, missing}, **and** a positive
/// `traversal_error=none`. The positive requirement matters — a `netcheck`
/// that omitted the field entirely would satisfy every negative clause while
/// proving nothing, so absence must not read as health.
pub fn signed_state_healthy(netcheck_output: &str) -> bool {
    for state in UNHEALTHY_ALARM_STATES {
        if netcheck_output.contains(&format!("traversal_alarm_state={state}"))
            || netcheck_output.contains(&format!("dns_alarm_state={state}"))
        {
            return false;
        }
    }
    netcheck_output.contains("traversal_error=none")
}

/// The client selected `exit_node_id` as its exit and is in `ExitActive`.
/// Both clauses come from the shell's `grep -Fq` pair against `rustynet status`.
pub fn client_exit_selected(status_output: &str, exit_node_id: &str) -> bool {
    status_output.contains(&format!("exit_node={exit_node_id}"))
        && status_output.contains("state=ExitActive")
}

/// The client's relay session is actually carrying traffic.
///
/// Kept separate from [`path_proven_relay`] because it is a third, independent
/// clause the relay scenario requires: `path_mode=relay_active` says the daemon
/// chose the relay and `path_live_proven=true` says a path was proven, but only
/// `relay_session_state=live` says the relay session itself is up. A session
/// that is negotiating or stale satisfies neither of the first two's absence.
pub fn relay_session_live(netcheck_output: &str) -> bool {
    netcheck_output.contains("relay_session_state=live")
}

/// The exit node reports it is serving the default route.
pub fn exit_serving_route(status_output: &str) -> bool {
    status_output.contains("serving_exit_node=true")
}

/// The tunnel interface every lab node brings up.
pub const TUNNEL_INTERFACE: &str = "rustynet0";

/// The client's route to the internet names the tunnel interface.
///
/// Note this asks whether the tunnel is named, NOT whether it is the only
/// device named — see
/// [`endpoint_switch::route_leaves_non_tunnel_dev`](endpoint_switch::route_leaves_non_tunnel_dev)
/// for the stricter reading the failback scenario samples with, and why the two
/// coexist.
pub fn route_via_rustynet(route_output: &str) -> bool {
    route_output.contains(&format!("dev {TUNNEL_INTERFACE}"))
}

/// The exit's nftables ruleset carries a masquerade rule, i.e. NAT is actually
/// installed rather than merely advertised.
pub fn exit_masquerade_present(nft_output: &str) -> bool {
    nft_output.contains("masquerade")
}

// ───────────────────────── route advertisement ─────────────────────────

/// `live_lab_retry_root … 10 2` around `route advertise`.
pub const ROUTE_ADVERTISE_ATTEMPTS: u32 = 10;
/// The nominal inter-attempt sleep of that retry. Callers pass it through
/// [`provisioning::LabContext::pace`] so tests keep the attempt count while
/// collapsing the wait.
pub const ROUTE_ADVERTISE_SLEEP: std::time::Duration = std::time::Duration::from_secs(2);

/// `rustynet route advertise 0.0.0.0/0` on a node, retried as the shell did.
///
/// Shared because both remote-exit scenarios advertise a default route and the
/// relay one does it twice; a second copy of the retry bound would be a second
/// place for the lab's convergence budget to drift.
pub fn advertise_default_route(
    runner: &dyn NetLeafRunner,
    sleep: std::time::Duration,
) -> Result<(), String> {
    let socket_assignment = format!("RUSTYNET_DAEMON_SOCKET={DAEMON_SOCKET}");
    retry_root(
        runner,
        &[
            "env",
            socket_assignment.as_str(),
            REMOTE_RUSTYNET_BIN,
            "route",
            "advertise",
            "0.0.0.0/0",
        ],
        ROUTE_ADVERTISE_ATTEMPTS,
        sleep,
    )
}

#[cfg(test)]
mod tests;
