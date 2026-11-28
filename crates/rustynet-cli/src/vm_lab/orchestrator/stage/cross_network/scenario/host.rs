//! The *local* side of a scenario: the commands a validator runs on the
//! orchestrator host rather than on a lab guest.
//!
//! Remote work goes through [`NetLeafRunner`](super::super::substrate::NetLeafRunner);
//! this trait covers the three things the bash validators did locally:
//!
//! 1. run a required-test gate (`scripts/ci/run_required_test.sh`),
//! 2. invoke a **sibling** validator that is already its own Rust binary,
//! 3. read named check fields back out of the report that sibling emitted.
//!
//! It is a trait so scenarios are unit-testable without a lab: the tests drive
//! [`RecordingHost`] and assert on the recorded invocations, which is also how
//! the argv-only property is pinned.
//!
//! # Why the sibling validators are still separate processes
//!
//! `live_linux_endpoint_hijack_test`, `live_linux_control_surface_exposure_test`,
//! `live_linux_server_ip_bypass_test` and `live_linux_managed_dns_test` were
//! ported to Rust ahead of CN-3 and each is a `[[bin]]` whose logic lives in
//! `main()`. They are explicitly NOT in CN-3's deletion scope, and their bash
//! wrappers are already retired to two-line `exec cargo run --bin …` shims. So
//! a scenario that composes one keeps invoking it as a process. That is one
//! documented seam rather than the eight-way `cargo run` fan CN-3 removes, and
//! collapsing it further means lifting four `main()`s into library functions —
//! a separate, larger change with its own review surface.
//!
//! What did change: the *evidence* is no longer read by shelling out to
//! `cargo run … ops read-cross-network-report-fields` and parsing stdout. It is
//! read in-process through [`execute_ops_read_cross_network_report_fields`], so
//! a scenario can no longer be defeated by the subprocess having been built
//! without the `vm-lab` feature — the failure mode that made the endpoint-hijack
//! bin record FAIL after its assertions had already passed.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::ops_cross_network_reports::{
    GenerateCrossNetworkRemoteExitReportConfig, ReadCrossNetworkReportFieldsConfig,
    WriteCrossNetworkSoakMonitorSummaryConfig,
    execute_ops_generate_cross_network_remote_exit_report,
    execute_ops_read_cross_network_report_fields,
    execute_ops_write_cross_network_soak_monitor_summary,
};

/// The orchestrator-host command surface a scenario needs.
pub trait ScenarioHost {
    /// Run one required-test gate, appending its combined output to `log_path`.
    /// `Ok(true)` means the gate passed; `Ok(false)` means it ran and failed.
    /// `Err` is reserved for not being able to run it at all — a distinction the
    /// shell collapsed into a single non-zero status.
    ///
    /// The log is not optional: the cross-network report validator lists the
    /// gate log in `required_pass_log_artifacts`, so a scenario that ran its
    /// gates without recording their output cannot emit a passing report. The
    /// shell got this from `… | tee -a "$log_path"`.
    fn run_required_test(
        &self,
        crate_name: &str,
        test_name: &str,
        log_path: &Path,
    ) -> Result<bool, String>;

    /// Invoke a sibling validator binary with `args`. As above, `Ok(false)` is
    /// "it ran and reported failure", `Err` is "it could not be run".
    fn run_validator_bin(&self, bin: &str, args: &[&str]) -> Result<bool, String>;

    /// Build a sibling validator binary WITHOUT running it, so a scenario can
    /// pay the compile time BEFORE it refreshes short-lived signed state and
    /// not inside that state's lifetime window. `Err` means it cannot be built.
    fn build_validator_bin(&self, bin: &str) -> Result<(), String>;

    /// True when `report_path` exists. The validators distinguish "the sibling
    /// failed but left evidence" (readable, still assertable) from "it failed
    /// before emitting evidence" (fail closed, nothing to assert on).
    fn report_exists(&self, report_path: &Path) -> bool;

    /// Remove the report at `report_path`, so that a later
    /// [`Self::report_exists`] can only answer true for a report written by
    /// THIS invocation's validator.
    ///
    /// `report_exists` proves existence, not freshness: a report an earlier
    /// run left in the same directory reads exactly like one just written, so
    /// a scenario that judges it judges a run that is already over. `Ok`
    /// means the path is gone — including when nothing was there to begin
    /// with. `Err` means the host cannot make that true, and the caller must
    /// then fail closed rather than read whatever is still there; the default
    /// says so for every host that cannot remove reports at all.
    fn remove_report(&self, report_path: &Path) -> Result<(), String> {
        Err(format!(
            "this scenario host cannot remove the stale report {}",
            report_path.display()
        ))
    }

    /// Read the `status` field of the report at `report_path`.
    ///
    /// The shell got this from the same reader call as the checks, by passing
    /// `--include-status`, which prepended it to the results and left every
    /// subsequent index shifted by one. Splitting it out means a scenario
    /// indexes its checks from zero and cannot silently read the status as a
    /// check — the off-by-one that shift invites.
    fn read_report_status(&self, report_path: &Path) -> Result<String, String>;

    /// Read `checks` out of the report at `report_path`, in order. A missing
    /// check reads as `"fail"`, never as absent — the shell's
    /// `"${results[0]:-fail}"` default, made structural.
    fn read_report_checks(
        &self,
        report_path: &Path,
        checks: &[&str],
    ) -> Result<Vec<String>, String>;

    /// Write one of the scenario's own text artifacts to `path`, creating its
    /// parent directory. The shell wrote these with `printf … > "$path"` from
    /// inside the validator; they are part of the evidence the report declares,
    /// so a scenario that cannot write one has not produced its evidence and
    /// the failure is propagated rather than swallowed.
    fn write_artifact(&self, path: &Path, contents: &str) -> Result<(), String>;

    /// Write a cross-network report for a scenario this one *composed*.
    ///
    /// Five of the eight validators establish their baseline by running another
    /// scenario. The shell did that by executing the baseline's script, which
    /// wrote its own report as a side effect; the composing script then named
    /// that file in its own `source_artifacts`. Composition is now a Rust
    /// function call, so no report appears by itself — and the report validator
    /// lists those baseline reports in `required_pass_source_artifacts`, so a
    /// composing scenario that skipped writing one could not emit a passing
    /// report at all.
    ///
    /// It is on the trait rather than called directly so a scenario unit test
    /// can assert on the report that *would* be written without touching the
    /// filesystem, exactly as it does for every other local effect here.
    fn write_report(
        &self,
        config: GenerateCrossNetworkRemoteExitReportConfig,
    ) -> Result<(), String>;

    /// Write the soak scenario's monitor summary.
    ///
    /// Its own writer rather than a plain [`Self::write_artifact`] because the
    /// cross-network report validator does not merely require this file to
    /// exist — it parses it and checks its fields. Rendering the JSON by hand
    /// here would put the schema in two places; the ops writer is the one that
    /// already agrees with the validator.
    fn write_soak_monitor_summary(
        &self,
        config: WriteCrossNetworkSoakMonitorSummaryConfig,
    ) -> Result<(), String>;

    /// The orchestrator's pinned `known_hosts` file and its SHA-256, for the
    /// SSH trust summary the report validator requires. `Err` when this host
    /// has no pin (the summary then cannot be produced, and a scenario that
    /// cannot write its evidence fails closed).
    fn pinned_known_hosts(&self) -> Result<PinnedKnownHosts, String> {
        Err("this scenario host has no pinned known_hosts file".to_owned())
    }

    /// Probe one SSH target for the trust summary: is its host key present in
    /// the pinned file, and does `sudo -n true` succeed over the pinned,
    /// strict-host-key-checked connection. Measured, never assumed.
    fn probe_ssh_target(&self, _target: &str) -> Result<SshTrustProbe, String> {
        Err("this scenario host cannot probe ssh targets".to_owned())
    }

    /// Capture the client's `rustynet status` (bounded, through this host's
    /// ssh transport, daemon at `socket_path`) so the traversal-adversarial
    /// scenario can refuse an already-unhealthy client BEFORE its sibling
    /// validator mutates the lab — with the status text in the refusal, not
    /// an empty validator log. `Err` only when the host cannot ask at all;
    /// parsing the captured text (fail closed on ambiguity) is the caller's
    /// job via `baseline_status_is_fail_closed`.
    fn capture_node_status(&self, _target: &str, _socket_path: &str) -> Result<String, String> {
        Err("this scenario host cannot capture remote status".to_owned())
    }
}

/// The remote argv [`ScenarioHost::capture_node_status`] runs on the guest.
///
/// It runs as ROOT (`sudo -n`), like every other status read the scenarios
/// make: the daemon socket is not readable by the ssh user. Without the
/// prefix the capture is `error [generic_failure (1)]: daemon unreachable:
/// inspect daemon socket failed (...): Permission denied`, which the caller
/// rightly reads as "unparseable" and refuses on, so
/// `cross_network_traversal_adversarial` could never get past its baseline
/// check (katana-xnet-1461). `sudo -n` never prompts: a guest without
/// passwordless sudo fails here, it is not waited on.
fn node_status_remote_argv(socket_path: &str) -> Vec<String> {
    vec![
        "sudo".to_owned(),
        "-n".to_owned(),
        "timeout".to_owned(),
        "15".to_owned(),
        "env".to_owned(),
        format!("RUSTYNET_DAEMON_SOCKET={socket_path}"),
        super::REMOTE_RUSTYNET_BIN.to_owned(),
        "status".to_owned(),
    ]
}

/// The pinned `known_hosts` file the orchestrator trusts, with its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKnownHosts {
    pub path: String,
    pub sha256: String,
}

/// What a probe of one SSH target measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTrustProbe {
    pub checked_candidates: Vec<String>,
    pub matched_candidate: Option<String>,
    pub passwordless_sudo: bool,
}

/// `[user@]host[:port]` split into its parts. IPv6 literals are refused (the
/// lab targets are IPv4 or names; a bracketed form would need its own
/// known_hosts spelling).
pub fn parse_ssh_target(target: &str) -> Result<(Option<String>, String, u16), String> {
    let (user, rest) = match target.split_once('@') {
        Some((user, rest)) if !user.is_empty() => (Some(user.to_owned()), rest),
        Some(_) => return Err(format!("ssh target {target:?} has an empty user")),
        None => (None, target),
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>()
                .map_err(|_| format!("ssh target {target:?} has an invalid port"))?,
        ),
        None => (rest, 22),
    };
    if host.is_empty()
        || host.starts_with('-')
        || host.contains(':')
        || !host
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
    {
        return Err(format!("ssh target {target:?} has an unsupported host"));
    }
    if let Some(user) = &user
        && (user.starts_with('-')
            || !user
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_')))
    {
        return Err(format!("ssh target {target:?} has an unsupported user"));
    }
    Ok((user, host.to_owned(), port))
}

/// The `known_hosts` spelling of `host` on `port`.
pub fn known_hosts_candidate(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

/// The production [`ScenarioHost`]: real subprocesses, real filesystem, and the
/// in-process report reader.
pub struct LocalScenarioHost {
    repo_root: PathBuf,
    /// Forwarded to a sibling validator as `LIVE_LAB_PINNED_KNOWN_HOSTS_FILE`.
    /// The siblings drive their own ssh transport and read the pin from the
    /// environment, exactly as the shell exported it before invoking them.
    known_hosts_file: Option<PathBuf>,
    /// The identity the trust-summary probe connects with.
    ssh_identity_file: Option<PathBuf>,
    /// Forwarded as `RUSTYNET_EXPECTED_GIT_COMMIT`; the siblings stamp it into
    /// the reports the cross-network report validator later checks.
    expected_git_commit: Option<String>,
    /// The stage log (`logs/<stage>.log`) sibling validator output is teed
    /// into. Without it the validator's stdout/stderr inherit the
    /// orchestrator's stdio and never reach the stage's declared evidence —
    /// katana-xnet-1271's `traversal_adversarial` failed with an empty stage
    /// log while the sibling had printed its `policy_reject` reason.
    stage_log: Option<PathBuf>,
}

impl LocalScenarioHost {
    pub fn new(repo_root: PathBuf) -> Self {
        Self {
            repo_root,
            known_hosts_file: None,
            ssh_identity_file: None,
            expected_git_commit: None,
            stage_log: None,
        }
    }

    /// Tee sibling validator output into the stage log (see [`Self::stage_log`]).
    pub fn with_stage_log(mut self, stage_log: Option<PathBuf>) -> Self {
        self.stage_log = stage_log;
        self
    }

    pub fn with_ssh_identity_file(mut self, ssh_identity_file: Option<PathBuf>) -> Self {
        self.ssh_identity_file = ssh_identity_file;
        self
    }

    pub fn with_known_hosts_file(mut self, known_hosts_file: Option<PathBuf>) -> Self {
        self.known_hosts_file = known_hosts_file;
        self
    }

    pub fn with_expected_git_commit(mut self, expected_git_commit: Option<String>) -> Self {
        self.expected_git_commit = expected_git_commit;
        self
    }

    /// Run `command`, mapping a spawn failure to `Err` and the process's own
    /// exit status to `Ok(bool)`.
    fn status_of(&self, mut command: Command, label: &str) -> Result<bool, String> {
        command
            .current_dir(&self.repo_root)
            .status()
            .map(|status| status.success())
            .map_err(|err| format!("failed to run {label}: {err}"))
    }
}

impl ScenarioHost for LocalScenarioHost {
    fn run_required_test(
        &self,
        crate_name: &str,
        test_name: &str,
        log_path: &Path,
    ) -> Result<bool, String> {
        // Append rather than truncate: the caller runs several gates in a row
        // into one log, which is what made the shell's `tee -a` the right
        // primitive and a per-gate truncation the wrong one.
        let log = append_log(log_path)?;
        let errors = log
            .try_clone()
            .map_err(|err| format!("failed to open gate log {}: {err}", log_path.display()))?;
        let mut command = Command::new("bash");
        command
            .arg("scripts/ci/run_required_test.sh")
            .arg(crate_name)
            .arg(test_name)
            .arg("--all-features")
            .stdout(log)
            .stderr(errors);
        self.status_of(command, &format!("required test {crate_name}::{test_name}"))
    }

    fn write_report(
        &self,
        config: GenerateCrossNetworkRemoteExitReportConfig,
    ) -> Result<(), String> {
        execute_ops_generate_cross_network_remote_exit_report(config).map(|_| ())
    }

    fn write_soak_monitor_summary(
        &self,
        config: WriteCrossNetworkSoakMonitorSummaryConfig,
    ) -> Result<(), String> {
        execute_ops_write_cross_network_soak_monitor_summary(config).map(|_| ())
    }

    fn pinned_known_hosts(&self) -> Result<PinnedKnownHosts, String> {
        use sha2::{Digest, Sha256};
        let path = self
            .known_hosts_file
            .as_deref()
            .ok_or_else(|| "no pinned known_hosts file is configured".to_owned())?;
        let bytes = std::fs::read(path).map_err(|err| {
            format!(
                "reading pinned known_hosts {} failed: {err}",
                path.display()
            )
        })?;
        Ok(PinnedKnownHosts {
            path: path.display().to_string(),
            sha256: format!("{:x}", Sha256::digest(&bytes)),
        })
    }

    fn probe_ssh_target(&self, target: &str) -> Result<SshTrustProbe, String> {
        let known_hosts = self
            .known_hosts_file
            .as_deref()
            .ok_or_else(|| "no pinned known_hosts file is configured".to_owned())?;
        let identity = self
            .ssh_identity_file
            .as_deref()
            .ok_or_else(|| "no ssh identity file is configured".to_owned())?;
        let (user, host, port) = parse_ssh_target(target)?;
        let candidate = known_hosts_candidate(&host, port);
        let pinned = Command::new("ssh-keygen")
            .arg("-F")
            .arg(&candidate)
            .arg("-f")
            .arg(known_hosts)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|err| format!("ssh-keygen lookup failed for {candidate}: {err}"))?
            .success();
        // The sudo probe runs over the same pinned, strict connection every
        // scenario command uses; a host that is not pinned never gets probed.
        let passwordless_sudo = pinned && {
            let mut command = Command::new("ssh");
            command
                .args([
                    "-n",
                    "-F",
                    "/dev/null",
                    "-o",
                    "LogLevel=ERROR",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    "ConnectTimeout=15",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-p",
                ])
                .arg(port.to_string())
                .arg("-i")
                .arg(identity)
                .arg("-o")
                .arg(format!("UserKnownHostsFile={}", known_hosts.display()));
            if let Some(user) = &user {
                command.arg("-l").arg(user);
            }
            command
                .args(["--", host.as_str(), "sudo", "-n", "true"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|status| status.success())
                .map_err(|err| format!("ssh sudo probe to {target} failed to start: {err}"))?
        };
        Ok(SshTrustProbe {
            checked_candidates: vec![candidate.clone()],
            matched_candidate: pinned.then_some(candidate),
            passwordless_sudo,
        })
    }

    fn capture_node_status(&self, target: &str, socket_path: &str) -> Result<String, String> {
        let identity = self
            .ssh_identity_file
            .as_deref()
            .ok_or_else(|| "no ssh identity file is configured".to_owned())?;
        let (user, host, port) = parse_ssh_target(target)?;
        // Same pinned, strict connection the sudo probe uses; only the remote
        // command differs. `rustynet status` may exit non-zero on a fail-closed
        // daemon while still printing its status — the captured stdout is the
        // evidence, so any exit status is accepted here and parsed upstream.
        let mut command = Command::new("ssh");
        command
            .args([
                "-n",
                "-F",
                "/dev/null",
                "-o",
                "LogLevel=ERROR",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ConnectTimeout=15",
                "-o",
                "IdentitiesOnly=yes",
                "-p",
            ])
            .arg(port.to_string())
            .arg("-i")
            .arg(identity);
        if let Some(known_hosts) = &self.known_hosts_file {
            command
                .arg("-o")
                .arg(format!("UserKnownHostsFile={}", known_hosts.display()));
        }
        if let Some(user) = &user {
            command.arg("-l").arg(user);
        }
        command
            .arg("--")
            .arg(host.as_str())
            .args(node_status_remote_argv(socket_path))
            .output()
            .map_err(|err| format!("ssh status capture from {target} failed to start: {err}"))
            .map(|output| String::from_utf8_lossy(&output.stdout).to_string())
    }

    fn run_validator_bin(&self, bin: &str, args: &[&str]) -> Result<bool, String> {
        let mut command = Command::new("cargo");
        command
            .args([
                "run",
                "--quiet",
                "-p",
                "rustynet-cli",
                "--features",
                "vm-lab",
                "--bin",
                bin,
                "--",
            ])
            .args(args);
        if let Some(known_hosts) = self.known_hosts_file.as_deref() {
            command.env("LIVE_LAB_PINNED_KNOWN_HOSTS_FILE", known_hosts);
        }
        if let Some(commit) = self.expected_git_commit.as_deref() {
            command.env("RUSTYNET_EXPECTED_GIT_COMMIT", commit);
        }
        // Capture the sibling's output into the stage log WITHOUT touching the
        // pass criterion: the exit status alone still decides Ok(bool). The
        // sibling usually writes its own --log-path artifact, but everything it
        // prints BEFORE that (cargo failures, panics, early refusals) used to
        // vanish into the orchestrator's inherited stdio.
        if let Some(stage_log) = self.stage_log.as_deref() {
            tee_validator_output(&mut command, stage_log, bin)?;
        }
        self.status_of(command, bin)
    }

    fn build_validator_bin(&self, bin: &str) -> Result<(), String> {
        let mut command = Command::new("cargo");
        command.args([
            "build",
            "--quiet",
            "-p",
            "rustynet-cli",
            "--features",
            "vm-lab",
            "--bin",
            bin,
        ]);
        if let Some(stage_log) = self.stage_log.as_deref() {
            tee_validator_output(&mut command, stage_log, bin)?;
        }
        if self.status_of(command, bin)? {
            Ok(())
        } else {
            Err(format!("cargo build of validator {bin} failed"))
        }
    }

    fn report_exists(&self, report_path: &Path) -> bool {
        report_path.is_file()
    }

    fn remove_report(&self, report_path: &Path) -> Result<(), String> {
        match std::fs::remove_file(report_path) {
            Ok(()) => Ok(()),
            // Already gone is the state being asked for, not a failure.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            // Anything else at that path — a directory, a permission problem —
            // stays in place and is reported: a report the host cannot clear
            // must not later read as evidence.
            Err(err) => Err(format!(
                "failed to remove stale report {}: {err}",
                report_path.display()
            )),
        }
    }

    fn write_artifact(&self, path: &Path, contents: &str) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "failed to create artifact directory {}: {err}",
                    parent.display()
                )
            })?;
        }
        std::fs::write(path, contents)
            .map_err(|err| format!("failed to write artifact {}: {err}", path.display()))
    }

    fn read_report_status(&self, report_path: &Path) -> Result<String, String> {
        let rendered =
            execute_ops_read_cross_network_report_fields(ReadCrossNetworkReportFieldsConfig {
                report_path: report_path.to_path_buf(),
                include_status: true,
                checks: Vec::new(),
                network_fields: Vec::new(),
                default_value: CHECK_FAIL.to_owned(),
            })?;
        Ok(split_report_lines(&rendered, 1)
            .into_iter()
            .next()
            .unwrap_or_else(|| CHECK_FAIL.to_owned()))
    }

    fn read_report_checks(
        &self,
        report_path: &Path,
        checks: &[&str],
    ) -> Result<Vec<String>, String> {
        let rendered =
            execute_ops_read_cross_network_report_fields(ReadCrossNetworkReportFieldsConfig {
                report_path: report_path.to_path_buf(),
                include_status: false,
                checks: checks.iter().map(|check| (*check).to_owned()).collect(),
                network_fields: Vec::new(),
                // A check the report does not carry reads as "fail", never as
                // absent — the shell's `"${results[N]:-fail}"`, pushed down
                // into the reader so every caller inherits it.
                default_value: CHECK_FAIL.to_owned(),
            })?;
        Ok(split_report_lines(&rendered, checks.len()))
    }
}

/// Open `path` for appending, creating its parent directory and the file
/// itself. Failing here is a hard error rather than a silent fallback to
/// discarding the output: the gate log is declared evidence, and a gate whose
/// output went nowhere has not produced it.
fn append_log(path: &Path) -> Result<std::fs::File, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create log directory {}: {err}", parent.display()))?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|err| format!("failed to open gate log {}: {err}", path.display()))
}

/// Wire `command`'s stdout and stderr into `stage_log` under a header naming
/// the validator, so sibling output lands in the stage's declared evidence.
///
/// Append, never truncate: a stage log collects several validators (the
/// adversarial suite runs two) plus the scenario's own remote-command
/// transcripts. Failing to open the log is a hard error, same contract as
/// [`append_log`]: a validator whose output went nowhere has not produced its
/// evidence. The pass criterion is untouched — this only redirects streams.
fn tee_validator_output(command: &mut Command, stage_log: &Path, bin: &str) -> Result<(), String> {
    use std::io::Write as _;
    let mut log = append_log(stage_log)?;
    let errors = log
        .try_clone()
        .map_err(|err| format!("failed to clone stage log {}: {err}", stage_log.display()))?;
    writeln!(log, "-- validator {bin} --")
        .map_err(|err| format!("failed to write stage log {}: {err}", stage_log.display()))?;
    command.stdout(log).stderr(errors);
    Ok(())
}

/// Split the reader's newline-delimited output into exactly `expected` values,
/// padding any short answer with `"fail"`.
///
/// Padding rather than erroring is deliberate and matches the shell's
/// `"${results[N]:-fail}"`: a report that omits a check has not passed it. The
/// alternative — treating a short read as a hard error — would turn a
/// legitimately-failing report into an unassertable one.
fn split_report_lines(rendered: &str, expected: usize) -> Vec<String> {
    let mut values: Vec<String> = rendered
        .lines()
        .map(|line| line.trim().to_owned())
        .filter(|line| !line.is_empty())
        .collect();
    values.resize(expected, CHECK_FAIL.to_owned());
    values
}

/// The passing spelling in a report's check fields.
pub const CHECK_PASS: &str = "pass";
/// The failing spelling, and the fail-closed default for an absent check.
pub const CHECK_FAIL: &str = "fail";

/// True only when every value in `values` is exactly `"pass"`.
///
/// The shell wrote this as a chain of `[[ "${a[0]}" == 'pass' && … ]]`. Folding
/// it into one helper means a scenario that adds a check to the list cannot
/// forget to add it to the conjunction.
pub fn all_pass(values: &[String]) -> bool {
    !values.is_empty() && values.iter().all(|value| value == CHECK_PASS)
}

#[cfg(test)]
pub(crate) mod recording {
    use super::{
        CHECK_FAIL, GenerateCrossNetworkRemoteExitReportConfig, PinnedKnownHosts, ScenarioHost,
        SshTrustProbe, WriteCrossNetworkSoakMonitorSummaryConfig,
    };
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    /// One recorded local invocation.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum HostCall {
        RequiredTest {
            crate_name: String,
            test_name: String,
            log_path: PathBuf,
        },
        /// A report a composed baseline scenario asked to have written. Kept as
        /// the whole config so a test can assert on the suite, the status and
        /// the artifact lists the composing scenario declared.
        WriteReport(Box<GenerateCrossNetworkRemoteExitReportConfig>),
        /// A soak monitor summary the scenario asked to have written, kept
        /// whole so a test can assert on every counter it reported.
        WriteSoakMonitorSummary(Box<WriteCrossNetworkSoakMonitorSummaryConfig>),
        ValidatorBin {
            bin: String,
            args: Vec<String>,
        },
        BuildValidatorBin {
            bin: String,
        },
        ReadReport {
            report_path: PathBuf,
            checks: Vec<String>,
        },
        ReadReportStatus {
            report_path: PathBuf,
        },
        WriteArtifact {
            path: PathBuf,
            contents: String,
        },
        /// A report the scenario removed BEFORE it ran or judged anything,
        /// so that whatever it reads later was written by this run.
        RemoveReport {
            report_path: PathBuf,
        },
    }

    /// Scriptable in-memory [`ScenarioHost`] for scenario unit tests.
    #[derive(Default)]
    pub struct RecordingHost {
        pub calls: Mutex<Vec<HostCall>>,
        /// Required-test outcomes by test name; absent = pass.
        pub required_test_results: BTreeMap<String, bool>,
        /// Required tests that cannot be run at all.
        pub required_test_errors: Vec<String>,
        /// Validator-bin outcomes by bin name; absent = pass.
        pub validator_results: BTreeMap<String, bool>,
        /// Validator bins that cannot be run at all.
        pub validator_errors: Vec<String>,
        /// Validator bins that cannot be BUILT (see `build_validator_bin`).
        pub build_errors: Vec<String>,
        /// Report paths on disk: left there before the scenario ran, or
        /// written by a validator it ran. Anything else does not exist.
        pub existing_reports: Vec<PathBuf>,
        /// Report paths the scenario removed since; only a validator run puts
        /// one back (see `validator_written_reports`).
        pub removed_reports: Mutex<Vec<PathBuf>>,
        /// Report paths whose removal fails outright.
        pub report_remove_errors: Vec<PathBuf>,
        /// For one validator bin, exactly the reports a run of it (re)creates:
        /// an empty list means it wrote nothing (it died first, or an old
        /// binary ignored its flags). Absent means it writes the report named
        /// by its `--report-path` argument and, behind
        /// `--expected-listener-set`, that report's `expected_set.json`
        /// sibling — the contract the real siblings keep.
        pub validator_written_reports: BTreeMap<String, Vec<PathBuf>>,
        /// Check values by report path, in the order the scenario asks.
        pub report_checks: BTreeMap<PathBuf, Vec<String>>,
        /// Report `status` by path; absent = `"pass"`.
        pub report_status: BTreeMap<PathBuf, String>,
        /// Report paths whose read fails outright.
        pub report_read_errors: Vec<PathBuf>,
        /// Artifact paths whose write fails outright.
        pub artifact_write_errors: Vec<PathBuf>,
        /// Report paths whose generation fails outright.
        pub report_write_errors: Vec<PathBuf>,
        /// `rustynet status` captures by ssh target for
        /// [`ScenarioHost::capture_node_status`]; absent = the host cannot
        /// answer (Err, fail closed).
        pub node_status_by_target: BTreeMap<String, String>,
    }

    impl RecordingHost {
        pub fn recorded(&self) -> Vec<HostCall> {
            self.calls.lock().expect("recording host lock").clone()
        }

        fn record(&self, call: HostCall) {
            self.calls.lock().expect("recording host lock").push(call);
        }

        /// Put back the reports `bin` (re)creates by running with `args`. A
        /// report the scenario never removed is untouched either way.
        fn mark_written(&self, bin: &str, args: &[&str]) {
            let written = match self.validator_written_reports.get(bin) {
                Some(scripted) => scripted.clone(),
                None => match args
                    .iter()
                    .position(|arg| *arg == "--report-path")
                    .and_then(|at| args.get(at + 1))
                {
                    Some(report) => {
                        let mut written = vec![PathBuf::from(*report)];
                        if args.contains(&"--expected-listener-set") {
                            written
                                .push(PathBuf::from(*report).with_extension("expected_set.json"));
                        }
                        written
                    }
                    None => Vec::new(),
                },
            };
            self.removed_reports
                .lock()
                .expect("recording host lock")
                .retain(|path| !written.contains(path));
        }
    }

    impl ScenarioHost for RecordingHost {
        fn run_required_test(
            &self,
            crate_name: &str,
            test_name: &str,
            log_path: &Path,
        ) -> Result<bool, String> {
            self.record(HostCall::RequiredTest {
                crate_name: crate_name.to_owned(),
                test_name: test_name.to_owned(),
                log_path: log_path.to_path_buf(),
            });
            if self
                .required_test_errors
                .iter()
                .any(|name| name == test_name)
            {
                return Err(format!("mock: cannot run required test {test_name}"));
            }
            Ok(*self.required_test_results.get(test_name).unwrap_or(&true))
        }

        fn run_validator_bin(&self, bin: &str, args: &[&str]) -> Result<bool, String> {
            self.record(HostCall::ValidatorBin {
                bin: bin.to_owned(),
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            });
            if self.validator_errors.iter().any(|name| name == bin) {
                return Err(format!("mock: cannot run validator {bin}"));
            }
            self.mark_written(bin, args);
            Ok(*self.validator_results.get(bin).unwrap_or(&true))
        }

        fn build_validator_bin(&self, bin: &str) -> Result<(), String> {
            self.record(HostCall::BuildValidatorBin {
                bin: bin.to_owned(),
            });
            if self.build_errors.iter().any(|name| name == bin) {
                return Err(format!("mock: cannot build validator {bin}"));
            }
            Ok(())
        }

        fn report_exists(&self, report_path: &Path) -> bool {
            self.existing_reports.iter().any(|path| path == report_path)
                && !self
                    .removed_reports
                    .lock()
                    .expect("recording host lock")
                    .iter()
                    .any(|path| path == report_path)
        }

        fn remove_report(&self, report_path: &Path) -> Result<(), String> {
            self.record(HostCall::RemoveReport {
                report_path: report_path.to_path_buf(),
            });
            if self.report_remove_errors.iter().any(|p| p == report_path) {
                return Err(format!("mock: cannot remove {}", report_path.display()));
            }
            self.removed_reports
                .lock()
                .expect("recording host lock")
                .push(report_path.to_path_buf());
            Ok(())
        }

        fn read_report_status(&self, report_path: &Path) -> Result<String, String> {
            self.record(HostCall::ReadReportStatus {
                report_path: report_path.to_path_buf(),
            });
            if self.report_read_errors.iter().any(|p| p == report_path) {
                return Err(format!("mock: cannot read {}", report_path.display()));
            }
            Ok(self
                .report_status
                .get(report_path)
                .cloned()
                .unwrap_or_else(|| super::CHECK_PASS.to_owned()))
        }

        fn read_report_checks(
            &self,
            report_path: &Path,
            checks: &[&str],
        ) -> Result<Vec<String>, String> {
            self.record(HostCall::ReadReport {
                report_path: report_path.to_path_buf(),
                checks: checks.iter().map(|check| (*check).to_owned()).collect(),
            });
            if self.report_read_errors.iter().any(|p| p == report_path) {
                return Err(format!("mock: cannot read {}", report_path.display()));
            }
            let mut values = self
                .report_checks
                .get(report_path)
                .cloned()
                .unwrap_or_default();
            values.resize(checks.len(), CHECK_FAIL.to_owned());
            Ok(values)
        }

        fn write_artifact(&self, path: &Path, contents: &str) -> Result<(), String> {
            self.record(HostCall::WriteArtifact {
                path: path.to_path_buf(),
                contents: contents.to_owned(),
            });
            if self.artifact_write_errors.iter().any(|p| p == path) {
                return Err(format!("mock: cannot write {}", path.display()));
            }
            Ok(())
        }

        fn write_soak_monitor_summary(
            &self,
            config: WriteCrossNetworkSoakMonitorSummaryConfig,
        ) -> Result<(), String> {
            let path = config.path.clone();
            self.record(HostCall::WriteSoakMonitorSummary(Box::new(config)));
            if self.artifact_write_errors.contains(&path) {
                return Err(format!("mock: cannot write {}", path.display()));
            }
            Ok(())
        }

        fn pinned_known_hosts(&self) -> Result<PinnedKnownHosts, String> {
            Ok(PinnedKnownHosts {
                path: "/tmp/mock-known_hosts".to_owned(),
                sha256: "0".repeat(64),
            })
        }

        fn probe_ssh_target(&self, target: &str) -> Result<SshTrustProbe, String> {
            Ok(SshTrustProbe {
                checked_candidates: vec![target.to_owned()],
                matched_candidate: Some(target.to_owned()),
                passwordless_sudo: true,
            })
        }

        fn capture_node_status(&self, target: &str, _socket_path: &str) -> Result<String, String> {
            self.node_status_by_target
                .get(target)
                .cloned()
                .ok_or_else(|| format!("no scripted node status for {target}"))
        }

        fn write_report(
            &self,
            config: GenerateCrossNetworkRemoteExitReportConfig,
        ) -> Result<(), String> {
            let report_path = config.report_path.clone();
            self.record(HostCall::WriteReport(Box::new(config)));
            if self.report_write_errors.contains(&report_path) {
                return Err(format!(
                    "mock: cannot write report {}",
                    report_path.display()
                ));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod ssh_target_tests {
    use super::{known_hosts_candidate, parse_ssh_target};

    #[test]
    fn parses_user_host_and_port() {
        assert_eq!(
            parse_ssh_target("debian@192.168.122.45:22"),
            Ok((Some("debian".to_owned()), "192.168.122.45".to_owned(), 22))
        );
        assert_eq!(
            parse_ssh_target("lab-1:2222"),
            Ok((None, "lab-1".to_owned(), 2222))
        );
        assert_eq!(
            parse_ssh_target("debian@host"),
            Ok((Some("debian".to_owned()), "host".to_owned(), 22))
        );
    }

    #[test]
    fn refuses_what_it_cannot_spell_safely() {
        for bad in [
            "",
            "@host",
            "debian@",
            "debian@::1",
            "debian@h:99999",
            "a b@h",
            "-oProxy@h",
            "debian@-oProxy",
        ] {
            assert!(parse_ssh_target(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn known_hosts_spelling_brackets_a_non_default_port() {
        assert_eq!(known_hosts_candidate("h", 22), "h");
        assert_eq!(known_hosts_candidate("h", 2222), "[h]:2222");
    }
}

#[cfg(test)]
mod validator_stage_log_tests {
    use super::tee_validator_output;
    use std::path::PathBuf;
    use std::process::Command;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustynet-validator-stage-log-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// The tee must land BOTH streams plus the naming header in the stage log,
    /// appending (never truncating) what earlier evidence wrote.
    #[test]
    fn tee_captures_both_streams_under_a_header_without_truncating() {
        let dir = temp_dir("capture");
        let log = dir.join("stage.log");
        std::fs::write(&log, "prior evidence\n").expect("seed log");

        let mut first = Command::new("sh");
        first.arg("-c").arg("echo out-line; echo err-line 1>&2");
        tee_validator_output(&mut first, &log, "endpoint-hijack").expect("tee first");
        let status = first.status().expect("run first");
        assert!(status.success(), "the fixture command itself succeeds");

        let mut second = Command::new("sh");
        second.arg("-c").arg("echo second-out");
        tee_validator_output(&mut second, &log, "control-surface").expect("tee second");
        second.status().expect("run second");

        let content = std::fs::read_to_string(&log).expect("read log");
        assert!(
            content.starts_with("prior evidence\n"),
            "append, not truncate"
        );
        assert!(content.contains("-- validator endpoint-hijack --"));
        assert!(content.contains("out-line"));
        assert!(content.contains("err-line"));
        assert!(content.contains("-- validator control-surface --"));
        assert!(content.contains("second-out"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The tee creates the log's parent directory, matching the gate-log
    /// contract: missing directories are made, not fatal.
    #[test]
    fn tee_creates_missing_parent_directories() {
        let dir = temp_dir("parents");
        let log = dir.join("logs").join("nested").join("stage.log");
        let mut command = Command::new("true");
        tee_validator_output(&mut command, &log, "bin").expect("tee creates parents");
        command.status().expect("run");
        assert!(log.is_file(), "the stage log must exist afterwards");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A validator that exits non-zero still writes its output — the capture
    /// must not change the exit status the caller reads (pass criterion
    /// untouched), and a failing sibling is exactly the case the log exists
    /// for (katana-xnet-1271's policy_reject).
    #[test]
    fn tee_keeps_the_exit_status_and_logs_failing_validators_too() {
        let dir = temp_dir("failing");
        let log = dir.join("stage.log");
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg("echo 'error [policy_reject (78)]' 1>&2; exit 78");
        tee_validator_output(&mut command, &log, "endpoint-hijack").expect("tee");
        let status = command.status().expect("run");
        assert_eq!(status.code(), Some(78), "the exit status passes through");
        let content = std::fs::read_to_string(&log).expect("read log");
        assert!(content.contains("policy_reject"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod node_status_capture_tests {
    use super::node_status_remote_argv;
    use crate::ops_live_lab_orchestrator::baseline_status_is_fail_closed;

    /// katana-xnet-1461: the capture ran as the ssh user and could not open
    /// the daemon socket. It must run as root, without a prompt, bounded.
    #[test]
    fn the_status_capture_runs_as_root_without_a_prompt_and_bounded() {
        let argv = node_status_remote_argv("/run/rustynet/rustynetd.sock");
        assert_eq!(&argv[..2], ["sudo", "-n"], "{argv:?}");
        assert_eq!(&argv[2..4], ["timeout", "15"], "{argv:?}");
        assert!(
            argv.contains(&"RUSTYNET_DAEMON_SOCKET=/run/rustynet/rustynetd.sock".to_owned()),
            "{argv:?}"
        );
        assert_eq!(
            &argv[argv.len() - 2..],
            [super::super::REMOTE_RUSTYNET_BIN, "status"],
            "{argv:?}"
        );
    }

    /// The refusal that exposed the defect stays a refusal: the verbatim text
    /// an unprivileged capture produced in katana-xnet-1461 is never a healthy
    /// baseline. The fix is to ask as root, not to accept this answer.
    #[test]
    fn the_unprivileged_capture_text_is_not_a_healthy_baseline() {
        let captured = "error [generic_failure (1)]: daemon unreachable: inspect daemon socket failed (/run/rustynet/rustynetd.sock): Permission denied (os error 13)";
        assert!(baseline_status_is_fail_closed(captured));
        assert!(baseline_status_is_fail_closed(""));
    }
}

#[cfg(test)]
mod stale_report_removal_tests {
    use super::{
        GenerateCrossNetworkRemoteExitReportConfig, LocalScenarioHost, ScenarioHost,
        WriteCrossNetworkSoakMonitorSummaryConfig,
    };
    use std::path::{Path, PathBuf};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustynet-stale-report-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn local() -> LocalScenarioHost {
        LocalScenarioHost::new(std::env::temp_dir())
    }

    /// The point of the method: a leftover report is gone afterwards, and
    /// ONLY that report — the directory's other evidence is not the host's
    /// to touch.
    #[test]
    fn a_leftover_report_is_removed_and_nothing_else_is() {
        let dir = temp_dir("leftover");
        let stale = dir.join("report.json");
        let neighbour = dir.join("trust_summary.txt");
        std::fs::write(&stale, "{\"status\":\"pass\"}").expect("seed stale");
        std::fs::write(&neighbour, "pinned").expect("seed neighbour");

        ScenarioHost::remove_report(&local(), &stale).expect("stale report removed");

        assert!(!stale.exists(), "the stale report must be gone");
        assert_eq!(
            std::fs::read_to_string(&neighbour).expect("neighbour"),
            "pinned"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Nothing to remove is the state being asked for: an artifact directory
    /// without the report (the ordinary first profile) must not fail a stage.
    #[test]
    fn a_report_that_is_already_gone_is_not_a_failure() {
        let dir = temp_dir("absent");
        let absent = dir.join("report.json");

        ScenarioHost::remove_report(&local(), &absent).expect("absent is the goal, not an error");

        assert!(!absent.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A directory where the report should be is not a report, and removing
    /// a directory is not what was asked: the call refuses, the stage fails
    /// closed on it, and the tree stays as it was.
    #[test]
    fn a_directory_in_the_way_is_refused_and_left_alone() {
        let dir = temp_dir("directory");
        let in_the_way = dir.join("report.json");
        std::fs::create_dir(&in_the_way).expect("seed directory");
        std::fs::write(in_the_way.join("keep"), "x").expect("seed content");

        let err = ScenarioHost::remove_report(&local(), &in_the_way)
            .expect_err("a directory is not a removable report");

        assert!(err.contains(&in_the_way.display().to_string()), "{err}");
        assert!(in_the_way.is_dir(), "the directory must still be there");
        assert!(in_the_way.join("keep").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A parent that is a regular file can never hold the report, so the
    /// path cannot be cleared: the host reports that instead of calling the
    /// unremovable "already gone".
    #[cfg(unix)]
    #[test]
    fn a_path_that_cannot_be_cleared_is_refused() {
        let dir = temp_dir("notdir");
        let file = dir.join("file");
        std::fs::write(&file, "x").expect("seed file");
        let under_it = file.join("report.json");

        let err =
            ScenarioHost::remove_report(&local(), &under_it).expect_err("ENOTDIR is not NotFound");

        assert!(err.contains(&under_it.display().to_string()), "{err}");
        assert_eq!(std::fs::read_to_string(&file).expect("file"), "x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `report_exists` follows links, so a leftover symlink to a passing
    /// report elsewhere reads as that report. The link goes; its target is
    /// not the stage's to delete.
    #[cfg(unix)]
    #[test]
    fn a_symlink_is_removed_as_a_link_and_its_target_is_kept() {
        let dir = temp_dir("symlink");
        let target = dir.join("elsewhere.json");
        std::fs::write(&target, "{\"status\":\"pass\"}").expect("seed target");
        let link = dir.join("report.json");
        std::os::unix::fs::symlink(&target, &link).expect("seed symlink");
        assert!(link.is_file(), "sanity: the link reads as the report");

        ScenarioHost::remove_report(&local(), &link).expect("link removed");

        assert!(
            std::fs::symlink_metadata(&link).is_err(),
            "the link must be gone"
        );
        assert!(target.is_file(), "the target is not ours to delete");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A host that cannot remove reports gets no default that pretends
    /// otherwise: it refuses, so a scenario on such a host fails closed
    /// instead of judging whatever report it finds.
    #[test]
    fn a_host_that_cannot_remove_reports_refuses_instead_of_leaving_them() {
        struct NoRemoval;
        impl ScenarioHost for NoRemoval {
            fn run_required_test(&self, _: &str, _: &str, _: &Path) -> Result<bool, String> {
                unreachable!()
            }
            fn run_validator_bin(&self, _: &str, _: &[&str]) -> Result<bool, String> {
                unreachable!()
            }
            fn build_validator_bin(&self, _: &str) -> Result<(), String> {
                unreachable!()
            }
            fn report_exists(&self, _: &Path) -> bool {
                unreachable!()
            }
            fn read_report_status(&self, _: &Path) -> Result<String, String> {
                unreachable!()
            }
            fn read_report_checks(&self, _: &Path, _: &[&str]) -> Result<Vec<String>, String> {
                unreachable!()
            }
            fn write_artifact(&self, _: &Path, _: &str) -> Result<(), String> {
                unreachable!()
            }
            fn write_report(
                &self,
                _: GenerateCrossNetworkRemoteExitReportConfig,
            ) -> Result<(), String> {
                unreachable!()
            }
            fn write_soak_monitor_summary(
                &self,
                _: WriteCrossNetworkSoakMonitorSummaryConfig,
            ) -> Result<(), String> {
                unreachable!()
            }
        }

        let err = ScenarioHost::remove_report(&NoRemoval, Path::new("/reports/stale.json"))
            .expect_err("the default cannot remove anything");

        assert!(err.contains("cannot remove"), "{err}");
        assert!(err.contains("/reports/stale.json"), "{err}");
    }
}

#[cfg(test)]
mod recording_host_report_lifecycle_tests {
    use super::ScenarioHost;
    use super::recording::RecordingHost;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn primary_report() -> PathBuf {
        PathBuf::from(
            "/reports/stage/cross_network_traversal_adversarial_control_surface_report.json",
        )
    }

    /// The mock must model what the stage relies on: a removed report is gone
    /// until a validator run writes it; a run writes exactly its
    /// `--report-path` report plus — only behind `--expected-listener-set` —
    /// the expected-set sibling; a scripted empty list writes nothing.
    #[test]
    fn a_removed_report_exists_again_only_after_a_validator_run_that_writes_it() {
        let primary = primary_report();
        let expected = primary.with_extension("expected_set.json");
        let host = RecordingHost {
            existing_reports: vec![primary.clone(), expected.clone()],
            ..RecordingHost::default()
        };
        assert!(host.report_exists(&primary) && host.report_exists(&expected));

        ScenarioHost::remove_report(&host, &primary).expect("remove");
        ScenarioHost::remove_report(&host, &expected).expect("remove");
        assert!(!host.report_exists(&primary));
        assert!(!host.report_exists(&expected));

        // An old binary: honours --report-path, not the flag.
        ScenarioHost::run_validator_bin(
            &host,
            "bin",
            &["--report-path", primary.to_str().expect("utf-8 path")],
        )
        .expect("run");
        assert!(host.report_exists(&primary), "the primary is written again");
        assert!(
            !host.report_exists(&expected),
            "the expected-set report is not: the flag was not given"
        );

        // The same run WITH the flag writes the sibling as well.
        ScenarioHost::remove_report(&host, &primary).expect("remove again");
        ScenarioHost::run_validator_bin(
            &host,
            "bin",
            &[
                "--expected-listener-set",
                "--report-path",
                primary.to_str().expect("utf-8 path"),
            ],
        )
        .expect("run");
        assert!(host.report_exists(&primary) && host.report_exists(&expected));

        // A validator scripted to have written nothing puts nothing back.
        let silent = RecordingHost {
            existing_reports: vec![primary.clone(), expected.clone()],
            validator_written_reports: [("bin".to_owned(), Vec::new())]
                .into_iter()
                .collect::<BTreeMap<_, _>>(),
            ..RecordingHost::default()
        };
        ScenarioHost::remove_report(&silent, &primary).expect("remove");
        ScenarioHost::remove_report(&silent, &expected).expect("remove");
        ScenarioHost::run_validator_bin(
            &silent,
            "bin",
            &[
                "--expected-listener-set",
                "--report-path",
                primary.to_str().expect("utf-8 path"),
            ],
        )
        .expect("run");
        assert!(!silent.report_exists(&primary));
        assert!(!silent.report_exists(&expected));
    }

    /// A removal that fails changes nothing and says so, so the stage's
    /// refusal on it is a refusal about a report that is still there.
    #[test]
    fn a_failed_removal_leaves_the_report_in_place_and_says_so() {
        let primary = primary_report();
        let host = RecordingHost {
            existing_reports: vec![primary.clone()],
            report_remove_errors: vec![primary.clone()],
            ..RecordingHost::default()
        };

        let err = ScenarioHost::remove_report(&host, &primary).expect_err("scripted failure");

        assert!(err.contains(&primary.display().to_string()), "{err}");
        assert!(
            host.report_exists(&primary),
            "a report that could not be removed still exists"
        );
    }
}
