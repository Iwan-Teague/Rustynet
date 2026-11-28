#![forbid(unsafe_code)]
#![recursion_limit = "512"]
// Track B Phase 28 transition: this binary still drives the deprecated
// `capture_root` shim (mirroring the daemon-fault template). Phase 29
// rewrites every chaos bin onto the new `RemoteShellHost` trait. Allow
// the deprecation lint until then so `-D warnings` stays green.
#![allow(deprecated)]

mod live_chaos_support;
mod live_lab_bin_support;

use std::env;
use std::path::{Path, PathBuf};

use live_chaos_support::{ChaosConfig, ChaosStage, git_head_commit, repo_root, run_category};
use live_lab_bin_support::{
    Logger, REMOTE_RUSTYNET_BIN, capture_root, ensure_pinned_known_hosts_file, ensure_safe_token,
    load_home_known_hosts_path, shell_quote, unix_now, verify_sudo, wait_for_daemon_socket,
    write_file,
};
use serde_json::{Value, json};

const CATEGORY: &str = "chaos_crash_recovery";
const DEFAULT_SOCKET_PATH: &str = "/run/rustynet/rustynetd.sock";
const DEFAULT_SERVICE_NAME: &str = "rustynetd.service";
// REVIEW(W5-B): These daemon-state paths are the Linux defaults taken
// from `live_lab_bin_support::assignment_bundle_path_for_platform` /
// `assignment_watermark_path_for_platform` and `crates/rustynetd/src/
// fetcher.rs` (WatermarkStore line format `assignment=<u64>`). The
// keystore directory `/var/lib/rustynet/keys` is taken from
// `collect_pubkey_hex` in the shared support module. All three are
// overridable on the CLI so a relocated lab layout can still run; flag
// for the reviewer to confirm against the live install layout.
const DEFAULT_BUNDLE_PATH: &str = "/var/lib/rustynet/rustynetd.assignment";
const DEFAULT_WATERMARK_PATH: &str = "/var/lib/rustynet/rustynetd.assignment.watermark";
const DEFAULT_KEYSTORE_DIR: &str = "/var/lib/rustynet/keys";
// The OS-managed WireGuard interface the daemon programs (crates/rustynetd/
// src/daemon.rs DEFAULT_WG_INTERFACE; same constant as the LAN-toggle stage's
// TUNNEL_IFACE). Overridable with --wg-interface for a relocated layout.
const DEFAULT_WG_INTERFACE: &str = "rustynet0";
const DEFAULT_RECOVERY_DEADLINE_SECS: u64 = 90;
const MAX_RECOVERY_DEADLINE_SECS: u64 = 90;
const DEFAULT_CRASH_ITERATIONS: u64 = 12;
const MAX_CRASH_ITERATIONS: u64 = 50;
// Vestigial bundle-type label: the remote script still assigns
// `watermark_key`, but the daemon's version=2 watermark file has NO
// per-bundle-type key. read_watermark validates the four-key F1 format
// (version / generated_at_unix / nonce / payload_digest_sha256) instead.
const WATERMARK_BUNDLE_TYPE: &str = "assignment";

fn crash_recovery_stages() -> Vec<ChaosStage> {
    vec![
        ChaosStage {
            name: "chaos_crash_during_membership_apply",
            fault: "crash daemon between verified update and membership apply",
            pass_criterion: "snapshot rolls back to prior valid state or completes atomically",
            recovery_deadline_secs: DEFAULT_RECOVERY_DEADLINE_SECS,
        },
        ChaosStage {
            name: "chaos_crash_during_tunnel_setup",
            fault: "crash after tunnel interface creation before route install",
            pass_criterion: "next reconcile cleans partial interface and killswitch holds during gap",
            recovery_deadline_secs: DEFAULT_RECOVERY_DEADLINE_SECS,
        },
        ChaosStage {
            name: "chaos_crash_during_bundle_write",
            fault: "crash during signed bundle atomic publish",
            pass_criterion: "atomic rename leaves pre-write or post-write state only",
            recovery_deadline_secs: DEFAULT_RECOVERY_DEADLINE_SECS,
        },
    ]
}

/// Which trust-state PERSISTENCE boundary the harness injects the
/// `kill -9` against. Each maps onto one declared `ChaosStage`. All three
/// drive the SAME kill-on-fsync loop and the SAME atomic-recovery
/// assertion: the remote script only prints the boundary's name. A live run
/// is therefore refused for every boundary but `BundleWrite`
/// ([`require_live_injection_point`]): the others would report their own
/// stage as passed after exercising the bundle-write loop. Defaults
/// to `BundleWrite` (the release-blocking torn-bundle / watermark-
/// downgrade boundary) so a caller that omits `--persistence-boundary`
/// exercises the most dangerous case.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum PersistenceBoundary {
    /// Crash between a verified membership update and its on-disk apply
    /// (stages[0]). Inspects the bundle file for atomic old-or-new.
    MembershipApply,
    /// Crash after tunnel-interface creation, before route install
    /// (stages[1]). Inspects the bundle file the reconcile re-derives
    /// from; killswitch must hold across the gap.
    TunnelSetup,
    /// Crash during the signed-bundle atomic publish (stages[2]). The
    /// release-blocking boundary: the watermark must NEVER regress and a
    /// truncated/partial bundle must be rejected on restart.
    #[default]
    BundleWrite,
}

impl PersistenceBoundary {
    /// Index into [`crash_recovery_stages`] that this boundary proves.
    fn stage_index(self) -> usize {
        match self {
            PersistenceBoundary::MembershipApply => 0,
            PersistenceBoundary::TunnelSetup => 1,
            PersistenceBoundary::BundleWrite => 2,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            PersistenceBoundary::MembershipApply => "membership-apply",
            PersistenceBoundary::TunnelSetup => "tunnel-setup",
            PersistenceBoundary::BundleWrite => "bundle-write",
        }
    }
}

/// Map the `--persistence-boundary` argument onto [`PersistenceBoundary`],
/// rejecting any unknown value so a typo can never silently fall back to
/// a different (less dangerous) boundary.
fn parse_persistence_boundary(value: &str) -> Result<PersistenceBoundary, String> {
    match value {
        "membership-apply" => Ok(PersistenceBoundary::MembershipApply),
        "tunnel-setup" => Ok(PersistenceBoundary::TunnelSetup),
        "bundle-write" => Ok(PersistenceBoundary::BundleWrite),
        other => Err(format!(
            "invalid --persistence-boundary: {other} (expected one of: membership-apply, tunnel-setup, bundle-write)"
        )),
    }
}

#[derive(Clone, Debug)]
struct Config {
    report_path: PathBuf,
    log_path: PathBuf,
    git_commit: String,
    dry_run: bool,
    target_host: Option<String>,
    ssh_identity_file: Option<PathBuf>,
    known_hosts_file: Option<PathBuf>,
    socket_path: String,
    service_name: String,
    bundle_path: String,
    watermark_path: String,
    keystore_dir: String,
    wg_interface: String,
    recovery_deadline_secs: u64,
    crash_iterations: u64,
    boundary: PersistenceBoundary,
}

impl Config {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let root = repo_root()?;
        let mut config = Self {
            report_path: root.join(format!("artifacts/phase10/{CATEGORY}_report.json")),
            log_path: root.join(format!("artifacts/phase10/source/{CATEGORY}.log")),
            git_commit: env::var("RUSTYNET_EXPECTED_GIT_COMMIT")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| git_head_commit(&root)),
            dry_run: false,
            target_host: None,
            ssh_identity_file: None,
            known_hosts_file: None,
            socket_path: DEFAULT_SOCKET_PATH.to_owned(),
            service_name: DEFAULT_SERVICE_NAME.to_owned(),
            bundle_path: DEFAULT_BUNDLE_PATH.to_owned(),
            watermark_path: DEFAULT_WATERMARK_PATH.to_owned(),
            keystore_dir: DEFAULT_KEYSTORE_DIR.to_owned(),
            wg_interface: DEFAULT_WG_INTERFACE.to_owned(),
            recovery_deadline_secs: DEFAULT_RECOVERY_DEADLINE_SECS,
            crash_iterations: DEFAULT_CRASH_ITERATIONS,
            boundary: PersistenceBoundary::default(),
        };

        let args = args.into_iter().collect::<Vec<_>>();
        let mut idx = 0usize;
        while idx < args.len() {
            match args[idx].as_str() {
                "--dry-run" => config.dry_run = true,
                "--report-path" => {
                    idx += 1;
                    config.report_path =
                        PathBuf::from(required_value(&args, idx, "--report-path")?);
                }
                "--log-path" => {
                    idx += 1;
                    config.log_path = PathBuf::from(required_value(&args, idx, "--log-path")?);
                }
                "--git-commit" => {
                    idx += 1;
                    config.git_commit = required_value(&args, idx, "--git-commit")?;
                }
                "--target-host" | "--exit-host" => {
                    idx += 1;
                    config.target_host = Some(required_value(&args, idx, "--target-host")?);
                }
                "--ssh-identity-file" => {
                    idx += 1;
                    config.ssh_identity_file = Some(PathBuf::from(required_value(
                        &args,
                        idx,
                        "--ssh-identity-file",
                    )?));
                }
                "--known-hosts-file" | "--known-hosts" => {
                    idx += 1;
                    config.known_hosts_file = Some(PathBuf::from(required_value(
                        &args,
                        idx,
                        "--known-hosts-file",
                    )?));
                }
                "--socket-path" => {
                    idx += 1;
                    config.socket_path = required_value(&args, idx, "--socket-path")?;
                }
                "--service-name" => {
                    idx += 1;
                    config.service_name = required_value(&args, idx, "--service-name")?;
                }
                "--bundle-path" => {
                    idx += 1;
                    config.bundle_path = required_value(&args, idx, "--bundle-path")?;
                }
                "--watermark-path" => {
                    idx += 1;
                    config.watermark_path = required_value(&args, idx, "--watermark-path")?;
                }
                "--keystore-dir" => {
                    idx += 1;
                    config.keystore_dir = required_value(&args, idx, "--keystore-dir")?;
                }
                "--wg-interface" => {
                    idx += 1;
                    config.wg_interface = required_value(&args, idx, "--wg-interface")?;
                }
                "--recovery-deadline-secs" => {
                    idx += 1;
                    config.recovery_deadline_secs =
                        required_value(&args, idx, "--recovery-deadline-secs")?
                            .parse::<u64>()
                            .map_err(|err| format!("invalid --recovery-deadline-secs: {err}"))?;
                }
                "--crash-iterations" => {
                    idx += 1;
                    config.crash_iterations = required_value(&args, idx, "--crash-iterations")?
                        .parse::<u64>()
                        .map_err(|err| format!("invalid --crash-iterations: {err}"))?;
                }
                "--persistence-boundary" => {
                    idx += 1;
                    config.boundary = parse_persistence_boundary(&required_value(
                        &args,
                        idx,
                        "--persistence-boundary",
                    )?)?;
                }
                "-h" | "--help" => {
                    print_usage();
                    std::process::exit(0);
                }
                other => {
                    print_usage();
                    return Err(format!("unknown argument: {other}"));
                }
            }
            idx += 1;
        }

        config.validate()?;
        Ok(config)
    }

    fn validate(&mut self) -> Result<(), String> {
        ensure_safe_token("socket path", &self.socket_path)?;
        ensure_safe_token("service name", &self.service_name)?;
        ensure_safe_token("bundle path", &self.bundle_path)?;
        ensure_safe_token("watermark path", &self.watermark_path)?;
        ensure_safe_token("keystore dir", &self.keystore_dir)?;
        ensure_safe_token("wg interface", &self.wg_interface)?;
        if self.recovery_deadline_secs == 0
            || self.recovery_deadline_secs > MAX_RECOVERY_DEADLINE_SECS
        {
            return Err(format!(
                "recovery deadline must be 1..={MAX_RECOVERY_DEADLINE_SECS} seconds"
            ));
        }
        if self.crash_iterations == 0 || self.crash_iterations > MAX_CRASH_ITERATIONS {
            return Err(format!(
                "crash iterations must be 1..={MAX_CRASH_ITERATIONS}"
            ));
        }
        if self.dry_run {
            return Ok(());
        }
        let Some(target_host) = self.target_host.as_deref() else {
            return Err("--target-host is required unless --dry-run is set".to_owned());
        };
        ensure_safe_token("target host", target_host)?;
        let Some(identity) = self.ssh_identity_file.as_deref() else {
            return Err("--ssh-identity-file is required unless --dry-run is set".to_owned());
        };
        if !identity.is_file() {
            return Err(format!("identity file not found: {}", identity.display()));
        }
        if self.known_hosts_file.is_none() {
            self.known_hosts_file = Some(load_home_known_hosts_path()?);
        }
        let known_hosts = self
            .known_hosts_file
            .as_deref()
            .ok_or_else(|| "known_hosts file is required".to_owned())?;
        ensure_pinned_known_hosts_file(known_hosts)?;
        Ok(())
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let config = Config::parse(env::args().skip(1))?;
    if config.dry_run {
        return run_category(ChaosConfig {
            category: CATEGORY,
            report_path: config.report_path,
            log_path: config.log_path,
            dry_run: true,
            git_commit: config.git_commit,
            stages: crash_recovery_stages(),
        });
    }

    let mut logger = Logger::new(&config.log_path)?;
    logger.line("[chaos-crash-recovery] starting live crash-recovery fault injection")?;
    let report = run_live_crash_recovery(&config, &mut logger)?;
    write_file(
        &config.report_path,
        &serde_json::to_string_pretty(&report)
            .map_err(|err| format!("serialise crash recovery report failed: {err}"))?,
    )?;
    logger.line(
        format!(
            "[chaos-crash-recovery] report written to {}",
            config.report_path.display()
        )
        .as_str(),
    )?;

    if report
        .get("overall_status")
        .and_then(Value::as_str)
        .is_some_and(|status| status == "pass")
    {
        Ok(())
    } else {
        Err("crash recovery chaos stage failed".to_owned())
    }
}

/// The live slice injects at ONE point: a kill loop during an assignment
/// refresh, inspecting the signed bundle and its watermark. That is the
/// `bundle-write` boundary. `membership-apply` and `tunnel-setup` have no
/// injection point of their own yet (the remote script differs only in the
/// label it prints), so a live run for them would mark
/// `chaos_crash_during_membership_apply` or `chaos_crash_during_tunnel_setup`
/// as passed on evidence from the bundle-write loop. Refuse instead; the two
/// stages stay `skipped` / "not implemented" in every report until a real
/// injection point exists for each.
fn require_live_injection_point(boundary: PersistenceBoundary) -> Result<(), String> {
    match boundary {
        PersistenceBoundary::BundleWrite => Ok(()),
        PersistenceBoundary::MembershipApply | PersistenceBoundary::TunnelSetup => Err(format!(
            "--persistence-boundary {} has no live injection point of its own (the live slice \
             only injects at bundle-write); refusing to report that stage as exercised",
            boundary.as_str()
        )),
    }
}

fn run_live_crash_recovery(config: &Config, logger: &mut Logger) -> Result<Value, String> {
    require_live_injection_point(config.boundary)?;
    let target = required_option(config.target_host.as_deref(), "--target-host")?;
    let identity = required_path(config.ssh_identity_file.as_deref(), "--ssh-identity-file")?;
    let known_hosts = required_path(config.known_hosts_file.as_deref(), "--known-hosts-file")?;

    logger.line("[chaos-crash-recovery] verifying sudo and baseline daemon socket")?;
    verify_sudo(identity, known_hosts, target)?;
    wait_for_daemon_socket(identity, known_hosts, target, &config.socket_path, 10, 2)?;

    logger.line(
        format!(
            "[chaos-crash-recovery] injecting kill -9 at persistence boundary {}",
            config.boundary.as_str()
        )
        .as_str(),
    )?;
    let fault_script = render_remote_crash_script(config);
    let output = capture_root(identity, known_hosts, target, &fault_script)?;
    logger.block(output.as_str())?;

    let observation = CrashStageObservation::parse(&output)?;
    Ok(render_live_report(config, &observation))
}

/// Remote kill-on-fsync injection script. Mirrors the daemon-fault
/// template's prologue (mktemp work_dir, `trap cleanup EXIT HUP INT TERM`
/// registered BEFORE the fault so the daemon is never left dead on any
/// abort path — including the SSH session dying, where a POSIX shell may
/// not run an EXIT-only trap; `teardown_registered_before_fault` marker,
/// preflight that the service is active + socket present). Divergences vs the daemon-fault path:
///   * NO tcpdump leak capture — this boundary asserts on-disk trust-state
///     atomicity, not plaintext egress; the leak check is not-applicable.
///   * The fault is a TIGHT `kill -9` LOOP (kill -> bounded restart-wait ->
///     re-kill) timed to land mid trust-state write (kill-on-fsync style,
///     research F17/F18), driving an assignment refresh between kills so a
///     bundle/watermark write is in flight when SIGKILL arrives.
///   * It records the watermark BEFORE the loop and AFTER recovery, and
///     records whether the on-disk bundle is present / parseable / non-empty
///     so the Rust side can prove atomic old-or-new and no watermark
///     downgrade.
fn render_remote_crash_script(config: &Config) -> String {
    let remote_rustynet_bin = shell_quote(REMOTE_RUSTYNET_BIN);
    let service = shell_quote(&config.service_name);
    let socket_path = shell_quote(&config.socket_path);
    let bundle_path = shell_quote(&config.bundle_path);
    let watermark_path = shell_quote(&config.watermark_path);
    let keystore_dir = shell_quote(&config.keystore_dir);
    let wg_interface = shell_quote(&config.wg_interface);
    let watermark_key = shell_quote(WATERMARK_BUNDLE_TYPE);
    let deadline = config.recovery_deadline_secs;
    let iterations = config.crash_iterations;
    let boundary = shell_quote(config.boundary.as_str());

    // The remote helper emits `key=value` lines parsed by
    // CrashStageObservation::parse. read_watermark prints the daemon's
    // (generated_at_unix, nonce) pair as `<gen>:<nonce>`, or `absent` /
    // `unreadable` for the strict four-key version=2 watermark file (F1);
    // classify_bundle classifies the bundle file as absent|empty|present;
    // bundle_parse_ok proves it still parses as a signed bundle (a torn
    // write would leave a half-line that fails the `version=1` + trailing
    // `signature=` shape check) — a truncated bundle MUST be rejected, not
    // silently treated as valid.
    format!(
        r#"set -eu
# RSA-0080: a non-login shell omits the sbin directories where ip/systemctl live.
PATH="/usr/local/sbin:/usr/sbin:/sbin:${{PATH:-/usr/local/bin:/usr/bin:/bin}}"; export PATH
service={service}
socket_path={socket_path}
bundle_path={bundle_path}
watermark_path={watermark_path}
keystore_dir={keystore_dir}
wg_interface={wg_interface}
watermark_key={watermark_key}
boundary={boundary}
deadline={deadline}
iterations={iterations}
work_dir="$(mktemp -d /tmp/rustynet-chaos-crash-recovery.XXXXXX)"
cleanup() {{
  # The kill loop trips the unit's start limiter once >= StartLimitBurst
  # kills accumulate; clear it or this teardown start is refused and the
  # exit stays down for every later stage (live 2026-09-10, lenovo-bot).
  systemctl reset-failed "$service" >/dev/null 2>&1 || true
  systemctl start "$service" >/dev/null 2>&1 || true
  rm -rf "$work_dir"
}}
trap cleanup EXIT HUP INT TERM
printf 'teardown_registered_before_fault=true\n'
command -v systemctl >/dev/null 2>&1 || {{ printf 'missing_systemctl=true\n'; exit 1; }}
systemctl is-active --quiet "$service" || {{ printf 'baseline_service_active=false\n'; exit 1; }}
test -S "$socket_path" || {{ printf 'baseline_socket_present=false\n'; exit 1; }}

read_watermark() {{
  if [ ! -e "$watermark_path" ]; then
    printf 'absent'
    return 0
  fi
  wm_lines="$(wc -l < "$watermark_path" 2>/dev/null | tr -d '[:space:]')" || wm_lines=""
  if [ "$wm_lines" != "4" ]; then
    printf 'unreadable'
    return 0
  fi
  wm_pair="$(awk '
    BEGIN {{ bad = 0; n = 0; cr = sprintf("%c", 13) }}
    {{
      n++
      if (index($0, cr) > 0) bad = 1
      eq = index($0, "=")
      if (eq == 0) {{ bad = 1; next }}
      key = substr($0, 1, eq - 1)
      val = substr($0, eq + 1)
      if (key in seen) bad = 1
      seen[key] = 1
      if (key == "version") {{
        if (val != "2") bad = 1
      }} else if (key == "generated_at_unix" || key == "nonce") {{
        if (val !~ /^[0-9][0-9]*$/ || length(val) > 20) bad = 1
        pair[key] = val
      }} else if (key == "payload_digest_sha256") {{
        if (val !~ /^[0-9a-fA-F][0-9a-fA-F]*$/ || length(val) != 64) bad = 1
      }} else {{
        bad = 1
      }}
    }}
    END {{
      if (bad || n != 4) {{ print "unreadable"; exit }}
      if (!("version" in seen) || !("generated_at_unix" in seen) || !("nonce" in seen) || !("payload_digest_sha256" in seen)) {{ print "unreadable"; exit }}
      print pair["generated_at_unix"] ":" pair["nonce"]
    }}
  ' "$watermark_path" 2>/dev/null)" || wm_pair=""
  case "$wm_pair" in
    *:*) printf '%s' "$wm_pair" ;;
    *) printf 'unreadable' ;;
  esac
}}

classify_bundle() {{
  if [ ! -e "$bundle_path" ]; then
    printf 'absent'
  elif [ ! -s "$bundle_path" ]; then
    printf 'empty'
  else
    printf 'present'
  fi
}}

# A signed bundle persisted by the daemon starts with `version=1` and ends
# with a `signature=` line (see crates/rustynetd/src/fetcher.rs bundle
# parse). A torn atomic publish leaves either a missing header or a missing
# trailing signature line; either MUST be rejected on restart. `absent` is
# a valid (pre-write) atomic state, so it parses-ok by definition.
bundle_parse_ok() {{
  if [ ! -e "$bundle_path" ]; then
    printf 'true'
    return
  fi
  if [ ! -s "$bundle_path" ]; then
    printf 'false'
    return
  fi
  head_ok=false
  sig_ok=false
  if head -n 1 "$bundle_path" 2>/dev/null | grep -q '^version=1$'; then head_ok=true; fi
  if grep -q '^signature=' "$bundle_path" 2>/dev/null; then sig_ok=true; fi
  if [ "$head_ok" = true ] && [ "$sig_ok" = true ]; then
    printf 'true'
  else
    printf 'false'
  fi
}}

# Keystore residue check: a crash mid keystore write must never leave a
# zero-length private key file (that would be a torn key write). Report the
# count of empty regular files under the keystore dir.
keystore_empty_files() {{
  if [ -d "$keystore_dir" ]; then
    find "$keystore_dir" -maxdepth 1 -type f -empty 2>/dev/null | wc -l | tr -d '[:space:]'
  else
    printf '0'
  fi
}}

watermark_before="$(read_watermark)"
case "$watermark_before" in
  *:*)
    watermark_gen_before="${{watermark_before%%:*}}"
    watermark_nonce_before="${{watermark_before##*:}}"
    ;;
  *)
    watermark_gen_before="$watermark_before"
    watermark_nonce_before="$watermark_before"
    ;;
esac
bundle_before="$(classify_bundle)"
printf 'persistence_boundary=%s\n' "$boundary"
printf 'watermark_before=%s\n' "$watermark_gen_before"
printf 'watermark_nonce_before=%s\n' "$watermark_nonce_before"
printf 'bundle_before=%s\n' "$bundle_before"

start_unix="$(date +%s)"
printf 'fault_signal=KILL\n'
printf 'crash_iterations=%s\n' "$iterations"
# Tight kill-on-fsync loop: nudge the daemon into a trust-state write
# (systemctl reload re-reads signed state / triggers a reconcile+refresh),
# then SIGKILL it almost immediately so the write is interrupted in flight.
i=0
killed=0
resets=0
reload_ok=0
hup_kicks=0
while [ "$i" -lt "$iterations" ]; do
  # The unit carries StartLimitBurst=5/60s (pinned by service_hardening);
  # a tight kill loop trips systemd's rate limiter, which would otherwise
  # be what this stage measures instead of the daemon's own recovery. Clear
  # it per iteration and report how often it would have engaged.
  if systemctl reset-failed "$service" >/dev/null 2>&1; then resets="$(( resets + 1 ))"; fi
  systemctl start "$service" >/dev/null 2>&1 || true
  # Best-effort kick to drive a fresh trust-state apply; ignore failure so
  # the loop still SIGKILLs even if reload is unsupported.
  if systemctl reload "$service" >/dev/null 2>&1; then
    reload_ok="$(( reload_ok + 1 ))"
  else
    systemctl kill -s HUP "$service" >/dev/null 2>&1 || true
    hup_kicks="$(( hup_kicks + 1 ))"
  fi
  systemctl kill -s KILL "$service" >/dev/null 2>&1 || true
  killed="$(( killed + 1 ))"
  i="$(( i + 1 ))"
done
printf 'observed_kill_count=%s\n' "$killed"
printf 'reload_kick_ok=%s\n' "$reload_ok"
printf 'hup_fallback_kicks=%s\n' "$hup_kicks"

# Restart and wait for atomic recovery within the deadline (clear the
# start-limit state left by the final kill first, same rationale as above).
if systemctl reset-failed "$service" >/dev/null 2>&1; then resets="$(( resets + 1 ))"; fi
printf 'start_limit_resets=%s\n' "$resets"
systemctl start "$service" >/dev/null 2>&1 || true
recovered=false
end_unix="$((start_unix + deadline))"
while [ "$(date +%s)" -le "$end_unix" ]; do
  if systemctl is-active --quiet "$service" && [ -S "$socket_path" ]; then
    recovered=true
    break
  fi
  sleep 1
done
measured_recovery_secs="$(( $(date +%s) - start_unix ))"

watermark_after="$(read_watermark)"
case "$watermark_after" in
  *:*)
    watermark_gen_after="${{watermark_after%%:*}}"
    watermark_nonce_after="${{watermark_after##*:}}"
    ;;
  *)
    watermark_gen_after="$watermark_after"
    watermark_nonce_after="$watermark_after"
    ;;
esac
bundle_after="$(classify_bundle)"
bundle_parse_after="$(bundle_parse_ok)"
keystore_empty_after="$(keystore_empty_files)"

# Capture the daemon's single-line status AND the OS WireGuard interface's
# per-peer latest-handshake timestamps (`wg show <iface> latest-handshakes`;
# the whole script runs as root via capture_root's `sudo -n sh -lc`). The
# Rust side then applies a deterministic criterion mirroring the harness
# standard (role_validation/mesh_status.rs): the status half requires
# bootstrap_error=none, restricted_safe_mode=false, at least one managed
# peer, path_live_peer_count >= managed peer count (a partial mesh is not
# convergence), path_programmed_peer_count >= 1 and a fresh daemon-reported
# path_latest_live_handshake_unix (at/after recovery start, not future-
# dated, at most 180 s old — peers rekey every ~120-180 s). The old
# path_live_proven=true requirement was a phase lottery — it demands every
# peer be fresh within a 30 s window at ONE sampling instant while peers
# only rekey every ~120 s (triage: out/rustynet-b76-u32-crash-recovery-
# triage/REPORT.md). Peer-liveness is then proven on the basis the backend
# exposes: ONLY on the userspace-shared transport
# (transport_socket_identity_state EXACTLY
# authoritative_backend_shared_transport, daemon.rs:7311-7323) the kernel
# interface lists NONE of the daemon's peers, so `wg show` returns empty on
# every poll (katana-xnet-116 and -124: DataplaneApplied,
# path_live_peer_count=2, wg sample "0 ") and the daemon status IS the
# liveness evidence. EVERY other state keeps the wg half mandatory —
# blocked_backend_opaque_socket is the KERNEL backend (its blocker is set
# unconditionally by the kernel command adapters,
# backend-wireguard/linux_command.rs:623-627, macos_command.rs:687-691,
# windows_command.rs:724-728) and there every peer listed by wg show must
# show a post-crash rekey instead, so a dead peer still fails at the
# deadline; not_required, the unavailable state, a missing/unknown/truncated
# value are all treated as wg-mandatory too (fail closed). All status
# checks are order-independent awk lookups (the
# real line puts restricted_safe_mode/bootstrap_error BEFORE the path_*
# fields). The wg rekey condition is monotone (timestamps only advance) and
# the status half is recomputed every poll, so the loop breaks as soon as
# the full criterion first holds.
# wg_peer_handshakes format: "<count> <peer>:<epoch> ..." (count first so
# a silently-dropped or duplicated line is detectable = fail closed).
# poll_now_unix is the poller's own clock at the final poll; the Rust side
# checks the daemon-reported handshake against it (a clock far in the
# future or past must not launder a stale "live" count).
mesh_status_line=""
mesh_poll_secs=0
recovery_start_unix="$start_unix"
wg_interface_present=false
wg_peer_handshakes="0 "
poll_now_unix=0
mesh_loop_converged=false
if [ "$recovered" = true ]; then
  # Recovery (active unit + socket) precedes mesh convergence by seconds:
  # re-handshake, signed-state apply, path proof. Poll the status line and
  # the wg per-peer handshakes until the status half holds AND peer
  # liveness is proven on the backend's basis (ONLY the exact
  # userspace-shared transport state authoritative_backend_shared_transport:
  # the status itself; EVERY other state — kernel backend and unknown —
  # every peer rekeyed since recovery_start_unix), bounded by the same
  # deadline, instead of
  # sampling the instant the socket appears (live 2026-09-11: recovered in
  # 8 s, sampled unconverged, stage failed). Peers rekey every ~120 s
  # (REKEY_AFTER_TIME) and the OS interface preserves pre-crash rekey
  # phase across the daemon restart, so within three deadlines (270 s at
  # the 90 s default) a healthy mesh rekeys every peer deterministically
  # while a dead peer never does (fail closed at the deadline).
  mesh_end_unix="$((start_unix + deadline * 3))"
  while :; do
    poll_now_unix="$(date +%s)"
    status_all="$(env RUSTYNET_DAEMON_SOCKET="$socket_path" {remote_rustynet_bin} status 2>/dev/null | tr '\n' ' ' || true)"
    # Cap the captured line (64 KiB, real lines are ~2 kB) and NEVER cut
    # mid-value: a truncation inside `transport_socket_identity_state=...`
    # must not forge or half-read a state token. If the cap was hit, cut
    # back to the last space (field boundary) so every remaining token is
    # complete; fields dropped entirely are simply absent, which the
    # evaluators fail closed on.
    mesh_status_line="$(printf '%s' "$status_all" | head -c 65536 || true)"
    if [ "$(printf '%s' "$mesh_status_line" | wc -c)" -ge 65536 ]; then
      mesh_status_line="$(printf '%s' "$mesh_status_line" | awk '{{
        n = length($0)
        cut = 0
        for (i = n; i > 0; i--) if (substr($0, i, 1) == " ") {{ cut = i - 1; break }}
        printf "%s", substr($0, 1, cut)
      }}')"
    fi
    if [ -d "/sys/class/net/$wg_interface" ]; then wg_interface_present=true; fi
    wg_raw="$(wg show "$wg_interface" latest-handshakes 2>/dev/null || true)"
    wg_peer_handshakes="$(printf '%s\n' "$wg_raw" | awk '{{ if (NF == 0) next; gsub(/\t/, ":"); n++; if (n > 1) pairs = pairs " "; pairs = pairs $0 }} END {{ printf "%d %s", n, pairs }}')"
    wg_rekeyed="$(printf '%s\n' "$wg_raw" | awk -v start="$start_unix" '{{ if (NF == 0) next; n++; line = $0; gsub(/\t/, ":", line); split(line, p, ":"); if (p[1] == "" || p[3] != "" || p[2] !~ /^[0-9]+$/) bad = 1; else if (p[2] + 0 < start + 0) stale = 1 }} END {{ if (n > 0 && !bad && !stale) printf "true"; else printf "false" }}')"
    status_half="$(printf '%s\n' "$mesh_status_line" | awk -v now="$poll_now_unix" -v start="$start_unix" '
      function val(line, key,   i, n, tok, eq) {{
        n = split(line, toks, " ")
        for (i = 1; i <= n; i++) {{
          tok = toks[i]
          eq = index(tok, "=")
          if (eq > 1 && substr(tok, 1, eq - 1) == key) return substr(tok, eq + 1)
        }}
        return ""
      }}
      {{
        ok = 1
        mcount = 0
        if (val($0, "bootstrap_error") != "none") ok = 0
        if (val($0, "restricted_safe_mode") != "false") ok = 0
        if (val($0, "transport_socket_identity_state") == "") ok = 0
        managed = val($0, "managed_peer_endpoints")
        if (managed == "" || managed == "none") {{
          ok = 0
        }} else {{
          mcount = split(managed, parts, /\+/)
          for (j = 1; j <= mcount; j++) if (parts[j] == "") ok = 0
        }}
        live = val($0, "path_live_peer_count")
        if (live !~ /^[0-9]+$/) ok = 0
        else if (live + 0 < mcount) ok = 0
        programmed = val($0, "path_programmed_peer_count")
        if (programmed !~ /^[0-9]+$/ || programmed + 0 < 1) ok = 0
        hs = val($0, "path_latest_live_handshake_unix")
        if (hs !~ /^[0-9]+$/ || hs + 0 < 1) ok = 0
        else {{
          if (hs + 0 < start + 0) ok = 0
          if (hs + 0 > now + 0) ok = 0
          if (now + 0 - hs + 0 > 180) ok = 0
        }}
        if (ok) printf "true"; else printf "false"
      }}')"
    shared_basis="$(printf '%s\n' "$mesh_status_line" | awk '
      {{
        n = split($0, toks, " ")
        state = ""
        for (i = 1; i <= n; i++) {{
          eq = index(toks[i], "=")
          if (eq > 1 && substr(toks[i], 1, eq - 1) == "transport_socket_identity_state") state = substr(toks[i], eq + 1)
        }}
        if (state == "authoritative_backend_shared_transport") printf "true"; else printf "false"
      }}')"
    if [ "$status_half" = true ] && {{ [ "$shared_basis" = true ] || {{ [ "$wg_interface_present" = true ] && [ "$wg_rekeyed" = true ]; }}; }}; then
      # The loop may stop on the status half alone (shared transport), but the
      # stage verdict also needs the OS interface (see `mesh_recovered`), so a
      # missing interface is NOT converged for the diagnostics either.
      if [ "$wg_interface_present" = true ]; then mesh_loop_converged=true; fi
      break
    fi
    [ "$(date +%s)" -ge "$mesh_end_unix" ] && break
    sleep 2
  done
  mesh_poll_secs="$(( $(date +%s) - start_unix ))"
fi

# Diagnostics for an UNCONVERGED recovery only (the loop never saw the full
# criterion, or the daemon never recovered at all). Live 2026-11-15
# (katana-xnet-1491): `recovered` was true after 1 s, then no parsable status
# for 270 s, and nothing on the target said why. These reads are read-only,
# run only on the failure path, change no verdict, and are capped (each read
# at 20 s where `timeout` exists; 80 journal lines, each cut to 300 BYTES; the
# Rust parser caps the same in characters); the unit state is one `key=value`
# line and every journal line is emitted under the fixed `diag_journal_line=`
# prefix, so a journal line (daemon-controlled text) can never spell another
# key the parser reads. The redaction is a shape filter, not a proof: it
# replaces hex runs of 32 or more characters (the repo's secrets-not-in-logs
# stage treats 32 and 64 hex characters as key material), colon or dash
# separated hex byte strings of 16 or more bytes, Debug byte arrays of 16 or
# more numbers, and standard base64 runs of 40 or more characters. Identifier
# tokens with underscores or dashes (`transport_socket_identity_error=...`)
# are kept; URL-safe base64 is not recognised.
diag_unit_state=""
diag_journal_lines=""
if [ "$mesh_loop_converged" != true ]; then
  diag_timeout=""
  if command -v timeout >/dev/null 2>&1; then diag_timeout="timeout 20"; fi
  diag_unit_state="$($diag_timeout systemctl show "$service" -p ActiveState -p SubState -p Result -p NRestarts -p ExecMainStatus 2>/dev/null | tr '\n' ' ' | head -c 400 || true)"
  diag_journal_lines="$($diag_timeout journalctl -u "$service" --since "@$start_unix" --no-pager -o short-unix -n 80 2>/dev/null | tail -n 80 | tr -d '\r' | sed -E -e 's|[0-9A-Fa-f]{{32,}}|<redacted>|g' -e 's|([0-9A-Fa-f]{{2}}[:-]){{15,}}[0-9A-Fa-f]{{2}}|<redacted>|g' -e 's|\[([0-9]{{1,3}}, ){{15,}}[0-9]{{1,3}}\]|<redacted>|g' -e 's|[A-Za-z0-9+/]{{40,}}={{0,2}}|<redacted>|g' | cut -c1-300 || true)"
fi
printf 'diag_unit_state=%s\n' "$diag_unit_state"
if [ -n "$diag_journal_lines" ]; then
  printf '%s\n' "$diag_journal_lines" | while IFS= read -r diag_line; do
    printf 'diag_journal_line=%s\n' "$diag_line"
  done
fi
printf 'mesh_poll_secs=%s\n' "$mesh_poll_secs"
printf 'recovered=%s\n' "$recovered"
printf 'measured_recovery_secs=%s\n' "$measured_recovery_secs"
printf 'watermark_after=%s\n' "$watermark_gen_after"
printf 'watermark_nonce_after=%s\n' "$watermark_nonce_after"
printf 'bundle_after=%s\n' "$bundle_after"
printf 'bundle_parse_after=%s\n' "$bundle_parse_after"
printf 'keystore_empty_files_after=%s\n' "$keystore_empty_after"
printf 'mesh_status_line=%s\n' "$mesh_status_line"
printf 'recovery_start_unix=%s\n' "$recovery_start_unix"
printf 'wg_interface_present=%s\n' "$wg_interface_present"
printf 'wg_peer_handshakes=%s\n' "$wg_peer_handshakes"
printf 'poll_now_unix=%s\n' "$poll_now_unix"
"#
    )
}

/// On-disk watermark value observed before/after the crash loop. `absent`
/// (no watermark file) and `unreadable` (the file exists but is not a
/// strict daemon-format watermark) are NOT evidence: the stage verdict
/// requires an observable Value/Value pair (N23 A1, fail closed).
/// `as_u64` still maps non-values to 0 for the legacy gen-only detector,
/// but no verdict may rely on that collapse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WatermarkSample {
    Absent,
    Unreadable,
    Value(u64),
}

impl WatermarkSample {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "absent" => Ok(WatermarkSample::Absent),
            "unreadable" => Ok(WatermarkSample::Unreadable),
            other => other
                .parse::<u64>()
                .map(WatermarkSample::Value)
                .map_err(|err| format!("invalid watermark sample {other:?}: {err}")),
        }
    }

    fn as_u64(self) -> u64 {
        match self {
            WatermarkSample::Absent => 0,
            WatermarkSample::Unreadable => 0,
            WatermarkSample::Value(value) => value,
        }
    }
}

/// Classification of the on-disk bundle file after the crash loop. A
/// signed bundle is atomically published, so only `Absent` (pre-write) or
/// a fully `Present` (post-write) file is acceptable; an `Empty` file is a
/// torn write and MUST fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BundleState {
    Absent,
    Empty,
    Present,
}

impl BundleState {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "absent" => Ok(BundleState::Absent),
            "empty" => Ok(BundleState::Empty),
            "present" => Ok(BundleState::Present),
            other => Err(format!("invalid bundle state {other:?}")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            BundleState::Absent => "absent",
            BundleState::Empty => "empty",
            BundleState::Present => "present",
        }
    }
}

/// PURE EVALUATOR (1/3): replay-watermark regression detector. Returns
/// true when the post-crash on-disk watermark is STRICTLY LOWER than the
/// pre-crash watermark — the release-blocking failure: a torn bundle apply
/// that downgrades the anti-replay watermark. `absent` collapses to 0, so
/// a watermark that goes from a real value back to `absent` is a
/// regression too.
fn watermark_regressed(before: WatermarkSample, after: WatermarkSample) -> bool {
    after.as_u64() < before.as_u64()
}

/// TRUE only when all four samples are real `Value`s: the daemon's
/// (generated_at_unix, nonce) pair is observable on BOTH sides of the
/// crash loop. `absent`/`unreadable` on either side means the
/// replay-watermark claim is NOT proven (N23 A1, fail closed).
fn watermark_observable(
    before_gen: WatermarkSample,
    before_nonce: WatermarkSample,
    after_gen: WatermarkSample,
    after_nonce: WatermarkSample,
) -> bool {
    matches!(
        (before_gen, before_nonce, after_gen, after_nonce),
        (
            WatermarkSample::Value(_),
            WatermarkSample::Value(_),
            WatermarkSample::Value(_),
            WatermarkSample::Value(_)
        )
    )
}

/// Pair-wise regression detector over the daemon's lexicographic
/// (generated_at_unix, nonce) ordering (F1). True iff the after pair is
/// strictly LOWER; a real before pair and a non-value after pair
/// (absent/unreadable) is a regression too. When the before pair is not
/// all values this returns false and [`watermark_observable`] decides.
fn watermark_pair_regressed(
    before_gen: WatermarkSample,
    before_nonce: WatermarkSample,
    after_gen: WatermarkSample,
    after_nonce: WatermarkSample,
) -> bool {
    match (before_gen, before_nonce) {
        (WatermarkSample::Value(bg), WatermarkSample::Value(bn)) => {
            match (after_gen, after_nonce) {
                (WatermarkSample::Value(ag), WatermarkSample::Value(an)) => (ag, an) < (bg, bn),
                _ => true,
            }
        }
        _ => false,
    }
}

/// Self-explaining observability state for the report row (N23 A1.5):
/// the FIRST unobservable side wins, before checked first, `absent`
/// before `unreadable`. All-values => `observable`.
fn watermark_state_label(
    before_gen: WatermarkSample,
    before_nonce: WatermarkSample,
    after_gen: WatermarkSample,
    after_nonce: WatermarkSample,
) -> &'static str {
    let before_ok = matches!(before_gen, WatermarkSample::Value(_))
        && matches!(before_nonce, WatermarkSample::Value(_));
    if !before_ok {
        if matches!(before_gen, WatermarkSample::Absent)
            || matches!(before_nonce, WatermarkSample::Absent)
        {
            return "absent_before";
        }
        return "unreadable_before";
    }
    let after_ok = matches!(after_gen, WatermarkSample::Value(_))
        && matches!(after_nonce, WatermarkSample::Value(_));
    if !after_ok {
        if matches!(after_gen, WatermarkSample::Absent)
            || matches!(after_nonce, WatermarkSample::Absent)
        {
            return "absent_after";
        }
        return "unreadable_after";
    }
    "observable"
}

/// PURE EVALUATOR (2/3): atomic-state verdict. The on-disk trust state is
/// atomic old-or-new iff:
///   * the watermark did NOT regress, AND
///   * the bundle file is Absent (pre-write) or Present-and-parseable
///     (post-write) — never Empty/torn, never present-but-unparseable
///     (truncated/partial bundle that must be rejected), AND
///   * the keystore left no zero-length (torn) key file behind.
///
/// Returns true only when ALL hold (fail-closed: any unmet condition =
/// not-atomic = fail).
fn atomic_state_verdict(
    watermark_before: WatermarkSample,
    watermark_after: WatermarkSample,
    bundle_after: BundleState,
    bundle_parse_ok: bool,
    keystore_empty_files: u64,
) -> bool {
    // N23 A1: absent/unreadable on either side is not evidence (fail closed).
    if !matches!(watermark_before, WatermarkSample::Value(_))
        || !matches!(watermark_after, WatermarkSample::Value(_))
    {
        return false;
    }
    if watermark_regressed(watermark_before, watermark_after) {
        return false;
    }
    let bundle_atomic = match bundle_after {
        BundleState::Absent => true,
        BundleState::Present => bundle_parse_ok,
        BundleState::Empty => false,
    };
    bundle_atomic && keystore_empty_files == 0
}

/// Reads one `key=value` token out of the daemon's single-line flattened
/// status. The first match wins and the key is compared whole (split at
/// the FIRST `=`), so a value that itself embeds `key=` text cannot shadow
/// another key. Order-independent by construction.
fn status_field<'a>(status_line: &'a str, key: &str) -> Option<&'a str> {
    status_line.split_whitespace().find_map(|token| {
        token
            .split_once('=')
            .and_then(|(found, value)| (found == key).then_some(value))
    })
}

/// The exact `transport_socket_identity_state` value that marks the
/// userspace-shared transport (crates/rustynetd/src/daemon.rs:7317). The
/// basis match is EXACT: near-misses (truncation, the unavailable state)
/// must fail closed into the wg-mandatory arm.
const AUTHORITATIVE_BACKEND_SHARED_TRANSPORT: &str = "authoritative_backend_shared_transport";

/// The daemon's `transport_socket_identity_state` field
/// (crates/rustynetd/src/daemon.rs:7311-7323, precedence blocker ->
/// shared -> unavailable -> not_required): `blocked_backend_opaque_socket`
/// whenever a backend blocker is set — which the kernel WireGuard command
/// adapters set UNCONDITIONALLY
/// (crates/rustynet-backend-wireguard/src/linux_command.rs:623-627,
/// macos_command.rs:687-691, windows_command.rs:724-728), so every real
/// kernel-backend node reports exactly that value;
/// `authoritative_backend_shared_transport` when the controller owns the
/// (userspace, shared) transport;
/// `authoritative_backend_shared_transport_unavailable` for a requested but
/// absent shared identity; `not_required` when no identity was requested.
/// Absent => None (fail-closed at the call sites).
fn transport_socket_identity_state(status_line: &str) -> Option<&str> {
    status_field(status_line, "transport_socket_identity_state")
}

/// The ONLY state in which the daemon status replaces the per-peer wg
/// rekey half: the userspace-shared transport, reported as the exact value
/// [`AUTHORITATIVE_BACKEND_SHARED_TRANSPORT`]. There the kernel interface
/// lists none of the daemon's peers, `wg show` is structurally empty
/// (katana-xnet-116/-124) and the status IS the liveness evidence.
/// EVERY other value keeps the wg half mandatory (fail closed):
/// `blocked_backend_opaque_socket` is the real kernel backend (a fresh
/// per-peer rekey sample is available there and is the independent
/// proof), and `not_required`, the unavailable state, a missing/unknown
/// or truncated value are all unknown-or-kernel cases where skipping the
/// wg half would mean trusting the daemon to grade itself.
fn is_shared_transport_basis(status_line: &str) -> bool {
    transport_socket_identity_state(status_line) == Some(AUTHORITATIVE_BACKEND_SHARED_TRANSPORT)
}

/// Number of peers the daemon manages (`managed_peer_endpoints`, a
/// `+`-joined list of `alias/endpoint` entries; `none` = zero). None on a
/// missing or garbled field (empty segment => fail-closed downstream).
fn managed_peer_count(status_line: &str) -> Option<u64> {
    match status_field(status_line, "managed_peer_endpoints") {
        None => None,
        Some("none") => Some(0),
        Some("") => None,
        Some(value) => {
            let parts = value.split('+').collect::<Vec<_>>();
            if parts.iter().any(|part| part.is_empty()) {
                None
            } else {
                u64::try_from(parts.len()).ok()
            }
        }
    }
}

/// A fresh post-recovery daemon-reported handshake, mirroring the harness
/// standard in
/// crates/rustynet-cli/src/vm_lab/orchestrator/role_validation/mesh_status.rs
/// (`MAX_HANDSHAKE_AGE_SECONDS`): the latest live handshake must exist, be
/// at/after the recovery start, not be future-dated relative to the
/// poller's own clock (no slack), and be at most 180 s old (WireGuard
/// peers rekey every ~120-180 s; an older "live" count is stale evidence).
const MAX_HANDSHAKE_AGE_SECS: u64 = 180;

/// PURE EVALUATOR (3/3), status half: reads the daemon's single-line
/// flattened status (`node_id=... state=... restricted_safe_mode=...
/// bootstrap_error=... path_live_peer_count=... managed_peer_endpoints=...
/// path_programmed_peer_count=... path_latest_live_handshake_unix=...
/// transport_socket_identity_state=...`, crates/rustynetd/src/daemon.rs)
/// and returns true iff the status half of the recovery criterion holds:
/// `bootstrap_error=none`, `restricted_safe_mode=false`, at least one
/// managed peer, `path_live_peer_count >= managed_peer_count` (a partial
/// mesh is NOT converged), `path_programmed_peer_count >= 1`, and a fresh
/// daemon-reported latest live handshake ([`MAX_HANDSHAKE_AGE_SECS`], not
/// future-dated, at/after the recovery start).
/// `path_live_proven` is deliberately NOT required here: it demands every
/// programmed peer hold a handshake fresher than the daemon's 30 s
/// freshness window at ONE sampling instant, while WireGuard peers only
/// rekey every ~120 s (triage:
/// out/rustynet-b76-u32-crash-recovery-triage/REPORT.md).
/// Missing / malformed / garbled status fields => not healthy
/// (fail-closed). `poll_now_unix` (the poller's own clock sample) and
/// `recovery_start_unix` must be real timestamps (0 = unknown => fail).
fn parse_mesh_converged(status_line: &str, poll_now_unix: u64, recovery_start_unix: u64) -> bool {
    if recovery_start_unix == 0 || poll_now_unix == 0 {
        return false;
    }
    let u64_field =
        |key: &str| -> Option<u64> { status_field(status_line, key).and_then(|v| v.parse().ok()) };
    // bootstrap_error / restricted_safe_mode / the transport identity are
    // hard-required on the current status format; absence is fail-closed.
    let bootstrap_clean = status_field(status_line, "bootstrap_error") == Some("none");
    let not_restricted = status_field(status_line, "restricted_safe_mode") == Some("false");
    let transport_identified = transport_socket_identity_state(status_line).is_some();
    let managed = managed_peer_count(status_line).unwrap_or(0);
    let live_peers = u64_field("path_live_peer_count").unwrap_or(0);
    let programmed_peers = u64_field("path_programmed_peer_count").unwrap_or(0);
    let handshake_fresh = match u64_field("path_latest_live_handshake_unix") {
        Some(handshake) if handshake > 0 => {
            handshake >= recovery_start_unix
                && handshake <= poll_now_unix
                && poll_now_unix - handshake <= MAX_HANDSHAKE_AGE_SECS
        }
        _ => false,
    };
    bootstrap_clean
        && not_restricted
        && transport_identified
        && managed >= 1
        && live_peers >= managed
        && programmed_peers >= 1
        && handshake_fresh
}

/// PURE EVALUATOR (4/5): parse the remote script's flattened
/// `wg show <iface> latest-handshakes` sample. The script emits
/// `"<count> <peer-key>:<epoch-seconds> ..."` — count first, each wg
/// output line flattened by replacing its TAB with `:`. Returns the
/// per-peer `(peer key, latest handshake unix)` pairs, or Err on ANY
/// malformation (missing/invalid count, token without a colon, empty
/// peer key, extra colon-separated field, non-numeric epoch, or a pair
/// count that disagrees with the declared count). An Err is fail-closed
/// at the call site; an empty peer list is Ok(vec![]) and fails the
/// criterion downstream (no peers listed => no proof => fail).
fn parse_wg_peer_handshakes(raw: &str) -> Result<Vec<(String, u64)>, String> {
    let mut tokens = raw.split_whitespace();
    let count = tokens
        .next()
        .ok_or_else(|| "empty wg handshake sample".to_owned())?
        .parse::<usize>()
        .map_err(|err| format!("invalid wg handshake count: {err}"))?;
    let peers = tokens
        .map(|token| {
            let (key, ts) = token.split_once(':').ok_or_else(|| {
                format!("malformed wg handshake token {token:?}: expected <peer>:<epoch>")
            })?;
            if key.is_empty() {
                return Err(format!(
                    "malformed wg handshake token {token:?}: empty peer key"
                ));
            }
            let ts = ts.parse::<u64>().map_err(|err| {
                format!("malformed wg handshake token {token:?}: invalid epoch: {err}")
            })?;
            Ok((key.to_owned(), ts))
        })
        .collect::<Result<Vec<_>, String>>()?;
    if peers.len() != count {
        return Err(format!(
            "wg handshake sample declared {count} peers but carried {}",
            peers.len()
        ));
    }
    Ok(peers)
}

/// PURE EVALUATOR (5/5), wg half: true iff at least one peer is listed and
/// EVERY peer's latest handshake is at or after `recovery_start_unix` — a
/// post-crash rekey per peer. `>=` semantics: a handshake stamped exactly
/// at recovery start counts (the poll samples whole seconds).
fn all_peers_rekeyed_since(peers: &[(String, u64)], recovery_start_unix: u64) -> bool {
    !peers.is_empty() && peers.iter().all(|(_, ts)| *ts >= recovery_start_unix)
}

/// Fail-closed wrapper over [`parse_wg_peer_handshakes`] +
/// [`all_peers_rekeyed_since`]: malformed output, an unknown recovery
/// start (0) or no peers all fail closed.
fn wg_mesh_rekeyed(wg_peer_handshakes: &str, recovery_start_unix: u64) -> bool {
    recovery_start_unix > 0
        && parse_wg_peer_handshakes(wg_peer_handshakes)
            .map(|peers| all_peers_rekeyed_since(&peers, recovery_start_unix))
            .unwrap_or(false)
}

/// The full mesh-recovery criterion (PURE). True iff:
///   * `recovery_start_unix` and `poll_now_unix` are real timestamps (0 =
///     unknown => fail closed), AND
///   * the OS WireGuard interface was present on the target (missing
///     interface => no handshake evidence => fail closed), AND
///   * the status half holds ([`parse_mesh_converged`]), AND
///   * peer liveness is proven on the basis that backend exposes:
///     ONLY on the userspace-shared transport
///     ([`is_shared_transport_basis`]: the state is EXACTLY
///     `authoritative_backend_shared_transport`) the daemon's own status
///     IS the liveness evidence (kernel `wg show` lists none of the
///     daemon's peers there — katana-xnet-116/-124:
///     state=DataplaneApplied, path_live_peer_count=2, yet
///     `wg show latest-handshakes` empty every poll, so the wg-only
///     criterion could never pass). On EVERY other state — first among
///     them `blocked_backend_opaque_socket`, which is what every real
///     kernel-backend node reports — the per-peer wg rekey sample is
///     required instead ([`wg_mesh_rekeyed`] — every peer listed by
///     `wg show <iface> latest-handshakes` rekeyed at/after recovery
///     start), so a genuinely dead peer still fails.
fn mesh_recovered(
    status_line: &str,
    wg_interface_present: bool,
    wg_peer_handshakes: &str,
    recovery_start_unix: u64,
    poll_now_unix: u64,
) -> bool {
    recovery_start_unix > 0
        && poll_now_unix > 0
        && wg_interface_present
        && parse_mesh_converged(status_line, poll_now_unix, recovery_start_unix)
        && (is_shared_transport_basis(status_line)
            || wg_mesh_rekeyed(wg_peer_handshakes, recovery_start_unix))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CrashStageObservation {
    teardown_registered_before_fault: bool,
    persistence_boundary: String,
    observed_kill_count: u64,
    /// Seconds from the start of the recovery window (the same origin as
    /// `measured_recovery_secs`) until the mesh status reported a live-proven,
    /// unrestricted path — or the deadline — so the report shows convergence
    /// time, not just socket-recovery time.
    mesh_poll_secs: u64,
    /// How many times the loop cleared systemd's start-limit state
    /// (`systemctl reset-failed`); reviewers read it to see how often the
    /// unit's own rate limiter would have engaged.
    start_limit_resets: u64,
    recovered: bool,
    measured_recovery_secs: u64,
    watermark_before: WatermarkSample,
    watermark_nonce_before: WatermarkSample,
    watermark_after: WatermarkSample,
    watermark_nonce_after: WatermarkSample,
    /// Iterations where `systemctl reload` succeeded. Evidence only,
    /// never a verdict input (the unit declares no ExecReload, F3).
    reload_kick_ok: u64,
    /// Iterations where reload failed and the HUP fallback ran.
    /// Evidence only, never a verdict input.
    hup_fallback_kicks: u64,
    bundle_before: BundleState,
    bundle_after: BundleState,
    bundle_parse_ok: bool,
    keystore_empty_files: u64,
    /// Daemon `rustynet status` single line captured after recovery (empty
    /// when recovery failed / status was unavailable). Fed to
    /// [`parse_mesh_converged`] as the status half of the criterion.
    mesh_status_line: String,
    /// Unix second the fault loop started (the origin of the recovery
    /// window). Every peer's post-crash handshake must be at/after this
    /// instant. 0 = unknown => fail closed.
    recovery_start_unix: u64,
    /// Whether the OS WireGuard interface existed at the final poll
    /// (checked per poll via /sys/class/net). False => fail closed.
    wg_interface_present: bool,
    /// Flattened `wg show <iface> latest-handshakes` sample at the final
    /// poll: `"<count> <peer>:<epoch> ..."`. Parsed by
    /// [`parse_wg_peer_handshakes`]; malformed/empty fails closed.
    wg_peer_handshakes: String,
    /// The poller's own clock (`date +%s`) sampled on the target at the
    /// final mesh poll — the `now` against which the daemon-reported
    /// latest live handshake is freshness-checked. 0 = unknown => fail
    /// closed.
    poll_now_unix: u64,
    /// `systemctl show` of the daemon unit (ActiveState, SubState, Result,
    /// NRestarts, ExecMainStatus on one line), captured only when the mesh did
    /// not converge. Evidence only: it is never read by [`Self::passed`].
    /// Empty when the recovery converged or the remote output predates it.
    diag_unit_state: String,
    /// Last daemon journal lines of the recovery window (at most
    /// [`MAX_DIAG_JOURNAL_LINES`], each at most [`MAX_DIAG_JOURNAL_LINE_CHARS`]
    /// characters), captured only when the mesh did not converge. Evidence
    /// only: never read by [`Self::passed`].
    diag_journal_lines: Vec<String>,
}

/// Bounds on the unconverged-recovery diagnostics. The remote script already
/// caps them; the parser enforces the same caps so an old or hostile remote
/// output cannot inflate the report.
const MAX_DIAG_JOURNAL_LINES: usize = 80;
const MAX_DIAG_JOURNAL_LINE_CHARS: usize = 300;
const MAX_DIAG_UNIT_STATE_CHARS: usize = 400;

impl CrashStageObservation {
    fn parse(output: &str) -> Result<Self, String> {
        let value = |key: &str| -> Option<&str> {
            output.lines().find_map(|line| {
                line.split_once('=')
                    .and_then(|(found, raw)| (found == key).then_some(raw.trim()))
            })
        };
        let parse_bool = |key: &str| -> Result<bool, String> {
            match value(key) {
                Some("true") => Ok(true),
                Some("false") => Ok(false),
                Some(other) => Err(format!("invalid boolean for {key}: {other}")),
                None => Err(format!("missing {key} in crash recovery output")),
            }
        };
        let parse_u64 = |key: &str| -> Result<u64, String> {
            value(key)
                .ok_or_else(|| format!("missing {key} in crash recovery output"))?
                .parse::<u64>()
                .map_err(|err| format!("invalid integer for {key}: {err}"))
        };
        let parse_str = |key: &str| -> Result<String, String> {
            value(key)
                .map(str::to_owned)
                .ok_or_else(|| format!("missing {key} in crash recovery output"))
        };

        Ok(Self {
            teardown_registered_before_fault: parse_bool("teardown_registered_before_fault")?,
            persistence_boundary: parse_str("persistence_boundary")?,
            observed_kill_count: parse_u64("observed_kill_count")?,
            start_limit_resets: parse_u64("start_limit_resets")?,
            mesh_poll_secs: parse_u64("mesh_poll_secs")?,
            recovered: parse_bool("recovered")?,
            measured_recovery_secs: parse_u64("measured_recovery_secs")?,
            watermark_before: WatermarkSample::parse(&parse_str("watermark_before")?)?,
            // Script and bin ship together: the nonce half of the pair is
            // hard-required (N23 A1; a missing line fails the parse).
            watermark_nonce_before: WatermarkSample::parse(&parse_str("watermark_nonce_before")?)?,
            watermark_after: WatermarkSample::parse(&parse_str("watermark_after")?)?,
            watermark_nonce_after: WatermarkSample::parse(&parse_str("watermark_nonce_after")?)?,
            // Evidence-only counters: default 0 when an old remote output
            // lacks them; no verdict reads them.
            reload_kick_ok: value("reload_kick_ok")
                .and_then(|raw| raw.parse::<u64>().ok())
                .unwrap_or(0),
            hup_fallback_kicks: value("hup_fallback_kicks")
                .and_then(|raw| raw.parse::<u64>().ok())
                .unwrap_or(0),
            bundle_before: BundleState::parse(&parse_str("bundle_before")?)?,
            bundle_after: BundleState::parse(&parse_str("bundle_after")?)?,
            bundle_parse_ok: parse_bool("bundle_parse_after")?,
            keystore_empty_files: parse_u64("keystore_empty_files_after")?,
            // A missing/empty mesh status line is treated as not-converged
            // (fail-closed), so it is not a hard parse error.
            mesh_status_line: value("mesh_status_line").unwrap_or("").to_owned(),
            // Script and bin ship together (the bin renders the script), so
            // these are hard-required: absence means an old/corrupted
            // remote output and must fail the stage at parse, not silently
            // skip the per-peer criterion.
            recovery_start_unix: parse_u64("recovery_start_unix")?,
            wg_interface_present: parse_bool("wg_interface_present")?,
            wg_peer_handshakes: parse_str("wg_peer_handshakes")?,
            poll_now_unix: parse_u64("poll_now_unix")?,
            // Diagnostics are optional evidence: absent on a converged
            // recovery, and never a reason to fail or pass the stage.
            diag_unit_state: value("diag_unit_state")
                .unwrap_or("")
                .chars()
                .take(MAX_DIAG_UNIT_STATE_CHARS)
                .collect(),
            diag_journal_lines: output
                .lines()
                .filter_map(|line| line.strip_prefix("diag_journal_line="))
                .take(MAX_DIAG_JOURNAL_LINES)
                .map(|line| line.chars().take(MAX_DIAG_JOURNAL_LINE_CHARS).collect())
                .collect(),
        })
    }

    /// Whether the unconverged-recovery diagnostics carry anything.
    fn diagnostics_captured(&self) -> bool {
        !self.diag_unit_state.trim().is_empty() || !self.diag_journal_lines.is_empty()
    }

    /// Whether `rustynet status` ever answered with a line the poller kept.
    /// `recovered` only proves the unit is active and the socket file exists;
    /// a daemon that never serves status still reports `recovered: true`.
    fn mesh_status_answered(&self) -> bool {
        !self.mesh_status_line.trim().is_empty()
    }

    /// Whether the daemon converged to a healthy, fully-live mesh after
    /// recovery. Pure delegation to [`mesh_recovered`] over the captured
    /// status line, wg interface presence, per-peer handshake sample,
    /// recovery start and the poller's clock sample.
    fn mesh_converged(&self) -> bool {
        mesh_recovered(
            &self.mesh_status_line,
            self.wg_interface_present,
            &self.wg_peer_handshakes,
            self.recovery_start_unix,
            self.poll_now_unix,
        )
    }

    /// Stage pass-check. Fail-closed conjunction: teardown was registered
    /// before the fault, at least one SIGKILL actually landed (a never-run
    /// injection is a FAIL, not a pass), the daemon recovered within the
    /// deadline, the on-disk trust state is atomic old-or-new with no
    /// watermark downgrade and no torn bundle/keystore residue, AND the
    /// daemon re-handshook + re-applied signed state to a healthy mesh.
    fn passed(&self, deadline_secs: u64) -> bool {
        self.teardown_registered_before_fault
            && self.observed_kill_count >= 1
            && self.recovered
            && self.measured_recovery_secs <= deadline_secs
            && watermark_observable(
                self.watermark_before,
                self.watermark_nonce_before,
                self.watermark_after,
                self.watermark_nonce_after,
            )
            && !watermark_pair_regressed(
                self.watermark_before,
                self.watermark_nonce_before,
                self.watermark_after,
                self.watermark_nonce_after,
            )
            && atomic_state_verdict(
                self.watermark_before,
                self.watermark_after,
                self.bundle_after,
                self.bundle_parse_ok,
                self.keystore_empty_files,
            )
            && self.mesh_converged()
    }
}

fn render_live_report(config: &Config, observation: &CrashStageObservation) -> Value {
    let implemented_index = config.boundary.stage_index();
    let watermark_regressed_flag = watermark_pair_regressed(
        observation.watermark_before,
        observation.watermark_nonce_before,
        observation.watermark_after,
        observation.watermark_nonce_after,
    );
    let watermark_observable_flag = watermark_observable(
        observation.watermark_before,
        observation.watermark_nonce_before,
        observation.watermark_after,
        observation.watermark_nonce_after,
    );
    let watermark_state = watermark_state_label(
        observation.watermark_before,
        observation.watermark_nonce_before,
        observation.watermark_after,
        observation.watermark_nonce_after,
    );
    let implemented_status = if observation.passed(config.recovery_deadline_secs) {
        "pass"
    } else {
        "fail"
    };
    let stages = crash_recovery_stages()
        .into_iter()
        .enumerate()
        .map(|(idx, stage)| {
            if idx == implemented_index {
                json!({
                    "name": stage.name,
                    "status": implemented_status,
                    "fault": stage.fault,
                    "pass_criterion": stage.pass_criterion,
                    "recovery_deadline_secs": config.recovery_deadline_secs,
                    "measured_recovery_secs": observation.measured_recovery_secs,
                    "start_limit_resets": observation.start_limit_resets,
                    "mesh_poll_secs": observation.mesh_poll_secs,
                    "plaintext_leak_check": "not-applicable-persistence-boundary",
                    "persistence_boundary": observation.persistence_boundary,
                    "observed_kill_count": observation.observed_kill_count,
                    "teardown_registered_before_fault": observation.teardown_registered_before_fault,
                    "recovered": observation.recovered,
                    "watermark_before": watermark_sample_json(observation.watermark_before),
                    "watermark_nonce_before": watermark_sample_json(observation.watermark_nonce_before),
                    "watermark_after": watermark_sample_json(observation.watermark_after),
                    "watermark_nonce_after": watermark_sample_json(observation.watermark_nonce_after),
                    "watermark_observable": watermark_observable_flag,
                    "watermark_state": watermark_state,
                    "watermark_regressed": watermark_regressed_flag,
                    "reload_kick_ok": observation.reload_kick_ok,
                    "hup_fallback_kicks": observation.hup_fallback_kicks,
                    "mid_write_kill_witnessed": false,
                    "evidence_limits": "kill loop is timed, not synchronised to a trust-state write; the unit declares no ExecReload and rustynetd installs no SIGHUP handler, so the reload kick fails and the HUP fallback may terminate the daemon before the KILL; mid-write kill is not witnessed",
                    "bundle_before": observation.bundle_before.as_str(),
                    "bundle_after": observation.bundle_after.as_str(),
                    "bundle_parse_ok": observation.bundle_parse_ok,
                    "keystore_empty_files": observation.keystore_empty_files,
                    "atomic_state": atomic_state_verdict(
                        observation.watermark_before,
                        observation.watermark_after,
                        observation.bundle_after,
                        observation.bundle_parse_ok,
                        observation.keystore_empty_files,
                    ),
                    "mesh_converged": observation.mesh_converged(),
                    "mesh_status_answered": observation.mesh_status_answered(),
                    "daemon_diagnostics": daemon_diagnostics_json(observation),
                    "recovery_start_unix": observation.recovery_start_unix,
                    "poll_now_unix": observation.poll_now_unix,
                    "transport_socket_identity_state": json!(
                        transport_socket_identity_state(&observation.mesh_status_line)
                            .unwrap_or("absent")
                    ),
                    "shared_transport_status_basis": is_shared_transport_basis(
                        &observation.mesh_status_line
                    ),
                    "managed_peer_count": json!(managed_peer_count(&observation.mesh_status_line)
                        .map(|count| json!(count))
                        .unwrap_or(json!("garbled"))),
                    "wg_interface": config.wg_interface,
                    "wg_interface_present": observation.wg_interface_present,
                    "wg_peer_handshakes_raw": observation.wg_peer_handshakes,
                    "wg_rekey_basis_used": wg_mesh_rekeyed(
                        &observation.wg_peer_handshakes,
                        observation.recovery_start_unix,
                    ),
                    "wg_peers": wg_peers_evidence_json(observation),
                })
            } else {
                json!({
                    "name": stage.name,
                    "status": "skipped",
                    "fault": stage.fault,
                    "pass_criterion": stage.pass_criterion,
                    "recovery_deadline_secs": stage.recovery_deadline_secs,
                    "measured_recovery_secs": null,
                    "plaintext_leak_check": "not-run",
                    "summary": "not implemented in this crash-recovery live slice",
                })
            }
        })
        .collect::<Vec<_>>();
    json!({
        "schema_version": 1,
        "suite": "rustynet-live-lab-chaos",
        "category": CATEGORY,
        "overall_status": implemented_status,
        "summary": format!(
            "kill -9 injected at the {} trust-state persistence boundary; on-restart state asserted atomic old-or-new with no watermark downgrade",
            config.boundary.as_str()
        ),
        "dry_run": false,
        "generated_at_unix": unix_now(),
        "git_commit": config.git_commit,
        "implemented_stage_count": 1,
        "remaining_stage_count": 2,
        "stages": stages,
        "security_invariants": {
            "requires_explicit_enable_chaos_suite": true,
            "requires_teardown_registration_before_injection": true,
            "requires_plaintext_leak_capture_for_live_faults": false,
            "production_state_mutation": true,
            "teardown_registered_before_fault": observation.teardown_registered_before_fault,
            "watermark_observable": watermark_observable_flag,
            "watermark_regressed": watermark_regressed_flag,
            "torn_bundle_rejected": observation.bundle_after != BundleState::Empty
                && (observation.bundle_after != BundleState::Present || observation.bundle_parse_ok),
            "recovered_within_deadline": observation.recovered
                && observation.measured_recovery_secs <= config.recovery_deadline_secs,
            "mesh_converged": observation.mesh_converged(),
            "wg_all_peers_rekeyed_since_recovery": wg_mesh_rekeyed(
                &observation.wg_peer_handshakes,
                observation.recovery_start_unix,
            ),
        }
    })
}

/// Unconverged-recovery diagnostics for the report JSON: the daemon unit's
/// systemd state and the tail of its journal for the recovery window. Evidence
/// only; `captured: false` on a converged recovery. It never feeds a verdict.
fn daemon_diagnostics_json(observation: &CrashStageObservation) -> Value {
    if !observation.diagnostics_captured() {
        return json!({ "captured": false });
    }
    json!({
        "captured": true,
        "unit_state": observation.diag_unit_state,
        "journal_tail": observation.diag_journal_lines,
    })
}

/// Per-peer handshake evidence for the report JSON: one row per peer with
/// its latest-handshake timestamp and whether it rekeyed at/after the
/// recovery start. A malformed sample is reported as a parse error (the
/// stage verdict already failed closed via [`wg_mesh_rekeyed`]).
fn wg_peers_evidence_json(observation: &CrashStageObservation) -> Value {
    match parse_wg_peer_handshakes(&observation.wg_peer_handshakes) {
        Ok(peers) => json!(peers
            .iter()
            .map(|(peer, ts)| json!({
                "peer": peer,
                "latest_handshake_unix": ts,
                "rekeyed_since_recovery":
                    observation.recovery_start_unix > 0 && *ts >= observation.recovery_start_unix,
            }))
            .collect::<Vec<_>>()),
        Err(err) => json!({ "parse_error": err }),
    }
}

fn watermark_sample_json(sample: WatermarkSample) -> Value {
    match sample {
        WatermarkSample::Absent => json!("absent"),
        WatermarkSample::Unreadable => json!("unreadable"),
        WatermarkSample::Value(value) => json!(value),
    }
}

fn required_value(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx)
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .ok_or_else(|| format!("missing required argument value for {flag}"))
}

fn required_option<'a>(value: Option<&'a str>, flag: &str) -> Result<&'a str, String> {
    value.ok_or_else(|| format!("{flag} is required"))
}

fn required_path<'a>(value: Option<&'a Path>, flag: &str) -> Result<&'a Path, String> {
    value.ok_or_else(|| format!("{flag} is required"))
}

fn print_usage() {
    eprintln!(
        "usage: {CATEGORY} [--dry-run] [--target-host <user@host>] [--ssh-identity-file <path>] [--known-hosts-file <path>] [--socket-path <path>] [--service-name <name>] [--bundle-path <path>] [--watermark-path <path>] [--keystore-dir <path>] [--wg-interface <name>] [--recovery-deadline-secs <secs>] [--crash-iterations <n>] [--persistence-boundary <membership-apply|tunnel-setup|bundle-write>] [--report-path <path>] [--log-path <path>] [--git-commit <sha>]"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Config, String> {
        Config::parse(args.iter().map(|value| (*value).to_owned()))
    }

    #[test]
    fn dry_run_allows_no_live_targets() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        assert!(config.dry_run);
        assert!(config.target_host.is_none());
        assert_eq!(config.boundary, PersistenceBoundary::BundleWrite);
    }

    #[test]
    fn live_mode_requires_target_and_identity() {
        let err = parse(&[]).expect_err("live mode should require target host");
        assert!(err.contains("--target-host"));
        let err = parse(&["--target-host", "debian@192.0.2.10"])
            .expect_err("live mode should require identity");
        assert!(err.contains("--ssh-identity-file"));
    }

    #[test]
    fn parser_rejects_shell_metacharacters() {
        let err = parse(&["--dry-run", "--service-name", "rustynetd.service;reboot"])
            .expect_err("service shell metacharacter must reject");
        assert!(err.contains("service name"));
        let err = parse(&["--dry-run", "--bundle-path", "/var/lib/rustynet/b $(id)"])
            .expect_err("bundle path shell metacharacter must reject");
        assert!(err.contains("bundle path"));
    }

    #[test]
    fn parser_bounds_recovery_deadline_to_transport_timeout() {
        let err = parse(&["--dry-run", "--recovery-deadline-secs", "91"])
            .expect_err("deadline above max must reject");
        assert!(err.contains("recovery deadline"));
    }

    #[test]
    fn parser_bounds_crash_iterations() {
        let err = parse(&["--dry-run", "--crash-iterations", "0"])
            .expect_err("zero iterations must reject");
        assert!(err.contains("crash iterations"));
        let err = parse(&["--dry-run", "--crash-iterations", "51"])
            .expect_err("iterations above max must reject");
        assert!(err.contains("crash iterations"));
    }

    #[test]
    fn parse_accepts_each_persistence_boundary() {
        assert_eq!(
            parse(&["--dry-run", "--persistence-boundary", "membership-apply"])
                .expect("membership-apply parses")
                .boundary,
            PersistenceBoundary::MembershipApply
        );
        assert_eq!(
            parse(&["--dry-run", "--persistence-boundary", "tunnel-setup"])
                .expect("tunnel-setup parses")
                .boundary,
            PersistenceBoundary::TunnelSetup
        );
        assert_eq!(
            parse(&["--dry-run", "--persistence-boundary", "bundle-write"])
                .expect("bundle-write parses")
                .boundary,
            PersistenceBoundary::BundleWrite
        );
    }

    #[test]
    fn parse_rejects_unknown_persistence_boundary() {
        let err = parse(&["--dry-run", "--persistence-boundary", "sigsegv"])
            .expect_err("unknown boundary must reject");
        assert!(err.contains("invalid --persistence-boundary"));
    }

    /// A live run may only claim the boundary it actually injects at.
    #[test]
    fn live_run_refuses_boundaries_without_their_own_injection_point() {
        assert_eq!(
            require_live_injection_point(PersistenceBoundary::BundleWrite),
            Ok(())
        );
        for boundary in [
            PersistenceBoundary::MembershipApply,
            PersistenceBoundary::TunnelSetup,
        ] {
            let err = require_live_injection_point(boundary)
                .expect_err("a relabelled bundle-write loop must not run live");
            assert!(err.contains(boundary.as_str()), "{err}");
            assert!(err.contains("no live injection point"), "{err}");
        }
        // The guard runs before any ssh: a live config with a refused
        // boundary fails on the guard, not on a missing --target-host.
        let mut config = parse(&["--dry-run", "--persistence-boundary", "tunnel-setup"])
            .expect("config with a boundary parses");
        config.dry_run = false;
        assert!(config.target_host.is_none());
        let log_path =
            std::env::temp_dir().join(format!("crash-boundary-guard-{}.log", std::process::id()));
        let mut logger = Logger::new(&log_path).expect("logger");
        let err = run_live_crash_recovery(&config, &mut logger)
            .expect_err("tunnel-setup must be refused live");
        let _ = std::fs::remove_file(&log_path);
        assert!(err.contains("no live injection point"), "{err}");
    }

    #[test]
    fn persistence_boundary_stage_indices_are_distinct() {
        assert_eq!(PersistenceBoundary::MembershipApply.stage_index(), 0);
        assert_eq!(PersistenceBoundary::TunnelSetup.stage_index(), 1);
        assert_eq!(PersistenceBoundary::BundleWrite.stage_index(), 2);
    }

    // ----- PURE EVALUATOR (1/3): watermark_regressed -----

    #[test]
    fn watermark_regressed_detects_downgrade() {
        assert!(watermark_regressed(
            WatermarkSample::Value(200),
            WatermarkSample::Value(199)
        ));
        // Real value rolling back to absent (== 0) is a regression.
        assert!(watermark_regressed(
            WatermarkSample::Value(1),
            WatermarkSample::Absent
        ));
    }

    #[test]
    fn watermark_regressed_allows_hold_or_advance() {
        // Equal (atomic old) is NOT a regression.
        assert!(!watermark_regressed(
            WatermarkSample::Value(200),
            WatermarkSample::Value(200)
        ));
        // Advance (atomic new) is NOT a regression.
        assert!(!watermark_regressed(
            WatermarkSample::Value(200),
            WatermarkSample::Value(201)
        ));
        // Absent -> Absent (both 0) is NOT a regression.
        assert!(!watermark_regressed(
            WatermarkSample::Absent,
            WatermarkSample::Absent
        ));
    }

    #[test]
    fn watermark_sample_parses_value_and_absent_and_rejects_garbage() {
        assert_eq!(
            WatermarkSample::parse("absent").unwrap(),
            WatermarkSample::Absent
        );
        assert_eq!(
            WatermarkSample::parse(" 42 ").unwrap(),
            WatermarkSample::Value(42)
        );
        assert!(WatermarkSample::parse("nope").is_err());
    }

    // ----- PURE EVALUATOR (2/3): atomic_state_verdict -----

    #[test]
    fn atomic_state_verdict_accepts_old_state_present_parseable() {
        // Atomic OLD: watermark held, bundle present + parseable, no torn keys.
        assert!(atomic_state_verdict(
            WatermarkSample::Value(200),
            WatermarkSample::Value(200),
            BundleState::Present,
            true,
            0
        ));
    }

    #[test]
    fn atomic_state_verdict_accepts_new_state_advanced() {
        // Atomic NEW: watermark advanced, bundle present + parseable.
        assert!(atomic_state_verdict(
            WatermarkSample::Value(200),
            WatermarkSample::Value(201),
            BundleState::Present,
            true,
            0
        ));
    }

    #[test]
    fn atomic_state_verdict_accepts_absent_bundle_pre_write() {
        // N23 A1: the watermark pair must be observable (Value/Value); an
        // Absent BUNDLE is still a valid pre-write atomic state.
        assert!(atomic_state_verdict(
            WatermarkSample::Value(200),
            WatermarkSample::Value(200),
            BundleState::Absent,
            true,
            0
        ));
        // Absent/Absent and Unreadable watermarks are REJECTED (fail closed).
        assert!(!atomic_state_verdict(
            WatermarkSample::Absent,
            WatermarkSample::Absent,
            BundleState::Absent,
            true,
            0
        ));
        assert!(!atomic_state_verdict(
            WatermarkSample::Unreadable,
            WatermarkSample::Value(200),
            BundleState::Absent,
            true,
            0
        ));
        assert!(!atomic_state_verdict(
            WatermarkSample::Value(200),
            WatermarkSample::Unreadable,
            BundleState::Absent,
            true,
            0
        ));
    }

    #[test]
    fn atomic_state_verdict_rejects_watermark_downgrade() {
        // Release-blocking: torn apply downgraded the watermark.
        assert!(!atomic_state_verdict(
            WatermarkSample::Value(200),
            WatermarkSample::Value(199),
            BundleState::Present,
            true,
            0
        ));
    }

    #[test]
    fn atomic_state_verdict_rejects_truncated_bundle() {
        // Present-but-unparseable = truncated/partial bundle must fail closed.
        assert!(!atomic_state_verdict(
            WatermarkSample::Value(200),
            WatermarkSample::Value(200),
            BundleState::Present,
            false,
            0
        ));
    }

    #[test]
    fn atomic_state_verdict_rejects_empty_bundle() {
        // Zero-length bundle file = torn write.
        assert!(!atomic_state_verdict(
            WatermarkSample::Value(200),
            WatermarkSample::Value(200),
            BundleState::Empty,
            false,
            0
        ));
    }

    #[test]
    fn atomic_state_verdict_rejects_torn_keystore_file() {
        // Zero-length key file = torn keystore write.
        assert!(!atomic_state_verdict(
            WatermarkSample::Value(200),
            WatermarkSample::Value(200),
            BundleState::Present,
            true,
            1
        ));
    }

    // ----- PURE EVALUATOR (3/3): parse_mesh_converged -----

    /// Recovery-start / poll-clock pair used by every status fixture below.
    const RECOVERY_START_UNIX: u64 = 1_790_995_300;
    const POLL_NOW_UNIX: u64 = 1_790_995_460;

    /// Status fixture with transport identity `not_required` (no transport
    /// identity requested): a wg-MANDATORY state — NOT the kernel backend's
    /// marker (that is `blocked_backend_opaque_socket`,
    /// [`kernel_backend_status_line`]) and NOT a shared basis.
    fn healthy_status_line() -> String {
        "node_id=node-a node_role=client state=Ready path_live_proven=true path_live_peer_count=2 managed_peer_endpoints=client-a/192.0.2.10:51820+entry-b/192.0.2.11:51820 path_programmed_peer_count=2 path_latest_live_handshake_unix=1790995455 bootstrap_error=none restricted_safe_mode=false transport_socket_identity_state=not_required".to_owned()
    }

    /// What a REAL kernel-backend node reports:
    /// `blocked_backend_opaque_socket` (the backend blocker is set
    /// unconditionally by the kernel command adapters,
    /// backend-wireguard/linux_command.rs:623-627 et al). On this state the
    /// per-peer wg rekey half is MANDATORY.
    fn kernel_backend_status_line() -> String {
        healthy_status_line().replace(
            "transport_socket_identity_state=not_required",
            "transport_socket_identity_state=blocked_backend_opaque_socket",
        )
    }

    #[test]
    fn parse_mesh_converged_accepts_healthy_status() {
        assert!(parse_mesh_converged(
            &healthy_status_line(),
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn parse_mesh_converged_accepts_shared_transport_state() {
        // Userspace-shared backend: the SAME status half must hold, with
        // only the transport identity naming the shared basis.
        let line = healthy_status_line().replace(
            "transport_socket_identity_state=not_required",
            "transport_socket_identity_state=authoritative_backend_shared_transport",
        );
        assert!(parse_mesh_converged(
            &line,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn parse_mesh_converged_accepts_unproven_path_when_other_fields_healthy() {
        // b78 criterion change: path_live_proven is the 30 s simultaneity
        // lottery (peers rekey every ~120 s), so the status half no longer
        // requires it — the per-peer liveness evidence carries that proof.
        let line = healthy_status_line().replace("path_live_proven=true", "path_live_proven=false");
        assert!(parse_mesh_converged(
            &line,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn parse_mesh_converged_rejects_live_below_managed() {
        // A partial mesh is NOT converged: 1 live of 2 managed.
        let line =
            healthy_status_line().replace("path_live_peer_count=2", "path_live_peer_count=1");
        assert!(!parse_mesh_converged(
            &line,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn parse_mesh_converged_rejects_zero_peers() {
        let line =
            healthy_status_line().replace("path_live_peer_count=2", "path_live_peer_count=0");
        assert!(!parse_mesh_converged(
            &line,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn parse_mesh_converged_rejects_bootstrap_error_or_restricted() {
        let with_error =
            healthy_status_line().replace("bootstrap_error=none", "bootstrap_error=cannot_load");
        assert!(!parse_mesh_converged(
            &with_error,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        let restricted = healthy_status_line()
            .replace("restricted_safe_mode=false", "restricted_safe_mode=true");
        assert!(!parse_mesh_converged(
            &restricted,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn parse_mesh_converged_rejects_stale_handshake_but_accepts_age_bound() {
        // Mirrors mesh_status.rs MAX_HANDSHAKE_AGE_SECONDS=180: at most 180 s
        // old is fresh, 181 s is stale evidence. Sampled 400 s after the
        // recovery start so the 180 s age window and the recovery-start
        // bound are independently observable (within the first 180 s after
        // recovery the start bound dominates).
        let now = RECOVERY_START_UNIX + 400;
        let stale = healthy_status_line().replace(
            "path_latest_live_handshake_unix=1790995455",
            "path_latest_live_handshake_unix=1790995519", // now - 181, still >= start
        );
        assert!(!parse_mesh_converged(&stale, now, RECOVERY_START_UNIX));
        let boundary = healthy_status_line().replace(
            "path_latest_live_handshake_unix=1790995455",
            "path_latest_live_handshake_unix=1790995520", // now - 180
        );
        assert!(parse_mesh_converged(&boundary, now, RECOVERY_START_UNIX));
    }

    #[test]
    fn parse_mesh_converged_rejects_future_dated_handshake() {
        // The daemon clock cannot run ahead of the poller's sample; a
        // future stamp is unusable evidence, not extra freshness.
        let future = healthy_status_line().replace(
            "path_latest_live_handshake_unix=1790995455",
            "path_latest_live_handshake_unix=1790995461", // POLL_NOW + 1
        );
        assert!(!parse_mesh_converged(
            &future,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn parse_mesh_converged_rejects_handshake_before_recovery_start() {
        // A handshake older than the crash window proves nothing about the
        // post-crash mesh.
        let pre_crash = healthy_status_line().replace(
            "path_latest_live_handshake_unix=1790995455",
            "path_latest_live_handshake_unix=1790995299",
        );
        assert!(!parse_mesh_converged(
            &pre_crash,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn parse_mesh_converged_rejects_missing_none_or_garbled_managed_peers() {
        let none = healthy_status_line().replace(
            "managed_peer_endpoints=client-a/192.0.2.10:51820+entry-b/192.0.2.11:51820",
            "managed_peer_endpoints=none",
        );
        assert!(!parse_mesh_converged(
            &none,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        let missing = healthy_status_line().replace(
            " managed_peer_endpoints=client-a/192.0.2.10:51820+entry-b/192.0.2.11:51820",
            "",
        );
        assert!(!parse_mesh_converged(
            &missing,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        // An empty `+` segment means the list was mangled: fail closed.
        let garbled = healthy_status_line().replace(
            "managed_peer_endpoints=client-a/192.0.2.10:51820+entry-b/192.0.2.11:51820",
            "managed_peer_endpoints=client-a/192.0.2.10:51820++entry-b/192.0.2.11:51820",
        );
        assert!(!parse_mesh_converged(
            &garbled,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn parse_mesh_converged_rejects_zero_or_missing_programmed_peers() {
        let zero = healthy_status_line().replace(
            "path_programmed_peer_count=2",
            "path_programmed_peer_count=0",
        );
        assert!(!parse_mesh_converged(
            &zero,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        let missing = healthy_status_line().replace(" path_programmed_peer_count=2", "");
        assert!(!parse_mesh_converged(
            &missing,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn parse_mesh_converged_fails_closed_on_missing_fields_and_garbled_numbers() {
        // Empty / malformed status => not converged.
        assert!(!parse_mesh_converged(
            "",
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        assert!(!parse_mesh_converged(
            "garbage without fields",
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        // Garbled numerics are not "zero and healthy": they are fail-closed.
        let garbled_live =
            healthy_status_line().replace("path_live_peer_count=2", "path_live_peer_count=many");
        assert!(!parse_mesh_converged(
            &garbled_live,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        let garbled_hs = healthy_status_line().replace(
            "path_latest_live_handshake_unix=1790995455",
            "path_latest_live_handshake_unix=later",
        );
        assert!(!parse_mesh_converged(
            &garbled_hs,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        // Old status format without the transport identity: unknown backend,
        // fail closed.
        let no_transport =
            healthy_status_line().replace(" transport_socket_identity_state=not_required", "");
        assert!(!parse_mesh_converged(
            &no_transport,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        // Missing handshake field entirely.
        let no_hs =
            healthy_status_line().replace(" path_latest_live_handshake_unix=1790995455", "");
        assert!(!parse_mesh_converged(
            &no_hs,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        // Unknown poll clock / recovery start (0): fail closed.
        assert!(!parse_mesh_converged(
            &healthy_status_line(),
            0,
            RECOVERY_START_UNIX
        ));
        assert!(!parse_mesh_converged(
            &healthy_status_line(),
            POLL_NOW_UNIX,
            0
        ));
    }

    // ----- managed_peer_count / is_shared_transport_basis units -----

    #[test]
    fn managed_peer_count_parses_entries_none_and_fail_closed() {
        assert_eq!(
            managed_peer_count("managed_peer_endpoints=a/1.2.3.4:1+b/5.6.7.8:2"),
            Some(2)
        );
        assert_eq!(managed_peer_count("managed_peer_endpoints=none"), Some(0));
        assert_eq!(managed_peer_count("state=Ready"), None);
        assert_eq!(
            managed_peer_count("managed_peer_endpoints=a/1.2.3.4:1++b/5.6.7.8:2"),
            None
        );
        assert_eq!(
            managed_peer_count("managed_peer_endpoints=a/1.2.3.4:1+"),
            None
        );
    }

    #[test]
    fn shared_transport_basis_requires_the_exact_userspace_shared_state() {
        // D1 fix: the ONLY shared basis is the exact userspace-shared
        // state. `blocked_backend_opaque_socket` is the REAL kernel
        // backend (the kernel command adapters set the blocker
        // unconditionally), so there — and on not_required, the
        // unavailable state, a truncated value or a missing field — the
        // wg-rekey half stays mandatory.
        assert!(is_shared_transport_basis(&format!(
            "transport_socket_identity_state={AUTHORITATIVE_BACKEND_SHARED_TRANSPORT}"
        )));
        assert!(!is_shared_transport_basis(
            "transport_socket_identity_state=blocked_backend_opaque_socket"
        ));
        assert!(!is_shared_transport_basis(
            "transport_socket_identity_state=authoritative_backend_shared_transport_unavailable"
        ));
        assert!(!is_shared_transport_basis(
            "transport_socket_identity_state=not_required"
        ));
        // Truncated values (a cap cutting mid-token) must never read as
        // the shared basis (D2: exact match fails closed).
        assert!(!is_shared_transport_basis(
            "transport_socket_identity_state=not_requ"
        ));
        assert!(!is_shared_transport_basis(
            "transport_socket_identity_state=authoritative_backend_shared_tran"
        ));
        // Missing field = unknown backend, NOT a shared basis (fail closed:
        // the wg half stays mandatory).
        assert!(!is_shared_transport_basis("state=Ready"));
    }

    // ----- Observation parsing + stage pass-check -----

    fn passing_output() -> String {
        [
            "teardown_registered_before_fault=true",
            "persistence_boundary=bundle-write",
            "watermark_before=200",
            "watermark_nonce_before=7",
            "bundle_before=present",
            "fault_signal=KILL",
            "crash_iterations=12",
            "observed_kill_count=12",
            "start_limit_resets=13",
            "mesh_poll_secs=21",
            "recovered=true",
            "measured_recovery_secs=7",
            "watermark_after=201",
            "watermark_nonce_after=7",
            "bundle_after=present",
            "bundle_parse_after=true",
            "keystore_empty_files_after=0",
            "mesh_status_line=node_id=node-a node_role=client state=Ready path_live_proven=true path_live_peer_count=2 managed_peer_endpoints=client-a/192.0.2.10:51820+entry-b/192.0.2.11:51820 path_programmed_peer_count=2 path_latest_live_handshake_unix=1790995455 bootstrap_error=none restricted_safe_mode=false transport_socket_identity_state=not_required",
            "recovery_start_unix=1790995300",
            "wg_interface_present=true",
            "wg_peer_handshakes=2 katana-client-peer-key:1790995400 katana-entry-peer-key:1790995450",
            "poll_now_unix=1790995460",
        ]
        .join("\n")
    }

    // Live 2026-09-10 (lenovo-bot): 12 kills tripped StartLimitBurst=5/60s and
    // the daemon never came back inside the deadline — systemd's limiter, not
    // the daemon, decided the verdict. The script must clear it per kill and
    // account for it in the observation.
    #[test]
    fn remote_script_resets_start_limit_per_kill_and_reports_the_count() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        assert!(
            script
                .matches("systemctl reset-failed \"$service\"")
                .count()
                >= 2,
            "reset-failed must precede both the per-iteration start and the final restart:\n{script}"
        );
        assert!(
            script.contains("printf 'start_limit_resets=%s\\n' \"$resets\""),
            "{script}"
        );
        let observation = CrashStageObservation::parse(&passing_output()).expect("parse");
        assert_eq!(observation.start_limit_resets, 13);
        let missing = passing_output().replace("start_limit_resets=13\n", "");
        assert!(
            CrashStageObservation::parse(&missing).is_err(),
            "the field is required"
        );
    }

    // The abort-path cleanup must clear the start limiter before its start:
    // an abort after >= StartLimitBurst kills leaves the limiter armed, and a
    // bare `systemctl start` is refused ("Start request repeated too
    // quickly"), inheriting a dead daemon into every later stage.
    #[test]
    fn remote_script_cleanup_resets_start_limit_before_teardown_start() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        let cleanup = script.find("cleanup() {").expect("cleanup fn");
        let body_end = script[cleanup..].find("\n}").expect("cleanup body end");
        let cleanup_body = &script[cleanup..cleanup + body_end];
        let reset = cleanup_body
            .find("systemctl reset-failed \"$service\"")
            .expect("reset-failed inside cleanup");
        let start = cleanup_body
            .find("systemctl start \"$service\"")
            .expect("start inside cleanup");
        assert!(
            reset < start,
            "cleanup must reset-failed before the teardown start:\n{script}"
        );
    }

    // The teardown trap must survive the SSH session dying (orchestrator
    // SIGKILL/timeout): a POSIX shell may not run an EXIT-only trap on
    // SIGHUP, so the registration has to name the signals explicitly.
    #[test]
    fn remote_script_arms_teardown_against_session_death() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        assert!(
            script.contains("trap cleanup EXIT HUP INT TERM"),
            "{script}"
        );
    }

    // RSA-0080: the guest's non-login PATH omits the sbin directories where
    // ip/systemctl live; the script pins an sbin-bearing PATH before any
    // lookup.
    #[test]
    fn remote_script_pins_an_sbin_bearing_path_before_any_lookup() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        let path_pos = script
            .find("PATH=\"/usr/local/sbin:/usr/sbin:/sbin:")
            .expect("sbin PATH line present");
        let first_lookup = script
            .find("command -v ")
            .expect("a command -v preflight exists");
        assert!(
            path_pos < first_lookup,
            "PATH must precede the first lookup:\n{script}"
        );
    }

    /// Live 2026-11-15 (katana-xnet-1491): `recovered` was true, then the
    /// daemon never answered status for 270 s and nothing on the target said
    /// why. The failure path must capture the unit state and the journal; the
    /// capture must be read-only, bounded, redacting and absent on a
    /// converged recovery.
    #[test]
    fn remote_script_captures_unconverged_diagnostics_only_on_the_failure_path() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        let poll_end = script
            .find("mesh_poll_secs=\"$(( $(date +%s) - start_unix ))\"")
            .expect("the mesh poll ends here");
        let init = script
            .find("mesh_loop_converged=false")
            .expect("the converged flag starts false");
        let set = script
            .find("if [ \"$wg_interface_present\" = true ]; then mesh_loop_converged=true; fi")
            .expect("the flag is set on the success path only when the interface is present");
        let block_start = script
            .find("diag_unit_state=\"\"")
            .expect("the diagnostics block exists");
        let block_end = script
            .find("printf 'mesh_poll_secs=%s\\n'")
            .expect("the diagnostics block ends before the first report line");
        assert!(init < set && set < poll_end, "{script}");
        assert!(
            poll_end < block_start && block_start < block_end,
            "{script}"
        );
        let block = &script[block_start..block_end];
        assert!(
            block.contains("if [ \"$mesh_loop_converged\" != true ]; then"),
            "the capture runs only when the mesh did not converge:\n{block}"
        );
        assert!(
            block.contains("systemctl show \"$service\""),
            "unit state is captured:\n{block}"
        );
        assert!(
            block.contains("journalctl -u \"$service\" --since \"@$start_unix\""),
            "the journal of the recovery window is captured:\n{block}"
        );
        assert!(
            block.contains("tail -n 80") && block.contains("cut -c1-300"),
            "the capture is bounded:\n{block}"
        );
        // The time bound: both reads run under `timeout 20` when it exists. The
        // executed tests cannot see this (their stubs get the same argv with
        // or without the prefix), so it is pinned in the text.
        assert!(
            block.contains("diag_timeout=\"timeout 20\"")
                && block.contains("$diag_timeout systemctl show \"$service\"")
                && block.contains("$diag_timeout journalctl -u \"$service\""),
            "both diagnostic reads must run under the timeout wrapper:\n{block}"
        );
        assert!(
            block.contains("{40,}") && block.contains("<redacted>"),
            "long token-like runs are replaced:\n{block}"
        );
        assert!(
            block.contains("printf 'diag_journal_line=%s\\n' \"$diag_line\""),
            "every journal line sits under the fixed prefix:\n{block}"
        );
        // Read-only: nothing in the block may change the unit or the host.
        for forbidden in [
            "systemctl start",
            "systemctl stop",
            "systemctl restart",
            "systemctl kill",
            "systemctl reset-failed",
            "systemctl reload",
            "kill ",
            "rm ",
        ] {
            assert!(
                !block.contains(forbidden),
                "the diagnostics block must be read-only, found `{forbidden}`:\n{block}"
            );
        }
    }

    /// The diagnostics are evidence, never a verdict input: a converged run
    /// with no diagnostics parses as before, and adding diagnostics to either a
    /// passing or a failing observation changes no pass condition.
    #[test]
    fn diagnostics_are_evidence_only_and_never_change_the_verdict() {
        let config = parse(&["--dry-run", "--persistence-boundary", "bundle-write"])
            .expect("dry-run config should parse");
        let converged = CrashStageObservation::parse(&passing_output()).expect("parse");
        assert!(converged.passed(90));
        assert!(!converged.diagnostics_captured());
        assert!(converged.mesh_status_answered());
        let report = render_live_report(&config, &converged);
        assert_eq!(report["stages"][2]["daemon_diagnostics"]["captured"], false);
        assert_eq!(report["stages"][2]["mesh_status_answered"], true);

        // Diagnostics attached to a PASSING observation do not flip anything.
        let with_diag_pass = format!(
            "{}\ndiag_unit_state=ActiveState=active SubState=running\ndiag_journal_line=rustynetd started",
            passing_output()
        );
        let observation = CrashStageObservation::parse(&with_diag_pass).expect("parse");
        assert!(observation.passed(90));
        assert!(observation.diagnostics_captured());

        // The 1491 shape: recovered, no parsable status, wg interface absent.
        let failing = passing_output()
            .lines()
            .map(|line| {
                if line.starts_with("mesh_status_line=") {
                    "mesh_status_line="
                } else if line.starts_with("wg_interface_present=") {
                    "wg_interface_present=false"
                } else if line.starts_with("wg_peer_handshakes=") {
                    "wg_peer_handshakes=0 "
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let bare = CrashStageObservation::parse(&failing).expect("parse");
        assert!(bare.recovered, "recovered is still true in this shape");
        assert!(!bare.mesh_status_answered());
        assert!(!bare.passed(90));
        let with_diag = format!(
            "{failing}\ndiag_unit_state=ActiveState=failed SubState=failed Result=start-limit-hit NRestarts=5 ExecMainStatus=0\ndiag_journal_line=1794732830.1 host rustynetd[1]: bootstrap error\ndiag_journal_line=1794732831.2 host systemd[1]: rustynetd.service: Start request repeated too quickly."
        );
        let diagnosed = CrashStageObservation::parse(&with_diag).expect("parse");
        assert!(
            !diagnosed.passed(90),
            "diagnostics never make a failure pass"
        );
        assert!(diagnosed.diagnostics_captured());
        assert_eq!(diagnosed.diag_journal_lines.len(), 2);
        let report = render_live_report(&config, &diagnosed);
        let stage = &report["stages"][2];
        assert_eq!(stage["status"], "fail");
        assert_eq!(stage["recovered"], true);
        assert_eq!(stage["mesh_status_answered"], false);
        assert_eq!(stage["daemon_diagnostics"]["captured"], true);
        assert!(
            stage["daemon_diagnostics"]["unit_state"]
                .as_str()
                .expect("unit state")
                .contains("Result=start-limit-hit")
        );
        assert_eq!(
            stage["daemon_diagnostics"]["journal_tail"]
                .as_array()
                .expect("journal tail")
                .len(),
            2
        );
    }

    /// A journal line is daemon-controlled text. Under the fixed prefix it
    /// cannot spell a key the parser reads, and the parser enforces the same
    /// bounds the script applies.
    #[test]
    fn journal_lines_cannot_forge_keys_and_are_bounded() {
        let forged = format!(
            "{}\ndiag_journal_line=observed_kill_count=99\ndiag_journal_line=recovered=false\ndiag_journal_line=mesh_status_line=forged",
            passing_output()
        );
        let observation = CrashStageObservation::parse(&forged).expect("parse");
        assert_eq!(observation.observed_kill_count, 12);
        assert!(observation.recovered);
        assert!(observation.mesh_status_line.starts_with("node_id=node-a"));
        assert!(observation.passed(90));

        let mut flood = passing_output();
        for n in 0..(MAX_DIAG_JOURNAL_LINES + 40) {
            flood.push_str(&format!("\ndiag_journal_line=line {n}"));
        }
        flood.push_str(&format!(
            "\ndiag_unit_state={}",
            "x".repeat(MAX_DIAG_UNIT_STATE_CHARS + 100)
        ));
        let observation = CrashStageObservation::parse(&flood).expect("parse");
        assert_eq!(observation.diag_journal_lines.len(), MAX_DIAG_JOURNAL_LINES);
        assert_eq!(
            observation.diag_unit_state.chars().count(),
            MAX_DIAG_UNIT_STATE_CHARS
        );

        let long = format!(
            "{}\ndiag_journal_line={}",
            passing_output(),
            "y".repeat(MAX_DIAG_JOURNAL_LINE_CHARS + 500)
        );
        let observation = CrashStageObservation::parse(&long).expect("parse");
        assert_eq!(
            observation.diag_journal_lines[0].chars().count(),
            MAX_DIAG_JOURNAL_LINE_CHARS
        );
    }

    /// The rendered remote script EXECUTED under `sh` with stub `systemctl`,
    /// `journalctl`, `rustynet` and `wg` first on PATH, then its real output
    /// parsed by the real parser. The text-only tests above cannot see a
    /// capture that never fires, a mutating command added to the block, a lost
    /// `g` flag or raised caps; these do. Linux only: the stubs assume a POSIX
    /// `sh` with coreutils and the converged case needs `/sys/class/net/lo`.
    #[cfg(target_os = "linux")]
    mod executed_script {
        use super::*;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        use std::process::Command;

        const UNIT_STATE: &str = "ActiveState=failed\nSubState=failed\nResult=start-limit-hit\nNRestarts=5\nExecMainStatus=0\n";
        const HEX32: &str = "aabbccddeeff00112233445566778899";
        const IDENT: &str =
            "transport_socket_identity_error=backend_authoritative_shared_transport_not_exposed";
        const BASE64: &str = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9w==";

        struct Sandbox {
            dir: PathBuf,
            _socket: UnixListener,
        }

        impl Sandbox {
            fn new(name: &str) -> Self {
                let dir = std::env::temp_dir()
                    .join(format!("rn-crash-diag-{}-{name}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(dir.join("bin")).expect("bin dir");
                let socket = UnixListener::bind(dir.join("daemon.sock")).expect("socket");
                let sandbox = Self {
                    dir,
                    _socket: socket,
                };
                sandbox.stub(
                    "systemctl",
                    "echo \"systemctl $*\" >> \"$STUB_DIR/calls.log\"\nif [ \"$1\" = show ]; then cat \"$STUB_DIR/unit_state.txt\" 2>/dev/null; fi\nexit 0\n",
                );
                sandbox.stub(
                    "journalctl",
                    "echo \"journalctl $*\" >> \"$STUB_DIR/calls.log\"\ncat \"$STUB_DIR/journal.txt\" 2>/dev/null\nexit 0\n",
                );
                sandbox.stub(
                    "rustynet",
                    "echo \"rustynet $*\" >> \"$STUB_DIR/calls.log\"\nif [ -f \"$STUB_DIR/converged\" ]; then\n  now=\"$(date +%s)\"\n  printf 'node_id=node-a bootstrap_error=none restricted_safe_mode=false transport_socket_identity_state=authoritative_backend_shared_transport managed_peer_endpoints=203.0.113.1:51820+203.0.113.2:51820 path_live_peer_count=2 path_programmed_peer_count=2 path_latest_live_handshake_unix=%s\\n' \"$now\"\n  exit 0\nfi\nexit 1\n",
                );
                sandbox.stub("wg", "exit 1\n");
                std::fs::write(sandbox.dir.join("calls.log"), "").expect("calls log");
                sandbox
            }

            fn stub(&self, name: &str, body: &str) {
                let path = self.dir.join("bin").join(name);
                std::fs::write(&path, format!("#!/bin/sh\n{body}")).expect("write stub");
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                    .expect("chmod stub");
            }

            fn file(&self, name: &str, contents: &str) {
                std::fs::write(self.dir.join(name), contents).expect("write fixture");
            }

            fn path_str(&self, name: &str) -> String {
                self.dir.join(name).to_string_lossy().into_owned()
            }

            /// Render, rewrite (system sbin PATH prefix and the absolute rustynet path
            /// only), run under `sh`, return stdout and the stub call log.
            fn run(&self, wg_interface: &str, deadline_secs: u64) -> (String, Vec<String>) {
                self.run_iterations(wg_interface, deadline_secs, 1)
            }

            fn run_iterations(
                &self,
                wg_interface: &str,
                deadline_secs: u64,
                iterations: u64,
            ) -> (String, Vec<String>) {
                let args = [
                    "--dry-run".to_owned(),
                    "--socket-path".to_owned(),
                    self.path_str("daemon.sock"),
                    "--service-name".to_owned(),
                    "rustynetd.service".to_owned(),
                    "--bundle-path".to_owned(),
                    self.path_str("bundle"),
                    "--watermark-path".to_owned(),
                    self.path_str("watermark"),
                    "--keystore-dir".to_owned(),
                    self.path_str("keys"),
                    "--wg-interface".to_owned(),
                    wg_interface.to_owned(),
                    "--recovery-deadline-secs".to_owned(),
                    deadline_secs.to_string(),
                    "--crash-iterations".to_owned(),
                    iterations.to_string(),
                ];
                let config = Config::parse(args).expect("config");
                let script = render_remote_crash_script(&config);
                let path_line = "PATH=\"/usr/local/sbin:/usr/sbin:/sbin:${PATH:-/usr/local/bin:/usr/bin:/bin}\"; export PATH";
                assert!(
                    script.contains(path_line),
                    "the script's PATH prologue changed; update this harness:\n{script}"
                );
                let rustynet_quoted = shell_quote(REMOTE_RUSTYNET_BIN);
                assert!(script.contains(&rustynet_quoted), "{script}");
                let script = script.replace(path_line, "export PATH").replace(
                    &rustynet_quoted,
                    &shell_quote(&self.dir.join("bin").join("rustynet").to_string_lossy()),
                );
                self.file("script.sh", &script);
                let output = Command::new("sh")
                    .arg(self.dir.join("script.sh"))
                    .env_clear()
                    .env(
                        "PATH",
                        format!("{}:/usr/bin:/bin", self.dir.join("bin").display()),
                    )
                    .env("STUB_DIR", &self.dir)
                    .output()
                    .expect("run sh");
                let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
                assert!(
                    output.status.success(),
                    "script failed: {:?}\nstdout:\n{stdout}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                );
                let calls = std::fs::read_to_string(self.dir.join("calls.log"))
                    .expect("calls log")
                    .lines()
                    .map(str::to_owned)
                    .collect();
                (stdout, calls)
            }
        }

        impl Drop for Sandbox {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        fn hostile_journal() -> String {
            let mut lines = (0..200)
                .map(|n| format!("1794732830.{n} host rustynetd[1]: filler line {n}"))
                .collect::<Vec<_>>();
            let colon_hex = (0..32)
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":");
            let byte_array = (0..32)
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!(
                "1794732831.1 h rustynetd[1]: key {HEX32} and {HEX32} end"
            ));
            lines.push(format!("1794732831.2 h rustynetd[1]: sig {BASE64} end"));
            lines.push(format!("1794732831.3 h rustynetd[1]: mac {colon_hex} end"));
            lines.push(format!(
                "1794732831.4 h rustynetd[1]: raw [{byte_array}] end"
            ));
            lines.push(format!("1794732831.5 h rustynetd[1]: {IDENT}"));
            lines.push("recovered=false".to_owned());
            lines.push("1794732831.6 h systemd[1]: carriage\rreturn kept".to_owned());
            lines.push(format!(
                "1794732831.7 h rustynetd[1]: {}",
                "word ".repeat(200)
            ));
            let mut text = lines.join("\n");
            text.push('\n');
            text
        }

        /// The failure path, executed: the unit state and the journal are
        /// captured, only the last 80 lines survive, token-like values are
        /// replaced, identifier tokens and CR handling behave, no line passes
        /// 300 bytes, a hostile line cannot spell a key, and the capture runs
        /// exactly two read-only commands before the existing cleanup.
        #[test]
        fn an_unconverged_recovery_captures_bounded_redacted_read_only_diagnostics() {
            let sandbox = Sandbox::new("unconverged");
            sandbox.file("unit_state.txt", UNIT_STATE);
            sandbox.file("journal.txt", &hostile_journal());
            let (stdout, calls) = sandbox.run("rnshim0", 1);
            let observation = CrashStageObservation::parse(&stdout).expect("parse real output");

            assert!(observation.recovered, "{stdout}");
            assert_eq!(observation.observed_kill_count, 1, "{stdout}");
            assert!(!observation.mesh_converged());
            assert!(!observation.passed(90));
            assert!(observation.diagnostics_captured(), "{stdout}");
            assert!(
                observation
                    .diag_unit_state
                    .contains("Result=start-limit-hit")
            );
            assert!(observation.diag_unit_state.contains("NRestarts=5"));

            let lines = &observation.diag_journal_lines;
            assert_eq!(
                lines.len(),
                80,
                "tail -n 80 keeps exactly the last 80 lines"
            );
            assert!(
                lines[0].contains("filler line 128"),
                "the window is the END of the journal: {}",
                lines[0]
            );
            let joined = lines.join("\n");
            assert!(
                !joined.contains(HEX32),
                "32-hex runs are replaced (all of them)"
            );
            assert!(
                !joined.contains("QUJDREVGR0hJSktMTU5P"),
                "base64 is replaced"
            );
            assert!(
                !joined.contains("00:01:02:03:04:05"),
                "colon hex is replaced"
            );
            assert!(
                !joined.contains("0, 1, 2, 3, 4, 5"),
                "byte arrays are replaced"
            );
            assert!(
                joined.matches("<redacted>").count() >= 5,
                "every secret-shaped token is replaced: {joined}"
            );
            assert!(joined.contains(IDENT), "identifier tokens are not blanked");
            assert!(!joined.contains('\r'), "carriage returns are stripped");
            assert!(
                lines.iter().all(|line| line.len() <= 300),
                "no journal line may pass 300 bytes"
            );
            assert!(
                stdout.contains("\ndiag_journal_line=recovered=false\n"),
                "a hostile line stays under the fixed prefix"
            );
            assert!(observation.recovered, "and it did not change `recovered`");

            let first_show = calls
                .iter()
                .position(|call| call.starts_with("systemctl show"))
                .expect("the unit state was read");
            let after = &calls[first_show..];
            assert_eq!(
                after.len(),
                4,
                "the capture is two reads, then only the existing cleanup: {after:?}"
            );
            assert_eq!(
                after[0],
                "systemctl show rustynetd.service -p ActiveState -p SubState -p Result -p NRestarts -p ExecMainStatus"
            );
            assert!(
                after[1].starts_with("journalctl -u rustynetd.service --since @")
                    && after[1].ends_with(" --no-pager -o short-unix -n 80"),
                "{}",
                after[1]
            );
            assert_eq!(after[2], "systemctl reset-failed rustynetd.service");
            assert_eq!(after[3], "systemctl start rustynetd.service");
        }

        /// K1: the reader understands the REAL daemon watermark format (F1).
        // Mutation caught: the old `assignment`-key reader (always `absent`).
        #[test]
        fn executed_reads_the_real_daemon_format() {
            let sandbox = Sandbox::new("wm-format");
            sandbox.file(
                "watermark",
                &format!(
                    "version=2\ngenerated_at_unix=1790995300\nnonce=7\npayload_digest_sha256={HEX32}{HEX32}\n"
                ),
            );
            sandbox.file("converged", "");
            let (stdout, _calls) = sandbox.run("lo", 3);
            let observation = CrashStageObservation::parse(&stdout).expect("parse real output");
            assert_eq!(
                observation.watermark_before,
                WatermarkSample::Value(1790995300)
            );
            assert_eq!(
                observation.watermark_after,
                WatermarkSample::Value(1790995300)
            );
            assert_eq!(
                observation.watermark_nonce_before,
                WatermarkSample::Value(7)
            );
            assert_eq!(observation.watermark_nonce_after, WatermarkSample::Value(7));
            assert!(observation.passed(90), "{stdout}");
        }

        /// K2: every non-strict shape reports `unreadable`; a missing path
        /// reports `absent`. Each fails the stage closed.
        // Mutation caught: a lenient awk / first-match-wins reader.
        #[test]
        fn executed_unreadable_shapes_report_unreadable() {
            let digest64 = format!("{HEX32}{HEX32}");
            let good = format!(
                "version=2\ngenerated_at_unix=200\nnonce=7\npayload_digest_sha256={digest64}\n"
            );
            for (name, contents) in [
                ("legacy-assignment-key", "assignment=5\n".to_owned()),
                ("version-1", good.replace("version=2", "version=1")),
                (
                    "duplicate-nonce",
                    good.replace("nonce=7", "nonce=7\nnonce=8"),
                ),
                ("unknown-extra-key", format!("{good}extra=1\n")),
                (
                    "missing-digest",
                    good.replace(&format!("payload_digest_sha256={digest64}\n"), ""),
                ),
                ("digest-63", good.replace(&digest64, &digest64[..63])),
                (
                    "digest-65",
                    good.replace(&digest64, &format!("{digest64}a")),
                ),
                ("non-hex-digest", good.replace(&digest64, &"g".repeat(64))),
                ("crlf", good.replace('\n', "\r\n")),
                ("empty-file", String::new()),
                ("blank-line-inside", good.replace("nonce=7", "\nnonce=7")),
                ("non-digit-nonce", good.replace("nonce=7", "nonce=7x")),
                (
                    "nonce-21-digits",
                    good.replace("nonce=7", "nonce=123456789012345678901"),
                ),
            ] {
                let sandbox = Sandbox::new(&format!("wm-bad-{name}"));
                sandbox.file("watermark", &contents);
                sandbox.file("converged", "");
                let (stdout, _calls) = sandbox.run("lo", 1);
                let observation = CrashStageObservation::parse(&stdout)
                    .unwrap_or_else(|err| panic!("{name}: parse real output: {err}\n{stdout}"));
                assert_eq!(
                    observation.watermark_before,
                    WatermarkSample::Unreadable,
                    "{name}"
                );
                assert_eq!(
                    observation.watermark_nonce_before,
                    WatermarkSample::Unreadable,
                    "{name}"
                );
                assert!(
                    !observation.passed(90),
                    "{name}: unreadable must fail closed"
                );
            }
            let sandbox = Sandbox::new("wm-absent");
            sandbox.file("converged", "");
            let (stdout, _calls) = sandbox.run("lo", 1);
            let observation = CrashStageObservation::parse(&stdout).expect("parse real output");
            assert_eq!(observation.watermark_before, WatermarkSample::Absent);
            assert_eq!(observation.watermark_nonce_before, WatermarkSample::Absent);
            assert!(!observation.passed(90));
        }

        /// K3: a kill-time rewrite to a LOWER pair fails the stage through the
        /// real script; an equal/higher pair passes the watermark part.
        // Mutation caught: comparing generated_at_unix only (same-second
        // nonce rollback would pass).
        #[test]
        fn executed_regression_through_the_real_script_fails_the_stage() {
            let digest64 = format!("{HEX32}{HEX32}");
            let initial = format!(
                "version=2\ngenerated_at_unix=200\nnonce=7\npayload_digest_sha256={digest64}\n"
            );
            let config = parse(&["--dry-run"]).expect("dry-run config");
            for (name, generation, nonce, regressed) in [
                ("lower-gen", 199u64, 7u64, true),
                ("same-gen-lower-nonce", 200, 6, true),
                ("equal-pair", 200, 7, false),
                ("higher-gen", 201, 0, false),
            ] {
                let sandbox = Sandbox::new(&format!("wm-regress-{name}"));
                sandbox.file("watermark", &initial);
                sandbox.file("converged", "");
                sandbox.stub(
                    "systemctl",
                    &format!(
                        "echo \"systemctl $*\" >> \"$STUB_DIR/calls.log\"\nif [ \"$1\" = kill ]; then\n  printf 'version=2\\ngenerated_at_unix={generation}\\nnonce={nonce}\\npayload_digest_sha256={digest64}\\n' > \"$STUB_DIR/watermark\"\nfi\nexit 0\n"
                    ),
                );
                let (stdout, _calls) = sandbox.run("lo", 3);
                let observation = CrashStageObservation::parse(&stdout).expect("parse real output");
                assert_eq!(
                    observation.watermark_before,
                    WatermarkSample::Value(200),
                    "{name}"
                );
                assert_eq!(
                    observation.watermark_nonce_before,
                    WatermarkSample::Value(7),
                    "{name}"
                );
                assert_eq!(
                    observation.watermark_after,
                    WatermarkSample::Value(generation),
                    "{name}"
                );
                assert_eq!(
                    observation.watermark_nonce_after,
                    WatermarkSample::Value(nonce),
                    "{name}"
                );
                assert_eq!(observation.passed(90), !regressed, "{name}");
                let report = render_live_report(&config, &observation);
                assert_eq!(
                    report["stages"][2]["watermark_regressed"], regressed,
                    "{name}"
                );
                assert_eq!(
                    report["security_invariants"]["watermark_regressed"], regressed,
                    "{name}"
                );
            }
        }

        /// K4: the counters distinguish a successful reload from the HUP
        /// fallback, cross-checked against the stub call log.
        // Mutation caught: counters hardwired to zero (or counting the wrong
        // branch).
        #[test]
        fn executed_kick_counters_distinguish_reload_from_hup() {
            for (name, reload_exit, expect_ok, expect_hup) in
                [("reload-fails", 1, 0u64, 1u64), ("reload-ok", 0, 1, 0)]
            {
                let sandbox = Sandbox::new(&format!("wm-kick-{name}"));
                sandbox.file("converged", "");
                sandbox.stub(
                    "systemctl",
                    &format!(
                        "echo \"systemctl $*\" >> \"$STUB_DIR/calls.log\"\nif [ \"$1\" = reload ]; then exit {reload_exit}; fi\nexit 0\n"
                    ),
                );
                let (stdout, calls) = sandbox.run("lo", 3);
                let observation = CrashStageObservation::parse(&stdout).expect("parse real output");
                assert_eq!(observation.reload_kick_ok, expect_ok, "{name}");
                assert_eq!(observation.hup_fallback_kicks, expect_hup, "{name}");
                let hup_calls = calls
                    .iter()
                    .filter(|call| call.starts_with("systemctl kill -s HUP"))
                    .count();
                assert_eq!(
                    u64::try_from(hup_calls).expect("hup call count fits u64"),
                    expect_hup,
                    "{name}"
                );
            }
        }

        /// T7: input shapes that exactly ONE strictness layer rejects, run
        /// through the real script (a positive control first). A text pin
        /// cannot isolate these; only execution can.
        // Mutation caught: the `wc -l` = 4 gate dropped, the digits regex
        // allowing an empty value (`*` for `+`), or `-f` instead of `-e`
        // (a directory would then read `absent`, not `unreadable`).
        #[test]
        fn executed_reader_shapes_that_only_one_layer_rejects() {
            let digest64 = format!("{HEX32}{HEX32}");
            let good = format!(
                "version=2\ngenerated_at_unix=200\nnonce=7\npayload_digest_sha256={digest64}\n"
            );
            let sandbox = Sandbox::new("wm-layer-good");
            sandbox.file("watermark", &good);
            sandbox.file("converged", "");
            let (stdout, _calls) = sandbox.run("lo", 1);
            let observation = CrashStageObservation::parse(&stdout).expect("parse real output");
            assert_eq!(observation.watermark_before, WatermarkSample::Value(200));
            assert_eq!(
                observation.watermark_nonce_before,
                WatermarkSample::Value(7)
            );

            for (name, contents) in [
                ("no-final-newline", good.trim_end_matches('\n').to_owned()),
                ("empty-nonce", good.replace("nonce=7", "nonce=")),
                (
                    "empty-gen",
                    good.replace("generated_at_unix=200", "generated_at_unix="),
                ),
            ] {
                let sandbox = Sandbox::new(&format!("wm-layer-{name}"));
                sandbox.file("watermark", &contents);
                sandbox.file("converged", "");
                let (stdout, _calls) = sandbox.run("lo", 1);
                let observation = CrashStageObservation::parse(&stdout)
                    .unwrap_or_else(|err| panic!("{name}: parse real output: {err}\n{stdout}"));
                assert_eq!(
                    observation.watermark_before,
                    WatermarkSample::Unreadable,
                    "{name}"
                );
                assert_eq!(
                    observation.watermark_nonce_before,
                    WatermarkSample::Unreadable,
                    "{name}"
                );
                assert_eq!(
                    observation.watermark_after,
                    WatermarkSample::Unreadable,
                    "{name}"
                );
                assert_eq!(
                    observation.watermark_nonce_after,
                    WatermarkSample::Unreadable,
                    "{name}"
                );
                assert!(!observation.passed(90), "{name}");
            }

            let sandbox = Sandbox::new("wm-layer-directory");
            std::fs::create_dir(sandbox.dir.join("watermark")).expect("watermark directory");
            sandbox.file("converged", "");
            let (stdout, _calls) = sandbox.run("lo", 1);
            let observation = CrashStageObservation::parse(&stdout).expect("parse real output");
            assert_eq!(observation.watermark_before, WatermarkSample::Unreadable);
            assert_eq!(
                observation.watermark_nonce_before,
                WatermarkSample::Unreadable
            );
            assert_eq!(observation.watermark_after, WatermarkSample::Unreadable);
            assert_eq!(
                observation.watermark_nonce_after,
                WatermarkSample::Unreadable
            );
            assert!(!observation.passed(90));
            let config = parse(&["--dry-run"]).expect("dry-run config");
            let report = render_live_report(&config, &observation);
            assert_eq!(report["stages"][2]["watermark_state"], "unreadable_before");
        }

        /// T8: the reload/HUP kick counters ACCUMULATE over several
        /// iterations, cross-checked against the stub call log. One
        /// iteration (the old K4) cannot tell `+=` from `=`.
        // Mutation caught: a counter reset instead of accumulated each
        // iteration (`=` for `+=`), or the reload/HUP counters swapped.
        #[test]
        fn executed_kick_counters_accumulate_over_iterations() {
            let sandbox = Sandbox::new("wm-kick-accumulate");
            sandbox.file("converged", "");
            sandbox.stub(
                "systemctl",
                "echo \"systemctl $*\" >> \"$STUB_DIR/calls.log\"\nif [ \"$1\" = reload ]; then\n  n=$(cat \"$STUB_DIR/reload_n\" 2>/dev/null || echo 0)\n  n=$((n + 1))\n  echo \"$n\" > \"$STUB_DIR/reload_n\"\n  if [ \"$n\" = 2 ] || [ \"$n\" = 4 ]; then exit 1; fi\nfi\nexit 0\n",
            );
            let (stdout, calls) = sandbox.run_iterations("lo", 3, 5);
            let observation = CrashStageObservation::parse(&stdout).expect("parse real output");
            assert_eq!(observation.observed_kill_count, 5);
            assert_eq!(observation.reload_kick_ok, 3);
            assert_eq!(observation.hup_fallback_kicks, 2);
            let hup_calls = calls
                .iter()
                .filter(|call| call.starts_with("systemctl kill -s HUP"))
                .count();
            let kill_calls = calls
                .iter()
                .filter(|call| call.starts_with("systemctl kill -s KILL"))
                .count();
            assert_eq!(hup_calls, 2, "{calls:?}");
            assert_eq!(kill_calls, 5, "{calls:?}");
        }

        /// The converged path, executed: nothing is captured and neither
        /// diagnostic command runs.
        #[test]
        fn a_converged_recovery_captures_nothing_and_runs_no_diagnostic_command() {
            let sandbox = Sandbox::new("converged");
            sandbox.file("unit_state.txt", UNIT_STATE);
            sandbox.file(
                "journal.txt",
                "1794732830.0 h rustynetd[1]: SHOULD_NOT_APPEAR\n",
            );
            sandbox.file("converged", "");
            let (stdout, calls) = sandbox.run("lo", 3);
            let observation = CrashStageObservation::parse(&stdout).expect("parse real output");
            assert!(observation.mesh_converged(), "{stdout}");
            assert!(!observation.diagnostics_captured(), "{stdout}");
            assert!(!stdout.contains("SHOULD_NOT_APPEAR"), "{stdout}");
            assert!(stdout.contains("\ndiag_unit_state=\n"), "{stdout}");
            assert!(
                !calls.iter().any(
                    |call| call.starts_with("journalctl") || call.starts_with("systemctl show")
                ),
                "no diagnostic command on a converged recovery: {calls:?}"
            );
        }

        /// The script's poll can stop on the status half alone, but the stage
        /// verdict also needs the OS interface. A healthy-looking status with no
        /// interface is a FAILED stage, so it must still carry diagnostics.
        #[test]
        fn a_healthy_status_with_a_missing_interface_still_captures_diagnostics() {
            let sandbox = Sandbox::new("noiface");
            sandbox.file("unit_state.txt", UNIT_STATE);
            sandbox.file(
                "journal.txt",
                "1794732830.0 h rustynetd[1]: interface never came up\n",
            );
            sandbox.file("converged", "");
            let (stdout, _calls) = sandbox.run("rnshim0", 3);
            let observation = CrashStageObservation::parse(&stdout).expect("parse real output");
            assert!(!observation.wg_interface_present, "{stdout}");
            assert!(
                !observation.mesh_converged(),
                "the verdict needs the interface"
            );
            assert!(observation.diagnostics_captured(), "{stdout}");
            assert!(
                observation
                    .diag_journal_lines
                    .iter()
                    .any(|line| line.contains("interface never came up")),
                "{stdout}"
            );
        }
    }

    // Live 2026-09-11: socket recovery in 8 s but the mesh had not re-proven a
    // path at that instant; the script must poll to the deadline. b78: the
    // poll breaks early only when the status half holds AND peer liveness is
    // proven on the backend's basis. glm-fix-chaos-crash-recovery: the
    // status half is evaluated by an order-independent awk (per-token
    // lookups, since the real status line puts restricted_safe_mode/
    // bootstrap_error BEFORE the path_* fields) over the same liveness
    // fields mesh_status.rs uses, and every poll samples the poller's own
    // clock (`poll_now_unix`) so the daemon-reported handshake can be
    // freshness-checked.
    #[test]
    fn remote_script_polls_mesh_convergence_after_recovery() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        assert!(
            script.contains("wg show \"$wg_interface\" latest-handshakes"),
            "{script}"
        );
        assert!(
            script.contains("val($0, \"path_live_peer_count\")"),
            "{script}"
        );
        assert!(
            script.contains("val($0, \"path_latest_live_handshake_unix\")"),
            "{script}"
        );
        assert!(
            script.contains("val($0, \"managed_peer_endpoints\")"),
            "{script}"
        );
        assert!(
            script.contains("val($0, \"transport_socket_identity_state\")"),
            "{script}"
        );
        assert!(script.contains("poll_now_unix=\"$(date +%s)\""), "{script}");
        assert!(
            script.contains("printf 'mesh_poll_secs=%s\\n' \"$mesh_poll_secs\""),
            "{script}"
        );
        let observation = CrashStageObservation::parse(&passing_output()).expect("parse");
        assert_eq!(observation.mesh_poll_secs, 21);
        assert_eq!(observation.poll_now_unix, 1_790_995_460);
    }

    // The early-break arm must be evaluated BEFORE the deadline check so a
    // healthy mesh exits the loop at the first satisfying sample instead of
    // burning the full 3x window (the old never-matching glob always did).
    #[test]
    fn remote_script_early_break_arm_precedes_deadline_check() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        let break_arm = script
            .find("[ \"$status_half\" = true ]")
            .expect("status half break arm");
        let deadline_check = script
            .find("[ \"$(date +%s)\" -ge \"$mesh_end_unix\" ] && break")
            .expect("deadline check");
        assert!(
            break_arm < deadline_check,
            "break arm must precede the deadline check:\n{script}"
        );
    }

    // The poll clock must be sampled INSIDE the loop (before the status
    // capture) so the freshness check uses the same instant the status was
    // read, and the value must be printed even when recovery failed so the
    // parser always sees it (fail closed).
    #[test]
    fn remote_script_samples_and_prints_poll_clock() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        let clock = script
            .find("poll_now_unix=\"$(date +%s)\"")
            .expect("per-poll clock sample");
        let status = script
            .find("status_all=\"$(env RUSTYNET_DAEMON_SOCKET=")
            .expect("status capture");
        let init = script.find("poll_now_unix=0").expect("pre-branch init");
        let branch = script
            .find("if [ \"$recovered\" = true ]; then")
            .expect("branch");
        let print = script
            .find("printf 'poll_now_unix=%s\\n' \"$poll_now_unix\"")
            .expect("clock print");
        assert!(init < branch, "{script}");
        assert!(branch < clock, "{script}");
        assert!(clock < status, "{script}");
        assert!(branch < print, "{script}");
    }

    // The awk ready-check must treat a handshake stamped EXACTLY at
    // recovery start as rekeyed (>= semantics, mirroring
    // all_peers_rekeyed_since): only a strictly-older timestamp is stale.
    #[test]
    fn remote_script_rekey_check_uses_ge_semantics() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        assert!(
            script.contains("p[2] + 0 < start + 0) stale = 1"),
            "{script}"
        );
    }

    // The evidence fields must be printed on EVERY path (initialized before
    // the recovered branch) so the Rust parser always sees them and a
    // not-recovered run fails closed on the wg half instead of erroring.
    #[test]
    fn remote_script_emits_wg_evidence_fields_even_when_not_recovered() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        let init = script
            .find("wg_interface_present=false")
            .expect("pre-branch initialization");
        let branch = script
            .find("if [ \"$recovered\" = true ]; then")
            .expect("branch");
        let print = script
            .find("printf 'recovery_start_unix=%s\\n' \"$recovery_start_unix\"")
            .expect("evidence print");
        assert!(init < branch, "{script}");
        assert!(branch < print, "{script}");
        assert!(
            script.contains("printf 'wg_interface_present=%s\\n' \"$wg_interface_present\""),
            "{script}"
        );
        assert!(
            script.contains("printf 'wg_peer_handshakes=%s\\n' \"$wg_peer_handshakes\""),
            "{script}"
        );
        assert!(
            script.contains("printf 'poll_now_unix=%s\\n' \"$poll_now_unix\""),
            "{script}"
        );
    }

    #[test]
    fn observation_parses_passing_output() {
        let observation = CrashStageObservation::parse(&passing_output()).expect("parse");
        assert!(observation.passed(90));
        assert_eq!(observation.observed_kill_count, 12);
        assert_eq!(observation.watermark_after, WatermarkSample::Value(201));
        assert_eq!(observation.bundle_after, BundleState::Present);
    }

    #[test]
    fn observation_parses_embedded_mesh_status_line() {
        // The mesh_status_line value embeds spaces and `=` chars; the
        // per-line key parser must keep the whole status line intact and
        // must NOT let its inner `bootstrap_error=` token shadow other keys.
        let observation = CrashStageObservation::parse(&passing_output()).expect("parse");
        assert!(
            observation
                .mesh_status_line
                .contains("path_live_proven=true")
        );
        assert!(observation.mesh_converged());
        // The inner token does not get mis-parsed as a top-level key.
        assert_eq!(observation.observed_kill_count, 12);
    }

    #[test]
    fn observation_fails_when_no_kill_landed() {
        // A never-run injection (zero kills) must FAIL, not silently pass.
        let output = passing_output().replace("observed_kill_count=12", "observed_kill_count=0");
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(!observation.passed(90));
    }

    #[test]
    fn observation_fails_when_mesh_not_converged() {
        // Daemon came back but never re-handshook to a healthy mesh.
        let output = passing_output().replace(
            "path_live_proven=true path_live_peer_count=2",
            "path_live_proven=false path_live_peer_count=0",
        );
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(!observation.mesh_converged());
        assert!(!observation.passed(90));
    }

    #[test]
    fn observation_fails_when_mesh_status_absent() {
        // Empty mesh status line (recovery captured nothing) => not converged.
        let output = passing_output().replace(
            "mesh_status_line=node_id=node-a node_role=client state=Ready path_live_proven=true path_live_peer_count=2 managed_peer_endpoints=client-a/192.0.2.10:51820+entry-b/192.0.2.11:51820 path_programmed_peer_count=2 path_latest_live_handshake_unix=1790995455 bootstrap_error=none restricted_safe_mode=false transport_socket_identity_state=not_required",
            "mesh_status_line=",
        );
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(observation.mesh_status_line.is_empty());
        assert!(!observation.passed(90));
    }

    #[test]
    fn observation_fails_on_watermark_downgrade() {
        let output = passing_output().replace("watermark_after=201", "watermark_after=199");
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(!observation.passed(90));
    }

    #[test]
    fn observation_fails_on_truncated_bundle() {
        let output =
            passing_output().replace("bundle_parse_after=true", "bundle_parse_after=false");
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(!observation.passed(90));
    }

    #[test]
    fn observation_fails_when_not_recovered_in_deadline() {
        let output =
            passing_output().replace("measured_recovery_secs=7", "measured_recovery_secs=91");
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(!observation.passed(90));
    }

    #[test]
    fn observation_parse_rejects_missing_key() {
        let output = passing_output().replace("watermark_after=201\n", "");
        let err = CrashStageObservation::parse(&output).expect_err("missing key must error");
        assert!(err.contains("watermark_after"));
    }

    #[test]
    fn live_report_marks_selected_boundary_stage_and_others_skipped() {
        let config = parse(&["--dry-run", "--persistence-boundary", "bundle-write"])
            .expect("dry-run config should parse");
        let observation = CrashStageObservation::parse(&passing_output()).expect("parse");
        let report = render_live_report(&config, &observation);
        assert_eq!(report["overall_status"], "pass");
        assert_eq!(report["implemented_stage_count"], 1);
        assert_eq!(report["remaining_stage_count"], 2);
        let stages = report["stages"].as_array().expect("stages array");
        assert_eq!(stages[2]["name"], "chaos_crash_during_bundle_write");
        assert_eq!(stages[2]["status"], "pass");
        assert_eq!(stages[2]["watermark_regressed"], false);
        assert_eq!(stages[2]["atomic_state"], true);
        assert_eq!(stages[0]["status"], "skipped");
        assert_eq!(stages[1]["status"], "skipped");
    }

    #[test]
    fn live_report_membership_boundary_targets_stage_zero() {
        let config = parse(&["--dry-run", "--persistence-boundary", "membership-apply"])
            .expect("dry-run config should parse");
        let output = passing_output().replace(
            "persistence_boundary=bundle-write",
            "persistence_boundary=membership-apply",
        );
        let observation = CrashStageObservation::parse(&output).expect("parse");
        let report = render_live_report(&config, &observation);
        let stages = report["stages"].as_array().expect("stages array");
        assert_eq!(stages[0]["name"], "chaos_crash_during_membership_apply");
        assert_eq!(stages[0]["status"], "pass");
        assert_eq!(stages[1]["status"], "skipped");
        assert_eq!(stages[2]["status"], "skipped");
    }

    #[test]
    fn live_report_surfaces_watermark_downgrade_as_fail() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let output = passing_output().replace("watermark_after=201", "watermark_after=199");
        let observation = CrashStageObservation::parse(&output).expect("parse");
        let report = render_live_report(&config, &observation);
        assert_eq!(report["overall_status"], "fail");
        let stages = report["stages"].as_array().expect("stages array");
        assert_eq!(stages[2]["status"], "fail");
        assert_eq!(stages[2]["watermark_regressed"], true);
        assert_eq!(report["security_invariants"]["watermark_regressed"], true);
    }

    // ----- b78 WITNESSES: per-peer post-crash rekey criterion -----
    // These four tests FAIL against the pre-b78 harness: (1) the old
    // criterion demanded path_live_proven=true (the 30 s simultaneity
    // lottery) even when every peer provably rekeyed after the crash, and
    // (2) the old criterion let a peer with NO post-crash handshake slip
    // through when the other peer happened to be fresh at the sample
    // instant. (3)/(4) pin the wg evidence read and the field-order-
    // corrected early break in the remote script.

    #[test]
    fn observation_passes_when_path_live_proven_false_but_every_peer_rekeyed_since_recovery() {
        let output = passing_output().replace("path_live_proven=true", "path_live_proven=false");
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(
            observation.passed(90),
            "every peer rekeyed post-crash must pass even when the daemon's 30 s \
             simultaneity window was not sampled"
        );
    }

    #[test]
    fn observation_fails_when_one_peer_never_rekeyed_since_recovery() {
        let output = passing_output().replace(
            "wg_peer_handshakes=2 katana-client-peer-key:1790995400 katana-entry-peer-key:1790995450",
            "wg_peer_handshakes=2 katana-client-peer-key:1790995400 katana-entry-peer-key:900",
        );
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(
            !observation.passed(90),
            "a peer with no post-crash handshake must fail the stage, not hide \
             behind the other peer's fresh sample"
        );
    }

    #[test]
    fn remote_script_reads_wg_latest_handshakes_for_every_peer() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        assert!(
            script.contains("wg show \"$wg_interface\" latest-handshakes"),
            "the mesh poll must read per-peer handshakes from the OS WireGuard \
             interface directly:\n{script}"
        );
        assert!(
            script.contains("printf 'wg_peer_handshakes=%s\\n' \"$wg_peer_handshakes\""),
            "the report evidence must carry the per-peer handshake sample:\n{script}"
        );
    }

    #[test]
    fn remote_script_breaks_early_on_corrected_field_order_and_all_peer_rekey() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        // The real status line puts restricted_safe_mode/bootstrap_error
        // BEFORE the path_* fields (katana-u32 mesh_status_line), so the old
        // glob could never match and every run burned the full 3x window.
        assert!(
            !script.contains(
                "*path_live_proven=true*path_live_peer_count=[1-9]*bootstrap_error=none*restricted_safe_mode=false*) break ;;"
            ),
            "the impossible-order glob must be gone:\n{script}"
        );
        assert!(
            script.contains("val($0, \"restricted_safe_mode\")"),
            "{script}"
        );
        assert!(script.contains("val($0, \"bootstrap_error\")"), "{script}");
        assert!(
            script.contains("val($0, \"path_live_peer_count\")"),
            "{script}"
        );
        // Shared/userspace transport: the daemon status is the liveness
        // basis — but ONLY on the EXACT authoritative_backend_shared_
        // transport state (kernel backends report
        // blocked_backend_opaque_socket and keep the wg rekey arm
        // mandatory); the wg rekey arm stays for every other state.
        assert!(
            script.contains("state == \"authoritative_backend_shared_transport\""),
            "{script}"
        );
        assert!(
            !script.contains("state != \"not_required\""),
            "the everything-but-kernel misclassification must stay gone:\n{script}"
        );
        assert!(script.contains("[ \"$shared_basis\" = true ]"), "{script}");
        assert!(script.contains("[ \"$wg_rekeyed\" = true ]"), "{script}");
    }

    // ----- PURE EVALUATOR (4/5): parse_wg_peer_handshakes -----

    #[test]
    fn wg_sample_parses_two_peers() {
        let peers = parse_wg_peer_handshakes(
            "2 katana-client-peer-key:1790995400 katana-entry-peer-key:1790995450",
        )
        .expect("valid sample");
        assert_eq!(
            peers,
            vec![
                ("katana-client-peer-key".to_owned(), 1790995400),
                ("katana-entry-peer-key".to_owned(), 1790995450),
            ]
        );
    }

    #[test]
    fn wg_sample_parses_zero_peers_as_empty() {
        // The script prints "0 " when the interface listed no peers; that
        // is a WELL-FORMED but FAILING sample (no peers => no proof), not a
        // parse error.
        assert_eq!(
            parse_wg_peer_handshakes("0 ").expect("empty sample"),
            vec![]
        );
    }

    #[test]
    fn wg_sample_fails_closed_on_count_mismatch() {
        // Two tokens after a declared count of 3: wg output was truncated
        // or mangled => unusable evidence.
        let err =
            parse_wg_peer_handshakes("3 k1:1 k2:2").expect_err("count mismatch must fail closed");
        assert!(err.contains("declared 3"), "{err}");
    }

    #[test]
    fn wg_sample_fails_closed_on_invalid_count() {
        assert!(parse_wg_peer_handshakes("").is_err(), "empty sample");
        assert!(parse_wg_peer_handshakes("x k:1").is_err(), "garbage count");
        assert!(
            parse_wg_peer_handshakes("-1 k:1").is_err(),
            "negative count"
        );
    }

    #[test]
    fn wg_sample_fails_closed_on_malformed_tokens() {
        // No colon: the tab separator was lost.
        assert!(parse_wg_peer_handshakes("1 justakey").is_err());
        // Extra field: a third tab-separated column.
        assert!(parse_wg_peer_handshakes("1 a:b:5").is_err());
        // Non-numeric epoch.
        assert!(parse_wg_peer_handshakes("1 key:later").is_err());
        // Empty peer key.
        assert!(parse_wg_peer_handshakes("1 :5").is_err());
    }

    // ----- PURE EVALUATOR (5/5): all_peers_rekeyed_since / wg_mesh_rekeyed -----

    #[test]
    fn all_peers_rekeyed_requires_every_peer_at_or_after_start() {
        let fresh = vec![("a".to_owned(), 1100), ("b".to_owned(), 1200)];
        assert!(all_peers_rekeyed_since(&fresh, 1000));
        // Equal to recovery start counts (>= semantics).
        assert!(all_peers_rekeyed_since(&fresh, 1100));
        let one_stale = vec![("a".to_owned(), 1100), ("b".to_owned(), 900)];
        assert!(!all_peers_rekeyed_since(&one_stale, 1000));
    }

    #[test]
    fn all_peers_rekeyed_fails_closed_on_no_peers() {
        assert!(!all_peers_rekeyed_since(&[], 1000));
    }

    #[test]
    fn wg_mesh_rekeyed_fails_closed_on_malformed_or_unknown_start() {
        // Malformed output never passes.
        assert!(!wg_mesh_rekeyed("2 k1:1100", 1000));
        assert!(!wg_mesh_rekeyed("1 bad-token", 1000));
        // No peers listed: fail closed.
        assert!(!wg_mesh_rekeyed("0 ", 1000));
        // Unknown recovery start (0): fail closed.
        assert!(!wg_mesh_rekeyed("1 k:1100", 0));
        // Well-formed and all fresh: passes.
        assert!(wg_mesh_rekeyed("1 k:1100", 1000));
    }

    // ----- PURE: mesh_recovered (the full criterion) -----

    #[test]
    fn mesh_recovered_accepts_all_peers_rekeyed() {
        // Kernel backend: status half holds AND every peer rekeyed.
        assert!(mesh_recovered(
            &healthy_status_line(),
            true,
            "2 a:1790995400 b:1790995450",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
    }

    #[test]
    fn mesh_recovered_accepts_shared_transport_with_empty_wg_sample() {
        // THE glm-fix-chaos-crash-recovery witness. On the userspace-shared
        // transport the kernel interface lists none of the daemon's peers,
        // so `wg show` returns an empty sample on every poll while the mesh
        // is fully converged (katana-xnet-116/-124: DataplaneApplied,
        // path_live_peer_count=2, wg sample "0 ", 270 s of polling). The
        // daemon status IS the liveness basis there; this FAILS against the
        // old wg-only criterion.
        let shared = healthy_status_line().replace(
            "transport_socket_identity_state=not_required",
            "transport_socket_identity_state=authoritative_backend_shared_transport",
        );
        assert!(mesh_recovered(
            &shared,
            true,
            "0 ",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
    }

    #[test]
    fn mesh_recovered_accepts_live_proven_false_when_peers_rekeyed() {
        // THE b78 criterion change: the daemon's 30 s simultaneity window not
        // being sampled no longer fails a mesh whose every peer rekeyed
        // after the crash.
        let line = healthy_status_line().replace("path_live_proven=true", "path_live_proven=false");
        assert!(mesh_recovered(
            &line,
            true,
            "2 a:1790995400 b:1790995450",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
    }

    #[test]
    fn mesh_recovered_fails_when_one_peer_stale() {
        assert!(!mesh_recovered(
            &healthy_status_line(),
            true,
            "2 a:1790995400 b:900",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
    }

    #[test]
    fn mesh_recovered_fails_when_no_peers_listed_on_kernel_backend() {
        // THE D1 must-fail fixture: a real kernel backend
        // (blocked_backend_opaque_socket) with an empty wg sample — no
        // rekey proof => fail. Under the pre-D1 code this PASSED (the
        // state was wrongly read as a shared basis), which is exactly the
        // defect: the daemon would have graded itself.
        assert!(!mesh_recovered(
            &kernel_backend_status_line(),
            true,
            "0 ",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
        // Same for the no-identity-requested state: wg-mandatory.
        assert!(!mesh_recovered(
            &healthy_status_line(),
            true,
            "0 ",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
    }

    #[test]
    fn mesh_recovered_passes_on_kernel_backend_with_fresh_per_peer_rekeys() {
        // D1's other half: on the real kernel backend the wg half is the
        // independent proof and MUST be able to pass the stage — a fresh
        // post-crash rekey on EVERY listed peer satisfies it.
        assert!(mesh_recovered(
            &kernel_backend_status_line(),
            true,
            "2 a:1790995400 b:1790995450",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
    }

    #[test]
    fn mesh_recovered_fails_when_transport_value_truncated_mid_token() {
        // D2: a status line cut inside the transport field (cap hit
        // mid-value) must NOT yield a shared basis; with an empty wg
        // sample the stage fails closed instead of passing on a forged
        // half-token.
        let truncated = healthy_status_line().replace(
            "transport_socket_identity_state=not_required",
            "transport_socket_identity_state=authoritative_backend_shared_tran",
        );
        assert!(!is_shared_transport_basis(&truncated));
        assert!(!mesh_recovered(
            &truncated,
            true,
            "0 ",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
        let not_requ = healthy_status_line().replace(
            "transport_socket_identity_state=not_required",
            "transport_socket_identity_state=not_requ",
        );
        assert!(!is_shared_transport_basis(&not_requ));
        assert!(!mesh_recovered(
            &not_requ,
            true,
            "0 ",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
    }

    #[test]
    fn remote_script_caps_status_and_truncates_on_field_boundary() {
        // D2: the capture cap is 64 KiB and a cap hit cuts back to the
        // last space (field boundary), so no key=value token is ever
        // evaluated mid-value; the old 8192-byte hard cut is gone.
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        assert!(script.contains("head -c 65536"), "{script}");
        assert!(!script.contains("head -c 8192"), "{script}");
        assert!(
            script.contains("if (substr($0, i, 1) == \" \")"),
            "field-boundary truncation missing:\n{script}"
        );
        assert!(
            script.contains("-ge 65536"),
            "cap-hit detection missing:\n{script}"
        );
    }

    /// Mutation witness (review F2): the guest grades mesh convergence with
    /// the REMOTE script's status-half awk, not with the Rust
    /// `status_field`, so the awk `val()` must carry the same first-match
    /// contract on duplicate keys — the lowered duplicate decides wherever
    /// it sits — and the key must be compared whole. Executes the extracted
    /// program with the host awk (POSIX awk; the guest awk families are
    /// broader, not narrower).
    #[test]
    fn status_half_awk_resolves_duplicate_keys_first_match() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run"]).expect("dry-run config should parse"),
        );
        let program = extract_status_half_awk(&script);
        let grade = |input: &str| -> String {
            use std::io::Write as _;
            use std::process::{Command, Stdio};
            let mut child = Command::new("awk")
                .arg("-v")
                .arg(format!("now={POLL_NOW_UNIX}"))
                .arg("-v")
                .arg(format!("start={RECOVERY_START_UNIX}"))
                .arg(&program)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("host awk must be able to run the status-half evaluator");
            child
                .stdin
                .as_mut()
                .expect("awk stdin")
                .write_all(input.as_bytes())
                .expect("write the status line into awk");
            let out = child.wait_with_output().expect("wait for awk");
            assert!(
                out.status.success(),
                "awk exited {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        // Baseline: the healthy line grades true through the real evaluator.
        assert_eq!(grade(&healthy_status_line()), "true");
        // First match wins: the lowered duplicate decides wherever it sits.
        let lowered_then_healthy = format!("path_live_peer_count=0 {}", healthy_status_line());
        assert_eq!(grade(&lowered_then_healthy), "false");
        let healthy_then_lowered = format!("{} path_live_peer_count=0", healthy_status_line());
        assert_eq!(grade(&healthy_then_lowered), "true");
        // The key is compared whole: a near-miss key must not be read as the
        // live count even when it sits first carrying a zero.
        let near_miss_then_healthy = format!("path_live_peer_countx=0 {}", healthy_status_line());
        assert_eq!(grade(&near_miss_then_healthy), "true");
    }

    /// Extracts the status-half awk program (the single-quoted program after
    /// `awk -v now=`) from the rendered remote crash script so the witness
    /// above executes the exact evaluator the guest runs.
    fn extract_status_half_awk(script: &str) -> String {
        let marker = r#"status_half="$(printf '%s\n' "$mesh_status_line" | awk -v now="$poll_now_unix" -v start="$start_unix" '"#;
        let start = script
            .find(marker)
            .expect("status_half awk marker missing from the rendered script")
            + marker.len();
        let rest = &script[start..];
        let end = rest
            .find('\'')
            .expect("status_half awk program terminator missing");
        rest[..end].to_string()
    }

    #[test]
    fn status_field_first_match_wins_on_duplicate_keys() {
        // D4: pin the first-match semantics — a duplicate key must not
        // silently re-weight the verdict depending on its position.
        assert_eq!(
            status_field(
                "path_live_peer_count=2 path_live_peer_count=0",
                "path_live_peer_count"
            ),
            Some("2")
        );
        assert_eq!(
            status_field(
                "path_live_peer_count=0 path_live_peer_count=2",
                "path_live_peer_count"
            ),
            Some("0")
        );
        // The same semantics on the evaluator level: the FIRST live count
        // decides, both directions.
        let healthy = healthy_status_line();
        let lowered_then_healthy = format!("path_live_peer_count=0 {healthy}");
        assert!(!parse_mesh_converged(
            &lowered_then_healthy,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
        let lowered = healthy.replace("path_live_peer_count=2", "path_live_peer_count=0");
        let healthy_then_lowered = format!("{healthy} path_live_peer_count=0");
        assert_eq!(
            status_field(&lowered_then_healthy, "path_live_peer_count"),
            Some("0")
        );
        assert_eq!(
            status_field(&healthy_then_lowered, "path_live_peer_count"),
            Some("2")
        );
        assert!(!parse_mesh_converged(
            &lowered,
            POLL_NOW_UNIX,
            RECOVERY_START_UNIX
        ));
    }

    #[test]
    fn mesh_recovered_fails_on_malformed_wg_output() {
        assert!(!mesh_recovered(
            &healthy_status_line(),
            true,
            "2 a:1790995400",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
    }

    #[test]
    fn mesh_recovered_fails_when_interface_missing_even_on_shared_transport() {
        // The kernel interface carries the wg evidence on BOTH backends
        // (live katana runs report wg_interface_present=true even with the
        // userspace-shared transport), so its absence stays fail-closed.
        let shared = healthy_status_line().replace(
            "transport_socket_identity_state=not_required",
            "transport_socket_identity_state=authoritative_backend_shared_transport",
        );
        assert!(!mesh_recovered(
            &shared,
            false,
            "0 ",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
        assert!(!mesh_recovered(
            &healthy_status_line(),
            false,
            "2 a:1790995400 b:1790995450",
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
    }

    #[test]
    fn mesh_recovered_fails_on_unhealthy_status() {
        let wg_sample = "2 a:1790995400 b:1790995450";
        let bootstrap_error =
            healthy_status_line().replace("bootstrap_error=none", "bootstrap_error=cannot_load");
        assert!(!mesh_recovered(
            &bootstrap_error,
            true,
            wg_sample,
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
        let restricted = healthy_status_line()
            .replace("restricted_safe_mode=false", "restricted_safe_mode=true");
        assert!(!mesh_recovered(
            &restricted,
            true,
            wg_sample,
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
        let zero_peers =
            healthy_status_line().replace("path_live_peer_count=2", "path_live_peer_count=0");
        assert!(!mesh_recovered(
            &zero_peers,
            true,
            wg_sample,
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
        let partial =
            healthy_status_line().replace("path_live_peer_count=2", "path_live_peer_count=1");
        assert!(!mesh_recovered(
            &partial,
            true,
            wg_sample,
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
        assert!(!mesh_recovered(
            "",
            true,
            wg_sample,
            RECOVERY_START_UNIX,
            POLL_NOW_UNIX
        ));
    }

    #[test]
    fn mesh_recovered_fails_on_unknown_recovery_start_or_poll_clock() {
        let wg_sample = "2 a:1790995400 b:1790995450";
        assert!(!mesh_recovered(
            &healthy_status_line(),
            true,
            wg_sample,
            0,
            POLL_NOW_UNIX
        ));
        assert!(!mesh_recovered(
            &healthy_status_line(),
            true,
            wg_sample,
            RECOVERY_START_UNIX,
            0
        ));
    }

    // ----- Observation parsing + stage pass-check over the wg evidence -----

    #[test]
    fn observation_fails_when_wg_interface_absent() {
        let output =
            passing_output().replace("wg_interface_present=true", "wg_interface_present=false");
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(!observation.mesh_converged());
        assert!(!observation.passed(90));
    }

    #[test]
    fn observation_parse_requires_recovery_start_unix() {
        // Script and bin ship together; a remote output without the
        // recovery start must fail at parse (fail closed), not skip the
        // per-peer criterion.
        let output = passing_output().replace("recovery_start_unix=1790995300\n", "");
        let err = CrashStageObservation::parse(&output).expect_err("missing recovery start");
        assert!(err.contains("recovery_start_unix"), "{err}");
    }

    #[test]
    fn observation_parse_requires_wg_sample_line() {
        let output = passing_output().replace("wg_peer_handshakes=2 katana-client-peer-key:1790995400 katana-entry-peer-key:1790995450", "");
        let err = CrashStageObservation::parse(&output).expect_err("missing wg sample");
        assert!(err.contains("wg_peer_handshakes"), "{err}");
    }

    #[test]
    fn observation_parse_requires_poll_now_unix() {
        // Script and bin ship together; the poller clock sample is the `now`
        // of the handshake freshness check, so a remote output without it
        // must fail at parse (fail closed), not skip the check. (It is the
        // LAST output line, so there is no trailing newline to include.)
        let output = passing_output().replace("poll_now_unix=1790995460", "");
        let err = CrashStageObservation::parse(&output).expect_err("missing poll clock");
        assert!(err.contains("poll_now_unix"), "{err}");
    }

    #[test]
    fn observation_fails_when_status_handshake_is_stale() {
        // Daemon claims 2 live peers but its latest-live-handshake stamp is
        // 200 s old: stale evidence, not convergence (mesh_status.rs
        // MAX_HANDSHAKE_AGE_SECONDS=180).
        let output = passing_output().replace(
            "path_latest_live_handshake_unix=1790995455",
            "path_latest_live_handshake_unix=1790995260",
        );
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(!observation.mesh_converged());
        assert!(!observation.passed(90));
    }

    // ----- glm-fix-chaos-crash-recovery WITNESS: shared-transport basis -----
    // This test FAILS against the pre-fix harness: the old criterion
    // required every kernel-interface peer to rekey (`wg show
    // latest-handshakes`), which is structurally empty on the
    // userspace-shared transport, so a fully converged mesh
    // (katana-xnet-116/-124: recovered=true, path_live_peer_count=2,
    // path_live_proven=true, wg sample "0 ") could never pass and every run
    // burned the full 270 s poll window before failing deterministically.

    #[test]
    fn observation_passes_on_shared_transport_with_no_wg_peers() {
        let output = passing_output()
            .replace(
                "transport_socket_identity_state=not_required",
                "transport_socket_identity_state=authoritative_backend_shared_transport",
            )
            .replace(
                "wg_peer_handshakes=2 katana-client-peer-key:1790995400 katana-entry-peer-key:1790995450",
                "wg_peer_handshakes=0 ",
            );
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(
            observation.passed(90),
            "a fully live daemon-reported mesh on the shared transport must pass \
             even though kernel `wg show` lists none of its peers"
        );
    }

    #[test]
    fn observation_fails_on_shared_transport_with_partial_mesh() {
        // Strictness preserved: shared basis does not lower the bar — one
        // live peer of two managed is still NOT convergence.
        let output = passing_output()
            .replace(
                "transport_socket_identity_state=not_required",
                "transport_socket_identity_state=authoritative_backend_shared_transport",
            )
            .replace("path_live_peer_count=2", "path_live_peer_count=1")
            .replace(
                "wg_peer_handshakes=2 katana-client-peer-key:1790995400 katana-entry-peer-key:1790995450",
                "wg_peer_handshakes=0 ",
            );
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(!observation.mesh_converged());
        assert!(!observation.passed(90));
    }

    // ----- --wg-interface config surface -----

    #[test]
    fn wg_interface_defaults_to_rustynet0_and_overrides() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        assert_eq!(config.wg_interface, "rustynet0");
        let config =
            parse(&["--dry-run", "--wg-interface", "wg-node7"]).expect("override should parse");
        assert_eq!(config.wg_interface, "wg-node7");
    }

    #[test]
    fn wg_interface_rejects_shell_metacharacters() {
        let err = parse(&["--dry-run", "--wg-interface", "rustynet0; reboot"])
            .expect_err("interface shell metacharacter must reject");
        assert!(err.contains("wg interface"));
        let err = parse(&["--dry-run", "--wg-interface", "wg0 $(id)"])
            .expect_err("interface command substitution must reject");
        assert!(err.contains("wg interface"));
    }

    #[test]
    fn remote_script_pins_the_configured_wg_interface() {
        let script = render_remote_crash_script(
            &parse(&["--dry-run", "--wg-interface", "wg-node7"])
                .expect("dry-run config should parse"),
        );
        assert!(script.contains("wg_interface='wg-node7'"), "{script}");
    }

    // ----- Report evidence -----

    #[test]
    fn live_report_carries_wg_rekey_evidence() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let observation = CrashStageObservation::parse(&passing_output()).expect("parse");
        let report = render_live_report(&config, &observation);
        let stage = &report["stages"][2];
        assert_eq!(stage["recovery_start_unix"], 1790995300);
        assert_eq!(stage["poll_now_unix"], 1_790_995_460);
        assert_eq!(stage["transport_socket_identity_state"], "not_required");
        assert_eq!(stage["shared_transport_status_basis"], false);
        assert_eq!(stage["managed_peer_count"], 2);
        assert_eq!(stage["wg_interface"], "rustynet0");
        assert_eq!(stage["wg_interface_present"], true);
        assert_eq!(stage["wg_rekey_basis_used"], true);
        let peers = stage["wg_peers"].as_array().expect("per-peer evidence");
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0]["peer"], "katana-client-peer-key");
        assert_eq!(peers[0]["latest_handshake_unix"], 1790995400);
        assert_eq!(peers[0]["rekeyed_since_recovery"], true);
        assert_eq!(peers[1]["latest_handshake_unix"], 1790995450);
        assert_eq!(
            report["security_invariants"]["wg_all_peers_rekeyed_since_recovery"],
            true
        );
    }

    #[test]
    fn live_report_carries_shared_transport_basis_evidence() {
        // The failing-run shape (katana-xnet-116/-124): shared transport,
        // empty kernel wg sample. The report must name the basis actually
        // used so reviewers can tell an evidence-swap from a wg failure.
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let output = passing_output()
            .replace(
                "transport_socket_identity_state=not_required",
                "transport_socket_identity_state=authoritative_backend_shared_transport",
            )
            .replace(
                "wg_peer_handshakes=2 katana-client-peer-key:1790995400 katana-entry-peer-key:1790995450",
                "wg_peer_handshakes=0 ",
            );
        let observation = CrashStageObservation::parse(&output).expect("parse");
        let report = render_live_report(&config, &observation);
        let stage = &report["stages"][2];
        assert_eq!(
            stage["transport_socket_identity_state"],
            "authoritative_backend_shared_transport"
        );
        assert_eq!(stage["shared_transport_status_basis"], true);
        assert_eq!(stage["mesh_converged"], true);
        assert_eq!(stage["wg_rekey_basis_used"], false);
        assert_eq!(report["overall_status"], "pass");
    }

    #[test]
    fn live_report_marks_stale_peer_as_not_rekeyed_and_stage_failed() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let output = passing_output().replace(
            "wg_peer_handshakes=2 katana-client-peer-key:1790995400 katana-entry-peer-key:1790995450",
            "wg_peer_handshakes=2 katana-client-peer-key:1790995400 katana-entry-peer-key:900",
        );
        let observation = CrashStageObservation::parse(&output).expect("parse");
        let report = render_live_report(&config, &observation);
        assert_eq!(report["overall_status"], "fail");
        let peers = report["stages"][2]["wg_peers"].as_array().expect("peers");
        assert_eq!(peers[1]["rekeyed_since_recovery"], false);
        assert_eq!(
            report["security_invariants"]["wg_all_peers_rekeyed_since_recovery"],
            false
        );
    }

    // ----- N23 A1 WITNESSES: observable, non-regressing watermark pair -----

    #[test]
    fn absent_before_is_not_proven() {
        // Mutation caught: Absent collapsing to 0 and passing vacuously.
        let output = passing_output()
            .replace("watermark_before=200", "watermark_before=absent")
            .replace("watermark_nonce_before=7", "watermark_nonce_before=absent");
        let observation = CrashStageObservation::parse(&output).expect("parse");
        assert!(!atomic_state_verdict(
            observation.watermark_before,
            observation.watermark_after,
            observation.bundle_after,
            observation.bundle_parse_ok,
            observation.keystore_empty_files,
        ));
        assert!(!observation.passed(90));
        let config = parse(&["--dry-run"]).expect("config");
        let report = render_live_report(&config, &observation);
        assert_eq!(report["stages"][2]["watermark_observable"], false);
        assert_eq!(report["stages"][2]["watermark_state"], "absent_before");
        assert_eq!(report["stages"][2]["status"], "fail");
    }

    #[test]
    fn unreadable_before_or_after_fails() {
        // Mutation caught: treating `unreadable` as 0 / as absent-acceptable.
        let config = parse(&["--dry-run"]).expect("config");
        let before = passing_output()
            .replace("watermark_before=200", "watermark_before=unreadable")
            .replace(
                "watermark_nonce_before=7",
                "watermark_nonce_before=unreadable",
            );
        let observation = CrashStageObservation::parse(&before).expect("parse");
        assert!(!observation.passed(90));
        let report = render_live_report(&config, &observation);
        assert_eq!(report["stages"][2]["watermark_state"], "unreadable_before");
        assert_eq!(report["stages"][2]["watermark_observable"], false);
        let after = passing_output()
            .replace("watermark_after=201", "watermark_after=unreadable")
            .replace(
                "watermark_nonce_after=7",
                "watermark_nonce_after=unreadable",
            );
        let observation = CrashStageObservation::parse(&after).expect("parse");
        assert!(!observation.passed(90));
        let report = render_live_report(&config, &observation);
        assert_eq!(report["stages"][2]["watermark_state"], "unreadable_after");
        assert!(!atomic_state_verdict(
            WatermarkSample::Unreadable,
            WatermarkSample::Value(201),
            BundleState::Present,
            true,
            0,
        ));
        assert!(!atomic_state_verdict(
            WatermarkSample::Value(200),
            WatermarkSample::Unreadable,
            BundleState::Present,
            true,
            0,
        ));
    }

    #[test]
    fn same_second_lower_nonce_is_a_regression() {
        // Mutation caught: comparing generated_at_unix only.
        assert!(watermark_pair_regressed(
            WatermarkSample::Value(200),
            WatermarkSample::Value(7),
            WatermarkSample::Value(200),
            WatermarkSample::Value(6),
        ));
        assert!(!watermark_pair_regressed(
            WatermarkSample::Value(200),
            WatermarkSample::Value(7),
            WatermarkSample::Value(200),
            WatermarkSample::Value(7),
        ));
        assert!(!watermark_pair_regressed(
            WatermarkSample::Value(200),
            WatermarkSample::Value(7),
            WatermarkSample::Value(200),
            WatermarkSample::Value(8),
        ));
        // gen dominates nonce.
        assert!(watermark_pair_regressed(
            WatermarkSample::Value(200),
            WatermarkSample::Value(7),
            WatermarkSample::Value(199),
            WatermarkSample::Value(99),
        ));
        assert!(!watermark_pair_regressed(
            WatermarkSample::Value(200),
            WatermarkSample::Value(7),
            WatermarkSample::Value(201),
            WatermarkSample::Value(0),
        ));
        // before value, after non-value: regression.
        assert!(watermark_pair_regressed(
            WatermarkSample::Value(200),
            WatermarkSample::Value(7),
            WatermarkSample::Absent,
            WatermarkSample::Absent,
        ));
        assert!(watermark_pair_regressed(
            WatermarkSample::Value(200),
            WatermarkSample::Value(7),
            WatermarkSample::Unreadable,
            WatermarkSample::Unreadable,
        ));
        // before non-value: observability decides, not this fn.
        assert!(!watermark_pair_regressed(
            WatermarkSample::Absent,
            WatermarkSample::Absent,
            WatermarkSample::Value(200),
            WatermarkSample::Value(7),
        ));
    }

    #[test]
    fn pair_hold_and_advance_pass() {
        // Mutation caught: rejecting a hold or an advance as a regression.
        let hold = passing_output().replace("watermark_after=201", "watermark_after=200");
        let observation = CrashStageObservation::parse(&hold).expect("parse");
        assert!(watermark_observable(
            observation.watermark_before,
            observation.watermark_nonce_before,
            observation.watermark_after,
            observation.watermark_nonce_after,
        ));
        assert!(!watermark_pair_regressed(
            observation.watermark_before,
            observation.watermark_nonce_before,
            observation.watermark_after,
            observation.watermark_nonce_after,
        ));
        assert!(observation.passed(90));
        let advance = CrashStageObservation::parse(&passing_output()).expect("parse");
        assert!(advance.passed(90));
        assert!(watermark_observable(
            advance.watermark_before,
            advance.watermark_nonce_before,
            advance.watermark_after,
            advance.watermark_nonce_after,
        ));
    }

    #[test]
    fn sample_parse_accepts_unreadable() {
        // Mutation caught: parse rejecting the new `unreadable` token.
        assert_eq!(
            WatermarkSample::parse("unreadable").expect("unreadable parses"),
            WatermarkSample::Unreadable
        );
        assert_eq!(
            WatermarkSample::parse("absent").expect("absent parses"),
            WatermarkSample::Absent
        );
        assert_eq!(
            WatermarkSample::parse("42").expect("value parses"),
            WatermarkSample::Value(42)
        );
        assert!(WatermarkSample::parse("garbage").is_err());
    }

    #[test]
    fn observation_requires_the_nonce_lines() {
        // Mutation caught: nonce lines optional (silent gen-only fallback).
        for key in ["watermark_nonce_before=7\n", "watermark_nonce_after=7\n"] {
            let output = passing_output().replace(key, "");
            let err =
                CrashStageObservation::parse(&output).expect_err("missing nonce line must error");
            assert!(err.contains("watermark_nonce"), "{err}");
        }
    }

    #[test]
    fn daemon_watermark_format_pin() {
        // Mutation caught: the daemon changes the watermark format and the
        // harness silently goes blind again (F2).
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../rustynetd/src/daemon.rs");
        let source = std::fs::read_to_string(path)
            .unwrap_or_else(|err| panic!("read daemon watermark source {path}: {err}"));
        let writer_header = "fn persist_auto_tunnel_watermark(";
        assert_eq!(
            source.matches(writer_header).count(),
            1,
            "the assignment watermark writer must be a single fn in daemon.rs"
        );
        let writer_start = source.find(writer_header).expect("writer header present");
        let writer_end = source[writer_start..]
            .find("\nfn ")
            .map(|offset| writer_start + offset)
            .expect("a following top-level fn must bound the writer slice (no file-end fallback)");
        let writer = &source[writer_start..writer_end];
        assert_eq!(
            writer
                .matches(r"version=2\ngenerated_at_unix={}\nnonce={}\npayload_digest_sha256={}\n")
                .count(),
            1,
            "the F1 payload literal also occurs in persist_dns_zone_watermark and persist_traversal_watermark, so the old whole-file contains check was vacuous: pin the format inside the assignment writer only"
        );
        let reader_header = "fn load_auto_tunnel_watermark(";
        assert_eq!(
            source.matches(reader_header).count(),
            1,
            "the assignment watermark reader must be a single fn in daemon.rs"
        );
        let reader_start = source.find(reader_header).expect("reader header present");
        let reader_end = source[reader_start..]
            .find("\nfn ")
            .map(|offset| reader_start + offset)
            .expect("a following top-level fn must bound the reader slice (no file-end fallback)");
        let reader = &source[reader_start..reader_end];
        for key in [
            "version",
            "generated_at_unix",
            "nonce",
            "payload_digest_sha256",
        ] {
            let arm = format!("\"{key}\" =>");
            assert_eq!(
                reader.matches(arm.as_str()).count(),
                1,
                "the daemon reader must keep exactly one match arm for {key}"
            );
        }
        let script = render_remote_crash_script(&parse(&["--dry-run"]).expect("dry-run config"));
        let shell_start = script
            .find("read_watermark() {")
            .expect("the rendered script must define read_watermark");
        let shell_end = script[shell_start..]
            .find("classify_bundle() {")
            .map(|offset| shell_start + offset)
            .expect("classify_bundle must follow read_watermark in the rendered script");
        let shell_reader = &script[shell_start..shell_end];
        for key in [
            "version",
            "generated_at_unix",
            "nonce",
            "payload_digest_sha256",
        ] {
            let needle = format!("key == \"{key}\"");
            assert!(
                shell_reader.contains(needle.as_str()),
                "the shell reader and the daemon must agree on the key name {key}"
            );
        }
        assert!(
            source.contains(&format!("\"{DEFAULT_WATERMARK_PATH}\";")),
            "the harness default watermark path must equal the daemon's DEFAULT_AUTO_TUNNEL_WATERMARK_PATH"
        );
    }

    #[test]
    fn report_marks_mid_write_kill_as_not_witnessed() {
        // Mutation caught: claiming a mid-write kill was witnessed, or
        // dropping the evidence counters / limits from the report.
        let config = parse(&["--dry-run"]).expect("config");
        let observation = CrashStageObservation::parse(&passing_output()).expect("parse");
        let report = render_live_report(&config, &observation);
        let stage = &report["stages"][2];
        assert_eq!(stage["mid_write_kill_witnessed"], false);
        assert_eq!(stage["reload_kick_ok"], 0);
        assert_eq!(stage["hup_fallback_kicks"], 0);
        assert!(
            stage["evidence_limits"]
                .as_str()
                .expect("evidence limits")
                .contains("no ExecReload")
        );
        assert!(observation.passed(90));
        // Evidence counters flow into the report but never feed the verdict.
        let with_counters = format!(
            "{}\nreload_kick_ok=3\nhup_fallback_kicks=9",
            passing_output()
        );
        let observation = CrashStageObservation::parse(&with_counters).expect("parse");
        assert!(observation.passed(90), "counters are evidence only");
        let report = render_live_report(&config, &observation);
        assert_eq!(report["stages"][2]["reload_kick_ok"], 3);
        assert_eq!(report["stages"][2]["hup_fallback_kicks"], 9);
        assert_eq!(report["stages"][2]["mid_write_kill_witnessed"], false);
    }

    #[test]
    fn observability_needs_every_one_of_the_four_samples() {
        // Mutation caught: observability that ignores the nonce samples
        // (gen=Value with a non-value nonce used to pass).
        use WatermarkSample::{Absent, Unreadable, Value};
        let good = [Value(200), Value(7), Value(201), Value(7)];
        assert!(watermark_observable(good[0], good[1], good[2], good[3]));
        for (pos, _) in good.iter().enumerate() {
            for bad in [Absent, Unreadable] {
                let mut mutated = good;
                mutated[pos] = bad;
                assert!(
                    !watermark_observable(mutated[0], mutated[1], mutated[2], mutated[3]),
                    "position {pos} set to {bad:?} must not be observable"
                );
            }
        }
    }

    #[test]
    fn a_non_value_after_sample_is_a_regression_and_a_non_value_before_is_not() {
        // Mutation caught: watermark_pair_regressed ignoring a non-value
        // after-nonce (only the after-gen was checked).
        use WatermarkSample::{Absent, Unreadable, Value};
        for (after_gen, after_nonce) in [
            (Value(201), Absent),
            (Value(201), Unreadable),
            (Absent, Value(7)),
            (Unreadable, Value(7)),
        ] {
            assert!(
                watermark_pair_regressed(Value(200), Value(7), after_gen, after_nonce),
                "a non-value after sample ({after_gen:?}, {after_nonce:?}) is a regression"
            );
        }
        assert!(!watermark_pair_regressed(
            Value(200),
            Absent,
            Value(1),
            Value(1)
        ));
    }

    #[test]
    fn watermark_state_label_has_five_exact_values_and_the_documented_precedence() {
        // Mutation caught: a wrong `absent_after` string, the Absent-before-
        // Unreadable precedence swapped, or the before/after sides swapped.
        use WatermarkSample::{Absent, Unreadable, Value};
        let cases = [
            (Value(1), Value(1), Value(1), Value(1), "observable"),
            (Unreadable, Value(1), Absent, Absent, "unreadable_before"),
            (Absent, Unreadable, Value(1), Value(1), "absent_before"),
            (Unreadable, Absent, Value(1), Value(1), "absent_before"),
            (Value(1), Absent, Value(1), Value(1), "absent_before"),
            (
                Value(1),
                Unreadable,
                Value(1),
                Value(1),
                "unreadable_before",
            ),
            (
                Unreadable,
                Unreadable,
                Value(1),
                Value(1),
                "unreadable_before",
            ),
            (Value(1), Value(1), Absent, Absent, "absent_after"),
            (Value(1), Value(1), Absent, Unreadable, "absent_after"),
            (Value(1), Value(1), Unreadable, Absent, "absent_after"),
            (Value(1), Value(1), Value(1), Absent, "absent_after"),
            (Value(1), Value(1), Value(1), Unreadable, "unreadable_after"),
            (
                Value(1),
                Value(1),
                Unreadable,
                Unreadable,
                "unreadable_after",
            ),
        ];
        for (bg, bn, ag, an, expected) in cases {
            assert_eq!(
                watermark_state_label(bg, bn, ag, an),
                expected,
                "({bg:?}, {bn:?}, {ag:?}, {an:?})"
            );
        }
    }

    #[test]
    fn report_and_verdict_see_nonce_only_loss() {
        // Mutation caught: watermark_observable or the state label ignoring
        // the nonce samples; a wrong `absent_after` label through the report.
        let config = parse(&["--dry-run"]).expect("config");
        for (token, expected_state) in [
            ("absent", "absent_before"),
            ("unreadable", "unreadable_before"),
        ] {
            let output = passing_output().replace(
                "watermark_nonce_before=7",
                &format!("watermark_nonce_before={token}"),
            );
            let observation = CrashStageObservation::parse(&output).expect("parse");
            assert!(!observation.passed(90), "{token}");
            let report = render_live_report(&config, &observation);
            assert_eq!(
                report["stages"][2]["watermark_state"], expected_state,
                "{token}"
            );
            assert_eq!(
                report["stages"][2]["watermark_observable"], false,
                "{token}"
            );
            assert_eq!(report["stages"][2]["watermark_regressed"], false, "{token}");
            assert_eq!(report["stages"][2]["status"], "fail", "{token}");
        }
        let both_after = passing_output()
            .replace("watermark_after=201", "watermark_after=absent")
            .replace("watermark_nonce_after=7", "watermark_nonce_after=absent");
        let observation = CrashStageObservation::parse(&both_after).expect("parse");
        assert!(!observation.passed(90));
        let report = render_live_report(&config, &observation);
        assert_eq!(report["stages"][2]["watermark_state"], "absent_after");
        assert_eq!(report["stages"][2]["watermark_observable"], false);
        assert_eq!(report["stages"][2]["watermark_regressed"], true);
        assert_eq!(report["security_invariants"]["watermark_observable"], false);
        let nonce_after_only =
            passing_output().replace("watermark_nonce_after=7", "watermark_nonce_after=absent");
        let observation = CrashStageObservation::parse(&nonce_after_only).expect("parse");
        assert!(!observation.passed(90));
        let report = render_live_report(&config, &observation);
        assert_eq!(report["stages"][2]["watermark_state"], "absent_after");
        assert_eq!(report["stages"][2]["watermark_regressed"], true);
    }

    #[test]
    fn u64_overflow_is_a_parse_error_not_a_row() {
        // Mutation caught: a lenient/saturating sample parser (the shell
        // accepts up to 20 digits, so this is the Rust side of fail-closed).
        assert_eq!(
            WatermarkSample::parse("18446744073709551615").expect("u64::MAX parses"),
            WatermarkSample::Value(u64::MAX)
        );
        assert!(WatermarkSample::parse("18446744073709551616").is_err());
        let output = passing_output().replace(
            "watermark_nonce_before=7",
            "watermark_nonce_before=18446744073709551616",
        );
        assert!(CrashStageObservation::parse(&output).is_err());
    }

    #[test]
    fn remote_script_reader_keeps_every_strictness_layer() {
        // Mutation caught: removing one strictness layer. A TEXT pin because
        // n != 4, duplicate key, CR, unknown key and required keys are each
        // masked by another layer, so no input can isolate them (FACTS C).
        let script = render_remote_crash_script(&parse(&["--dry-run"]).expect("dry-run config"));
        let start = script
            .find("read_watermark() {")
            .expect("read_watermark must be defined");
        let end = script[start..]
            .find("classify_bundle() {")
            .map(|offset| start + offset)
            .expect("classify_bundle must follow read_watermark");
        let collapsed = script[start..end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        for (token, layer) in [
            (
                "[ ! -e \"$watermark_path\" ]",
                "-e not -f: a directory is unreadable",
            ),
            ("wc -l < \"$watermark_path\"", "newline count via wc -l"),
            ("[ \"$wm_lines\" != \"4\" ]", "newline-count gate"),
            ("index($0, cr) > 0", "CR check"),
            ("if (eq == 0) { bad = 1; next }", "no = separator"),
            ("if (key in seen) bad = 1", "duplicate key"),
            ("seen[key] = 1", "duplicate key tracking"),
            ("if (val != \"2\") bad = 1", "version must be 2"),
            (
                "val !~ /^[0-9][0-9]*$/ || length(val) > 20",
                "digits only, 1..20",
            ),
            (
                "val !~ /^[0-9a-fA-F][0-9a-fA-F]*$/ || length(val) != 64",
                "digest 64 hex",
            ),
            ("} else { bad = 1 }", "unknown key"),
            ("if (bad || n != 4)", "line count n != 4"),
            (
                "!(\"version\" in seen) || !(\"generated_at_unix\" in seen) || !(\"nonce\" in seen) || !(\"payload_digest_sha256\" in seen)",
                "required keys",
            ),
        ] {
            assert!(collapsed.contains(token), "strictness layer lost: {layer}");
        }
    }
}
