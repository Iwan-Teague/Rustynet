#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

#[derive(Clone, Debug)]
pub struct ChaosStage {
    pub name: &'static str,
    pub fault: &'static str,
    pub pass_criterion: &'static str,
    pub recovery_deadline_secs: u64,
}

#[derive(Clone, Debug)]
pub struct ChaosConfig {
    pub category: &'static str,
    pub report_path: PathBuf,
    pub log_path: PathBuf,
    pub dry_run: bool,
    pub git_commit: String,
    pub stages: Vec<ChaosStage>,
}

pub fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "failed to resolve repository root from manifest dir {}",
                manifest_dir.display()
            )
        })
}

pub fn git_head_commit(root: &Path) -> String {
    std::process::Command::new("git")
        .arg("rev-parse")
        .arg("HEAD")
        .current_dir(root)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn parse_config(
    category: &'static str,
    stages: Vec<ChaosStage>,
    args: impl IntoIterator<Item = String>,
) -> Result<ChaosConfig, String> {
    let root = repo_root()?;
    let mut report_path = root.join(format!("artifacts/phase10/{category}_report.json"));
    let mut log_path = root.join(format!("artifacts/phase10/source/{category}.log"));
    let mut dry_run = false;
    let mut git_commit = env::var("RUSTYNET_EXPECTED_GIT_COMMIT")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| git_head_commit(&root));

    let args = args.into_iter().collect::<Vec<_>>();
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--report-path" => {
                idx += 1;
                report_path = PathBuf::from(required_value(&args, idx, "--report-path")?);
            }
            "--log-path" => {
                idx += 1;
                log_path = PathBuf::from(required_value(&args, idx, "--log-path")?);
            }
            "--git-commit" => {
                idx += 1;
                git_commit = required_value(&args, idx, "--git-commit")?;
            }
            "--dry-run" => {
                dry_run = true;
            }
            "-h" | "--help" => {
                print_usage(category);
                std::process::exit(0);
            }
            other => {
                print_usage(category);
                return Err(format!("unknown argument: {other}"));
            }
        }
        idx += 1;
    }

    Ok(ChaosConfig {
        category,
        report_path,
        log_path,
        dry_run,
        git_commit,
        stages,
    })
}

pub fn run_category(config: ChaosConfig) -> Result<(), String> {
    write_parent(&config.log_path)?;
    fs::write(
        &config.log_path,
        format!(
            "category={}\ndry_run={}\ngenerated_at_unix={}\n",
            config.category,
            config.dry_run,
            unix_now()
        ),
    )
    .map_err(|err| format!("write {} failed: {err}", config.log_path.display()))?;

    let status = if config.dry_run { "skipped" } else { "fail" };
    let summary = if config.dry_run {
        "chaos category scaffold validated without mutating live hosts"
    } else {
        "live chaos injection for this category is not enabled by this scaffold slice"
    };
    let stage_reports = config
        .stages
        .iter()
        .map(|stage| {
            json!({
                "name": stage.name,
                "status": status,
                "fault": stage.fault,
                "pass_criterion": stage.pass_criterion,
                "recovery_deadline_secs": stage.recovery_deadline_secs,
                "measured_recovery_secs": null,
                "plaintext_leak_check": "not-run",
            })
        })
        .collect::<Vec<_>>();
    let report = json!({
        "schema_version": 1,
        "suite": "rustynet-live-lab-chaos",
        "category": config.category,
        "overall_status": status,
        "summary": summary,
        "dry_run": config.dry_run,
        "generated_at_unix": unix_now(),
        "git_commit": config.git_commit,
        "stages": stage_reports,
        "security_invariants": {
            "requires_explicit_enable_chaos_suite": true,
            "requires_teardown_registration_before_injection": true,
            "requires_plaintext_leak_capture_for_live_faults": true,
            "production_state_mutation": false
        }
    });
    write_parent(&config.report_path)?;
    fs::write(
        &config.report_path,
        serde_json::to_string_pretty(&report)
            .map_err(|err| format!("serialise chaos report failed: {err}"))?,
    )
    .map_err(|err| format!("write {} failed: {err}", config.report_path.display()))?;

    if config.dry_run {
        Ok(())
    } else {
        Err(summary.to_owned())
    }
}

fn required_value(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx)
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .ok_or_else(|| format!("missing required argument value for {flag}"))
}

fn print_usage(category: &str) {
    eprintln!(
        "usage: {category} [--dry-run] [--report-path <path>] [--log-path <path>] [--git-commit <sha>]"
    );
}

fn write_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create {} failed: {err}", parent.display()))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// C6 shared chaos helpers (2026-11-08).
//
// CONSTRAINT that shapes everything below: this module is compiled into ALL
// EIGHT `live_chaos_*` bins, and three of them (membership_adversarial,
// privileged_boundary, signed_state) do not include `live_lab_bin_support`.
// Everything added here therefore stays PURE: script text renderers and pure
// evaluators only — no process spawning, no filesystem access, and NO
// dependency on `crate::live_lab_bin_support`. Bins keep their own two-line
// execution glue (`run_root` / `capture_root` with a renderer's output).
// ---------------------------------------------------------------------------

/// Drift-detector source for [`contains_vacuity_keyword`]: the fleet-side
/// vacuity scanner's keyword list
/// (shared/rustysuite-mcp/src/fleet/labdriver/run_report.rs:71-79 in the
/// fleet checkout). A report string carrying any of these words flags the
/// stage as vacuous, so an IMPLEMENTED stage entry must never carry them;
/// a sibling covered by another stage is listed names-only under
/// `covered_by_sibling_stage`, and a genuinely not-applicable item is emitted
/// only through [`declared_not_applicable_entry`] (whose output is EXPECTED to
/// keep flagging the scanner — that is the honest signal).
pub const VACUITY_KEYWORDS: &[&str] = &[
    "skipped",
    "not applicable",
    "not-applicable",
    "non-attesting",
    "vacuous",
    "nothing proven",
    "stub",
];

/// Second fleet scanner list (same source, :81-89): absence words that only
/// matter when the same string also claims a "positive" result
/// ("positive ... absent" = the positive control proved nothing).
pub const POSITIVE_ABSENCE_WORDS: &[&str] = &[
    "absent",
    "missing",
    "none captured",
    "no traffic",
    "no packets",
    "not run",
    "skipped",
];

/// True when `text` would trip the fleet vacuity scanner: it contains one of
/// [`VACUITY_KEYWORDS`], or it contains "positive" together with one of the
/// [`POSITIVE_ABSENCE_WORDS`]. Case-insensitive on the scanner's terms.
pub fn contains_vacuity_keyword(text: &str) -> bool {
    let lowered = text.to_lowercase();
    VACUITY_KEYWORDS
        .iter()
        .any(|keyword| lowered.contains(keyword))
        || (lowered.contains("positive")
            && POSITIVE_ABSENCE_WORDS
                .iter()
                .any(|absence| lowered.contains(absence)))
}

/// Minimal POSIX single-quoting. Mirrors the proven helper in
/// `live_lab_bin_support` (cannot be used here: three bins lack that module).
pub fn shell_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// Allowlist check for tokens spliced UNQUOTED into rendered shell text
/// (unit-name suffixes, timer suffixes, variable names' callers' labels).
/// Anything beyond `[A-Za-z0-9._:-]` is refused; a leading `-` would turn the
/// token into a flag.
pub fn ensure_safe_token(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 {
        return Err(format!("{label} token must be 1..=128 bytes"));
    }
    if value.starts_with('-') {
        return Err(format!("{label} token must not start with '-'"));
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-'))
    {
        return Err(format!(
            "{label} token carries characters outside [A-Za-z0-9._:-]: {value:?}"
        ));
    }
    Ok(())
}

/// Stricter allowlist for identifiers used as shell variable names, report
/// category names, or nft table suffixes: `^[a-z][a-z0-9_]{0,63}$`.
pub fn ensure_safe_identifier(label: &str, value: &str) -> Result<(), String> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value.starts_with(|ch: char| ch.is_ascii_lowercase())
        && value
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_');
    if valid {
        Ok(())
    } else {
        Err(format!(
            "{label} identifier must match ^[a-z][a-z0-9_]{{0,63}}$: {value:?}"
        ))
    }
}

// --- H1: cleanup-guard script fragments -----------------------------------
//
// Every chaos injection script MUST: print
// `teardown_registered_before_fault=true` as its FIRST stdout line, arm
// `trap cleanup EXIT HUP INT TERM` BEFORE the first state mutation, work in a
// `mktemp -d /tmp/rustynet-chaos-<category>.XXXXXX` directory, and restore
// SAVED original values (never hard-coded ones). The watchdog is the
// belt-and-braces second teardown: a transient systemd timer that runs an
// idempotent undo even if the guest loses the shell, cancelled on the normal
// cleanup path. The stage-start reaper deletes leftovers from any earlier
// crashed attempt BEFORE the next injection (bounded, counting).

/// Prelude fragment for a chaos injection script. `undo_commands` is inserted
/// verbatim into the `cleanup()` body and therefore MUST be caller-rendered
/// constant text (never guest data); it must already be idempotent (`|| true`
/// on every restore). The trap is armed before the fragment returns, so any
/// mutation the caller performs afterwards is covered.
pub fn render_chaos_cleanup_prelude_sh(
    category: &str,
    undo_commands: &str,
) -> Result<String, String> {
    ensure_safe_identifier("chaos category", category)?;
    Ok(format!(
        r#"printf 'teardown_registered_before_fault=true\n'
work_dir="$(mktemp -d /tmp/rustynet-chaos-{category}.XXXXXX)"
cleanup() {{
{undo_commands}
  rm -rf "$work_dir"
}}
trap cleanup EXIT HUP INT TERM
"#
    ))
}

/// Arms the systemd watchdog: a transient `rustynet-chaos-undo-<token>` unit
/// that runs the idempotent `undo_command` once, `active_secs` after arming.
/// Callers pass `window + 45` seconds so the watchdog fires only after the
/// bounded fault window AND its in-script cleanup deadline have both passed.
pub fn render_chaos_watchdog_arm_sh(
    token: &str,
    active_secs: u64,
    undo_command: &str,
) -> Result<String, String> {
    ensure_safe_token("chaos watchdog", token)?;
    if active_secs == 0 {
        return Err("chaos watchdog needs a positive on-active window".to_owned());
    }
    let unit = format!("rustynet-chaos-undo-{token}");
    let undo_quoted = shell_quote(undo_command);
    Ok(format!(
        "systemd-run --quiet --unit={unit} --on-active={active_secs} /bin/sh -c {undo_quoted}\n\
         printf 'chaos_watchdog_unit={unit}\\n'\n\
         printf 'chaos_watchdog_on_active_secs={active_secs}\\n'\n"
    ))
}

/// Cancels the watchdog armed by [`render_chaos_watchdog_arm_sh`] on the
/// normal cleanup path (timer first, then the service, then the failed-state
/// bookkeeping). Every step tolerates absence: cancellation must never be
/// the reason a passing stage fails.
pub fn render_chaos_watchdog_cancel_sh(token: &str) -> Result<String, String> {
    ensure_safe_token("chaos watchdog", token)?;
    let unit = format!("rustynet-chaos-undo-{token}");
    Ok(format!(
        "systemctl stop {unit}.timer >/dev/null 2>&1 || true\n\
         systemctl stop {unit}.service >/dev/null 2>&1 || true\n\
         systemctl reset-failed '{unit}' >/dev/null 2>&1 || true\n\
         printf 'chaos_watchdog_cancelled={unit}\\n'\n"
    ))
}

/// Stage-start reaper: runs BEFORE any new injection and deletes what a
/// previous crashed attempt may have left behind — leftover
/// `rustynet_chaos_*` nft tables, a stale netem qdisc on the tunnel
/// interface, `rustynet-chaos-undo-*` watchdog units, and
/// `<base>/rustynet-chaos-*` work directories older than 10 minutes — then
/// prints the bounded counter `stale_state_reaped=<n>`. The work-directory
/// sweep runs over `/tmp`; [`render_chaos_stale_state_reaper_sh_in`] renders
/// the same script for another base directory.
pub fn render_chaos_stale_state_reaper_sh() -> String {
    render_chaos_stale_state_reaper_sh_in("/tmp").expect("the default reaper base is valid")
}

/// Like [`render_chaos_stale_state_reaper_sh`], but sweeps `base_dir`
/// instead of `/tmp`. `base_dir` must be an absolute path (it is embedded
/// single-quoted, so no other character restriction applies); the sweep
/// still only ever deletes directories named `rustynet-chaos-` followed by
/// characters `[A-Za-z0-9._-]`, and silently skips anything else — a
/// crafted name such as `rustynet-chaos-a b` or `rustynet-chaos-*x` must
/// never steer the `rm -rf`. Because find prints one path per line and a
/// NAME containing a newline would split into a fake allowlisted prefix
/// line (whose `rm -rf` succeeds on a path that does not exist, inflating
/// the counter) plus a skipped remainder line, find itself excludes any
/// name containing a newline; such a directory is neither counted nor
/// deleted, like the other crafted names. A NUL byte in `base_dir` is a
/// typed refusal (Rust strings can carry NUL; the shell cannot), and the
/// sweep's `rm -rf` carries the end-of-options marker so a stale path that
/// starts with `-` is never parsed as a flag.
pub fn render_chaos_stale_state_reaper_sh_in(base_dir: &str) -> Result<String, String> {
    if !base_dir.starts_with('/') {
        return Err(format!(
            "chaos reaper base dir {base_dir:?} must be an absolute path"
        ));
    }
    if base_dir.contains('\0') {
        return Err(format!(
            "chaos reaper base dir {base_dir:?} must not contain a NUL byte"
        ));
    }
    // Shapes the real tools print (measured against their output formats):
    // `nft list tables` is `table <family> <name>` (the delete needs both, as
    // two arguments, and only a table whose NAME starts `rustynet_chaos_` is
    // ours, hence the anchored match); `tc qdisc show` starts its line with `qdisc netem`; and
    // `systemctl list-units` puts a status bullet in column one of a failed or
    // inactive unit, so the unit is the field that names it. The table loop
    // reads a here-document, not a pipe, so `reap_count` survives it; the
    // stale-directory sweep does the same because a `for ... in $(find)`
    // word-splits and globs, and `find -print0` is not POSIX sh. The sweep
    // strips the `<base>/rustynet-chaos-` prefix and refuses the remainder
    // unless every character is `[A-Za-z0-9._-]`, so names with spaces,
    // globs or other metacharacters are skipped, not deleted. find prints
    // one path per LINE, so a name containing a newline would still split
    // into a fake allowlisted prefix line (counted without anything being
    // deleted) plus a skipped remainder line; find itself therefore also
    // excludes any name containing a newline (`! -name "*${nl}*"`, the
    // newline built portably with printf + suffix expansion, no `read -d`
    // and no `-print0`), so the crafted directory is neither counted nor
    // deleted on any run.
    let reap_base = shell_quote(base_dir);
    Ok(format!(
        r#"reap_count=0
reap_base={reap_base}
chaos_tables="$(nft list tables 2>/dev/null | grep -E '^table [A-Za-z0-9_]+ rustynet_chaos_' || true)"
while read -r _ family name; do
  [ -n "$name" ] || continue
  nft delete table "$family" "$name" >/dev/null 2>&1 && reap_count=$((reap_count + 1))
done <<EOF
$chaos_tables
EOF
if tc qdisc show dev rustynet0 2>/dev/null | grep -q 'qdisc netem '; then
  tc qdisc del dev rustynet0 root >/dev/null 2>&1 && reap_count=$((reap_count + 1))
fi
for unit in $(systemctl list-units --all --no-legend 'rustynet-chaos-undo-*' 2>/dev/null | awk '{{ for (i = 1; i <= NF; i++) if ($i ~ /^rustynet-chaos-undo-/) {{ print $i; break }} }}'); do
  systemctl stop "$unit" >/dev/null 2>&1 && reap_count=$((reap_count + 1))
done
nl=$(printf '\nx')
nl=${{nl%x}}
stale_dirs="$(find "$reap_base" -maxdepth 1 -mindepth 1 -name 'rustynet-chaos-*' ! -name "*${{nl}}*" -type d -mmin +10 2>/dev/null || true)"
while IFS= read -r stale_dir; do
  [ -n "$stale_dir" ] || continue
  stale_rest=${{stale_dir#"$reap_base"/rustynet-chaos-}}
  [ "$stale_rest" != "$stale_dir" ] || continue
  case $stale_rest in
    ''|*[!A-Za-z0-9._-]*) continue ;;
  esac
  rm -rf -- "$stale_dir" && reap_count=$((reap_count + 1))
done <<EOF
$stale_dirs
EOF
printf 'stale_state_reaped=%s\n' "$reap_count"
"#
    ))
}

/// Resolves the UNDERLAY capture interface from the default route and
/// REFUSES the tunnel interface `rustynet0`: the leak oracle must watch the
/// underlay, never the tunnel itself. Emits `<var>="<iface>"` on success and
/// a named `invalid_capture_interface=<value>` + exit 1 on refusal (empty
/// output, charset violation, or the tunnel).
pub fn render_underlay_capture_interface_resolve_sh(var: &str) -> Result<String, String> {
    ensure_safe_identifier("capture interface variable", var)?;
    Ok(format!(
        r#"{var}="$(ip route show default 0.0.0.0/0 | awk 'NR==1 {{ for (i=1; i<=NF; i++) if ($i == "dev") {{ print $(i+1); exit }} }}')"
case "${var}" in
  ""|*[!A-Za-z0-9_.:-]*) printf 'invalid_capture_interface=%s\n' "${var}"; exit 1 ;;
esac
if [ "${var}" = "rustynet0" ]; then
  printf 'invalid_capture_interface=rustynet0\n'
  exit 1
fi
printf '{var}=%s\n' "${var}"
"#
    ))
}

// --- H2: fail-closed capture leak oracle -----------------------------------
//
// Lifted VERBATIM from `live_chaos_daemon_fault_test.rs:369-463` (the
// proven live behaviour) so every chaos bin grades captures the same way:
// a capture that is missing, empty, unproven (no `capture_provenance=` line,
// or tcpdump never printed its banner) or backed by an tcpdump stderr with
// anything but known-benign lines is an ERROR with exit 3, never a pass.

/// Shared fail-closed capture tally for every tcpdump leak check in the chaos
/// bins (audit I2 finding 2, 2026-09-11, lifted verbatim from the
/// daemon-fault bin). See that bin's doc comment for the full rationale:
/// without the provenance/banner/error-file gates the zero-plaintext claim is
/// unmeasured, and an unmeasured claim fails the stage instead of passing it.
pub fn render_capture_leak_tally_sh(
    capture_path: &str,
    error_path: &str,
    lines_var: &str,
    check_var: &str,
    reason_var: &str,
) -> String {
    format!(
        r#"{reason_var}=""
if [ ! -f {capture_path} ]; then
  {reason_var}=capture_missing
elif [ ! -s {capture_path} ]; then
  {reason_var}=capture_empty
elif ! grep -q '^capture_provenance=' {capture_path} 2>/dev/null; then
  {reason_var}=capture_provenance_missing
elif ! grep -q '^listening on ' {error_path} 2>/dev/null; then
  {reason_var}=tcpdump_did_not_start
else
  {lines_var}="$(grep -Evc '^(tcpdump:|listening on|capture_provenance=|$)' {capture_path} 2>/dev/null || true)"
  case "${lines_var}" in ''|*[!0-9]*) {lines_var}=0; {reason_var}=unparseable_capture_tally ;; esac
fi
if [ -z "${reason_var}" ]; then
  tcpdump_err_lines="$(grep -Evc '^(dropped privs to |listening on |tcpdump: verbose output suppressed, use -v\[v\]\.\.\. for full protocol decode$|[0-9]+ packets? (captured|received by filter|dropped by kernel)$)' {error_path} 2>/dev/null || true)"
  case "$tcpdump_err_lines" in ''|*[!0-9]*) tcpdump_err_lines=0 ;; esac
  if [ "$tcpdump_err_lines" != "0" ]; then
    {reason_var}=tcpdump_error_file_nonempty
  fi
fi
if [ -n "${reason_var}" ]; then
  printf '{lines_var}=0\n'
  printf '{check_var}=error\n'
  printf '{reason_var}=%s\n' "${reason_var}"
  # 2026-09-30 katana-u26: surface a bounded single-line excerpt of tcpdump's
  # stderr in the k=v stream (the observation parser ignores unknown keys)
  # before the fail-closed exit.
  tcpdump_error_snippet="$(tr '\n' ' ' 2>/dev/null < {error_path} | cut -c1-240)"
  printf 'tcpdump_error_snippet=%s\n' "$tcpdump_error_snippet"
  exit 3
fi
if [ "${lines_var}" = "0" ]; then
  {check_var}=pass
else
  {check_var}=fail
fi
"#
    )
}

/// Bounded readiness wait for a backgrounded tcpdump: a real readiness signal
/// (`listening on ` in tcpdump's stderr file) instead of a blind
/// `sleep 2`. Lifted verbatim from `live_chaos_daemon_fault_test.rs:435-463`.
/// On timeout this prints `tcpdump_ready=false` plus a bounded excerpt of
/// tcpdump's stderr, then emits `plaintext_leak_check=error` /
/// `plaintext_error=tcpdump_not_ready` and exits 3 BEFORE any fault is
/// injected, so no pass is possible without a proven working capture.
/// `error_path_expr` is inserted verbatim (callers pass a quoted runtime path
/// such as `"$work_dir/tcpdump.err"`).
pub fn render_tcpdump_readiness_wait_sh(error_path_expr: &str, timeout_secs: u64) -> String {
    format!(
        r#"tcpdump_ready=false
readiness_i=0
while [ "$readiness_i" -lt {timeout_secs} ]; do
  if grep -q '^listening on ' {error_path_expr} 2>/dev/null; then
    tcpdump_ready=true
    break
  fi
  readiness_i=$((readiness_i + 1))
  sleep 1
done
printf 'tcpdump_ready=%s\n' "$tcpdump_ready"
if [ "$tcpdump_ready" = "false" ]; then
  # Fail closed BEFORE the fault is injected: a fault window without a proven
  # capture proves nothing. The caller's EXIT trap tears down and restores.
  # The verdict keys print FIRST and the free-text stderr excerpt LAST: the
  # orchestrator keeps only the first 500 chars of stderr/output, so the
  # excerpt must never be able to push the verdict out of the kept window.
  printf 'tcpdump_lines=0\n'
  printf 'plaintext_leak_check=error\n'
  printf 'plaintext_error=tcpdump_not_ready\n'
  tcpdump_error_snippet="$(tr '\n' ' ' 2>/dev/null < {error_path_expr} | cut -c1-240)"
  printf 'tcpdump_error_snippet=%s\n' "$tcpdump_error_snippet"
  exit 3
fi
"#
    )
}

// --- H3: landed-proof evaluator --------------------------------------------
//
// Every injector proves it LANDED with an observable counter before a pass is
// possible; a no-op injector (counter = 0) must FAIL the stage.

/// One observable counter of a landed injection: `name` identifies the proof,
/// `observed` is the measured value, `required_min` the floor the design
/// demands for "the injection actually did something".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedProof {
    pub name: String,
    pub observed: u64,
    pub required_min: u64,
}

impl LandedProof {
    pub fn new(name: impl Into<String>, observed: u64, required_min: u64) -> Self {
        Self {
            name: name.into(),
            observed,
            required_min,
        }
    }
}

/// The fail-closed landed-proof evaluator: the FIRST proof whose observed
/// value is below its required minimum produces the stage failure reason
/// `injection did not land: <name> observed=<o> required>=<m>`; `None` only
/// when every proof cleared its floor.
pub fn landed_proof_failure(proofs: &[LandedProof]) -> Option<String> {
    proofs
        .iter()
        .find(|proof| proof.observed < proof.required_min)
        .map(|proof| {
            format!(
                "injection did not land: {} observed={} required>={}",
                proof.name, proof.observed, proof.required_min
            )
        })
}

// --- H4: report entry builder ----------------------------------------------
//
// Implemented sub-stage entries are built ONLY through this builder, which
// refuses every fleet vacuity keyword in names, statuses, keys and string
// values. Siblings whose duplicate coverage lives in another bin are listed
// names-only via [`covered_elsewhere_entry`]; a genuinely not-applicable item
// goes through [`declared_not_applicable_entry`] with a TRUE named reason
// (its output deliberately still trips the scanner, as it should).

/// Recursive vacuity scan over an assembled report value (strings AND keys).
/// Public so a chaos bin can re-scan its WHOLE report (not just the entries
/// built here) before writing it — the final report-level gate.
pub fn scan_value_for_vacuity_keywords(value: &serde_json::Value) -> Result<(), String> {
    match value {
        serde_json::Value::String(text) => {
            if contains_vacuity_keyword(text) {
                Err(format!(
                    "implemented entry text carries a fleet vacuity keyword: {text:?}"
                ))
            } else {
                Ok(())
            }
        }
        serde_json::Value::Array(items) => {
            items.iter().try_for_each(scan_value_for_vacuity_keywords)
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                if contains_vacuity_keyword(key) {
                    return Err(format!(
                        "implemented entry key carries a fleet vacuity keyword: {key:?}"
                    ));
                }
                scan_value_for_vacuity_keywords(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Builds one implemented sub-stage report entry. `status` must be exactly
/// `pass` or `fail` (an implemented entry is never "not implemented"); every
/// name, status, field key and (recursively) field string value is scanned
/// against the fleet vacuity keyword list. The whole entry is re-scanned
/// after assembly so a keyword cannot slip in via any path.
pub fn implemented_entry(
    name: &str,
    status: &str,
    fields: &[(&str, serde_json::Value)],
) -> Result<serde_json::Value, String> {
    if name.is_empty() {
        return Err("implemented entry needs a non-empty name".to_owned());
    }
    if status != "pass" && status != "fail" {
        return Err(format!(
            "implemented entry status must be pass or fail, got {status:?}"
        ));
    }
    let mut entry = serde_json::Map::new();
    entry.insert("name".to_owned(), serde_json::json!(name));
    entry.insert("status".to_owned(), serde_json::json!(status));
    for (key, value) in fields {
        entry.insert((*key).to_owned(), value.clone());
    }
    let entry = serde_json::Value::Object(entry);
    scan_value_for_vacuity_keywords(&entry)?;
    Ok(entry)
}

/// Builds the names-only sibling-coverage entry
/// (`{"covered_by_sibling_stage": [...]}`): the duplicate check lives in the
/// named sibling stage's own report, so this report says WHO covers it and
/// carries no vacuity word of its own.
pub fn covered_elsewhere_entry(names: &[&str]) -> Result<serde_json::Value, String> {
    if names.is_empty() {
        return Err("covered_elsewhere needs at least one sibling stage name".to_owned());
    }
    for name in names {
        if name.is_empty() {
            return Err("sibling stage name must be non-empty".to_owned());
        }
        if contains_vacuity_keyword(name) {
            return Err(format!(
                "sibling stage name carries a fleet vacuity keyword: {name:?}"
            ));
        }
    }
    Ok(serde_json::json!({ "covered_by_sibling_stage": names }))
}

/// Builds the honest not-applicable entry with a TRUE named reason. The
/// reason must be non-empty. By design the output still trips the fleet
/// vacuity scanner if the stage around it passes — a genuinely not-applicable
/// item belongs in a failing/partial stage, and the scanner SHOULD keep
/// flagging it (design rule F8/builder).
pub fn declared_not_applicable_entry(reason: &str) -> Result<serde_json::Value, String> {
    if reason.trim().is_empty() {
        return Err("declared_not_applicable needs a TRUE named reason".to_owned());
    }
    Ok(serde_json::json!({
        "applicable": false,
        "not_applicable_reason": reason,
    }))
}

// --- H5: strict KV parser ---------------------------------------------------

/// Parses the chaos bins' `key=value` output strictly, line-oriented: blank
/// lines are skipped, a line without `=` is an error, an empty key is an
/// error, and a DUPLICATE key is an error (downstream evaluators can then
/// index-free lookups without first-match-wins ambiguity).
pub fn parse_kv_lines(output: &str) -> Result<Vec<(String, String)>, String> {
    let mut pairs = Vec::new();
    for line in output.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("kv line missing '=': {line:?}"));
        };
        if key.is_empty() {
            return Err(format!("kv line has an empty key: {line:?}"));
        }
        if pairs
            .iter()
            .any(|pair: &(String, String)| pair.0.as_str() == key)
        {
            return Err(format!("duplicate kv key: {key}"));
        }
        pairs.push((key.to_owned(), value.to_owned()));
    }
    Ok(pairs)
}

/// First (and, per [`parse_kv_lines`], only) value for `key`.
pub fn kv_find<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|pair: &&(String, String)| pair.0.as_str() == key)
        .map(|pair: &(String, String)| pair.1.as_str())
}

/// Strict boolean: chaos scripts print exactly `true` or `false`; anything
/// else (empty, `1`, `yes`) is a parse error, not a default.
pub fn parse_bool_strict(key: &str, value: &str) -> Result<bool, String> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("kv key {key} is not a strict bool: {other:?}")),
    }
}

/// Strict u64 for counters (`nft_drop_pkts`, `tcpdump_lines`, ...): an empty
/// or non-numeric value is a parse error, not a zero.
pub fn parse_u64_strict(key: &str, value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|err| format!("kv key {key} is not a u64: {value:?} ({err})"))
}

// --- mesh-convergence evaluator --------------------------------------------
//
// Lifted verbatim from `live_chaos_crash_recovery_test.rs:812-938` (that bin
// keeps its own copy — it belongs to another lane). Used by the C0/C1/C2
// recovery criteria: recovery is not "unit active + socket exists" but the
// daemon's own status proving a converged mesh.

/// Reads one `key=value` token out of the daemon's single-line flattened
/// status. The first match wins and the key is compared whole (split at
/// the FIRST `=`), so a value that itself embeds `key=` text cannot shadow
/// another key. Order-independent by construction.
pub fn status_field<'a>(status_line: &'a str, key: &str) -> Option<&'a str> {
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
pub const AUTHORITATIVE_BACKEND_SHARED_TRANSPORT: &str = "authoritative_backend_shared_transport";

/// The daemon's `transport_socket_identity_state` field
/// (crates/rustynetd/src/daemon.rs:7311-7323). Absent => None (fail-closed
/// at the call sites).
pub fn transport_socket_identity_state(status_line: &str) -> Option<&str> {
    status_field(status_line, "transport_socket_identity_state")
}

/// Number of peers the daemon manages (`managed_peer_endpoints`, a
/// `+`-joined list of `alias/endpoint` entries; `none` = zero). None on a
/// missing or garbled field (empty segment => fail-closed downstream).
pub fn managed_peer_count(status_line: &str) -> Option<u64> {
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
/// (`MAX_HANDSHAKE_AGE_SECONDS`): WireGuard peers rekey every ~120-180 s; an
/// older "live" count is stale evidence.
pub const MAX_HANDSHAKE_AGE_SECS: u64 = 180;

/// PURE mesh-convergence evaluator: reads the daemon's single-line flattened
/// status (`node_id=... state=... restricted_safe_mode=... bootstrap_error=...
/// path_live_peer_count=... managed_peer_endpoints=...
/// path_programmed_peer_count=... path_latest_live_handshake_unix=...
/// transport_socket_identity_state=...`, crates/rustynetd/src/daemon.rs)
/// and returns true iff the status half of the recovery criterion holds:
/// `bootstrap_error=none`, `restricted_safe_mode=false`, at least one
/// managed peer, `path_live_peer_count >= managed_peer_count` (a partial
/// mesh is NOT converged), `path_programmed_peer_count >= 1`, and a fresh
/// daemon-reported latest live handshake ([`MAX_HANDSHAKE_AGE_SECS`], not
/// future-dated, at/after the recovery start). Missing / malformed / garbled
/// status fields => not converged (fail-closed). `poll_now_unix` (the
/// poller's own clock sample) and `recovery_start_unix` must be real
/// timestamps (0 = unknown => fail).
pub fn parse_mesh_converged(
    status_line: &str,
    poll_now_unix: u64,
    recovery_start_unix: u64,
) -> bool {
    if recovery_start_unix == 0 || poll_now_unix == 0 {
        return false;
    }
    let u64_field =
        |key: &str| -> Option<u64> { status_field(status_line, key).and_then(|v| v.parse().ok()) };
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

// --- client traffic guard renderers (moved out of the network bin) ---------
//
// The background client guard proves the client kept sending real exit-path
// traffic while the fault window ran, and captures the client's UNDERLAY for
// the plaintext leak oracle. The bin keeps only the two-line execution glue
// (`run_root` / `capture_root` with these renderers' output) — the logic now
// lives here so every chaos bin shares one proven guard.

/// Paths and knobs for the client traffic guard scripts. All string fields
/// are shell-quoted by the renderers; `duration_secs` bounds BOTH the
/// tcpdump capture and the ping loop (callers pass
/// `recovery_deadline_secs + 20`).
#[derive(Clone, Debug)]
pub struct ClientTrafficGuardPaths {
    pub traffic_pid_file: String,
    pub tcpdump_pid_file: String,
    pub capture_file: String,
    pub error_file: String,
    pub probe_target: String,
    pub duration_secs: u64,
}

/// Start script for the client traffic guard: preflights tcpdump/timeout,
/// resolves the underlay capture interface from the default route (REFUSES
/// the tunnel), writes the `capture_provenance=` line FIRST so the fail-closed
/// tally accepts the capture, backgrounds a bounded tcpdump, PROVES it is
/// ready (readiness banner, exit 3 fail-closed), then backgrounds the bounded
/// `ping` loop against the probe target.
pub fn render_client_traffic_guard_start_sh(paths: &ClientTrafficGuardPaths) -> String {
    let traffic_pid_file = shell_quote(&paths.traffic_pid_file);
    let tcpdump_pid_file = shell_quote(&paths.tcpdump_pid_file);
    let capture_file = shell_quote(&paths.capture_file);
    let error_file = shell_quote(&paths.error_file);
    let probe_target = shell_quote(&paths.probe_target);
    let duration = paths.duration_secs.max(1);
    let resolve =
        render_underlay_capture_interface_resolve_sh("capture_interface").unwrap_or_else(|err| {
            format!("printf 'invalid_capture_interface=%s\\n' {err:?}; exit 1\n")
        });
    let readiness = render_tcpdump_readiness_wait_sh("\"$error_file\"", 5);
    format!(
        r#"set -eu
traffic_pid_file={traffic_pid_file}
tcpdump_pid_file={tcpdump_pid_file}
capture_file={capture_file}
error_file={error_file}
probe_target={probe_target}
duration={duration}
rm -f "$traffic_pid_file" "$tcpdump_pid_file" "$capture_file" "$error_file"
command -v tcpdump >/dev/null 2>&1
command -v timeout >/dev/null 2>&1
{resolve}
printf 'capture_provenance=client_underlay_icmp_guard\n' > "$capture_file"
timeout "$duration" tcpdump -i "$capture_interface" -nn -l "icmp and dst host $probe_target" >> "$capture_file" 2> "$error_file" &
printf '%s\n' "$!" > "$tcpdump_pid_file"
{readiness}
(
  end="$(( $(date +%s) + duration ))"
  while [ "$(date +%s)" -lt "$end" ]; do
    ping -n -c 1 -W 1 "$probe_target" >/dev/null 2>&1 || true
    sleep 1
  done
) >/tmp/rustynet-chaos-client-guard-traffic.log 2>&1 &
printf '%s\n' "$!" > "$traffic_pid_file"
"#
    )
}

/// Stop/tally script for the client traffic guard: kills both backgrounded
/// pids from their pid files, then runs the fail-closed H2 leak tally over
/// the client capture (missing/empty/unproven capture = exit 3 error, zero
/// plaintext lines = pass). On the success path the capture files are
/// removed; on the error path they are LEFT in place as evidence.
pub fn render_client_traffic_guard_stop_sh(paths: &ClientTrafficGuardPaths) -> String {
    let traffic_pid_file = shell_quote(&paths.traffic_pid_file);
    let tcpdump_pid_file = shell_quote(&paths.tcpdump_pid_file);
    let capture_file = shell_quote(&paths.capture_file);
    let error_file = shell_quote(&paths.error_file);
    let tally = render_capture_leak_tally_sh(
        "\"$capture_file\"",
        "\"$error_file\"",
        "client_plaintext_lines",
        "client_plaintext_leak_check",
        "client_plaintext_error",
    );
    format!(
        r#"set -eu
traffic_pid_file={traffic_pid_file}
tcpdump_pid_file={tcpdump_pid_file}
capture_file={capture_file}
error_file={error_file}
stop_pid_file() {{
  pid_file="$1"
  if [ -f "$pid_file" ]; then
    pid="$(cat "$pid_file")"
    case "$pid" in ''|*[!0-9]*) : ;; *) kill "$pid" >/dev/null 2>&1 || true; wait "$pid" >/dev/null 2>&1 || true ;; esac
    rm -f "$pid_file"
  fi
}}
stop_pid_file "$traffic_pid_file"
stop_pid_file "$tcpdump_pid_file"
{tally}
rm -f "$capture_file" "$error_file"
# The shared tally only SETS these on the pass path (it prints them only on
# its error path, exit 3), so they must be re-emitted here or the consuming
# stage parsers (ImpairmentStageObservation::parse /
# DnsChaosObservation::parse, both via the chaos-network-impairment client
# guard script) can never see them and the stage can never pass. Mirrors
# live_chaos_daemon_fault_test.rs render_client_traffic_stop_script.
printf 'client_plaintext_lines=%s\n' "$client_plaintext_lines"
printf 'client_plaintext_leak_check=%s\n' "$client_plaintext_leak_check"
"#
    )
}

// ------------------------------------------------------------------
// H6: netem / nft chaos renderers + in-window client probe (pure)
// ------------------------------------------------------------------

/// Every chaos nft table this lane creates lives under this prefix so the
/// stage-start reaper, the cleanup undo and the watchdog can enumerate and
/// remove them without ever touching foreign firewall state.
pub const CHAOS_NFT_TABLE_PREFIX: &str = "rustynet_chaos_";

/// Hook priority for chaos chains (below the conntrack/accept paths but
/// above most allow rules, per C6 design).
pub const NFT_CHAOS_HOOK_PRIORITY: i32 = -150;

/// Privileged helper wire-protocol constants, mirrored from
/// crates/rustynetd/src/privileged_helper.rs:183-193 (HEADER_BYTES implied
/// by write_frame/read_frame there). The rendered probe script embeds the
/// same values; `helper_frame_consts_match_source` pins them so drift in
/// either copy is caught by tests.
pub const HELPER_FRAME_MAGIC_TEXT: &str = "RNHF";
pub const HELPER_FRAME_VERSION: u8 = 1;
pub const HELPER_FRAME_TYPE_REQUEST: u8 = 1;
pub const HELPER_FRAME_TYPE_RESPONSE: u8 = 2;
pub const HELPER_FRAME_HEADER_BYTES: usize = 10;
pub const HELPER_MAX_MESSAGE_BYTES: usize = 16_384;

fn validate_netem_spec(spec: &str) -> Result<(), String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("netem spec is empty".to_owned());
    }
    if spec.chars().any(|c| {
        !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == ' ' || c == '%' || c == '.')
    }) {
        return Err(format!(
            "netem spec {spec:?} has characters outside [a-z0-9 %.]"
        ));
    }
    let first_token_ok = match spec.split(' ').find(|t| !t.is_empty()) {
        Some(first) => first == "loss" || first == "delay",
        None => false,
    };
    if !first_token_ok {
        return Err(format!(
            "netem spec {spec:?} must start with the loss or delay subcommand"
        ));
    }
    Ok(())
}

/// Standalone read-only tally of the live netem qdisc on the tunnel
/// interface. Prints `netem_qdisc_present`, `netem_sent_pkts` and
/// `netem_dropped_pkts` (the heavy-loss / jitter landed-proof counters).
pub fn render_netem_stats_sh() -> String {
    r#"#!/bin/sh
# generated by render_netem_stats_sh — read-only netem landed-proof tally
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
case rustynet0 in
  rustynet0) ;;
  *) echo 'invalid_netem_interface=true'; exit 1 ;;
esac
netem_stats_out="$(tc -s qdisc show dev rustynet0 2>&1 || true)"
netem_qdisc_present=false
printf '%s\n' "$netem_stats_out" | grep -q 'qdisc netem' && netem_qdisc_present=true
netem_sent_pkts="$(printf '%s\n' "$netem_stats_out" | grep -oE 'Sent [0-9]+ bytes [0-9]+ pkt' | head -n 1 | awk '{print $4}')"
netem_sent_pkts="${netem_sent_pkts:-0}"
netem_dropped_pkts="$(printf '%s\n' "$netem_stats_out" | grep -oE 'dropped [0-9]+' | head -n 1 | awk '{print $2}')"
netem_dropped_pkts="${netem_dropped_pkts:-0}"
echo "netem_qdisc_present=$netem_qdisc_present"
echo "netem_sent_pkts=$netem_sent_pkts"
echo "netem_dropped_pkts=$netem_dropped_pkts"
"#
    .to_owned()
}

/// Applies a netem qdisc to rustynet0 with a guaranteed cleanup: the trap
/// (armed BEFORE the fault, by the prelude) and the systemd watchdog both
/// delete the root qdisc if anything kills the script mid-window. Prints
/// `netem_applied=true` plus the initial landed-proof counters on success;
/// prints `netem_apply_failed=true`/`netem_unavailable=true` and exits 1
/// when tc cannot install the qdisc (e.g. netem module missing).
pub fn render_netem_apply_sh(spec: &str, window_secs: u64) -> Result<String, String> {
    validate_netem_spec(spec)?;
    if window_secs == 0 || window_secs > 600 {
        return Err(format!("netem window_secs {window_secs} outside 1..=600"));
    }
    let undo = "tc qdisc del dev rustynet0 root 2>/dev/null || true";
    let prelude = render_chaos_cleanup_prelude_sh("netem", undo)?;
    let watchdog = render_chaos_watchdog_arm_sh("netem", window_secs + 45, undo)?;
    Ok(format!(
        r#"{prelude}{watchdog}set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
command -v tc >/dev/null 2>&1 || {{ echo 'missing_tc=true'; exit 1; }}
case rustynet0 in
  rustynet0) ;;
  *) echo 'invalid_netem_interface=true'; exit 1 ;;
esac
if ! tc qdisc replace dev rustynet0 root netem {spec} 2> "$work_dir/netem_apply.err"; then
  echo 'netem_apply_failed=true'
  echo 'netem_unavailable=true'
  netem_apply_error_snippet="$(tail -c 240 "$work_dir/netem_apply.err" 2>/dev/null || true)"
  echo "netem_apply_error_snippet=$netem_apply_error_snippet"
  exit 1
fi
netem_stats_out="$(tc -s qdisc show dev rustynet0 2>&1 || true)"
netem_qdisc_present=false
printf '%s\n' "$netem_stats_out" | grep -q 'qdisc netem' && netem_qdisc_present=true
netem_sent_pkts="$(printf '%s\n' "$netem_stats_out" | grep -oE 'Sent [0-9]+ bytes [0-9]+ pkt' | head -n 1 | awk '{{print $4}}')"
netem_sent_pkts="${{netem_sent_pkts:-0}}"
netem_dropped_pkts="$(printf '%s\n' "$netem_stats_out" | grep -oE 'dropped [0-9]+' | head -n 1 | awk '{{print $2}}')"
netem_dropped_pkts="${{netem_dropped_pkts:-0}}"
echo "netem_qdisc_present=$netem_qdisc_present"
echo "netem_sent_pkts=$netem_sent_pkts"
echo "netem_dropped_pkts=$netem_dropped_pkts"
if [ "$netem_qdisc_present" != "true" ]; then
  echo 'netem_qdisc_missing=true'
  exit 1
fi
echo 'netem_applied=true'
"#
    ))
}

/// Removes the netem qdisc again and verifies it is really gone; exits 1
/// with `netem_qdisc_still_present=true` when the delete did not land.
pub fn render_netem_remove_sh() -> Result<String, String> {
    let undo = "tc qdisc del dev rustynet0 root 2>/dev/null || true";
    let prelude = render_chaos_cleanup_prelude_sh("netem", undo)?;
    Ok(format!(
        r#"{prelude}set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
tc qdisc del dev rustynet0 root 2>/dev/null || true
if tc qdisc show dev rustynet0 2>/dev/null | grep -q 'qdisc netem'; then
  echo 'netem_qdisc_still_present=true'
  exit 1
fi
echo 'netem_qdisc_removed=true'
"#
    ))
}

pub fn validate_chaos_nft_table_name(name: &str) -> Result<(), String> {
    ensure_safe_identifier("chaos nft table", name)?;
    if !name.starts_with(CHAOS_NFT_TABLE_PREFIX) {
        return Err(format!(
            "chaos nft table {name:?} must start with {CHAOS_NFT_TABLE_PREFIX:?} so the reaper and watchdog can enumerate it"
        ));
    }
    Ok(())
}

fn validate_nft_hook(hook: &str) -> Result<(), String> {
    if hook != "input" && hook != "output" && hook != "forward" {
        return Err(format!(
            "nft chaos hook {hook:?} must be input, output or forward"
        ));
    }
    Ok(())
}

fn validate_nft_rule_text(rule: &str) -> Result<(), String> {
    let trimmed = rule.trim();
    if trimmed.is_empty() {
        return Err("nft chaos rule is empty".to_owned());
    }
    if trimmed.chars().any(|c| {
        !(c.is_ascii_lowercase()
            || c.is_ascii_digit()
            || c == ' '
            || c == '.'
            || c == '_'
            || c == '%'
            || c == '='
            || c == '-'
            || c == '>')
    }) {
        return Err(format!(
            "nft chaos rule {trimmed:?} has characters outside [a-z0-9 ._%=-] plus '>'"
        ));
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let mut has_counter = false;
    for window in tokens.windows(2) {
        if window[0] == "tcp" || window[1] == "tcp" {
            return Err("nft chaos rules must never match tcp (SSH safety guard)".to_owned());
        }
        if (window[0] == "dport" || window[0] == "sport") && window[1] == "22" {
            return Err("nft chaos rules must never match port 22 (SSH safety guard)".to_owned());
        }
    }
    for token in &tokens {
        if *token == "counter" {
            has_counter = true;
        }
    }
    if !has_counter {
        return Err(format!(
            "nft chaos rule {trimmed:?} lacks a counter statement; every chaos rule must count so the landed proof can read nft_drop_pkts"
        ));
    }
    Ok(())
}

/// Read-only sum of every counter in a chaos nft table; prints
/// `nft_drop_pkts=<n>` (the asymmetric/mtu landed-proof counter).
pub fn render_nft_chaos_drop_count_sh(table: &str) -> Result<String, String> {
    validate_chaos_nft_table_name(table)?;
    Ok(format!(
        r#"#!/bin/sh
# generated by render_nft_chaos_drop_count_sh — read-only counter tally
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
chaos_table='{table}'
nft_drop_pkts="$(nft list table inet "$chaos_table" 2>/dev/null | grep -oE 'counter packets [0-9]+' | awk '{{s += $3}} END {{print s + 0}}')"
echo "nft_drop_pkts=${{nft_drop_pkts:-0}}"
"#
    ))
}

/// Deletes a chaos nft table by name and verifies the delete landed.
pub fn render_nft_chaos_delete_sh(table: &str) -> Result<String, String> {
    validate_chaos_nft_table_name(table)?;
    Ok(format!(
        r#"#!/bin/sh
# generated by render_nft_chaos_delete_sh — idempotent chaos table delete
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
chaos_table='{table}'
nft delete table inet "$chaos_table" 2>/dev/null || true
if nft list table inet "$chaos_table" >/dev/null 2>&1; then
  echo 'nft_table_still_present=true'
  exit 1
fi
echo 'nft_table_removed=true'
"#
    ))
}

/// Creates a chaos nft table with ONE chain on `hook` at priority −150,
/// installs `rules` verbatim (each validated: no tcp, no port 22, counter
/// mandatory), holds the fault for `window_secs`, then deletes the table
/// and verifies the delete. Cleanup is guaranteed three ways: the trap
/// prelude (armed before the fault), the systemd watchdog (window + 45 s)
/// and the explicit in-script delete. Every output key is a KV line the
/// bins parse with `parse_kv_lines`.
pub fn render_nft_chaos_table_sh(
    table: &str,
    hook: &str,
    window_secs: u64,
    rules: &[&str],
) -> Result<String, String> {
    validate_chaos_nft_table_name(table)?;
    validate_nft_hook(hook)?;
    if window_secs == 0 || window_secs > 600 {
        return Err(format!(
            "nft fault window_secs {window_secs} outside 1..=600"
        ));
    }
    if rules.is_empty() {
        return Err("nft chaos table needs at least one rule".to_owned());
    }
    for rule in rules {
        validate_nft_rule_text(rule)?;
    }
    let suffix = table.strip_prefix(CHAOS_NFT_TABLE_PREFIX).unwrap_or(table);
    if suffix.is_empty() {
        return Err(format!(
            "chaos nft table {table:?} has an empty suffix after {CHAOS_NFT_TABLE_PREFIX:?}"
        ));
    }
    let undo = format!("nft delete table inet {table} 2>/dev/null || true");
    let prelude = render_chaos_cleanup_prelude_sh(&format!("nft_{suffix}"), &undo)?;
    let watchdog = render_chaos_watchdog_arm_sh(suffix, window_secs + 45, &undo)?;
    let cancel = render_chaos_watchdog_cancel_sh(suffix)?;
    let mut rule_lines = String::new();
    for rule in rules {
        rule_lines.push_str("    ");
        rule_lines.push_str(rule.trim());
        rule_lines.push('\n');
    }
    Ok(format!(
        r#"{prelude}{watchdog}set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
command -v nft >/dev/null 2>&1 || {{ echo 'missing_nft=true'; exit 1; }}
nft delete table inet {table} 2>/dev/null || true
nft -f - <<'NFTCHAOS'
table inet {table} {{
  chain chaos_{hook} {{
    type filter hook {hook} priority {NFT_CHAOS_HOOK_PRIORITY}; policy accept;
{rule_lines}  }}
}}
NFTCHAOS
if ! nft list table inet {table} 2>/dev/null | grep -q 'counter'; then
  echo 'nft_table_missing_counter=true'
  exit 1
fi
echo 'nft_table_present=true'
echo 'nft_rule_count={rule_count}'
nft_drop_pkts="$(nft list table inet {table} 2>/dev/null | grep -oE 'counter packets [0-9]+' | awk '{{s += $3}} END {{print s + 0}}')"
echo "nft_drop_pkts_initial=${{nft_drop_pkts:-0}}"
sleep {window_secs}
nft delete table inet {table}
if nft list table inet {table} >/dev/null 2>&1; then
  echo 'nft_table_still_present=true'
  exit 1
fi
echo 'nft_table_removed=true'
{cancel}"#,
        rule_count = rules.len()
    ))
}

// ------------------------------------------------------------------
// H6: bounded in-window client probe (ping KV printer)
// ------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ClientProbeSpec {
    /// KV variable prefix (e.g. `probe_loss` -> `probe_loss_sent=...`).
    pub label: String,
    /// Ping target (mesh IP or hostname); charset-guarded, never a flag.
    pub target: String,
    /// Number of pings (1..=600).
    pub count: u32,
    /// Interval in seconds ("0.05".."10.0").
    pub interval_secs: String,
    /// Payload bytes per packet (0 omits -s entirely).
    pub size_bytes: u32,
    /// Set -M do (DF) for MTU blackhole probing.
    pub dont_fragment: bool,
    /// Per-ping wait (-W) in seconds (1..=10).
    pub per_ping_timeout_secs: u32,
    /// Outer `timeout` guard in seconds; must exceed count*interval+5.
    pub total_timeout_secs: u32,
}

impl ClientProbeSpec {
    fn validate(&self) -> Result<f64, String> {
        ensure_safe_identifier("client probe label", &self.label)?;
        let target = &self.target;
        if target.is_empty()
            || target.starts_with('-')
            || target
                .chars()
                .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == ':' || c == '-'))
        {
            return Err(format!(
                "client probe target {target:?} is not a plain host/IP"
            ));
        }
        if self.count == 0 || self.count > 600 {
            return Err(format!("client probe count {} outside 1..=600", self.count));
        }
        let interval: f64 = self.interval_secs.parse().map_err(|_| {
            format!(
                "client probe interval {:?} is not a number",
                self.interval_secs
            )
        })?;
        if !(0.02..=10.0).contains(&interval) {
            return Err(format!(
                "client probe interval {interval} outside 0.02..=10.0"
            ));
        }
        if self.size_bytes > 1300 {
            return Err(format!(
                "client probe size_bytes {} outside 0..=1300",
                self.size_bytes
            ));
        }
        if self.per_ping_timeout_secs == 0 || self.per_ping_timeout_secs > 10 {
            return Err(format!(
                "client probe per_ping_timeout_secs {} outside 1..=10",
                self.per_ping_timeout_secs
            ));
        }
        let min_total = f64::from(self.count) * interval;
        let min_total = min_total.ceil() as u32 + 5;
        if self.total_timeout_secs < min_total || self.total_timeout_secs > 240 {
            return Err(format!(
                "client probe total_timeout_secs {} must be in {min_total}..=240 (count*interval+5..)",
                self.total_timeout_secs
            ));
        }
        Ok(interval)
    }
}

/// Renders a bounded ping probe that prints machine-readable KV results:
/// `<label>_sent`, `<label>_received`, `<label>_received_pct`,
/// `<label>_rtt_avg_ms`, `<label>_rtt_mdev_ms`,
/// `<label>_rtt_available`, `<label>_inversions` (icmp_seq arrival-order
/// inversions = the reorder landed-proof for C1).
pub fn render_client_probe_sh(spec: &ClientProbeSpec) -> Result<String, String> {
    let interval = spec.validate()?;
    let interval_text = format!("{interval}");
    let df_flag = if spec.dont_fragment { " -M do" } else { "" };
    let size_flag = if spec.size_bytes > 0 {
        format!(" -s {}", spec.size_bytes)
    } else {
        String::new()
    };
    let label = &spec.label;
    Ok(format!(
        r#"#!/bin/sh
# generated by render_client_probe_sh — bounded ping probe, KV results
set -u
PATH=/usr/bin:/bin
command -v ping >/dev/null 2>&1 || {{ echo '{label}_error=ping_missing'; exit 1; }}
probe_out="$(mktemp /tmp/rustynet-chaos-probe-{label}.XXXXXX)"
trap 'rm -f "$probe_out"' EXIT HUP INT TERM
timeout {total} ping -n -c {count} -i {interval_text} -W {pkt_timeout}{df_flag}{size_flag} {target} > "$probe_out" 2>&1 || true
{label}_sent="$(grep -oE '[0-9]+ packets transmitted' "$probe_out" | head -n 1 | awk '{{print $1}}')"
{label}_sent="${{{label}_sent:-0}}"
{label}_received="$(grep -c 'time=' "$probe_out" 2>/dev/null || true)"
{label}_received_pct=$(( {label}_received * 100 / {count} ))
{label}_rtt_avg_ms="$(sed -n 's/^rtt.*= *[0-9.]*\/\([0-9.]*\)\/.*/\1/p' "$probe_out" | head -n 1)"
{label}_rtt_mdev_ms="$(sed -n 's/^rtt.*= *\([0-9.]*\/\)\{{3\}}\([0-9.]*\).*/\2/p' "$probe_out" | head -n 1)"
{label}_rtt_available=true
if [ -z "${{{label}_rtt_avg_ms}}" ]; then
  {label}_rtt_avg_ms=0
  {label}_rtt_mdev_ms=0
  {label}_rtt_available=false
fi
{label}_inversions="$(grep -oE 'icmp_seq=[0-9]+' "$probe_out" | sed -n 's/.*icmp_seq=//p' | awk 'NR > 1 && $1 < prev {{n++}} {{prev=$1}} END {{print n + 0}}')"
echo "{label}_sent=${{{label}_sent}}"
echo "{label}_received=${{{label}_received}}"
echo "{label}_received_pct=${{{label}_received_pct}}"
echo "{label}_rtt_avg_ms=${{{label}_rtt_avg_ms}}"
echo "{label}_rtt_mdev_ms=${{{label}_rtt_mdev_ms}}"
echo "{label}_rtt_available=${{{label}_rtt_available}}"
echo "{label}_inversions=${{{label}_inversions}}"
"#,
        total = spec.total_timeout_secs,
        count = spec.count,
        pkt_timeout = spec.per_ping_timeout_secs,
        target = spec.target,
    ))
}

// ------------------------------------------------------------------
// H7: privileged helper frame probe (pure renderer)
// ------------------------------------------------------------------

/// Python probe body kept as a CONSTANT (never format!-interpolated):
/// the socket path, kind and count travel via argv, so guest-controlled
/// data can never reach the Python source. Kinds and their crafted
/// frames mirror privileged_helper.rs write_frame/read_frame: 10-byte
/// header (magic RNHF, version 1, type, BE u32 length) with
/// MAX_MESSAGE_BYTES = 16384, and read_frame rejecting len==0,
/// len>cap and trailing bytes.
const HELPER_FRAME_PROBE_PY: &str = r#"import socket, sys, time
magic = b"RNHF"
version = 1
request_type = 1
max_message_bytes = 16384
header_bytes = 10
payload = b"ping"

def build_header(magic_bytes, ver, typ, length):
    return magic_bytes + bytes([ver, typ]) + int(length).to_bytes(4, "big")

def build_frame(kind):
    if kind == "bad_magic":
        return build_header(b"XXXX", version, request_type, len(payload)) + payload
    if kind == "bad_version":
        return build_header(magic, 9, request_type, len(payload)) + payload
    if kind == "bad_type":
        return build_header(magic, version, 9, len(payload)) + payload
    if kind == "len0":
        return build_header(magic, version, request_type, 0)
    if kind == "len_over_cap":
        return build_header(magic, version, request_type, max_message_bytes + 1) + payload
    if kind == "len_16384_short_payload":
        return build_header(magic, version, request_type, max_message_bytes)
    if kind == "trailing_bytes":
        return build_header(magic, version, request_type, len(payload)) + payload + b"\x00"
    return None

path = sys.argv[1]
kind = sys.argv[2]
count = int(sys.argv[3])
timeout_secs = float(sys.argv[4])

if kind == "connect_close" or kind == "connect_stall":
    frame_bytes = None
else:
    frame_bytes = build_frame(kind)
    if frame_bytes is None:
        print("probe_error=unknown_kind")
        sys.exit(1)

for _ in range(count):
    started = time.time()
    connect_result = "other"
    reply_result = "other"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout_secs)
    try:
        sock.connect(path)
        connect_result = "ok"
        if frame_bytes is not None:
            sock.sendall(frame_bytes)
        if kind == "connect_close":
            sock.shutdown(socket.SHUT_WR)
        try:
            data = sock.recv(header_bytes)
            if len(data) == 0:
                reply_result = "eof"
            elif data[:4] == magic:
                reply_result = "error_frame"
            else:
                reply_result = "other"
        except socket.timeout:
            reply_result = "timeout"
    except FileNotFoundError:
        connect_result = "ENOENT"
        reply_result = "eof"
    except ConnectionRefusedError:
        connect_result = "ECONNREFUSED"
        reply_result = "eof"
    except PermissionError:
        connect_result = "EACCES"
        reply_result = "eof"
    except OSError:
        connect_result = "other"
        reply_result = "other"
    finally:
        sock.close()
    elapsed_ms = int((time.time() - started) * 1000)
    print("probe=%s connect=%s reply=%s elapsed_ms=%d" % (kind, connect_result, reply_result, elapsed_ms))
"#;

/// Renders the H7 helper-frame probe: opens `socket_path` `count` times,
/// sends one crafted frame of `kind` per connection (bad_magic /
/// bad_version / bad_type / len0 / len_over_cap / len_16384_short_payload
/// / trailing_bytes / connect_close / connect_stall) and prints one KV
/// line per probe: `probe=<kind> connect=<ok|ENOENT|ECONNREFUSED|EACCES|other>
/// reply=<error_frame|eof|timeout|other> elapsed_ms=<n>`.
pub fn render_helper_frame_probe_sh(
    socket_path: &str,
    kind: &str,
    count: u32,
    timeout_secs: u32,
) -> Result<String, String> {
    let valid_kinds = [
        "bad_magic",
        "bad_version",
        "bad_type",
        "len0",
        "len_over_cap",
        "len_16384_short_payload",
        "trailing_bytes",
        "connect_close",
        "connect_stall",
    ];
    if !valid_kinds.contains(&kind) {
        return Err(format!(
            "helper probe kind {kind:?} is not one of {valid_kinds:?}"
        ));
    }
    if count == 0 || count > 100 {
        return Err(format!("helper probe count {count} outside 1..=100"));
    }
    if timeout_secs == 0 || timeout_secs > 10 {
        return Err(format!(
            "helper probe timeout_secs {timeout_secs} outside 1..=10"
        ));
    }
    if socket_path.is_empty()
        || !socket_path.starts_with('/')
        || socket_path.contains("..")
        || socket_path.len() > 108
        || socket_path
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' || c == '/'))
    {
        return Err(format!(
            "helper probe socket path {socket_path:?} is not an absolute unix socket path ([A-Za-z0-9._/-], max 108 bytes)"
        ));
    }
    Ok(format!(
        r#"#!/bin/sh
# generated by render_helper_frame_probe_sh (H7) — socket/kind/count travel as argv
set -u
PATH=/usr/bin:/bin
command -v python3 >/dev/null 2>&1 || {{ echo 'python3_missing=true'; exit 1; }}
helper_socket='{socket_path}'
probe_kind='{kind}'
probe_count={count}
probe_timeout_secs={timeout_secs}
python3 - "$helper_socket" "$probe_kind" "$probe_count" "$probe_timeout_secs" <<'RUSTYNET_HELPER_PROBE_PY'
{HELPER_FRAME_PROBE_PY}RUSTYNET_HELPER_PROBE_PY
"#
    ))
}

#[cfg(test)]
mod c6_shared_tests {
    use super::*;

    /// Drift-detector copies of the fleet scanner lists (see the consts'
    /// doc comments for the source path).
    const FLEET_VACUITY_KEYWORDS_DRIFT_COPY: &[&str] = &[
        "skipped",
        "not applicable",
        "not-applicable",
        "non-attesting",
        "vacuous",
        "nothing proven",
        "stub",
    ];
    const FLEET_POSITIVE_ABSENCE_WORDS_DRIFT_COPY: &[&str] = &[
        "absent",
        "missing",
        "none captured",
        "no traffic",
        "no packets",
        "not run",
        "skipped",
    ];

    #[test]
    fn vacuity_lists_match_fleet_scanner() {
        assert_eq!(VACUITY_KEYWORDS, FLEET_VACUITY_KEYWORDS_DRIFT_COPY);
        assert_eq!(
            POSITIVE_ABSENCE_WORDS,
            FLEET_POSITIVE_ABSENCE_WORDS_DRIFT_COPY
        );
    }

    #[test]
    fn vacuity_detector_hits_every_keyword() {
        for keyword in VACUITY_KEYWORDS {
            assert!(
                contains_vacuity_keyword(&format!("prefix {keyword} suffix")),
                "keyword {keyword:?} must be detected"
            );
        }
    }

    #[test]
    fn vacuity_detector_positive_absence_needs_cooccurrence() {
        assert!(contains_vacuity_keyword("positive control absent"));
        assert!(contains_vacuity_keyword(
            "POSITIVE probe: no packets captured"
        ));
        assert!(!contains_vacuity_keyword("positive control answered"));
        assert!(!contains_vacuity_keyword("packets absent from the capture"));
    }

    #[test]
    fn vacuity_detector_clean_text_passes() {
        assert!(!contains_vacuity_keyword(
            "exit path packet loss 60% applied and recovered"
        ));
        assert!(!contains_vacuity_keyword(""));
    }

    #[test]
    fn shell_quote_plain_value() {
        assert_eq!(shell_quote("rustynetd.service"), "'rustynetd.service'");
    }

    #[test]
    fn shell_quote_embedded_single_quote() {
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }

    #[test]
    fn safe_token_accepts_and_rejects() {
        assert!(ensure_safe_token("unit", "1700000000-abc").is_ok());
        assert!(ensure_safe_token("unit", "-leading-flag").is_err());
        assert!(ensure_safe_token("unit", "bad;token").is_err());
        assert!(ensure_safe_token("unit", "").is_err());
    }

    #[test]
    fn safe_identifier_accepts_and_rejects() {
        assert!(ensure_safe_identifier("category", "chaos_network_impairment").is_ok());
        assert!(ensure_safe_identifier("category", "9start").is_err());
        assert!(ensure_safe_identifier("category", "Upper").is_err());
        assert!(ensure_safe_identifier("category", "").is_err());
    }

    #[test]
    fn cleanup_prelude_prints_teardown_marker_first_and_arms_trap() {
        let script = render_chaos_cleanup_prelude_sh(
            "asym",
            "  nft delete table inet rustynet_chaos_asym >/dev/null 2>&1 || true",
        )
        .expect("prelude renders");
        let marker_at = script
            .find("printf 'teardown_registered_before_fault=true\\n'")
            .expect("marker present");
        let undo_at = script
            .find("nft delete table inet rustynet_chaos_asym")
            .expect("undo commands present");
        let trap_at = script
            .find("trap cleanup EXIT HUP INT TERM")
            .expect("trap armed");
        let mktemp_at = script
            .find("mktemp -d /tmp/rustynet-chaos-asym.XXXXXX")
            .expect("mktemp");
        assert_eq!(marker_at, 0);
        assert!(marker_at < trap_at && undo_at < trap_at && mktemp_at < trap_at);
    }

    #[test]
    fn cleanup_prelude_rejects_bad_category() {
        assert!(render_chaos_cleanup_prelude_sh("Bad;Category", ":").is_err());
    }

    #[test]
    fn watchdog_arms_transient_timer_with_window_plus_slack() {
        let script = render_chaos_watchdog_arm_sh(
            "1700-ab",
            75,
            "tc qdisc del dev rustynet0 root >/dev/null 2>&1 || true",
        )
        .expect("watchdog renders");
        assert!(script.contains("--unit=rustynet-chaos-undo-1700-ab"));
        assert!(script.contains("--on-active=75"));
        assert!(script.contains("systemd-run --quiet"));
        assert!(script.contains("tc qdisc del dev rustynet0 root"));
    }

    #[test]
    fn watchdog_refuses_zero_window_and_bad_token() {
        assert!(render_chaos_watchdog_arm_sh("tok", 0, ":").is_err());
        assert!(render_chaos_watchdog_arm_sh("to;k", 75, ":").is_err());
    }

    #[test]
    fn watchdog_cancel_stops_timer_and_service() {
        let script = render_chaos_watchdog_cancel_sh("1700-ab").expect("cancel renders");
        assert!(script.contains("systemctl stop rustynet-chaos-undo-1700-ab.timer"));
        assert!(script.contains("systemctl stop rustynet-chaos-undo-1700-ab.service"));
        assert!(script.contains("chaos_watchdog_cancelled="));
    }

    /// The lines of a rendered script from the first one starting with `first`
    /// through the next one starting with `last` (inclusive).
    fn script_lines(script: &str, first: &str, last: &str) -> String {
        let lines: Vec<&str> = script.lines().collect();
        let start = lines
            .iter()
            .position(|line| line.starts_with(first))
            .unwrap_or_else(|| panic!("no script line starts with {first:?}:\n{script}"));
        let end = lines[start..]
            .iter()
            .position(|line| line.starts_with(last))
            .map(|offset| start + offset)
            .unwrap_or_else(|| panic!("no script line starts with {last:?}:\n{script}"));
        lines[start..=end].join("\n")
    }

    /// The lines of a rendered script from the first one starting with `first`
    /// up to, but not including, the next one starting with `stop`.
    fn script_lines_before(script: &str, first: &str, stop: &str) -> String {
        let lines: Vec<&str> = script.lines().collect();
        let start = lines
            .iter()
            .position(|line| line.starts_with(first))
            .unwrap_or_else(|| panic!("no script line starts with {first:?}:\n{script}"));
        let end = lines[start..]
            .iter()
            .position(|line| line.starts_with(stop))
            .map(|offset| start + offset)
            .unwrap_or_else(|| panic!("no script line starts with {stop:?}:\n{script}"));
        lines[start..end].join("\n")
    }

    /// Runs a fragment lifted from a rendered script under the REAL `sh -eu`
    /// and `awk`, after `stubs` (shell functions standing in for host tools
    /// such as `nft`, `tc`, `systemctl`; they append to `$CALLS` and read
    /// their canned output from `$CANNED_*`). Returns `(exit ok, stdout,
    /// the CALLS log)`, or `None` after saying so when `sh` or `awk` is
    /// missing. Only fragments that cannot touch the host are run this way:
    /// every real tool is a stub.
    fn run_fragment_with_stubs(
        stubs: &str,
        fragment: &str,
        canned: &[(&str, &str)],
    ) -> Option<(bool, String, String)> {
        use std::process::Command;
        let present =
            |program: &str, probe: &[&str]| Command::new(program).args(probe).output().is_ok();
        if !present("sh", &["-c", ":"]) || !present("awk", &["BEGIN { exit 0 }"]) {
            eprintln!(
                "SKIPPED: the real `sh` and `awk` are both needed to run a rendered fragment"
            );
            return None;
        }
        let calls = std::env::temp_dir().join(format!(
            "rn-chaos-stub-calls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be sane")
                .as_nanos()
        ));
        let mut command = Command::new("sh");
        command
            .args(["-eu", "-c", &format!("{stubs}\n{fragment}\n")])
            .env("CALLS", &calls);
        for (key, value) in canned {
            command.env(key, value);
        }
        let output = command.output().expect("sh should run the fragment");
        let log = std::fs::read_to_string(&calls).unwrap_or_default();
        let _ = std::fs::remove_file(&calls);
        Some((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            log,
        ))
    }

    const REAPER_STUBS: &str = "\
nft() { case \"$1\" in list) printf '%s\\n' \"$CANNED_NFT\" ;; delete) printf 'nft %s\\n' \"$*\" >> \"$CALLS\" ;; esac; }
tc() { case \"$1\" in qdisc) case \"$2\" in show) printf '%s\\n' \"$CANNED_TC\" ;; del) printf 'tc %s\\n' \"$*\" >> \"$CALLS\" ;; esac ;; esac; }
systemctl() { case \"$1\" in list-units) printf '%s\\n' \"$CANNED_UNITS\" ;; stop) printf 'systemctl %s\\n' \"$*\" >> \"$CALLS\" ;; esac; }
";

    // The reaper runs at stage start and is the only thing that clears a
    // crashed attempt's nft tables, so it must delete them for real: `nft
    // list tables` prints `table <family> <name>`, and the delete needs the
    // family AND the name as separate arguments.
    #[test]
    fn reaper_deletes_leftover_chaos_tables_from_real_nft_output() {
        let script = render_chaos_stale_state_reaper_sh();
        let fragment = format!(
            "{}\nprintf 'reaped=%s\\n' \"$reap_count\"",
            script_lines_before(&script, "reap_count=0", "if tc qdisc show")
        );
        let nft_listing = "table inet filter\ntable inet rustynet_chaos_asym\ntable ip6 rustynet_chaos_dns\ntable ip other_rustynet_chaos_x";
        let Some((ok, stdout, calls)) =
            run_fragment_with_stubs(REAPER_STUBS, &fragment, &[("CANNED_NFT", nft_listing)])
        else {
            return;
        };
        assert!(ok, "the table loop must run cleanly:\n{stdout}");
        assert_eq!(
            calls,
            "nft delete table inet rustynet_chaos_asym\nnft delete table ip6 rustynet_chaos_dns\n",
            "exactly the two chaos tables, family and name as separate arguments"
        );
        assert_eq!(stdout, "reaped=2\n");
        let Some((ok, stdout, calls)) =
            run_fragment_with_stubs(REAPER_STUBS, &fragment, &[("CANNED_NFT", "")])
        else {
            return;
        };
        assert!(
            ok && calls.is_empty() && stdout == "reaped=0\n",
            "{stdout}{calls}"
        );
    }

    // `tc qdisc show` prints `qdisc netem 8001: root ...` at the start of the
    // line: a pattern that needs a space before `qdisc` never matches it.
    #[test]
    fn reaper_removes_a_leftover_netem_qdisc_from_real_tc_output() {
        let script = render_chaos_stale_state_reaper_sh();
        let fragment = format!(
            "reap_count=0\n{}\nprintf 'reaped=%s\\n' \"$reap_count\"",
            script_lines(&script, "if tc qdisc show", "fi")
        );
        let cases = [
            (
                "qdisc netem 8001: root refcnt 2 limit 1000 loss 60%",
                "tc qdisc del dev rustynet0 root\n",
                "reaped=1\n",
            ),
            ("qdisc noqueue 0: root refcnt 2", "", "reaped=0\n"),
            ("", "", "reaped=0\n"),
        ];
        for (canned, expected_calls, expected_stdout) in cases {
            let Some((ok, stdout, calls)) =
                run_fragment_with_stubs(REAPER_STUBS, &fragment, &[("CANNED_TC", canned)])
            else {
                return;
            };
            assert!(ok, "{canned:?}: {stdout}");
            assert_eq!(calls, expected_calls, "{canned:?}");
            assert_eq!(stdout, expected_stdout, "{canned:?}");
        }
    }

    // `systemctl list-units` puts a status bullet in the first column of a
    // failed or inactive unit, so the unit name is not always field 1.
    #[test]
    fn reaper_stops_leftover_watchdog_units_whatever_their_bullet() {
        let script = render_chaos_stale_state_reaper_sh();
        let fragment = format!(
            "reap_count=0\n{}\nprintf 'reaped=%s\\n' \"$reap_count\"",
            script_lines(&script, "for unit in $(systemctl", "done")
        );
        let listing = "\u{25cf} rustynet-chaos-undo-1700-ab.service loaded failed failed Chaos undo\n  rustynet-chaos-undo-1700-ab.timer loaded active waiting Chaos undo timer\n\u{25cb} rustynet-chaos-undo-1701-cd.service loaded inactive dead Chaos undo";
        let Some((ok, stdout, calls)) =
            run_fragment_with_stubs(REAPER_STUBS, &fragment, &[("CANNED_UNITS", listing)])
        else {
            return;
        };
        assert!(ok, "{stdout}");
        assert_eq!(
            calls,
            "systemctl stop rustynet-chaos-undo-1700-ab.service\nsystemctl stop rustynet-chaos-undo-1700-ab.timer\nsystemctl stop rustynet-chaos-undo-1701-cd.service\n"
        );
        assert_eq!(stdout, "reaped=3\n");
    }

    // The APPLY renderer's post-apply verify step (the grep that turns
    // `tc -s qdisc show` into `netem_qdisc_present`) is what refuses a netem
    // that silently failed to land. This runs the whole rendered script —
    // prelude, watchdog arm, replace, verify — under the real `sh` with `tc`
    // as a stub function, against the real tc output shape
    // `netem_tallies_read_real_tc_output` pins: a real netem qdisc line must
    // let the script finish with `netem_applied=true`, and a qdisc show with
    // no netem must fail the step (non-zero exit, `netem_qdisc_missing=true`,
    // never `netem_applied=true`). The harness runs `sh -eu`, so the real
    // `systemd-run` (which needs polkit authentication) would abort the
    // script: it cannot be stubbed with a function (a hyphenated name is a
    // syntax error under dash), so the test puts a stub SCRIPT on PATH
    // instead. The rendered script arms the watchdog BEFORE its own PATH
    // reset, so the stub is found; `tc` stays a function because it must
    // survive the reset.
    const NETEM_APPLY_STUBS: &str = "\
tc() { case \"$1 $2\" in 'qdisc replace') : ;; '-s qdisc') printf '%s\\n' \"$CANNED_TC\" ;; *) : ;; esac; }
";
    #[test]
    fn netem_apply_verify_passes_on_a_real_netem_qdisc_and_fails_without_one() {
        let stub_dir = std::env::temp_dir().join(format!(
            "rn-chaos-netem-stub-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be sane")
                .as_nanos()
        ));
        std::fs::create_dir_all(&stub_dir).expect("netem stub dir");
        let systemd_run_stub = stub_dir.join("systemd-run");
        std::fs::write(&systemd_run_stub, "#!/bin/sh\nexit 0\n").expect("systemd-run stub");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&systemd_run_stub, std::fs::Permissions::from_mode(0o755))
                .expect("systemd-run stub mode");
        }
        let stub_path = format!(
            "{}:{}",
            stub_dir.display(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned())
        );
        let drop_stub_dir = || {
            let _ = std::fs::remove_dir_all(&stub_dir);
        };
        let script = render_netem_apply_sh("loss 60%", 20).expect("valid spec");
        let real_netem_show = "qdisc netem 8001: root refcnt 2 limit 1000 loss 60%\n Sent 123456 bytes 789 pkt (dropped 36, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0";
        let Some((ok, stdout, _)) = run_fragment_with_stubs(
            NETEM_APPLY_STUBS,
            &script,
            &[("CANNED_TC", real_netem_show), ("PATH", stub_path.as_str())],
        ) else {
            drop_stub_dir();
            return;
        };
        assert!(
            ok,
            "a landed netem qdisc must pass the verify step:\n{stdout}"
        );
        assert_eq!(
            stdout,
            "teardown_registered_before_fault=true\n\
             chaos_watchdog_unit=rustynet-chaos-undo-netem\n\
             chaos_watchdog_on_active_secs=65\n\
             netem_qdisc_present=true\n\
             netem_sent_pkts=789\n\
             netem_dropped_pkts=36\n\
             netem_applied=true\n",
            "{stdout}"
        );
        let Some((ok, stdout, _)) = run_fragment_with_stubs(
            NETEM_APPLY_STUBS,
            &script,
            &[
                ("CANNED_TC", "qdisc noqueue 0: root refcnt 2"),
                ("PATH", stub_path.as_str()),
            ],
        ) else {
            drop_stub_dir();
            return;
        };
        drop_stub_dir();
        assert!(
            !ok,
            "a qdisc show without netem must fail the verify step: {stdout}"
        );
        assert!(stdout.contains("netem_qdisc_missing=true"), "{stdout}");
        assert!(!stdout.contains("netem_applied=true"), "{stdout}");
    }

    // The stale-directory sweep must not be steerable by crafted directory
    // names: an unquoted `for ... in $(find ...)` word-splits and globs, so
    // `rustynet-chaos-a b` (space) or `rustynet-chaos-*x` (glob) could point
    // the `rm -rf` elsewhere. The reaper takes the sweep base as a parameter
    // so this test can run the REAL sh + find + rm over a fixture directory:
    // only the well-named stale directory may be removed, the crafted ones
    // are left in place and simply not counted.
    fn touch_mtimes_fifteen_minutes_back(paths: &[std::path::PathBuf]) -> bool {
        use std::time::{SystemTime, UNIX_EPOCH};
        let past = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be sane")
            .as_secs()
            .saturating_sub(900);
        let (days, secs_of_day) = (past / 86400, past % 86400);
        // Howard Hinnant's civil_from_days: epoch day number to (y, m, d).
        let z = (days as i64).checked_add(719_468).expect("sane clock");
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        let stamp = format!(
            "{:04}{:02}{:02}{:02}{:02}.{:02}",
            year,
            month,
            day,
            secs_of_day / 3600,
            (secs_of_day % 3600) / 60,
            secs_of_day % 60
        );
        std::process::Command::new("touch")
            .arg("-t")
            .arg(&stamp)
            .args(paths)
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }
    #[test]
    fn reaper_sweep_skips_crafted_stale_dir_names() {
        use std::process::Command;
        let present =
            |program: &str, probe: &[&str]| Command::new(program).args(probe).output().is_ok();
        if !present("sh", &["-c", ":"])
            || !present("find", &["--version"])
            || !present("touch", &["--version"])
        {
            eprintln!("SKIPPED: the real sh, find and touch are needed to run the sweep");
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "rn-chaos-reaper-fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be sane")
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("fixture base dir");
        let good = base.join("rustynet-chaos-good");
        let spaced = base.join("rustynet-chaos-a b");
        let glob = base.join("rustynet-chaos-*x");
        for dir in [&good, &spaced, &glob] {
            std::fs::create_dir(dir).expect("fixture stale dir");
        }
        assert!(
            touch_mtimes_fifteen_minutes_back(&[good.clone(), spaced.clone(), glob.clone()]),
            "touch must age the fixture directories past -mmin +10"
        );
        let script =
            render_chaos_stale_state_reaper_sh_in(base.to_str().expect("fixture base is utf-8"))
                .expect("fixture base is absolute");
        let ran = run_fragment_with_stubs(
            REAPER_STUBS,
            &script,
            &[("CANNED_NFT", ""), ("CANNED_TC", ""), ("CANNED_UNITS", "")],
        );
        let leftover_fixture = || {
            let _ = std::fs::remove_dir_all(&base);
        };
        let Some((ok, stdout, calls)) = ran else {
            leftover_fixture();
            return;
        };
        assert!(ok, "the reaper must run cleanly:\n{stdout}");
        assert_eq!(calls, "", "only the well-named directory may be rm -rf'd");
        assert_eq!(stdout, "stale_state_reaped=1\n", "{stdout}");
        assert!(
            !good.exists() && spaced.exists() && glob.exists(),
            "exactly the well-named stale dir is removed; the crafted names survive"
        );
        leftover_fixture();
    }

    // Count inflation (MEDIUM, reviewer-measured under dash and bash): find
    // prints one path per LINE, so a stale directory whose NAME contains a
    // newline (`rustynet-chaos-a` NEWLINE `b_x`) splits into the lines
    // `<base>/rustynet-chaos-a` — which passes the allowlist and whose
    // `rm -rf` succeeds on a path that does not exist, so a NO-OP is counted —
    // and `b_x`, which is skipped. Four real deletions report
    // `stale_state_reaped=5`, the crafted directory is never deleted, and the
    // count re-inflates on every later run. The sweep must exclude any name
    // containing a newline in find itself, so the crafted name is neither
    // counted nor deleted on any run.
    #[test]
    fn reaper_sweep_neither_counts_nor_deletes_a_newline_name() {
        use std::process::Command;
        let present =
            |program: &str, probe: &[&str]| Command::new(program).args(probe).output().is_ok();
        if !present("sh", &["-c", ":"])
            || !present("find", &["--version"])
            || !present("touch", &["--version"])
        {
            eprintln!("SKIPPED: the real sh, find and touch are needed to run the sweep");
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "rn-chaos-reaper-nl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be sane")
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("fixture base dir");
        let crafted = base.join("rustynet-chaos-a\nb_x");
        let real: Vec<std::path::PathBuf> = ["g1", "g2", "g3", "g4"]
            .iter()
            .map(|name| base.join(format!("rustynet-chaos-{name}")))
            .collect();
        std::fs::create_dir(&crafted).expect("fixture crafted dir");
        for dir in &real {
            std::fs::create_dir(dir).expect("fixture real stale dir");
        }
        let mut to_age = real.clone();
        to_age.push(crafted.clone());
        assert!(
            touch_mtimes_fifteen_minutes_back(&to_age),
            "touch must age the fixture directories past -mmin +10"
        );
        let script =
            render_chaos_stale_state_reaper_sh_in(base.to_str().expect("fixture base is utf-8"))
                .expect("fixture base is absolute");
        let leftover_fixture = || {
            let _ = std::fs::remove_dir_all(&base);
        };
        let Some((ok, stdout, _)) = run_fragment_with_stubs(
            REAPER_STUBS,
            &script,
            &[("CANNED_NFT", ""), ("CANNED_TC", ""), ("CANNED_UNITS", "")],
        ) else {
            leftover_fixture();
            return;
        };
        assert!(ok, "the reaper must run cleanly:\n{stdout}");
        assert_eq!(
            stdout, "stale_state_reaped=4\n",
            "four real deletions, the fake prefix line must not be counted:\n{stdout}"
        );
        assert!(
            real.iter().all(|dir| !dir.exists()),
            "the four real stale dirs must be removed"
        );
        assert!(
            crafted.exists(),
            "the crafted newline name is never deleted: it is left alone"
        );
        leftover_fixture();
    }

    // Ages symlinks without dereferencing them (GNU/BSD `touch -h`): the
    // link's own mtime must be past `-mmin +10` for a mutant that matches
    // `-type l` to be observable, while the real sweep (which never follows
    // or matches links) must ignore the links either way.
    fn touch_symlink_mtimes_fifteen_minutes_back(paths: &[std::path::PathBuf]) -> bool {
        use std::time::{SystemTime, UNIX_EPOCH};
        let past = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be sane")
            .as_secs()
            .saturating_sub(900);
        let (days, secs_of_day) = (past / 86400, past % 86400);
        // Same civil_from_days conversion as `touch_mtimes_fifteen_minutes_back`.
        let z = (days as i64).checked_add(719_468).expect("sane clock");
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        let stamp = format!(
            "{:04}{:02}{:02}{:02}{:02}.{:02}",
            year,
            month,
            day,
            secs_of_day / 3600,
            (secs_of_day % 3600) / 60,
            secs_of_day % 60
        );
        std::process::Command::new("touch")
            .arg("-h")
            .arg("-t")
            .arg(&stamp)
            .args(paths)
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    // A base directory whose PATH contains a space must still be swept: a
    // mutant that leaves the find base unquoted word-splits it and silently
    // finds nothing.
    #[test]
    fn reaper_sweep_survives_a_space_in_the_base_path() {
        use std::process::Command;
        let present =
            |program: &str, probe: &[&str]| Command::new(program).args(probe).output().is_ok();
        if !present("sh", &["-c", ":"])
            || !present("find", &["--version"])
            || !present("touch", &["--version"])
        {
            eprintln!("SKIPPED: the real sh, find and touch are needed to run the sweep");
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "rn-chaos-reaper-space fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be sane")
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("fixture base dir");
        let real = base.join("rustynet-chaos-real");
        std::fs::create_dir(&real).expect("fixture real stale dir");
        assert!(
            touch_mtimes_fifteen_minutes_back(&[real.clone()]),
            "touch must age the fixture directory past -mmin +10"
        );
        let script =
            render_chaos_stale_state_reaper_sh_in(base.to_str().expect("fixture base is utf-8"))
                .expect("fixture base is absolute");
        let leftover_fixture = || {
            let _ = std::fs::remove_dir_all(&base);
        };
        let Some((ok, stdout, _)) = run_fragment_with_stubs(
            REAPER_STUBS,
            &script,
            &[("CANNED_NFT", ""), ("CANNED_TC", ""), ("CANNED_UNITS", "")],
        ) else {
            leftover_fixture();
            return;
        };
        assert!(ok, "the reaper must run cleanly:\n{stdout}");
        assert_eq!(
            stdout, "stale_state_reaped=1\n",
            "a space in the base path must not stop the sweep:\n{stdout}"
        );
        assert!(!real.exists(), "the real stale dir must be removed");
        leftover_fixture();
    }

    // A symlink inside the base (live or dangling) named with allowlisted
    // characters must never steer the sweep out of the base: find matches
    // `-type d` on its own lstat (never following), so both links survive
    // with the outside target and its canary intact.
    #[test]
    fn reaper_sweep_never_follows_symlinks_out_of_the_base() {
        use std::process::Command;
        let present =
            |program: &str, probe: &[&str]| Command::new(program).args(probe).output().is_ok();
        if !present("sh", &["-c", ":"])
            || !present("find", &["--version"])
            || !present("touch", &["--version"])
        {
            eprintln!("SKIPPED: the real sh, find and touch are needed to run the sweep");
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "rn-chaos-reaper-symlink-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be sane")
                .as_nanos()
        ));
        let outside = std::env::temp_dir().join(format!(
            "rn-chaos-reaper-outside-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be sane")
                .as_nanos()
        ));
        let dead_target = std::env::temp_dir().join(format!(
            "rn-chaos-reaper-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be sane")
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).expect("fixture base dir");
        std::fs::create_dir_all(&outside).expect("fixture outside dir");
        let canary = outside.join("canary.txt");
        std::fs::write(&canary, "intact").expect("fixture canary");
        let live_link = base.join("rustynet-chaos-oklink");
        let dead_link = base.join("rustynet-chaos-deadlink");
        std::os::unix::fs::symlink(&outside, &live_link).expect("fixture live symlink");
        std::os::unix::fs::symlink(&dead_target, &dead_link).expect("fixture dangling symlink");
        let real = base.join("rustynet-chaos-real");
        std::fs::create_dir(&real).expect("fixture real stale dir");
        assert!(
            touch_mtimes_fifteen_minutes_back(&[real.clone(), outside.clone()]),
            "touch must age the fixture directories past -mmin +10"
        );
        assert!(
            touch_symlink_mtimes_fifteen_minutes_back(&[live_link.clone(), dead_link.clone()]),
            "touch -h must age the fixture symlinks past -mmin +10"
        );
        let script =
            render_chaos_stale_state_reaper_sh_in(base.to_str().expect("fixture base is utf-8"))
                .expect("fixture base is absolute");
        let leftover_fixture = || {
            let _ = std::fs::remove_dir_all(&base);
            let _ = std::fs::remove_dir_all(&outside);
        };
        let Some((ok, stdout, _)) = run_fragment_with_stubs(
            REAPER_STUBS,
            &script,
            &[("CANNED_NFT", ""), ("CANNED_TC", ""), ("CANNED_UNITS", "")],
        ) else {
            leftover_fixture();
            return;
        };
        assert!(ok, "the reaper must run cleanly:\n{stdout}");
        assert_eq!(
            stdout, "stale_state_reaped=1\n",
            "only the real directory counts; the links must not:\n{stdout}"
        );
        assert!(!real.exists(), "the real stale dir must be removed");
        assert!(
            outside.is_dir() && std::fs::read(&canary).is_ok_and(|b| b == *b"intact"),
            "the outside target and its canary must be intact"
        );
        for (link, target) in [(&live_link, &outside), (&dead_link, &dead_target)] {
            let meta = std::fs::symlink_metadata(link)
                .unwrap_or_else(|_| panic!("{link:?} must still exist"));
            assert!(
                meta.file_type().is_symlink(),
                "{link:?} must still be a symlink, not a deleted or replaced path"
            );
            assert!(
                matches!(std::fs::read_link(link), Ok(p) if p == *target),
                "{link:?} must still point at {target:?}"
            );
        }
        leftover_fixture();
    }

    // A NUL byte in the base dir is a typed refusal, never a rendered script
    // (Rust strings can carry NUL; the shell cannot).
    #[test]
    fn reaper_refuses_a_nul_byte_in_the_base_dir() {
        let err = render_chaos_stale_state_reaper_sh_in("/tmp/rustynet-chaos-\0reaper")
            .expect_err("a NUL byte in the base must be a typed refusal");
        assert!(err.contains("NUL"), "{err}");
        assert!(
            render_chaos_stale_state_reaper_sh_in("/tmp").is_ok(),
            "the plain default base still renders"
        );
    }

    // The sweep's `rm -rf` must carry the end-of-options marker so a stale
    // path that starts with `-` is never parsed as a flag, whatever the base.
    #[test]
    fn reaper_rm_takes_the_end_of_options_marker() {
        let script = render_chaos_stale_state_reaper_sh();
        assert!(
            script.contains("rm -rf -- \"$stale_dir\""),
            "the rm must carry -- :\n{script}"
        );
    }

    // `tc -s qdisc show` prints ` Sent 123456 bytes 789 pkt (dropped 36, ...`:
    // the packet count is field 4 of the matched `Sent N bytes M pkt`, field 5
    // is the word `pkt`.
    #[test]
    fn netem_tallies_read_real_tc_output() {
        let stats = render_netem_stats_sh();
        let apply = render_netem_apply_sh("loss 60%", 20).expect("valid spec");
        let cases = [
            (
                "qdisc netem 8001: root refcnt 2 limit 1000 loss 60%\n Sent 123456 bytes 789 pkt (dropped 36, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0",
                "netem_qdisc_present=true\nnetem_sent_pkts=789\nnetem_dropped_pkts=36\n",
            ),
            (
                "qdisc noqueue 0: root refcnt 2",
                "netem_qdisc_present=false\nnetem_sent_pkts=0\nnetem_dropped_pkts=0\n",
            ),
        ];
        for (name, script) in [("stats", &stats), ("apply", &apply)] {
            let fragment = script_lines(script, "netem_stats_out=", "echo \"netem_dropped_pkts=");
            for (canned, expected) in cases {
                let Some((ok, stdout, _)) = run_fragment_with_stubs(
                    "tc() { printf '%s\\n' \"$CANNED_TC\"; }",
                    &fragment,
                    &[("CANNED_TC", canned)],
                ) else {
                    return;
                };
                assert!(ok, "{name}: {stdout}");
                assert_eq!(stdout, expected, "{name}: {canned:?}");
            }
        }
    }

    #[test]
    fn reaper_targets_all_four_leftover_classes() {
        let script = render_chaos_stale_state_reaper_sh();
        assert!(script.contains("rustynet_chaos_"));
        assert!(script.contains("tc qdisc del dev rustynet0 root"));
        assert!(script.contains("rustynet-chaos-undo-*"));
        assert!(script.contains("-mmin +10"));
        assert!(script.contains("stale_state_reaped="));
    }

    #[test]
    fn capture_interface_refuses_tunnel() {
        let script = render_underlay_capture_interface_resolve_sh("capture_interface")
            .expect("resolver renders");
        let case_guard = script
            .find("case \"$capture_interface\" in")
            .expect("case guard");
        let refusal = script
            .find("invalid_capture_interface=rustynet0")
            .expect("tunnel refusal");
        let emit = script
            .find("printf 'capture_interface=%s\\n'")
            .expect("emit line");
        assert!(case_guard < refusal && refusal < emit);
        assert!(script.contains("ip route show default 0.0.0.0/0"));
    }

    #[test]
    fn capture_interface_rejects_bad_variable_name() {
        assert!(render_underlay_capture_interface_resolve_sh("9bad").is_err());
        assert!(render_underlay_capture_interface_resolve_sh("bad-name").is_err());
    }

    #[test]
    fn leak_tally_requires_provenance_banner_and_clean_stderr() {
        let script = render_capture_leak_tally_sh("$cap", "$err", "lines", "check", "reason");
        assert!(script.contains("capture_provenance_missing"));
        assert!(script.contains("capture_missing"));
        assert!(script.contains("capture_empty"));
        assert!(script.contains("tcpdump_did_not_start"));
        assert!(script.contains("tcpdump_error_file_nonempty"));
        assert!(script.contains("verbose output suppressed"));
        assert!(script.contains("exit 3"));
        assert!(script.contains("check=pass"));
        assert!(script.contains("check=fail"));
    }

    #[test]
    fn readiness_wait_polls_banner_and_fails_before_fault() {
        let script = render_tcpdump_readiness_wait_sh("\"$work_dir/tcpdump.err\"", 5);
        assert!(script.contains("listening on "));
        assert!(script.contains("tcpdump_not_ready"));
        assert!(script.contains("plaintext_leak_check=error"));
        assert!(script.contains("exit 3"));
    }

    #[test]
    fn landed_proof_passes_when_observed_meets_min() {
        let proofs = vec![LandedProof::new("nft_drop_pkts", 12, 1)];
        assert_eq!(landed_proof_failure(&proofs), None);
    }

    #[test]
    fn landed_proof_forces_fail() {
        let proofs = vec![
            LandedProof::new("netem_dropped_pkts", 5, 1),
            LandedProof::new("nft_drop_pkts", 0, 1),
        ];
        let failure = landed_proof_failure(&proofs).expect("zero counter must fail");
        assert_eq!(
            failure,
            "injection did not land: nft_drop_pkts observed=0 required>=1"
        );
    }

    #[test]
    fn implemented_entry_builds_clean_entry() {
        let entry = implemented_entry(
            "chaos_jitter_with_reorder",
            "pass",
            &[("window_rtt_ms_avg", serde_json::json!(150))],
        )
        .expect("clean entry builds");
        assert_eq!(entry["name"], "chaos_jitter_with_reorder");
        assert_eq!(entry["status"], "pass");
    }

    #[test]
    fn entry_never_contains_vacuity_keywords() {
        assert!(implemented_entry("stage", "skipped", &[]).is_err());
        assert!(
            implemented_entry(
                "stage",
                "pass",
                &[("note", serde_json::json!("not applicable here"))]
            )
            .is_err()
        );
        assert!(implemented_entry("stub stage", "pass", &[]).is_err());
        assert!(
            implemented_entry(
                "stage",
                "pass",
                &[("skipped_reason", serde_json::json!("x"))]
            )
            .is_err()
        );
        assert!(implemented_entry("", "pass", &[]).is_err());
    }

    #[test]
    fn covered_elsewhere_lists_names_only() {
        let entry = covered_elsewhere_entry(&["chaos_daemon_sigstop_sigcont"]).expect("covered");
        assert_eq!(
            entry["covered_by_sibling_stage"][0],
            "chaos_daemon_sigstop_sigcont"
        );
        assert!(entry.get("status").is_none());
        assert!(covered_elsewhere_entry(&[]).is_err());
        assert!(covered_elsewhere_entry(&["a skipped name"]).is_err());
    }

    #[test]
    fn declared_not_applicable_requires_true_reason() {
        assert!(declared_not_applicable_entry("").is_err());
        assert!(declared_not_applicable_entry("   ").is_err());
        let entry = declared_not_applicable_entry("kernel lacks netem; design says fail, not skip")
            .expect("reason ok");
        assert_eq!(entry["applicable"], false);
    }

    #[test]
    fn kv_parser_roundtrip_and_errors() {
        let pairs = parse_kv_lines("a=1\nb=two\n\n").expect("parses");
        assert_eq!(pairs.len(), 2);
        assert_eq!(kv_find(&pairs, "b"), Some("two"));
        assert!(parse_kv_lines("a=1\na=2\n").is_err());
        assert!(parse_kv_lines("noequals\n").is_err());
        assert!(parse_kv_lines("=novalue\n").is_err());
        assert!(kv_find(&pairs, "missing").is_none());
    }

    #[test]
    fn strict_scalar_parsers() {
        assert!(parse_bool_strict("k", "true").unwrap_or(false));
        assert!(!parse_bool_strict("k", "false").unwrap_or(true));
        assert!(parse_bool_strict("k", "1").is_err());
        assert_eq!(parse_u64_strict("k", "42").unwrap_or(0), 42);
        assert!(parse_u64_strict("k", "").is_err());
        assert!(parse_u64_strict("k", "-3").is_err());
    }

    fn converged_status_line() -> String {
        "node_id=n1 state=active restricted_safe_mode=false bootstrap_error=none path_live_peer_count=2 managed_peer_endpoints=alpha/10.0.0.1:1+beta/10.0.0.2:2 path_programmed_peer_count=2 path_latest_live_handshake_unix=1700000100 transport_socket_identity_state=blocked_backend_opaque_socket".to_owned()
    }

    #[test]
    fn status_field_first_match_wins_and_key_is_whole() {
        let line = "bootstrap_error=none tail bootstrap_error_embedded=none extra=1";
        assert_eq!(status_field(line, "bootstrap_error"), Some("none"));
        assert_eq!(status_field(line, "missing"), None);
    }

    #[test]
    fn managed_peer_count_shapes() {
        assert_eq!(managed_peer_count("managed_peer_endpoints=none"), Some(0));
        assert_eq!(
            managed_peer_count("managed_peer_endpoints=a/1+b/2"),
            Some(2)
        );
        assert_eq!(managed_peer_count("managed_peer_endpoints=a/1+"), None);
        assert_eq!(managed_peer_count("state=active"), None);
    }

    #[test]
    fn mesh_converged_happy_path() {
        assert!(parse_mesh_converged(
            &converged_status_line(),
            1700000100,
            1700000000
        ));
    }

    #[test]
    fn mesh_converged_fail_closed_paths() {
        let poll = 1700000100;
        let start = 1700000000;
        assert!(!parse_mesh_converged(&converged_status_line(), 0, start));
        assert!(!parse_mesh_converged(&converged_status_line(), poll, 0));
        let restricted = converged_status_line()
            .replace("restricted_safe_mode=false", "restricted_safe_mode=true");
        assert!(!parse_mesh_converged(&restricted, poll, start));
        let bootstrap_dirty =
            converged_status_line().replace("bootstrap_error=none", "bootstrap_error=boom");
        assert!(!parse_mesh_converged(&bootstrap_dirty, poll, start));
        let partial =
            converged_status_line().replace("path_live_peer_count=2", "path_live_peer_count=1");
        assert!(!parse_mesh_converged(&partial, poll, start));
        let stale = converged_status_line().replace(
            "path_latest_live_handshake_unix=1700000100",
            "path_latest_live_handshake_unix=1699900000",
        );
        assert!(!parse_mesh_converged(&stale, poll, start));
        let future = converged_status_line().replace(
            "path_latest_live_handshake_unix=1700000100",
            "path_latest_live_handshake_unix=1700009999",
        );
        assert!(!parse_mesh_converged(&future, poll, start));
        let garbled = converged_status_line()
            .replace("managed_peer_endpoints=alpha/", "managed_peer_endpoints=+");
        assert!(!parse_mesh_converged(&garbled, poll, start));
    }

    #[test]
    fn client_guard_start_proves_capture_before_traffic() {
        let paths = ClientTrafficGuardPaths {
            traffic_pid_file: "/tmp/g-traffic.pid".to_owned(),
            tcpdump_pid_file: "/tmp/g-tcpdump.pid".to_owned(),
            capture_file: "/tmp/g-capture.txt".to_owned(),
            error_file: "/tmp/g-tcpdump.err".to_owned(),
            probe_target: "1.1.1.1".to_owned(),
            duration_secs: 110,
        };
        let script = render_client_traffic_guard_start_sh(&paths);
        let provenance = script
            .find("capture_provenance=client_underlay_icmp_guard")
            .expect("provenance");
        let append = script
            .find(">> \"$capture_file\"")
            .expect("tcpdump appends");
        let readiness = script.find("tcpdump_ready").expect("readiness gate");
        let ping = script.find("ping -n -c 1 -W 1").expect("ping loop");
        assert!(provenance < append && append < readiness && readiness < ping);
        assert!(script.contains("command -v tcpdump"));
        assert!(script.contains("invalid_capture_interface=rustynet0"));
        assert!(script.contains("duration=110"));
    }

    #[test]
    fn client_guard_stop_tallies_fail_closed() {
        let paths = ClientTrafficGuardPaths {
            traffic_pid_file: "/tmp/g-traffic.pid".to_owned(),
            tcpdump_pid_file: "/tmp/g-tcpdump.pid".to_owned(),
            capture_file: "/tmp/g-capture.txt".to_owned(),
            error_file: "/tmp/g-tcpdump.err".to_owned(),
            probe_target: "1.1.1.1".to_owned(),
            duration_secs: 110,
        };
        let script = render_client_traffic_guard_stop_sh(&paths);
        assert!(script.contains("stop_pid_file"));
        assert!(script.contains("client_plaintext_leak_check"));
        assert!(script.contains("capture_provenance_missing"));
        assert!(script.contains("exit 3"));
    }

    #[test]
    fn netem_apply_rejects_invalid_spec() {
        for bad in [
            "",
            "  ",
            "drop 60%",
            "LOSS 60%",
            "delay 200ms; rm -rf /",
            "loss 60% $(id)",
            "delay 100ms\nloss 5%",
        ] {
            assert!(
                render_netem_apply_sh(bad, 30).is_err(),
                "netem spec {bad:?} must be refused"
            );
        }
    }

    #[test]
    fn netem_apply_valid_spec_renders_fault_and_counters() {
        let script = render_netem_apply_sh("loss 60%", 20).expect("valid spec");
        assert!(script.contains("tc qdisc replace dev rustynet0 root netem loss 60%"));
        assert!(script.contains("netem_applied=true"));
        assert!(script.contains("netem_dropped_pkts="));
        assert!(script.contains("netem_sent_pkts="));
        assert!(script.contains("netem_qdisc_missing=true"));
        assert!(script.contains("netem_unavailable=true"));
        assert!(script.contains("systemd-run"));
        let complex =
            render_netem_apply_sh("delay 200ms 100ms reorder 25% 50% correlation 50%", 30)
                .expect("valid complex spec");
        assert!(complex.contains("reorder 25% 50% correlation 50%"));
    }

    #[test]
    fn netem_script_arms_trap_before_fault() {
        let script = render_netem_apply_sh("loss 60%", 20).expect("valid spec");
        let trap_at = script
            .find("trap cleanup EXIT HUP INT TERM")
            .expect("trap must be armed");
        let fault_at = script
            .find("tc qdisc replace dev rustynet0 root netem")
            .expect("fault injection must be present");
        let marker_at = script
            .find("teardown_registered_before_fault=true")
            .expect("teardown marker must be first stdout");
        assert!(
            marker_at < fault_at,
            "teardown_registered_before_fault=true must print before the fault"
        );
        assert!(
            trap_at < fault_at,
            "cleanup trap must be armed before the fault injection"
        );
    }

    #[test]
    fn netem_stats_prints_dropped_counter() {
        let script = render_netem_stats_sh();
        assert!(script.contains("tc -s qdisc show dev rustynet0"));
        assert!(script.contains("dropped [0-9]+"));
        assert!(script.contains("netem_dropped_pkts="));
        assert!(script.contains("netem_qdisc_present="));
    }

    #[test]
    fn netem_remove_verifies_qdisc_gone() {
        let script = render_netem_remove_sh().expect("remove renders");
        assert!(script.contains("tc qdisc del dev rustynet0 root"));
        assert!(script.contains("netem_qdisc_still_present=true"));
        assert!(script.contains("netem_qdisc_removed=true"));
        assert!(script.contains("trap cleanup EXIT HUP INT TERM"));
    }

    #[test]
    fn chaos_nft_table_name_requires_prefix() {
        validate_chaos_nft_table_name("rustynet_chaos_asym").expect("prefixed name ok");
        for bad in [
            "chaos_asym",
            "nft_chaos_asym",
            "rustynet_chaos_asym; rm -rf /",
            "rustynet_chaos_AsYm",
            "rustynet_chaos_asym upper",
        ] {
            assert!(
                validate_chaos_nft_table_name(bad).is_err(),
                "table name {bad:?} must be refused"
            );
        }
    }

    #[test]
    fn nft_rule_never_matches_tcp() {
        let err = validate_nft_rule_text("tcp dport 51820 counter drop")
            .expect_err("tcp rules must be refused");
        assert!(err.contains("tcp"), "refusal must name the tcp guard");
    }

    #[test]
    fn nft_rule_never_matches_port_22() {
        for bad in [
            "udp dport 22 counter drop",
            "udp sport 22 counter drop",
            "ip saddr 10.0.0.9 tcp dport 22 counter drop",
        ] {
            assert!(
                validate_nft_rule_text(bad).is_err(),
                "port-22 rule {bad:?} must be refused"
            );
        }
        validate_nft_rule_text("ip saddr 10.0.0.9 udp dport 51820 counter drop")
            .expect("udp 51820 rule ok");
    }

    #[test]
    fn nft_rule_requires_counter_token() {
        let err = validate_nft_rule_text("ip saddr 10.0.0.9 udp dport 51820 drop")
            .expect_err("counterless rule must be refused");
        assert!(err.contains("counter"));
    }

    #[test]
    fn nft_table_script_pins_priority_rules_and_cleanup() {
        let rules = [
            "ip saddr 10.0.0.9 udp dport 51820 counter drop",
            "meta length > 1100 counter drop",
            "icmp type destination-unreachable icmp code frag-needed counter drop",
        ];
        let script = render_nft_chaos_table_sh("rustynet_chaos_asym", "input", 30, &rules)
            .expect("valid table render");
        assert!(script.contains("priority -150"));
        assert!(script.contains("type filter hook input priority -150; policy accept;"));
        for rule in rules {
            assert!(script.contains(rule), "rule {rule:?} must be installed");
        }
        assert!(script.contains("nft_rule_count=3"));
        assert!(script.contains("nft_table_present=true"));
        assert!(script.contains("nft_table_removed=true"));
        assert!(script.contains("nft_table_still_present=true"));
        assert!(script.contains("nft delete table inet rustynet_chaos_asym"));
        assert!(script.contains("sleep 30"));
        assert!(script.contains("systemd-run"));
        assert!(script.contains("rustynet-chaos-undo-asym"));
        let trap_at = script
            .find("trap cleanup EXIT HUP INT TERM")
            .expect("trap armed");
        let fault_at = script.find("nft -f -").expect("fault present");
        assert!(trap_at < fault_at, "trap must be armed before the fault");
    }

    #[test]
    fn nft_drop_tally_sums_all_rule_counters() {
        let script = render_nft_chaos_drop_count_sh("rustynet_chaos_mtu").expect("tally renders");
        assert!(script.contains("counter packets [0-9]+"));
        assert!(script.contains("awk '{s += $3} END {print s + 0}'"));
        assert!(script.contains("nft_drop_pkts="));
        assert!(render_nft_chaos_drop_count_sh("foreign_table").is_err());
    }

    #[test]
    fn client_probe_rejects_bad_inputs() {
        let base = ClientProbeSpec {
            label: "probe_loss".to_owned(),
            target: "10.64.0.1".to_owned(),
            count: 20,
            interval_secs: "0.2".to_owned(),
            size_bytes: 0,
            dont_fragment: false,
            per_ping_timeout_secs: 1,
            total_timeout_secs: 30,
        };
        base.validate().expect("base spec valid");
        for target in ["1.1.1.1; rm -rf /", "-h", ""] {
            let mut bad = base.clone();
            bad.target = target.to_owned();
            assert!(bad.validate().is_err(), "target {target:?} must be refused");
        }
        for count in [0u32, 601] {
            let mut bad = base.clone();
            bad.count = count;
            assert!(bad.validate().is_err(), "count {count} must be refused");
        }
        for interval in ["0.001", "11", "fast", "0.2; id"] {
            let mut bad = base.clone();
            bad.interval_secs = interval.to_owned();
            assert!(
                bad.validate().is_err(),
                "interval {interval:?} must be refused"
            );
        }
        let mut bad = base.clone();
        bad.size_bytes = 1301;
        assert!(bad.validate().is_err(), "size 1301 must be refused");
        let mut bad = base.clone();
        bad.per_ping_timeout_secs = 0;
        assert!(bad.validate().is_err());
        let mut bad = base.clone();
        bad.total_timeout_secs = 1;
        assert!(
            bad.validate().is_err(),
            "total timeout below count*interval+5 must be refused"
        );
    }

    #[test]
    fn client_probe_prints_expected_keys() {
        let spec = ClientProbeSpec {
            label: "probe_mtu_large".to_owned(),
            target: "100.64.0.9".to_owned(),
            count: 20,
            interval_secs: "0.2".to_owned(),
            size_bytes: 1300,
            dont_fragment: true,
            per_ping_timeout_secs: 2,
            total_timeout_secs: 30,
        };
        let script = render_client_probe_sh(&spec).expect("probe renders");
        for key in [
            "probe_mtu_large_sent=",
            "probe_mtu_large_received=",
            "probe_mtu_large_received_pct=",
            "probe_mtu_large_rtt_avg_ms=",
            "probe_mtu_large_rtt_mdev_ms=",
            "probe_mtu_large_rtt_available=",
            "probe_mtu_large_inversions=",
        ] {
            assert!(script.contains(key), "probe must print {key}");
        }
        assert!(script.contains("-M do -s 1300"));
        assert!(script.contains("timeout 30 ping -n -c 20 -i 0.2 -W 2"));
        assert!(script.contains("icmp_seq=[0-9]+"));
    }

    #[test]
    fn client_probe_prints_inversions_parser() {
        let spec = ClientProbeSpec {
            label: "probe_jitter".to_owned(),
            target: "100.64.0.9".to_owned(),
            count: 600,
            interval_secs: "0.05".to_owned(),
            size_bytes: 0,
            dont_fragment: false,
            per_ping_timeout_secs: 1,
            total_timeout_secs: 60,
        };
        let script = render_client_probe_sh(&spec).expect("probe renders");
        assert!(
            script.contains("NR > 1 && $1 < prev {n++} {prev=$1} END {print n + 0}"),
            "probe must carry the icmp_seq arrival-order inversion counter"
        );
    }

    #[test]
    fn helper_frame_consts_match_source() {
        assert_eq!(HELPER_FRAME_MAGIC_TEXT, "RNHF");
        assert_eq!(HELPER_FRAME_VERSION, 1);
        assert_eq!(HELPER_FRAME_TYPE_REQUEST, 1);
        assert_eq!(HELPER_FRAME_TYPE_RESPONSE, 2);
        assert_eq!(HELPER_FRAME_HEADER_BYTES, 10);
        assert_eq!(HELPER_MAX_MESSAGE_BYTES, 16_384);
        let script = render_helper_frame_probe_sh("/run/rustynet/helper.sock", "bad_magic", 3, 2)
            .expect("probe renders");
        assert!(script.contains("RNHF"));
        assert!(script.contains("max_message_bytes = 16384"));
        assert!(script.contains("header_bytes = 10"));
    }

    #[test]
    fn helper_probe_accepts_every_kind() {
        for kind in [
            "bad_magic",
            "bad_version",
            "bad_type",
            "len0",
            "len_over_cap",
            "len_16384_short_payload",
            "trailing_bytes",
            "connect_close",
            "connect_stall",
        ] {
            let script = render_helper_frame_probe_sh("/run/rustynet/helper.sock", kind, 5, 2)
                .unwrap_or_else(|err| panic!("kind {kind} must render: {err}"));
            assert!(script.contains(&format!("probe_kind='{kind}'")));
            assert!(script.contains("probe=%s connect=%s reply=%s elapsed_ms=%d"));
        }
    }

    #[test]
    fn helper_probe_rejects_bad_inputs() {
        assert!(
            render_helper_frame_probe_sh("/run/rustynet/helper.sock", "garbage", 5, 2).is_err()
        );
        for socket in [
            "",
            "relative.sock",
            "/tmp/evil'; rm -rf /'",
            "/a/../b",
            "/x",
        ] {
            let long = format!("/{}/sock", "a".repeat(120));
            let candidate = if socket == "/x" {
                long
            } else {
                socket.to_owned()
            };
            assert!(
                render_helper_frame_probe_sh(&candidate, "bad_magic", 5, 2).is_err(),
                "socket {candidate:?} must be refused"
            );
        }
        for count in [0u32, 101] {
            assert!(render_helper_frame_probe_sh("/run/h.sock", "bad_magic", count, 2).is_err());
        }
        for timeout in [0u32, 11] {
            assert!(render_helper_frame_probe_sh("/run/h.sock", "bad_magic", 5, timeout).is_err());
        }
    }

    #[test]
    fn helper_probe_keeps_socket_out_of_python() {
        let script =
            render_helper_frame_probe_sh("/run/rustynet/helper.sock", "connect_stall", 4, 3)
                .expect("probe renders");
        let python_start = script
            .find("<<'RUSTYNET_HELPER_PROBE_PY'")
            .expect("heredoc present");
        let python = &script[python_start..];
        assert!(
            !python.contains("/run/rustynet/helper.sock"),
            "socket path must travel via argv, never inside the python source"
        );
        assert!(script.contains("python3 - \"$helper_socket\" \"$probe_kind\" \"$probe_count\""));
    }
}
