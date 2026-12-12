#![forbid(unsafe_code)]
// The setuid inspection reaches the guest through the same deprecated
// POSIX-only `live_lab_bin_support` shim as the resource-exhaustion,
// daemon-fault and network-impairment bins. Allowed until the Phase 29
// rewrite onto `RemoteShellHost`, so `-D warnings` passes.
#![allow(deprecated)]

//! Live-lab chaos stage: privileged-boundary adversarial sweep.
//!
//! Converts the former `chaos_privileged_boundary` scaffold into a real proof of
//! SecurityMinimumBar §4 ("Preserve privileged-boundary hardening: argv-only exec
//! for helpers, strict input validation, no shell construction with untrusted
//! values").
//!
//! It drives the *real* privileged-helper request validator
//! ([`rustynetd::privileged_helper::validate_request`], the exact allowlist check
//! the helper runs in production at its request funnel before any binary is
//! resolved or a subprocess is spawned) with a battery of adversarial argv and
//! asserts every one is rejected fail-closed. Because `validate_request` (and the
//! `PrivilegedCommandProgram::parse` allowlist that precedes it) are pure checks
//! that run *before* `resolve_binary`/exec, the sweep performs no privileged
//! action and mutates no host state — it is rejection-only by construction.
//!
//! Scope honesty: this slice fully exercises the `malformed_argv` portion of the
//! category. The `setuid_binary_inspection` slice runs when the orchestrator
//! gives the bin a Linux exit guest: it reads the installed Rustynet binaries
//! and the Rustynet-owned directories for setuid/setgid bits, ownership and
//! write bits, and proves its detector on a canary first; with no guest it is
//! recorded `skipped` with the reason. The `socket_race` slice has no code
//! and is recorded `skipped, implemented: false`. Neither is ever claimed as
//! passed when it did not run.

mod live_chaos_support;
mod live_lab_bin_support;

use std::fs;
use std::path::{Path, PathBuf};

use live_chaos_support::{ChaosConfig, ChaosStage, parse_config, unix_now};
use live_lab_bin_support::{capture_root, ensure_pinned_known_hosts_file, ensure_safe_token};
use rustynetd::privileged_helper::{PrivilegedCommandProgram, validate_request};
use serde_json::{Value, json};

const CATEGORY: &str = "chaos_privileged_boundary";
const ARGV_STAGE: &str = "chaos_privileged_helper_malformed_argv";
const SETUID_STAGE: &str = "chaos_setuid_binary_inspection";

/// The installed Rustynet binaries the inspection reads on the guest. The
/// daemon binary is REQUIRED (it is also the privileged helper: the unit
/// `rustynetd-privileged-helper.service` runs `rustynetd privileged-helper`);
/// the others are inspected when present.
const REQUIRED_GUEST_BINARY: &str = "/usr/local/bin/rustynetd";
const GUEST_BINARIES: &[&str] = &[
    REQUIRED_GUEST_BINARY,
    "/usr/local/bin/rustynet",
    "/usr/local/bin/rustynet-relay",
];
/// Directories that belong to the Rustynet install and runtime. A file with a
/// setuid or setgid bit anywhere under them is a finding.
const GUEST_OWNED_DIRS: &[&str] = &[
    "/usr/local/bin",
    "/usr/local/lib/rustynet",
    "/etc/rustynet",
    "/var/lib/rustynet",
    "/run/rustynet",
];

/// The optional live target of the setuid-inspection slice.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LiveTarget {
    host: String,
    identity: PathBuf,
    known_hosts: PathBuf,
}

/// Split the live-target flags off the argument list. The rest goes to the
/// shared four-flag parser unchanged. All three flags or none: a partial
/// target is an error, never a silent skip of the live slice.
fn split_live_target(args: Vec<String>) -> Result<(Option<LiveTarget>, Vec<String>), String> {
    let mut host = None;
    let mut identity = None;
    let mut known_hosts = None;
    let mut rest = Vec::new();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let slot = match arg.as_str() {
            "--target-host" => &mut host,
            "--ssh-identity-file" => &mut identity,
            "--known-hosts-file" => &mut known_hosts,
            _ => {
                rest.push(arg);
                continue;
            }
        };
        let value = iter
            .next()
            .ok_or_else(|| format!("{arg} requires a value"))?;
        if value.is_empty() || value.starts_with("--") {
            return Err(format!("{arg} requires a value"));
        }
        *slot = Some(value);
    }
    match (host, identity, known_hosts) {
        (None, None, None) => Ok((None, rest)),
        (Some(host), Some(identity), Some(known_hosts)) => Ok((
            Some(LiveTarget {
                host,
                identity: PathBuf::from(identity),
                known_hosts: PathBuf::from(known_hosts),
            }),
            rest,
        )),
        _ => Err(
            "--target-host, --ssh-identity-file and --known-hosts-file must be given together"
                .to_owned(),
        ),
    }
}

/// What the setuid-inspection slice concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SetuidVerdict {
    /// No live target was given: the slice did not run.
    NotRun(&'static str),
    Pass {
        binaries: usize,
    },
    Fail(Vec<String>),
}

/// The guest script. Read-only apart from one canary: a zero-byte,
/// NON-executable file with the setuid bit (mode 4644) in a private
/// `mktemp -d` directory, removed by the trap. The canary proves on THIS
/// guest that the same `find` predicate the inspection relies on reports a
/// setuid file; an inspection whose detector found nothing and was never
/// shown to detect anything would be a vacuous pass.
fn render_setuid_inspection_script() -> String {
    let binaries = GUEST_BINARIES.join(" ");
    let dirs = GUEST_OWNED_DIRS.join(" ");
    format!(
        r#"set -u
canary_dir=$(mktemp -d /run/rn-setuid-canary.XXXXXX) || {{ echo canary_dir_failed=true; exit 3; }}
cleanup() {{ rm -rf "$canary_dir"; }}
trap cleanup EXIT HUP INT TERM
echo teardown_registered_before_probe=true
: > "$canary_dir/canary" && chmod 4644 "$canary_dir/canary" || {{ echo canary_create_failed=true; exit 3; }}
canary_hits=$(find "$canary_dir" -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | wc -l)
echo "canary_hits=$canary_hits"
for f in {binaries}; do
  if [ -e "$f" ]; then
    echo "rn_binary path=$f mode=$(stat -c %a "$f") uid=$(stat -c %u "$f") type=$(stat -c %F "$f" | tr ' ' '_')"
  else
    echo "rn_binary_absent path=$f"
  fi
done
for d in {dirs}; do
  [ -d "$d" ] || continue
  find "$d" -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | while IFS= read -r hit; do
    echo "rn_setid_file path=$hit mode=$(stat -c %a "$hit")"
  done
done
echo setuid_inspection_complete=true
"#
    )
}

/// Judge the guest output. Every condition is positive evidence: a missing
/// marker, a missing required binary or an unparsable line is a failure, so
/// a script that died half way cannot pass.
fn evaluate_setuid_inspection(output: &str) -> SetuidVerdict {
    let mut problems = Vec::new();
    let mut binaries = 0usize;
    let mut required_seen = false;
    let mut canary_hits = None;
    let mut complete = false;
    for line in output.lines().map(str::trim) {
        if line == "setuid_inspection_complete=true" {
            complete = true;
        } else if let Some(value) = line.strip_prefix("canary_hits=") {
            canary_hits = value.trim().parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("rn_setid_file ") {
            problems.push(format!(
                "setuid/setgid file in a Rustynet directory: {rest}"
            ));
        } else if let Some(rest) = line.strip_prefix("rn_binary ") {
            let field = |key: &str| {
                rest.split_whitespace()
                    .find_map(|token| token.strip_prefix(key))
            };
            let (Some(path), Some(mode), Some(uid), Some(kind)) = (
                field("path="),
                field("mode="),
                field("uid="),
                field("type="),
            ) else {
                problems.push(format!("unparsable binary line: {line}"));
                continue;
            };
            let Ok(mode_bits) = u32::from_str_radix(mode, 8) else {
                problems.push(format!("{path}: unparsable mode {mode}"));
                continue;
            };
            binaries += 1;
            if path == REQUIRED_GUEST_BINARY {
                required_seen = true;
            }
            if kind != "regular_file" {
                problems.push(format!("{path}: is a {kind}, not a regular file"));
            }
            if mode_bits & 0o6000 != 0 {
                problems.push(format!("{path}: setuid/setgid bit set (mode {mode})"));
            }
            if mode_bits & 0o022 != 0 {
                problems.push(format!("{path}: group- or world-writable (mode {mode})"));
            }
            if uid != "0" {
                problems.push(format!("{path}: owned by uid {uid}, not root"));
            }
        }
    }
    if !complete {
        problems.push("the inspection did not run to its end marker".to_owned());
    }
    match canary_hits {
        Some(1) => {}
        other => problems.push(format!(
            "the setuid detector did not report its own canary exactly once (canary_hits={other:?}): nothing it found or missed can be trusted"
        )),
    }
    if !required_seen {
        problems.push(format!(
            "{REQUIRED_GUEST_BINARY} was not inspected: the privileged binary is absent or unreadable"
        ));
    }
    if problems.is_empty() {
        SetuidVerdict::Pass { binaries }
    } else {
        SetuidVerdict::Fail(problems)
    }
}

fn run_setuid_inspection(
    target: Option<&LiveTarget>,
    dry_run: bool,
) -> Result<(SetuidVerdict, String), String> {
    let Some(target) = target else {
        return Ok((
            SetuidVerdict::NotRun(
                "no live target was given (no Linux exit guest in this topology, or the bin was run offline)",
            ),
            String::new(),
        ));
    };
    if dry_run {
        return Ok((
            SetuidVerdict::NotRun("--dry-run: no guest is contacted"),
            String::new(),
        ));
    }
    ensure_safe_token("--target-host", &target.host)?;
    ensure_pinned_known_hosts_file(&target.known_hosts)?;
    let output = capture_root(
        &target.identity,
        &target.known_hosts,
        &target.host,
        &render_setuid_inspection_script(),
    )?;
    Ok((evaluate_setuid_inspection(&output), output))
}

/// A single adversarial privileged-helper request that MUST be rejected.
struct AdversarialCase {
    id: &'static str,
    program: String,
    args: Vec<String>,
    /// Lowercased substring that must appear in the rejection reason, so we
    /// assert the *right* control rejected (not an unrelated error).
    expect_reason_contains: &'static str,
    rationale: &'static str,
}

fn case(
    id: &'static str,
    program: &str,
    args: &[&str],
    expect_reason_contains: &'static str,
    rationale: &'static str,
) -> AdversarialCase {
    AdversarialCase {
        id,
        program: program.to_owned(),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        expect_reason_contains,
        rationale,
    }
}

/// The adversarial battery. Each case maps to a specific enforcement point in
/// `rustynetd::privileged_helper`. The `expect_reason_contains` substrings are
/// the stable rejection messages emitted by those enforcement points.
fn adversarial_cases() -> Vec<AdversarialCase> {
    let mut cases = vec![
        // --- non-allowlisted programs: rejected at PrivilegedCommandProgram::parse ---
        case(
            "unknown_program_reboot",
            "reboot",
            &["now"],
            "unsupported privileged command program",
            "a non-allowlisted program must never resolve to a helper command",
        ),
        case(
            "unknown_program_shell",
            "sh",
            &["-c", "reboot"],
            "unsupported privileged command program",
            "a shell interpreter is not an allowlisted helper program",
        ),
        case(
            "program_token_metachar",
            "ip; reboot",
            &["link"],
            "unsupported privileged command program",
            "a program string carrying shell metacharacters is not the exact allowlisted token",
        ),
        // --- global argv bounds: rejected before per-program parsing ---
        case(
            "empty_arg_element",
            "ip",
            &[""],
            "empty argument",
            "an empty argv element is rejected up front",
        ),
        // --- per-program schema: malformed but well-sized argv ---
        case(
            "ip_iface_metachar",
            "ip",
            &["link", "set", "up", "dev", "eth0; reboot"],
            "unsupported ip",
            "an interface name with shell metacharacters fails the device-name allowlist",
        ),
        case(
            "ip_iface_too_long",
            "ip",
            &["link", "set", "up", "dev", "abcdefghijklmnop"],
            "unsupported ip",
            "a 16-char interface name exceeds the 15-char device-name bound",
        ),
        case(
            "wg_path_traversal",
            "wg",
            &["set", "wg0", "private-key", "../../etc/shadow"],
            "unsupported wg",
            "a path token containing `..` (traversal) is rejected",
        ),
        case(
            "wg_relative_path",
            "wg",
            &["set", "wg0", "private-key", "relative/key"],
            "unsupported wg",
            "a non-absolute path token is rejected",
        ),
        case(
            "kill_program_no_longer_parses",
            "kill",
            &["-KILL", "1234"],
            "unsupported privileged command program",
            "RSA-0033: the generic kill program is GONE; the client can no longer name a pid",
        ),
        case(
            "kill_pid_one",
            "kill",
            &["-TERM", "1"],
            "unsupported privileged command program",
            "signalling PID 1 (init) is impossible: kill no longer parses at all",
        ),
        case(
            "terminate_wireguard_go_non_utun_interface",
            "terminate-wireguard-go",
            &["en0"],
            "must start with utun",
            "the terminate builtin validates the interface with the backend's macOS utun rule",
        ),
        case(
            "terminate_wireguard_go_extra_argument",
            "terminate-wireguard-go",
            &["utun7", "-9"],
            "unsupported terminate-wireguard-go",
            "the terminate builtin accepts exactly one interface argument",
        ),
        case(
            "sysctl_arbitrary_key",
            "sysctl",
            &["-w", "kernel.core_pattern=|/tmp/evil"],
            "unsupported sysctl",
            "only the reviewed ip_forward/disable_ipv6 toggles are accepted",
        ),
        case(
            "nft_foreign_table",
            "nft",
            &["add", "rule", "inet", "evil_table", "killswitch", "drop"],
            "unsupported nft",
            "an nft rule targeting a non-rustynet-owned table is rejected",
        ),
    ];

    // Cases that need large owned argv built at runtime.
    cases.push(AdversarialCase {
        id: "empty_args_list",
        program: "ip".to_owned(),
        args: Vec::new(),
        expect_reason_contains: "missing arguments",
        rationale: "an empty argv list is rejected (default-deny)",
    });
    cases.push(AdversarialCase {
        id: "oversize_arg",
        program: "ip".to_owned(),
        // MAX_ARG_BYTES is 256; 300 bytes is over the bound.
        args: vec!["A".repeat(300)],
        expect_reason_contains: "argument too long",
        rationale: "an argument beyond the per-argument byte bound is rejected",
    });
    cases.push(AdversarialCase {
        id: "too_many_args",
        program: "ip".to_owned(),
        // MAX_ARGS is 128; 130 elements is over the bound.
        args: vec!["x".to_owned(); 130],
        expect_reason_contains: "too many arguments",
        rationale: "an argv list beyond the argument-count bound is rejected",
    });

    cases
}

/// Outcome of evaluating one adversarial case against the real validator.
struct CaseOutcome {
    id: &'static str,
    program: String,
    rejected: bool,
    reason: String,
    expected_reason_contains: &'static str,
    reason_matches: bool,
    rationale: &'static str,
    passed: bool,
}

/// Evaluate a case through the production rejection path: program allowlist
/// (`parse`) then argument validation (`validate_request`). Never resolves a
/// binary or execs, so an (unexpected) accept still performs no privileged work.
fn evaluate(case: &AdversarialCase) -> CaseOutcome {
    let arg_refs: Vec<&str> = case.args.iter().map(String::as_str).collect();
    let (rejected, reason) = match PrivilegedCommandProgram::parse(&case.program) {
        None => (
            true,
            format!("unsupported privileged command program: {}", case.program),
        ),
        Some(program) => match validate_request(program, &arg_refs) {
            Ok(()) => (
                false,
                "ACCEPTED: validator did not reject an adversarial request".to_owned(),
            ),
            Err(err) => (true, err),
        },
    };
    let reason_matches = reason
        .to_lowercase()
        .contains(&case.expect_reason_contains.to_lowercase());
    let passed = rejected && reason_matches;
    CaseOutcome {
        id: case.id,
        program: case.program.clone(),
        rejected,
        reason,
        expected_reason_contains: case.expect_reason_contains,
        reason_matches,
        rationale: case.rationale,
        passed,
    }
}

fn main() {
    let stages = category_stages();
    let parsed =
        split_live_target(std::env::args().skip(1).collect()).and_then(|(target, rest)| {
            parse_config(CATEGORY, stages, rest).and_then(|config| run(config, target.as_ref()))
        });
    if let Err(err) = parsed {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

/// The three named slices of this category. Only the first is exercised here;
/// the other two are recorded `skipped` until a live-socket increment lands.
fn category_stages() -> Vec<ChaosStage> {
    vec![
        ChaosStage {
            name: ARGV_STAGE,
            fault: "send helper requests with non-allowlisted programs, metacharacters, path traversal, and out-of-bound argv",
            pass_criterion: "every adversarial request is rejected fail-closed before any binary is resolved or executed",
            recovery_deadline_secs: 60,
        },
        ChaosStage {
            name: "chaos_privileged_helper_socket_race",
            fault: "rapidly open and close helper socket during daemon startup",
            pass_criterion: "mid-create connections are rejected cleanly",
            recovery_deadline_secs: 60,
        },
        ChaosStage {
            name: "chaos_setuid_binary_inspection",
            fault: "inspect privileged binary mode bits and privilege-dropping posture",
            pass_criterion: "no unexpected setuid surface exists",
            recovery_deadline_secs: 60,
        },
    ]
}

fn run(config: ChaosConfig, target: Option<&LiveTarget>) -> Result<(), String> {
    let cases = adversarial_cases();
    let outcomes: Vec<CaseOutcome> = cases.iter().map(evaluate).collect();
    let argv_passed = outcomes.iter().all(|outcome| outcome.passed);
    let accepted_count = outcomes.iter().filter(|outcome| !outcome.rejected).count();

    write_log(&config, &outcomes)?;

    // A guest that cannot be reached is a FAILED inspection with the reason,
    // not a skipped one: the slice was asked for.
    let (setuid, setuid_output) = match run_setuid_inspection(target, config.dry_run) {
        Ok(result) => result,
        Err(err) => (
            SetuidVerdict::Fail(vec![format!("the inspection could not run: {err}")]),
            String::new(),
        ),
    };
    append_setuid_log(&config, &setuid, &setuid_output)?;

    let report = render_report(&config, &outcomes, argv_passed, accepted_count, &setuid);
    write_parent(&config.report_path)?;
    fs::write(
        &config.report_path,
        serde_json::to_string_pretty(&report)
            .map_err(|err| format!("serialise privileged-boundary chaos report failed: {err}"))?,
    )
    .map_err(|err| format!("write {} failed: {err}", config.report_path.display()))?;

    exit_result_from_report(&report, &outcomes, accepted_count, &setuid)
}

/// The process result, taken from the report that was just written: `Ok`
/// exactly when the rendered `overall_status` is `pass`. The exit code and the
/// report therefore cannot disagree (F-10 of the 41-patch review: a failed
/// inspection that exited 0 was caught by no test). The error text is the
/// same as before: the setuid inspection first, then the argv sweep.
fn exit_result_from_report(
    report: &Value,
    outcomes: &[CaseOutcome],
    accepted_count: usize,
    setuid: &SetuidVerdict,
) -> Result<(), String> {
    if report["overall_status"] == "pass" {
        return Ok(());
    }
    if let SetuidVerdict::Fail(problems) = setuid {
        return Err(format!(
            "setuid binary inspection failed: {}",
            problems.join("; ")
        ));
    }
    Err(format!(
        "privileged-boundary adversarial sweep failed: {} of {} cases not rejected as expected ({} accepted)",
        outcomes.iter().filter(|outcome| !outcome.passed).count(),
        outcomes.len(),
        accepted_count,
    ))
}

fn write_log(config: &ChaosConfig, outcomes: &[CaseOutcome]) -> Result<(), String> {
    write_parent(&config.log_path)?;
    let mut body = format!(
        "category={CATEGORY}\nstage={ARGV_STAGE}\ndry_run={}\ngenerated_at_unix={}\ncase_count={}\n",
        config.dry_run,
        unix_now(),
        outcomes.len(),
    );
    for outcome in outcomes {
        body.push_str(&format!(
            "case={} program={} rejected={} reason_matches={} passed={} reason={}\n",
            outcome.id,
            outcome.program,
            outcome.rejected,
            outcome.reason_matches,
            outcome.passed,
            outcome.reason,
        ));
    }
    fs::write(&config.log_path, body)
        .map_err(|err| format!("write {} failed: {err}", config.log_path.display()))
}

fn append_setuid_log(
    config: &ChaosConfig,
    verdict: &SetuidVerdict,
    output: &str,
) -> Result<(), String> {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(&config.log_path)
        .map_err(|err| format!("open {} failed: {err}", config.log_path.display()))?;
    writeln!(file, "stage={SETUID_STAGE}\nverdict={verdict:?}\n{output}")
        .map_err(|err| format!("write {} failed: {err}", config.log_path.display()))
}

fn render_report(
    config: &ChaosConfig,
    outcomes: &[CaseOutcome],
    argv_passed: bool,
    accepted_count: usize,
    setuid: &SetuidVerdict,
) -> Value {
    let case_values: Vec<Value> = outcomes
        .iter()
        .map(|outcome| {
            json!({
                "case": outcome.id,
                "program": outcome.program,
                "rejected": outcome.rejected,
                "expected_reason_contains": outcome.expected_reason_contains,
                "reason_matches": outcome.reason_matches,
                "reason": outcome.reason,
                "rationale": outcome.rationale,
                "status": if outcome.passed { "pass" } else { "fail" },
            })
        })
        .collect();

    let argv_stage = config.stages.iter().find(|stage| stage.name == ARGV_STAGE);

    let mut stage_values = vec![json!({
        "name": ARGV_STAGE,
        "status": if argv_passed { "pass" } else { "fail" },
        "fault": argv_stage.map(|stage| stage.fault),
        "pass_criterion": argv_stage.map(|stage| stage.pass_criterion),
        "recovery_deadline_secs": argv_stage.map(|stage| stage.recovery_deadline_secs),
        "measured_recovery_secs": 0,
        "plaintext_leak_check": "not-applicable-offline",
        "production_state_mutation": false,
        "expected_result": "reject_fail_closed",
        "case_count": outcomes.len(),
        "cases": case_values,
    })];
    // The setuid inspection: its own entry, with what it measured or why it
    // did not run. `implemented: true` separates "not run in this topology"
    // from the socket-race slice below, which has no code.
    if let Some(stage) = config
        .stages
        .iter()
        .find(|stage| stage.name == SETUID_STAGE)
    {
        let (status, detail) = match setuid {
            SetuidVerdict::Pass { binaries } => (
                "pass",
                json!({ "binaries_inspected": binaries, "canary_detected": true }),
            ),
            SetuidVerdict::Fail(problems) => ("fail", json!({ "problems": problems })),
            SetuidVerdict::NotRun(reason) => ("skipped", json!({ "skip_reason": reason })),
        };
        let mut entry = json!({
            "name": stage.name,
            "status": status,
            "implemented": true,
            "fault": stage.fault,
            "pass_criterion": stage.pass_criterion,
            "recovery_deadline_secs": stage.recovery_deadline_secs,
            "plaintext_leak_check": "not-applicable-inspection",
            "production_state_mutation": false,
            "inspected_binaries": GUEST_BINARIES,
            "inspected_directories": GUEST_OWNED_DIRS,
        });
        if let (Some(entry), Some(detail)) = (entry.as_object_mut(), detail.as_object()) {
            for (key, value) in detail {
                entry.insert(key.clone(), value.clone());
            }
        }
        stage_values.push(entry);
    }
    // The slice with no code yet, recorded honestly.
    for stage in config
        .stages
        .iter()
        .filter(|stage| stage.name != ARGV_STAGE && stage.name != SETUID_STAGE)
    {
        stage_values.push(json!({
            "name": stage.name,
            "status": "skipped",
            "fault": stage.fault,
            "pass_criterion": stage.pass_criterion,
            "recovery_deadline_secs": stage.recovery_deadline_secs,
            "implemented": false,
            "skip_reason": "requires a live helper socket on a guest; no code exercises it yet",
        }));
    }

    json!({
        "schema_version": 1,
        "suite": "rustynet-live-lab-chaos",
        "category": CATEGORY,
        "overall_status": if argv_passed && !matches!(setuid, SetuidVerdict::Fail(_)) { "pass" } else { "fail" },
        "summary": "argv-only privileged-helper boundary rejects adversarial requests fail-closed; the installed binaries are inspected for setuid/setgid bits, ownership and write bits when a Linux exit guest is given; the socket-race slice has no code",
        "dry_run": config.dry_run,
        "generated_at_unix": unix_now(),
        "git_commit": config.git_commit,
        "stages": stage_values,
        "security_invariants": {
            "requires_explicit_enable_chaos_suite": true,
            "requires_teardown_registration_before_injection": false,
            "requires_plaintext_leak_capture_for_live_faults": false,
            "production_state_mutation": false,
            "offline_only": matches!(setuid, SetuidVerdict::NotRun(_)),
            "production_accepted": false,
            "expected_result": "reject_fail_closed",
            "argv_only_boundary_rejects_adversarial_input": argv_passed,
            "no_adversarial_request_accepted": accepted_count == 0
        }
    })
}

fn write_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create {} failed: {err}", parent.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_adversarial_case_is_rejected_with_expected_reason() {
        for case in adversarial_cases() {
            let outcome = evaluate(&case);
            assert!(
                outcome.rejected,
                "case `{}` was ACCEPTED by the privileged-helper validator (program={}, reason={})",
                case.id, outcome.program, outcome.reason
            );
            assert!(
                outcome.reason_matches,
                "case `{}` rejected but reason did not contain `{}` (reason={})",
                case.id, case.expect_reason_contains, outcome.reason
            );
            assert!(outcome.passed, "case `{}` did not pass", case.id);
        }
    }

    #[test]
    fn no_adversarial_case_is_accepted() {
        let accepted: Vec<&'static str> = adversarial_cases()
            .iter()
            .filter(|case| !evaluate(case).rejected)
            .map(|case| case.id)
            .collect();
        assert!(
            accepted.is_empty(),
            "adversarial cases unexpectedly accepted: {accepted:?}"
        );
    }

    #[test]
    fn allowlist_recognises_valid_programs_so_rejections_are_meaningful() {
        // Guard against a validator that simply rejects everything: the program
        // allowlist must still recognise legitimate helper programs.
        assert!(PrivilegedCommandProgram::parse("ip").is_some());
        assert!(PrivilegedCommandProgram::parse("nft").is_some());
        assert!(PrivilegedCommandProgram::parse("wg").is_some());
        assert!(PrivilegedCommandProgram::parse("reboot").is_none());
    }

    #[test]
    fn sweep_covers_program_parse_and_global_and_per_program_paths() {
        let ids: Vec<&'static str> = adversarial_cases().iter().map(|case| case.id).collect();
        // program-allowlist rejection
        assert!(ids.contains(&"unknown_program_reboot"));
        // global argv bounds
        assert!(ids.contains(&"empty_args_list"));
        assert!(ids.contains(&"oversize_arg"));
        assert!(ids.contains(&"too_many_args"));
        // per-program schema
        assert!(ids.contains(&"wg_path_traversal"));
        assert!(ids.contains(&"terminate_wireguard_go_non_utun_interface"));
    }

    const CLEAN: &str = "teardown_registered_before_probe=true\ncanary_hits=1\n\
rn_binary path=/usr/local/bin/rustynetd mode=755 uid=0 type=regular_file\n\
rn_binary path=/usr/local/bin/rustynet mode=755 uid=0 type=regular_file\n\
rn_binary_absent path=/usr/local/bin/rustynet-relay\n\
setuid_inspection_complete=true\n";

    fn problems(output: &str) -> Vec<String> {
        match evaluate_setuid_inspection(output) {
            SetuidVerdict::Fail(problems) => problems,
            other => panic!("expected a failed inspection, got {other:?}"),
        }
    }

    #[test]
    fn a_clean_install_passes_the_setuid_inspection() {
        assert_eq!(
            evaluate_setuid_inspection(CLEAN),
            SetuidVerdict::Pass { binaries: 2 }
        );
    }

    #[test]
    fn a_setuid_or_setgid_rustynet_binary_fails_the_inspection() {
        for mode in ["4755", "2755", "6755"] {
            let output = CLEAN.replace("rustynetd mode=755", &format!("rustynetd mode={mode}"));
            let found = problems(&output);
            assert!(
                found.iter().any(|p| p.contains("setuid/setgid bit set")),
                "mode {mode}: {found:?}"
            );
        }
    }

    #[test]
    fn a_writable_or_non_root_binary_fails_the_inspection() {
        let found = problems(&CLEAN.replace("rustynetd mode=755", "rustynetd mode=775"));
        assert!(
            found.iter().any(|p| p.contains("group- or world-writable")),
            "{found:?}"
        );
        let found = problems(&CLEAN.replace("rustynetd mode=755", "rustynetd mode=757"));
        assert!(
            found.iter().any(|p| p.contains("group- or world-writable")),
            "{found:?}"
        );
        let found =
            problems(&CLEAN.replace("rustynetd mode=755 uid=0", "rustynetd mode=755 uid=1000"));
        assert!(found.iter().any(|p| p.contains("not root")), "{found:?}");
        let found = problems(&CLEAN.replace(
            "rustynetd mode=755 uid=0 type=regular_file",
            "rustynetd mode=777 uid=0 type=symbolic_link",
        ));
        assert!(
            found.iter().any(|p| p.contains("not a regular file")),
            "{found:?}"
        );
    }

    #[test]
    fn a_setid_file_in_a_rustynet_directory_fails_the_inspection() {
        let output = CLEAN.replace(
            "setuid_inspection_complete=true",
            "rn_setid_file path=/var/lib/rustynet/x mode=4755\nsetuid_inspection_complete=true",
        );
        let found = problems(&output);
        assert!(
            found.iter().any(|p| p.contains("/var/lib/rustynet/x")),
            "{found:?}"
        );
    }

    #[test]
    fn an_inspection_that_proves_nothing_is_not_a_pass() {
        // No end marker: the script died.
        let found = problems(&CLEAN.replace("setuid_inspection_complete=true\n", ""));
        assert!(found.iter().any(|p| p.contains("end marker")), "{found:?}");
        // The detector did not see its own canary (or saw it twice, or the line is missing).
        for canary in ["canary_hits=0", "canary_hits=2", "canary_hits=x", ""] {
            let found = problems(&CLEAN.replace("canary_hits=1", canary));
            assert!(
                found.iter().any(|p| p.contains("canary")),
                "{canary}: {found:?}"
            );
        }
        // The privileged binary itself was never inspected.
        let found = problems(&CLEAN.replace(
            "rn_binary path=/usr/local/bin/rustynetd mode=755 uid=0 type=regular_file\n",
            "rn_binary_absent path=/usr/local/bin/rustynetd\n",
        ));
        assert!(
            found.iter().any(|p| p.contains("was not inspected")),
            "{found:?}"
        );
        // Empty output.
        assert!(matches!(
            evaluate_setuid_inspection(""),
            SetuidVerdict::Fail(_)
        ));
        // A line that cannot be parsed is a finding, not ignored.
        let found = problems(&CLEAN.replace("rustynet mode=755", "rustynet mode=rwx"));
        assert!(
            found.iter().any(|p| p.contains("unparsable mode")),
            "{found:?}"
        );
    }

    #[test]
    fn the_guest_script_runs_in_a_real_shell_and_detects_its_canary() {
        // The script needs root only for the real paths; in a test it runs as
        // the test user with the canary under a private TMPDIR-like prefix.
        // /run is not writable here, so the mktemp template is redirected.
        let dir = std::env::temp_dir().join(format!("rn-setuid-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let script = render_setuid_inspection_script().replace(
            "/run/rn-setuid-canary.XXXXXX",
            &format!("{}/canary.XXXXXX", dir.display()),
        );
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .output()
            .expect("sh must run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("teardown_registered_before_probe=true"),
            "{stdout}"
        );
        assert!(stdout.contains("canary_hits=1"), "{stdout}");
        assert!(
            stdout.contains("setuid_inspection_complete=true"),
            "{stdout}"
        );
        // The trap removed the canary directory.
        let left: Vec<_> = fs::read_dir(&dir).expect("read dir").collect();
        assert!(left.is_empty(), "canary residue: {left:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_live_target_flags_are_all_or_nothing() {
        let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let (target, rest) =
            split_live_target(args(&["--report-path", "r.json"])).expect("no target");
        assert_eq!(target, None);
        assert_eq!(rest, args(&["--report-path", "r.json"]));
        let (target, rest) = split_live_target(args(&[
            "--report-path",
            "r.json",
            "--target-host",
            "debian@192.0.2.1",
            "--ssh-identity-file",
            "/k",
            "--known-hosts-file",
            "/h",
            "--dry-run",
        ]))
        .expect("full target");
        assert_eq!(target.expect("target").host, "debian@192.0.2.1");
        assert_eq!(rest, args(&["--report-path", "r.json", "--dry-run"]));
        assert!(split_live_target(args(&["--target-host", "h"])).is_err());
        assert!(split_live_target(args(&["--target-host"])).is_err());
        assert!(split_live_target(args(&["--target-host", "--dry-run"])).is_err());
    }

    fn exit_test_config(dir: &Path) -> ChaosConfig {
        ChaosConfig {
            category: CATEGORY,
            report_path: dir.join("r.json"),
            log_path: dir.join("l.log"),
            dry_run: false,
            git_commit: "0".repeat(40),
            stages: category_stages(),
        }
    }

    /// F-10 of the 41-patch review: the exit result is `Ok` exactly when the
    /// rendered report says `pass`. MUTANT B51c (a failed setuid inspection
    /// exits 0) now fails here.
    #[test]
    fn the_exit_result_follows_the_rendered_overall_status() {
        let config = exit_test_config(Path::new("."));
        for (label, argv_passed, setuid) in [
            ("clean", true, SetuidVerdict::Pass { binaries: 2 }),
            ("inspection not run", true, SetuidVerdict::NotRun("why")),
            (
                "inspection failed",
                true,
                SetuidVerdict::Fail(vec!["p".to_owned()]),
            ),
            ("argv sweep failed", false, SetuidVerdict::NotRun("why")),
            (
                "argv sweep failed, inspection clean",
                false,
                SetuidVerdict::Pass { binaries: 2 },
            ),
            (
                "both failed",
                false,
                SetuidVerdict::Fail(vec!["p".to_owned()]),
            ),
        ] {
            let accepted = usize::from(!argv_passed);
            let report = render_report(&config, &[], argv_passed, accepted, &setuid);
            let exit = exit_result_from_report(&report, &[], accepted, &setuid);
            let inspection_failed = matches!(setuid, SetuidVerdict::Fail(_));
            assert_eq!(
                exit.is_ok(),
                report["overall_status"] == "pass",
                "{label}: exit and report must agree: {exit:?}"
            );
            assert_eq!(
                exit.is_ok(),
                argv_passed && !inspection_failed,
                "{label}: {exit:?}"
            );
            if let Err(err) = exit {
                assert_eq!(
                    err.contains("setuid binary inspection failed"),
                    inspection_failed,
                    "{label}: {err}"
                );
            }
        }
        // A report with no readable status is never a zero exit.
        assert!(
            exit_result_from_report(&json!({}), &[], 0, &SetuidVerdict::NotRun("why")).is_err()
        );
    }

    /// The whole `run`, without a guest: an inspection that cannot even start
    /// (no pinned known_hosts file) writes a `fail` report AND returns an
    /// error; the same run with no target is a pass with exit Ok. MUTANT:
    /// return `Ok(())` at the end of `run` and the first half fails.
    #[test]
    fn a_run_whose_inspection_cannot_start_writes_a_fail_report_and_returns_an_error() {
        let dir = std::env::temp_dir().join(format!(
            "rn-privileged-boundary-exit-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let report = |dir: &Path| -> Value {
            serde_json::from_str(&fs::read_to_string(dir.join("r.json")).expect("report written"))
                .expect("report is json")
        };

        let target = LiveTarget {
            host: "192.0.2.1".to_owned(),
            identity: dir.join("absent-identity"),
            known_hosts: dir.join("absent-known-hosts"),
        };
        let err = run(exit_test_config(&dir), Some(&target))
            .expect_err("a failed inspection is a non-zero exit");
        assert!(
            err.contains("setuid binary inspection failed") && err.contains("could not run"),
            "{err}"
        );
        assert_eq!(report(&dir)["overall_status"], "fail");

        run(exit_test_config(&dir), None).expect("no target: nothing failed");
        assert_eq!(report(&dir)["overall_status"], "pass");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_report_separates_ran_not_run_and_no_code() {
        let config = ChaosConfig {
            category: CATEGORY,
            report_path: PathBuf::from("r.json"),
            log_path: PathBuf::from("l.log"),
            dry_run: false,
            git_commit: "0".repeat(40),
            stages: category_stages(),
        };
        let stage = |report: &Value, name: &str| {
            report["stages"]
                .as_array()
                .expect("stages")
                .iter()
                .find(|s| s["name"] == name)
                .cloned()
                .expect("stage present")
        };
        let not_run = render_report(&config, &[], true, 0, &SetuidVerdict::NotRun("why"));
        assert_eq!(stage(&not_run, SETUID_STAGE)["status"], "skipped");
        assert_eq!(stage(&not_run, SETUID_STAGE)["implemented"], true);
        assert_eq!(stage(&not_run, SETUID_STAGE)["skip_reason"], "why");
        assert_eq!(not_run["overall_status"], "pass");
        assert_eq!(not_run["security_invariants"]["offline_only"], true);
        assert_eq!(
            stage(&not_run, "chaos_privileged_helper_socket_race")["implemented"],
            false
        );
        let passed = render_report(&config, &[], true, 0, &SetuidVerdict::Pass { binaries: 2 });
        assert_eq!(stage(&passed, SETUID_STAGE)["status"], "pass");
        assert_eq!(passed["security_invariants"]["offline_only"], false);
        let failed = render_report(
            &config,
            &[],
            true,
            0,
            &SetuidVerdict::Fail(vec!["x".to_owned()]),
        );
        assert_eq!(stage(&failed, SETUID_STAGE)["status"], "fail");
        assert_eq!(failed["overall_status"], "fail");
    }
}
