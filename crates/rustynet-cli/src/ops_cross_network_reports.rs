#![forbid(unsafe_code)]
// AQ-08 (6b part 2): panic-family lock. Test code is exempt so the verbatim
// `old_*` copies in `mod aq08_6b_differential` still compile.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

const CHECK_PASS: &str = "pass";
const CHECK_FAIL: &str = "fail";
const DEFAULT_MAX_EVIDENCE_AGE_SECONDS: u64 = 2_678_400;
const DEFAULT_ARTIFACT_DIR: &str = "artifacts/phase10";
const DEFAULT_REQUIRED_NAT_PROFILES: &str = "baseline_lan";
const SCHEMA_VERSION: i64 = 1;
const PHASE_NAME: &str = "phase10";
const EVIDENCE_MODE: &str = "measured";

#[derive(Clone, Copy)]
struct CrossNetworkReportSpec {
    filename: &'static str,
    suite: &'static str,
    title: &'static str,
    required_participants: &'static [&'static str],
    required_network_fields: &'static [&'static str],
    required_checks: &'static [&'static str],
    required_pass_source_artifacts: &'static [&'static str],
    required_pass_log_artifacts: &'static [&'static str],
}

const REPORT_SPECS: &[CrossNetworkReportSpec] = &[
    CrossNetworkReportSpec {
        filename: "cross_network_direct_remote_exit_report.json",
        suite: "cross_network_direct_remote_exit",
        title: "Cross-Network Direct Remote Exit",
        required_participants: &["client_host", "exit_host"],
        required_network_fields: &[
            "client_network_id",
            "exit_network_id",
            "nat_profile",
            "impairment_profile",
        ],
        required_checks: &[
            "direct_remote_exit_success",
            "remote_exit_no_underlay_leak",
            "remote_exit_server_ip_bypass_is_narrow",
        ],
        required_pass_source_artifacts: &[
            "cross_network_direct_remote_exit_server_ip_bypass_report.json",
            "cross_network_direct_remote_exit_ssh_trust_summary.txt",
        ],
        required_pass_log_artifacts: &["cross_network_direct_remote_exit_server_ip_bypass.log"],
    },
    CrossNetworkReportSpec {
        filename: "cross_network_relay_remote_exit_report.json",
        suite: "cross_network_relay_remote_exit",
        title: "Cross-Network Relay Remote Exit",
        required_participants: &["client_host", "exit_host", "relay_host"],
        required_network_fields: &[
            "client_network_id",
            "exit_network_id",
            "relay_network_id",
            "nat_profile",
            "impairment_profile",
        ],
        required_checks: &[
            "relay_remote_exit_success",
            "remote_exit_no_underlay_leak",
            "remote_exit_server_ip_bypass_is_narrow",
        ],
        required_pass_source_artifacts: &[
            "cross_network_relay_remote_exit_server_ip_bypass_report.json",
            "cross_network_relay_remote_exit_ssh_trust_summary.txt",
        ],
        required_pass_log_artifacts: &["cross_network_relay_remote_exit_server_ip_bypass.log"],
    },
    CrossNetworkReportSpec {
        filename: "cross_network_failback_roaming_report.json",
        suite: "cross_network_failback_roaming",
        title: "Cross-Network Failback and Roaming",
        required_participants: &["client_host", "exit_host", "relay_host"],
        required_network_fields: &[
            "client_network_id",
            "exit_network_id",
            "relay_network_id",
            "nat_profile",
            "impairment_profile",
        ],
        required_checks: &[
            "relay_to_direct_failback_success",
            "endpoint_roam_recovery_success",
            "remote_exit_no_underlay_leak",
            "failback_reconnect_within_slo",
            "no_underlay_leak_while_reconnecting",
            "signed_state_valid_while_reconnecting",
        ],
        required_pass_source_artifacts: &[
            "cross_network_failback_roaming_relay_stage_report.json",
            "cross_network_failback_roaming_server_ip_bypass_report.json",
            "cross_network_failback_roaming_slo_summary.json",
            "cross_network_failback_roaming_ssh_trust_summary.txt",
        ],
        required_pass_log_artifacts: &[
            "cross_network_failback_roaming_relay_stage.log",
            "cross_network_failback_roaming_server_ip_bypass.log",
            "cross_network_failback_roaming_monitor.log",
        ],
    },
    CrossNetworkReportSpec {
        filename: "cross_network_traversal_adversarial_report.json",
        suite: "cross_network_traversal_adversarial",
        title: "Cross-Network Traversal Adversarial",
        required_participants: &["client_host", "exit_host", "probe_host"],
        required_network_fields: &[
            "client_network_id",
            "exit_network_id",
            "nat_profile",
            "impairment_profile",
        ],
        required_checks: &[
            "forged_traversal_rejected",
            "stale_traversal_rejected",
            "replayed_traversal_rejected",
            "rogue_endpoint_rejected",
            "control_surface_exposure_blocked",
        ],
        required_pass_source_artifacts: &[
            "cross_network_traversal_adversarial_endpoint_hijack_report.json",
            "cross_network_traversal_adversarial_control_surface_report.json",
            "cross_network_traversal_adversarial_ssh_trust_summary.txt",
        ],
        required_pass_log_artifacts: &[
            "cross_network_traversal_adversarial_local_tests.log",
            "cross_network_traversal_adversarial_endpoint_hijack.log",
            "cross_network_traversal_adversarial_control_surface.log",
        ],
    },
    CrossNetworkReportSpec {
        filename: "cross_network_remote_exit_dns_report.json",
        suite: "cross_network_remote_exit_dns",
        title: "Cross-Network Remote Exit DNS",
        required_participants: &["client_host", "exit_host"],
        required_network_fields: &[
            "client_network_id",
            "exit_network_id",
            "nat_profile",
            "impairment_profile",
        ],
        required_checks: &[
            "managed_dns_resolution_success",
            "remote_exit_dns_fail_closed",
            "remote_exit_no_underlay_leak",
        ],
        required_pass_source_artifacts: &[
            "cross_network_remote_exit_dns_direct_remote_exit_report.json",
            "cross_network_remote_exit_dns_managed_dns_report.json",
            "cross_network_remote_exit_dns_ssh_trust_summary.txt",
        ],
        required_pass_log_artifacts: &[
            "cross_network_remote_exit_dns_direct_remote_exit.log",
            "cross_network_remote_exit_dns_managed_dns.log",
        ],
    },
    CrossNetworkReportSpec {
        filename: "cross_network_remote_exit_soak_report.json",
        suite: "cross_network_remote_exit_soak",
        title: "Cross-Network Remote Exit Soak",
        required_participants: &["client_host", "exit_host"],
        required_network_fields: &[
            "client_network_id",
            "exit_network_id",
            "nat_profile",
            "impairment_profile",
        ],
        required_checks: &[
            "long_soak_stable",
            "remote_exit_no_underlay_leak",
            "remote_exit_server_ip_bypass_is_narrow",
            "cross_network_topology_heuristic",
            "direct_remote_exit_ready",
            "post_soak_bypass_ready",
            "no_plaintext_passphrase_files",
        ],
        required_pass_source_artifacts: &[
            "cross_network_remote_exit_soak_direct_remote_exit_report.json",
            "cross_network_remote_exit_soak_server_ip_bypass_report.json",
            "cross_network_remote_exit_soak_monitor_summary.json",
            "cross_network_remote_exit_soak_ssh_trust_summary.txt",
        ],
        required_pass_log_artifacts: &[
            "cross_network_remote_exit_soak_direct_remote_exit.log",
            "cross_network_remote_exit_soak_server_ip_bypass.log",
            "cross_network_remote_exit_soak_monitor.log",
        ],
    },
];

/// The two cross-network suites that have no [`REPORT_SPECS`] entry, paired
/// with the `environment` value their bash originals wrote.
///
/// Those two scripts emitted their reports from their own inline python rather
/// than through this generator, so the schema validator has never covered them
/// and [`collect_report_paths`] has never looked for their filenames. Porting
/// them to Rust must not change that: adding specs would make every
/// artifact-dir validation start demanding two reports it has never required,
/// which is a scope change disguised as a tidy-up.
///
/// They are enumerated rather than the unknown-suite check simply being dropped,
/// so a typo'd suite name is still a hard error. This is an allowlist, not a
/// hole.
const UNSPECCED_SUITES: &[(&str, &str)] = &[
    (
        "cross_network_node_network_switch",
        "live_linux_cross_network_node_network_switch",
    ),
    (
        "cross_network_controller_switch",
        "live_linux_cross_network_controller_switch",
    ),
];

fn unspecced_suite_environment(suite: &str) -> Option<&'static str> {
    UNSPECCED_SUITES
        .iter()
        .find(|(name, _)| *name == suite)
        .map(|(_, environment)| *environment)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerateCrossNetworkRemoteExitReportConfig {
    pub suite: String,
    pub report_path: PathBuf,
    pub log_path: PathBuf,
    pub status: String,
    pub failure_summary: String,
    pub environment: String,
    pub implementation_state: String,
    pub source_artifacts: Vec<PathBuf>,
    pub log_artifacts: Vec<PathBuf>,
    pub client_host: Option<String>,
    pub exit_host: Option<String>,
    pub relay_host: Option<String>,
    pub probe_host: Option<String>,
    pub client_network_id: Option<String>,
    pub exit_network_id: Option<String>,
    pub relay_network_id: Option<String>,
    pub nat_profile: String,
    pub impairment_profile: String,
    pub check_overrides: Vec<String>,
    pub path_status_line: Option<String>,
    pub path_evidence_report: Option<PathBuf>,
    /// The relay/entry node's own `rustynet status` line, verbatim
    /// (katana-xnet-1280 follow-up). Recorded additively as the report's
    /// `entry_status` object — raw line plus its parsed `key=value` fields —
    /// and never consulted by any verdict or schema gate.
    pub entry_status_line: Option<String>,
    /// Why the entry status line is absent (review note L2): set when the
    /// scenario failed before the steady-state capture, so the report's
    /// `entry_status` block records `captured: false` with the reason instead
    /// of vanishing. Additive only — never consulted by any verdict or
    /// schema gate.
    pub entry_status_uncaptured_reason: Option<String>,
    /// Best-effort capture notes (review note M5): recorded when an additive
    /// evidence artifact could not be written, so the gap itself reaches the
    /// report as an `evidence_notes` array. Never consulted by any verdict
    /// or schema gate; omitted while empty.
    pub evidence_notes: Vec<String>,
    /// The collected and judged NAT enforcement witness, recorded as
    /// `network_context.nat_enforcement`. Only the NAT bracket supplies it.
    /// The generator records what it is given and judges nothing itself: a
    /// `pass` report under a NAT label is validated against it by
    /// `nat_witness_problems` (a label without a witness proves nothing).
    pub nat_enforcement: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateCrossNetworkRemoteExitReportsConfig {
    pub reports: Vec<PathBuf>,
    pub artifact_dir: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub max_evidence_age_seconds: u64,
    pub expected_git_commit: Option<String>,
    pub require_pass_status: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateCrossNetworkNatMatrixConfig {
    pub reports: Vec<PathBuf>,
    pub artifact_dir: Option<PathBuf>,
    pub required_nat_profiles: Vec<String>,
    pub max_evidence_age_seconds: u64,
    pub expected_git_commit: Option<String>,
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadCrossNetworkReportFieldsConfig {
    pub report_path: PathBuf,
    pub include_status: bool,
    pub checks: Vec<String>,
    pub network_fields: Vec<String>,
    pub default_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifyCrossNetworkTopologyConfig {
    pub ip_a: String,
    pub ip_b: String,
    pub ipv4_prefix: u8,
    pub ipv6_prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChooseCrossNetworkRoamAliasConfig {
    pub exit_ip: String,
    pub used_ips: Vec<String>,
    pub ipv4_prefix: u8,
    pub ipv6_prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateIpv4AddressConfig {
    pub ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteCrossNetworkSoakMonitorSummaryConfig {
    pub path: PathBuf,
    pub samples: u64,
    pub failing_samples: u64,
    pub max_consecutive_failures_observed: u64,
    pub elapsed_secs: u64,
    pub required_soak_duration_secs: u64,
    pub direct_remote_exit_ready: String,
    pub post_soak_bypass_ready: String,
    pub no_plaintext_passphrase_files: String,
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
    pub endpoint_change_events_delta: u64,
    pub first_non_direct_reason: String,
    pub last_path_mode: String,
    pub last_path_reason: String,
    pub first_failure_reason: String,
    pub long_soak_stable: String,
}

struct ReportRecord {
    path: PathBuf,
    suite: String,
    nat_profile: String,
    impairment_profile: String,
    status: String,
    /// The run nonce of the report's NAT witness, when it carries one.
    nat_run_nonce: Option<String>,
    /// True when this report passed every per-report check the loader ran:
    /// the report validator (which includes the NAT witness judge for a pass),
    /// the expected git commit and the pass status. `validate_matrix` counts
    /// only judged records, so the property no longer rests on a caller failing
    /// on the loader's errors.
    judged: bool,
}

fn report_spec_by_suite(suite: &str) -> Option<&'static CrossNetworkReportSpec> {
    REPORT_SPECS.iter().find(|spec| spec.suite == suite)
}

fn report_spec_by_filename(filename: &str) -> Option<&'static CrossNetworkReportSpec> {
    REPORT_SPECS.iter().find(|spec| spec.filename == filename)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn resolve_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir()
        .map_err(|err| format!("resolve current directory failed: {err}"))?;
    Ok(cwd.join(path))
}

fn canonical_existing_file(path: &Path) -> Option<PathBuf> {
    let resolved = resolve_path(path).ok()?;
    if !resolved.exists() {
        return None;
    }
    fs::canonicalize(resolved).ok()
}

fn non_empty_option(value: Option<String>) -> Option<String> {
    value.and_then(|entry| {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

/// One token of a daemon status line is a field boundary only when the whole
/// token looks like `key=` for a plausible lowercase key; anything else is
/// part of the value the previous key opened.
fn is_entry_status_key(token: &str) -> bool {
    let Some((key, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = key.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_lowercase())
        && chars.all(|rest| rest.is_ascii_lowercase() || rest.is_ascii_digit() || rest == '_')
        && !key.is_empty()
}

/// The parsed `key=value` fields of an entry status line, plus the keys that
/// appeared more than once (review note L1: a duplicated key used to be
/// resolved last-wins silently — the daemon never emits duplicate keys, so
/// seeing one is itself evidence worth carrying verbatim).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EntryStatusFields {
    /// First occurrence wins; keys keep line order (BTreeMap sorts, so field
    /// order in the report is alphabetical as before).
    pub fields: BTreeMap<String, String>,
    /// Each key that occurred more than once, once, in first-duplicate
    /// order. The values after the first are NOT reported field-wise (the
    /// raw line already carries them verbatim).
    pub duplicate_keys: Vec<String>,
}

/// Parse an entry node's `rustynet status` line into its `key=value` fields
/// (katana-xnet-1280 follow-up). Status values may contain spaces, so a
/// value runs from its `key=` until the next `key=` boundary; unknown or
/// multi-word tokens never abort the walk. The FIRST occurrence of a key
/// wins and later repeats are recorded in `duplicate_keys` — never silently
/// overwritten. Total: a truncated or foreign line yields whatever fields
/// are visible, never an error — the evidence is additive and must not be
/// able to fail the report.
fn parse_entry_status_line(status_line: &str) -> EntryStatusFields {
    // First occurrence wins (review note L1); a key that closes when its
    // value is already present is recorded as a duplicate, once.
    fn close_key(
        fields: &mut BTreeMap<String, String>,
        duplicate_keys: &mut Vec<String>,
        key: &str,
        value: &str,
    ) {
        if fields.contains_key(key) {
            if !duplicate_keys.iter().any(|recorded| recorded == key) {
                duplicate_keys.push(key.to_owned());
            }
        } else {
            fields.insert(key.to_owned(), value.to_owned());
        }
    }

    let mut fields = BTreeMap::new();
    let mut duplicate_keys: Vec<String> = Vec::new();
    let mut current_key: Option<String> = None;
    let mut current_value = String::new();
    for token in status_line.trim().split(' ') {
        if token.is_empty() {
            continue;
        }
        if is_entry_status_key(token) {
            if let Some(key) = current_key.take() {
                close_key(&mut fields, &mut duplicate_keys, &key, &current_value);
            }
            let (key, first) = token.split_once('=').unwrap_or((token, ""));
            current_key = Some(key.to_owned());
            current_value.clear();
            current_value.push_str(first);
        } else if current_key.is_some() {
            current_value.push(' ');
            current_value.push_str(token);
        }
    }
    if let Some(key) = current_key.take() {
        close_key(&mut fields, &mut duplicate_keys, &key, &current_value);
    }
    EntryStatusFields {
        fields,
        duplicate_keys,
    }
}

fn collect_existing_artifacts(paths: &[PathBuf]) -> Vec<String> {
    let mut collected = Vec::new();
    for path in paths {
        if let Some(canonical) = canonical_existing_file(path.as_path()) {
            collected.push(canonical.display().to_string());
        }
    }
    collected
}

fn extract_inline_field(line: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    line.split_whitespace()
        .find_map(|token| token.strip_prefix(prefix.as_str()))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn extract_optional_u64_inline_field(line: &str, key: &str) -> Result<Option<u64>, String> {
    match extract_inline_field(line, key) {
        Some(value) if value == "none" => Ok(None),
        Some(value) => value
            .parse::<u64>()
            .map(Some)
            .map_err(|err| format!("status line {key} invalid: {err}")),
        None => Ok(None),
    }
}

/// Gate one pass-report field: absent is a problem, and so is a disallowed
/// value, reported distinctly so the operator is told which of the two
/// happened.
///
/// Absence must never satisfy a gate guarding a PASS verdict. Only use this
/// for fields BOTH `rustynet netcheck` and `rustynet status` emit — a field
/// carried by just one of them would make whichever suites use the other
/// producer permanently un-passable.
fn require_pass_gate_field(
    problems: &mut Vec<String>,
    field: &str,
    value: Option<&str>,
    is_disallowed: impl Fn(&str) -> bool,
    disallowed_message: &str,
) {
    match value {
        None => problems.push(format!(
            "path_evidence.{field} is missing; a pass report must carry it. Both \
             `rustynet netcheck` and `rustynet status` emit this field, so its absence \
             means the evidence line was truncated or is not a daemon status line — \
             it does not mean there was no alarm"
        )),
        Some(value) if is_disallowed(value) => problems.push(disallowed_message.to_owned()),
        Some(_) => {}
    }
}

fn path_evidence_from_status_line(status_line: &str) -> Result<Value, String> {
    let path_mode = extract_inline_field(status_line, "path_mode")
        .ok_or_else(|| "status line missing path_mode".to_owned())?;
    let path_reason = extract_inline_field(status_line, "path_reason")
        .ok_or_else(|| "status line missing path_reason".to_owned())?;
    let path_programmed_mode = extract_inline_field(status_line, "path_programmed_mode")
        .ok_or_else(|| "status line missing path_programmed_mode".to_owned())?;
    let transport_socket_identity_state =
        extract_inline_field(status_line, "transport_socket_identity_state")
            .ok_or_else(|| "status line missing transport_socket_identity_state".to_owned())?;
    let transport_socket_identity_error =
        extract_inline_field(status_line, "transport_socket_identity_error")
            .ok_or_else(|| "status line missing transport_socket_identity_error".to_owned())?;
    let path_live_proven = match extract_inline_field(status_line, "path_live_proven")
        .ok_or_else(|| "status line missing path_live_proven".to_owned())?
        .as_str()
    {
        "true" => true,
        "false" => false,
        other => {
            return Err(format!(
                "status line path_live_proven must be true|false, got {other}"
            ));
        }
    };
    let path_latest_live_handshake_unix =
        extract_optional_u64_inline_field(status_line, "path_latest_live_handshake_unix")?;
    let relay_session_state = extract_inline_field(status_line, "relay_session_state");
    let traversal_alarm_state = extract_inline_field(status_line, "traversal_alarm_state");
    let traversal_alarm_reason = extract_inline_field(status_line, "traversal_alarm_reason");
    let dns_alarm_state = extract_inline_field(status_line, "dns_alarm_state");
    let dns_alarm_reason = extract_inline_field(status_line, "dns_alarm_reason");
    let traversal_error = extract_inline_field(status_line, "traversal_error");
    let transport_socket_identity_label =
        extract_inline_field(status_line, "transport_socket_identity_label");
    let transport_socket_identity_local_addr =
        extract_inline_field(status_line, "transport_socket_identity_local_addr");
    let traversal_probe_result = extract_inline_field(status_line, "traversal_probe_result");
    let traversal_probe_reason = extract_inline_field(status_line, "traversal_probe_reason");
    let traversal_endpoint_change_events =
        extract_optional_u64_inline_field(status_line, "traversal_endpoint_change_events")?;
    let stun_transport_port_binding =
        extract_inline_field(status_line, "stun_transport_port_binding");

    Ok(json!({
        "path_mode": path_mode,
        "path_reason": path_reason,
        "path_programmed_mode": path_programmed_mode,
        "path_live_proven": path_live_proven,
        "path_latest_live_handshake_unix": path_latest_live_handshake_unix,
        "relay_session_state": relay_session_state,
        "traversal_alarm_state": traversal_alarm_state,
        "traversal_alarm_reason": traversal_alarm_reason,
        "dns_alarm_state": dns_alarm_state,
        "dns_alarm_reason": dns_alarm_reason,
        "traversal_error": traversal_error,
        "transport_socket_identity_state": transport_socket_identity_state,
        "transport_socket_identity_error": transport_socket_identity_error,
        "transport_socket_identity_label": transport_socket_identity_label,
        "transport_socket_identity_local_addr": transport_socket_identity_local_addr,
        "traversal_probe_result": traversal_probe_result,
        "traversal_probe_reason": traversal_probe_reason,
        "traversal_endpoint_change_events": traversal_endpoint_change_events,
        "stun_transport_port_binding": stun_transport_port_binding,
    }))
}

fn artifact_list_has_basename(entries: &[Value], basename: &str) -> bool {
    entries.iter().any(|entry| {
        entry.as_str().is_some_and(|raw_path| {
            Path::new(raw_path)
                .file_name()
                .and_then(|value| value.to_str())
                == Some(basename)
        })
    })
}

fn path_evidence_from_report(path: &Path) -> Result<Value, String> {
    let report_path = resolve_path(path)?;
    let payload = parse_report_payload(report_path.as_path())?;
    payload
        .as_object()
        .and_then(|object| object.get("path_evidence"))
        .cloned()
        .ok_or_else(|| format!("{}: report is missing path_evidence", report_path.display()))
}

fn resolve_optional_path_evidence(
    status: &str,
    path_status_line: Option<String>,
    path_evidence_report: Option<PathBuf>,
) -> Result<Option<Value>, String> {
    let resolved = if let Some(status_line) = non_empty_option(path_status_line) {
        path_evidence_from_status_line(status_line.as_str()).map(Some)
    } else if let Some(path_evidence_report) = path_evidence_report {
        path_evidence_from_report(path_evidence_report.as_path()).map(Some)
    } else {
        Ok(None)
    };

    match resolved {
        Ok(path_evidence) => Ok(path_evidence),
        Err(_err) if status == CHECK_FAIL => Ok(None),
        Err(err) => Err(err),
    }
}

fn current_git_commit() -> Result<String, String> {
    if let Ok(value) = std::env::var("RUSTYNET_EXPECTED_GIT_COMMIT") {
        let normalized = value.trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            return Ok(normalized);
        }
    }
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|err| format!("resolve git commit failed: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("resolve git commit failed: {}", stderr.trim()));
    }
    let commit = String::from_utf8(output.stdout)
        .map_err(|err| format!("decode git commit failed: {err}"))?
        .trim()
        .to_ascii_lowercase();
    if commit.is_empty() {
        return Err("resolve git commit failed: empty output".to_owned());
    }
    Ok(commit)
}

fn parse_check_overrides(items: &[String]) -> Result<HashMap<String, String>, String> {
    let mut overrides = HashMap::new();
    for item in items {
        let Some((raw_key, raw_value)) = item.split_once('=') else {
            return Err(format!(
                "invalid --check value {item:?}; expected key=pass|fail"
            ));
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        if key.is_empty() {
            return Err(format!(
                "invalid --check value {item:?}; key must be non-empty"
            ));
        }
        if value != CHECK_PASS && value != CHECK_FAIL {
            return Err(format!(
                "invalid --check value {item:?}; expected key=pass|fail"
            ));
        }
        overrides.insert(key.to_owned(), value.to_owned());
    }
    Ok(overrides)
}

fn is_lower_hex_commit(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn resolve_artifact_path(report_path: &Path, raw: &str) -> PathBuf {
    let candidate = PathBuf::from(raw);
    if candidate.is_absolute() {
        return candidate;
    }
    let base = report_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    base.join(candidate)
}

fn path_is_within(candidate: &Path, root: &Path) -> bool {
    let canonical_candidate = fs::canonicalize(candidate);
    let canonical_root = fs::canonicalize(root);
    match (canonical_candidate, canonical_root) {
        (Ok(candidate), Ok(root)) => candidate.starts_with(root),
        _ => false,
    }
}

fn value_as_non_empty_string(value: Option<&Value>) -> Option<String> {
    value.and_then(Value::as_str).and_then(|entry| {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn resolve_artifact_by_basename(
    report_path: &Path,
    entries: &[Value],
    basename: &str,
) -> Result<Option<PathBuf>, String> {
    let mut matches = entries
        .iter()
        .filter_map(Value::as_str)
        .map(|raw_path| resolve_artifact_path(report_path, raw_path))
        .filter(|artifact_path| {
            artifact_path.file_name().and_then(|value| value.to_str()) == Some(basename)
        })
        .collect::<Vec<_>>();
    if matches.len() > 1 {
        return Err(format!(
            "{}: source_artifacts contains duplicate basename {:?}",
            report_path.display(),
            basename
        ));
    }
    Ok(matches.pop())
}

fn parse_key_value_artifact(path: &Path) -> Result<HashMap<String, String>, String> {
    let body = fs::read_to_string(path)
        .map_err(|err| format!("{}: read key/value artifact failed: {err}", path.display()))?;
    let mut out = HashMap::new();
    for (line_index, line) in body.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
            return Err(format!(
                "{}: malformed key/value line {}",
                path.display(),
                line_index + 1
            ));
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Err(format!(
                "{}: empty key on line {}",
                path.display(),
                line_index + 1
            ));
        }
        if out
            .insert(key.to_owned(), raw_value.trim().to_owned())
            .is_some()
        {
            return Err(format!("{}: duplicate key {:?}", path.display(), key));
        }
    }
    Ok(out)
}

/// X2: Phase A typed view for the SSH trust summary artifact. Unlike
/// the soak-monitor and report-payload views (which deserialize JSON),
/// this artifact is the key=value text format produced by
/// `parse_key_value_artifact`. The typed view is therefore populated
/// field-by-field from the parsed `HashMap<String, String>` rather than
/// via `serde_json::from_value`, but the contract goal is identical:
/// pin every required scalar (`schema_version`, the two pinned-known-
/// hosts fields, the two all-targets flags, `target_count`) and every
/// per-target scalar (target, `configured_transport`, `checked_candidates`,
/// `matched_candidate`, `host_key_status`, `passwordless_sudo_status`) into a
/// typed slot so downstream walkers no longer rely on raw `HashMap`
/// lookups by stringly-typed keys.
///
/// Required string fields are stored as `Option<String>` so the
/// validator can preserve the existing per-field "must be a non-empty
/// string" / "must equal ..." error messages instead of bailing on the
/// first missing key. `target_count` is `Option<usize>` because the
/// validator must distinguish "missing/non-integer" from "zero". Any
/// key not consumed by a typed slot rides through `extra` so callers
/// can still inspect forward-compatible additions.
#[derive(Debug, Clone, Default)]
struct CrossNetworkSshTrustSummaryView {
    schema_version: Option<String>,
    pinned_known_hosts_file: Option<String>,
    pinned_known_hosts_sha256: Option<String>,
    all_targets_pinned: Option<String>,
    all_targets_passwordless_sudo: Option<String>,
    target_count: Option<usize>,
    /// Raw `target_count` value as it appeared in the artifact, kept
    /// so the validator can disambiguate "key missing/invalid" from
    /// "key parsed to zero".
    target_count_raw: Option<String>,
    targets: Vec<CrossNetworkSshTrustTargetView>,
    /// Extra (non-required) keys carried through verbatim. Round-tripped
    /// by `into_key_value_map`.
    #[allow(dead_code)]
    extra: HashMap<String, String>,
}

#[derive(Debug, Clone, Default)]
struct CrossNetworkSshTrustTargetView {
    target: Option<String>,
    configured_transport: Option<String>,
    checked_candidates: Option<String>,
    matched_candidate: Option<String>,
    host_key_status: Option<String>,
    passwordless_sudo_status: Option<String>,
}

impl CrossNetworkSshTrustSummaryView {
    /// Populate the typed view from the raw key=value `HashMap`. Each
    /// required scalar is moved into its typed slot; per-target fields
    /// are pulled by `target[N].<field>` until `target_count` slots are
    /// filled. Anything left in the `HashMap` that wasn't consumed flows
    /// into `extra` so downstream walkers see forward-compatible keys.
    ///
    /// Empty strings are treated as `None` so the validator can emit
    /// the existing "must be a non-empty string" message uniformly for
    /// both "key missing" and "key present but blank".
    fn from_key_value(mut summary: HashMap<String, String>) -> Self {
        fn take_non_empty(map: &mut HashMap<String, String>, key: &str) -> Option<String> {
            map.remove(key)
                .and_then(|value| (!value.trim().is_empty()).then_some(value))
        }

        let schema_version = take_non_empty(&mut summary, "schema_version");
        let pinned_known_hosts_file = take_non_empty(&mut summary, "pinned_known_hosts_file");
        let pinned_known_hosts_sha256 = take_non_empty(&mut summary, "pinned_known_hosts_sha256");
        let all_targets_pinned = take_non_empty(&mut summary, "all_targets_pinned");
        let all_targets_passwordless_sudo =
            take_non_empty(&mut summary, "all_targets_passwordless_sudo");
        let target_count_raw = summary.remove("target_count");
        let target_count = target_count_raw
            .as_deref()
            .and_then(|value| value.trim().parse::<usize>().ok());

        let mut targets = Vec::new();
        if let Some(count) = target_count {
            for index in 0..count {
                let target_key = format!("target[{index}].target");
                let configured_transport_key = format!("target[{index}].configured_transport");
                let checked_candidates_key = format!("target[{index}].checked_candidates");
                let matched_candidate_key = format!("target[{index}].matched_candidate");
                let host_key_status_key = format!("target[{index}].host_key_status");
                let passwordless_sudo_status_key =
                    format!("target[{index}].passwordless_sudo_status");
                targets.push(CrossNetworkSshTrustTargetView {
                    target: take_non_empty(&mut summary, target_key.as_str()),
                    configured_transport: take_non_empty(
                        &mut summary,
                        configured_transport_key.as_str(),
                    ),
                    checked_candidates: take_non_empty(
                        &mut summary,
                        checked_candidates_key.as_str(),
                    ),
                    matched_candidate: take_non_empty(&mut summary, matched_candidate_key.as_str()),
                    host_key_status: take_non_empty(&mut summary, host_key_status_key.as_str()),
                    passwordless_sudo_status: take_non_empty(
                        &mut summary,
                        passwordless_sudo_status_key.as_str(),
                    ),
                });
            }
        }

        Self {
            schema_version,
            pinned_known_hosts_file,
            pinned_known_hosts_sha256,
            all_targets_pinned,
            all_targets_passwordless_sudo,
            target_count,
            target_count_raw,
            targets,
            extra: summary,
        }
    }

    /// Bridge the typed view back to a `HashMap<String, String>` for
    /// any downstream helper that still walks the SSH trust summary
    /// generically. Re-injects every typed scalar and every per-target
    /// scalar at its original key, so the round-tripped map is
    /// indistinguishable from the original parse modulo dropped
    /// blank/empty fields (which the typed view treats as `None`).
    /// Exercised by the typed-view round-trip test.
    #[allow(dead_code)]
    fn into_key_value_map(self) -> HashMap<String, String> {
        let mut m = self.extra;
        if let Some(value) = self.schema_version {
            m.insert("schema_version".to_owned(), value);
        }
        if let Some(value) = self.pinned_known_hosts_file {
            m.insert("pinned_known_hosts_file".to_owned(), value);
        }
        if let Some(value) = self.pinned_known_hosts_sha256 {
            m.insert("pinned_known_hosts_sha256".to_owned(), value);
        }
        if let Some(value) = self.all_targets_pinned {
            m.insert("all_targets_pinned".to_owned(), value);
        }
        if let Some(value) = self.all_targets_passwordless_sudo {
            m.insert("all_targets_passwordless_sudo".to_owned(), value);
        }
        if let Some(value) = self.target_count_raw {
            m.insert("target_count".to_owned(), value);
        } else if let Some(count) = self.target_count {
            m.insert("target_count".to_owned(), count.to_string());
        }
        for (index, target) in self.targets.into_iter().enumerate() {
            if let Some(value) = target.target {
                m.insert(format!("target[{index}].target"), value);
            }
            if let Some(value) = target.configured_transport {
                m.insert(format!("target[{index}].configured_transport"), value);
            }
            if let Some(value) = target.checked_candidates {
                m.insert(format!("target[{index}].checked_candidates"), value);
            }
            if let Some(value) = target.matched_candidate {
                m.insert(format!("target[{index}].matched_candidate"), value);
            }
            if let Some(value) = target.host_key_status {
                m.insert(format!("target[{index}].host_key_status"), value);
            }
            if let Some(value) = target.passwordless_sudo_status {
                m.insert(format!("target[{index}].passwordless_sudo_status"), value);
            }
        }
        m
    }
}

/// Test seam: the stage tests round-trip the summary the scenarios write
/// through the REAL validator instead of re-spelling its format.
#[cfg(test)]
pub(crate) fn validate_ssh_trust_summary_for_tests(path: &Path) -> Vec<String> {
    validate_ssh_trust_summary_artifact(path)
}

fn validate_ssh_trust_summary_artifact(path: &Path) -> Vec<String> {
    // X2: Phase A typed view migration. The SSH trust summary now
    // flows through `CrossNetworkSshTrustSummaryView::from_key_value`,
    // which pins every required scalar (top-level + per-target) into a
    // typed slot. The validator then drives every error message off
    // typed fields rather than raw HashMap key lookups.
    let mut problems = Vec::new();
    let summary = match parse_key_value_artifact(path) {
        Ok(summary) => summary,
        Err(err) => return vec![err],
    };
    let view = CrossNetworkSshTrustSummaryView::from_key_value(summary);

    if view.schema_version.as_deref() != Some("1") {
        problems.push(format!("{}: schema_version must equal 1", path.display()));
    }
    if view.pinned_known_hosts_file.is_none() {
        problems.push(format!(
            "{}: pinned_known_hosts_file must be a non-empty string",
            path.display()
        ));
    }
    if view.pinned_known_hosts_sha256.is_none() {
        problems.push(format!(
            "{}: pinned_known_hosts_sha256 must be a non-empty string",
            path.display()
        ));
    }
    if view
        .pinned_known_hosts_sha256
        .as_deref()
        .is_some_and(|value| {
            value.len() != 64
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    {
        problems.push(format!(
            "{}: pinned_known_hosts_sha256 must be a 64-character lowercase hex digest",
            path.display()
        ));
    }
    if view.all_targets_pinned.as_deref() != Some("true") {
        problems.push(format!(
            "{}: all_targets_pinned must equal true",
            path.display()
        ));
    }
    if view.all_targets_passwordless_sudo.as_deref() != Some("true") {
        problems.push(format!(
            "{}: all_targets_passwordless_sudo must equal true",
            path.display()
        ));
    }

    let Some(target_count) = view.target_count else {
        problems.push(format!(
            "{}: target_count must be a positive integer",
            path.display()
        ));
        return problems;
    };
    if target_count == 0 {
        problems.push(format!(
            "{}: target_count must be a positive integer",
            path.display()
        ));
    }

    for (index, target) in view.targets.iter().enumerate() {
        let target_key = format!("target[{index}].target");
        let checked_candidates_key = format!("target[{index}].checked_candidates");
        let matched_candidate_key = format!("target[{index}].matched_candidate");
        let host_key_status_key = format!("target[{index}].host_key_status");
        let passwordless_sudo_status_key = format!("target[{index}].passwordless_sudo_status");
        let configured_transport_key = format!("target[{index}].configured_transport");

        if target.checked_candidates.is_none() {
            problems.push(format!(
                "{}: {checked_candidates_key} must be a non-empty string",
                path.display()
            ));
        }
        if target.matched_candidate.is_none() {
            problems.push(format!(
                "{}: {matched_candidate_key} must be a non-empty string",
                path.display()
            ));
        }
        if target.target.is_none() {
            problems.push(format!(
                "{}: {target_key} must be a non-empty string",
                path.display()
            ));
        }
        if target.configured_transport.is_none() {
            problems.push(format!(
                "{}: {configured_transport_key} must be a non-empty string",
                path.display()
            ));
        }
        if target
            .configured_transport
            .as_deref()
            .is_some_and(|value| !matches!(value, "ssh" | "utm"))
        {
            problems.push(format!(
                "{}: {configured_transport_key} must equal ssh or utm",
                path.display()
            ));
        }
        if target.host_key_status.as_deref() != Some(CHECK_PASS) {
            problems.push(format!(
                "{}: {host_key_status_key} must equal pass",
                path.display()
            ));
        }
        if target.passwordless_sudo_status.as_deref() != Some(CHECK_PASS) {
            problems.push(format!(
                "{}: {passwordless_sudo_status_key} must equal pass",
                path.display()
            ));
        }
        if let (Some(checked_candidates), Some(matched_candidate)) = (
            target.checked_candidates.as_deref(),
            target.matched_candidate.as_deref(),
        ) {
            let matched = checked_candidates
                .split(',')
                .map(str::trim)
                .any(|candidate| candidate == matched_candidate);
            if !matched {
                problems.push(format!(
                    "{}: {matched_candidate_key} must appear in {checked_candidates_key}",
                    path.display()
                ));
            }
        }
    }

    problems
}

#[cfg(test)]
fn parse_json_object_file(path: &Path, label: &str) -> Result<Map<String, Value>, String> {
    let body = fs::read_to_string(path)
        .map_err(|err| format!("{}: read {label} failed: {err}", path.display()))?;
    let payload: Value = serde_json::from_str(&body)
        .map_err(|err| format!("{}: invalid {label} JSON ({err})", path.display()))?;
    payload
        .as_object()
        .cloned()
        .ok_or_else(|| format!("{}: {label} must be a JSON object", path.display()))
}

/// X2: Phase A typed view for the soak-monitor summary artifact. The
/// reviewed contract pins every required scalar with serde
/// required-field semantics, so missing fields and wrong-type fields
/// (e.g. a stringified counter) fail at deserialize with a precise
/// per-field error rather than silently flowing through
/// `as_u64()`/`as_str()` returning `None`.
///
/// All 18 required counters are typed `u64` and all 8 required status
/// strings are typed `String`. Cross-field invariants (sum of path
/// modes == samples, end >= start, `direct_remote_exit_ready == pass`,
/// etc.) are still enforced by `validate_soak_monitor_summary_artifact`
/// using the typed fields directly.
///
/// Any extra keys in the artifact ride through `#[serde(flatten)]
/// extra` and `into_value_map` re-injects the typed fields so any
/// downstream Map walker keeps working.
#[derive(Debug, Clone, serde::Deserialize)]
struct CrossNetworkSoakMonitorSummaryView {
    samples: u64,
    failing_samples: u64,
    max_consecutive_failures_observed: u64,
    elapsed_secs: u64,
    required_soak_duration_secs: u64,
    direct_samples: u64,
    relay_samples: u64,
    fail_closed_samples: u64,
    other_path_samples: u64,
    path_transition_count: u64,
    status_mismatch_samples: u64,
    route_mismatch_samples: u64,
    endpoint_mismatch_samples: u64,
    dns_alarm_bad_samples: u64,
    transport_identity_failures: u64,
    endpoint_change_events_start: u64,
    endpoint_change_events_end: u64,
    endpoint_change_events_delta: u64,
    direct_remote_exit_ready: String,
    post_soak_bypass_ready: String,
    no_plaintext_passphrase_files: String,
    first_non_direct_reason: String,
    first_failure_reason: String,
    last_path_mode: String,
    last_path_reason: String,
    long_soak_stable: String,
    // Extra (non-required) keys ride through `#[serde(flatten)]` so the
    // soak summary may evolve forward-compatibly. The current
    // validator drives every assertion from the typed fields above, so
    // `extra` is observed only by tests via `into_value_map`.
    #[allow(dead_code)]
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl CrossNetworkSoakMonitorSummaryView {
    /// Bridge the typed view back to a `Map<String, Value>` for any
    /// downstream helper that still walks the soak monitor summary
    /// generically. Re-injects every typed field so callers observe the
    /// full artifact shape. Exercised by the typed-view round-trip test.
    #[allow(dead_code)]
    fn into_value_map(self) -> Map<String, Value> {
        let mut m = self.extra;
        m.insert("samples".to_owned(), Value::Number(self.samples.into()));
        m.insert(
            "failing_samples".to_owned(),
            Value::Number(self.failing_samples.into()),
        );
        m.insert(
            "max_consecutive_failures_observed".to_owned(),
            Value::Number(self.max_consecutive_failures_observed.into()),
        );
        m.insert(
            "elapsed_secs".to_owned(),
            Value::Number(self.elapsed_secs.into()),
        );
        m.insert(
            "required_soak_duration_secs".to_owned(),
            Value::Number(self.required_soak_duration_secs.into()),
        );
        m.insert(
            "direct_samples".to_owned(),
            Value::Number(self.direct_samples.into()),
        );
        m.insert(
            "relay_samples".to_owned(),
            Value::Number(self.relay_samples.into()),
        );
        m.insert(
            "fail_closed_samples".to_owned(),
            Value::Number(self.fail_closed_samples.into()),
        );
        m.insert(
            "other_path_samples".to_owned(),
            Value::Number(self.other_path_samples.into()),
        );
        m.insert(
            "path_transition_count".to_owned(),
            Value::Number(self.path_transition_count.into()),
        );
        m.insert(
            "status_mismatch_samples".to_owned(),
            Value::Number(self.status_mismatch_samples.into()),
        );
        m.insert(
            "route_mismatch_samples".to_owned(),
            Value::Number(self.route_mismatch_samples.into()),
        );
        m.insert(
            "endpoint_mismatch_samples".to_owned(),
            Value::Number(self.endpoint_mismatch_samples.into()),
        );
        m.insert(
            "dns_alarm_bad_samples".to_owned(),
            Value::Number(self.dns_alarm_bad_samples.into()),
        );
        m.insert(
            "transport_identity_failures".to_owned(),
            Value::Number(self.transport_identity_failures.into()),
        );
        m.insert(
            "endpoint_change_events_start".to_owned(),
            Value::Number(self.endpoint_change_events_start.into()),
        );
        m.insert(
            "endpoint_change_events_end".to_owned(),
            Value::Number(self.endpoint_change_events_end.into()),
        );
        m.insert(
            "endpoint_change_events_delta".to_owned(),
            Value::Number(self.endpoint_change_events_delta.into()),
        );
        m.insert(
            "direct_remote_exit_ready".to_owned(),
            Value::String(self.direct_remote_exit_ready),
        );
        m.insert(
            "post_soak_bypass_ready".to_owned(),
            Value::String(self.post_soak_bypass_ready),
        );
        m.insert(
            "no_plaintext_passphrase_files".to_owned(),
            Value::String(self.no_plaintext_passphrase_files),
        );
        m.insert(
            "first_non_direct_reason".to_owned(),
            Value::String(self.first_non_direct_reason),
        );
        m.insert(
            "first_failure_reason".to_owned(),
            Value::String(self.first_failure_reason),
        );
        m.insert(
            "last_path_mode".to_owned(),
            Value::String(self.last_path_mode),
        );
        m.insert(
            "last_path_reason".to_owned(),
            Value::String(self.last_path_reason),
        );
        m.insert(
            "long_soak_stable".to_owned(),
            Value::String(self.long_soak_stable),
        );
        m
    }
}

fn validate_soak_monitor_summary_artifact(path: &Path) -> Vec<String> {
    // X2: Phase A typed view migration. The soak monitor summary now
    // parses through `CrossNetworkSoakMonitorSummaryView`, which pins
    // every required counter and status with serde required-field
    // semantics. A missing or wrong-type required field fails here at
    // deserialize with a precise error rather than falling through to
    // many follow-up "must be ..." problems from `as_u64()`/`as_str()`
    // returning `None`.
    let body = match fs::read_to_string(path) {
        Ok(body) => body,
        Err(err) => {
            return vec![format!(
                "{}: read soak monitor summary failed: {err}",
                path.display()
            )];
        }
    };
    let typed: CrossNetworkSoakMonitorSummaryView = match serde_json::from_str(&body) {
        Ok(view) => view,
        Err(err) => {
            return vec![format!(
                "{}: invalid soak monitor summary ({err})",
                path.display()
            )];
        }
    };

    let mut problems = Vec::new();

    if typed.direct_samples
        + typed.relay_samples
        + typed.fail_closed_samples
        + typed.other_path_samples
        != typed.samples
    {
        problems.push(format!(
            "{}: direct/relay/fail_closed/other sample counts must sum to samples",
            path.display()
        ));
    }
    if typed.endpoint_change_events_end < typed.endpoint_change_events_start {
        problems.push(format!(
            "{}: endpoint_change_events_end must be >= endpoint_change_events_start",
            path.display()
        ));
    }
    if typed
        .endpoint_change_events_end
        .saturating_sub(typed.endpoint_change_events_start)
        != typed.endpoint_change_events_delta
    {
        problems.push(format!(
            "{}: endpoint_change_events_delta must equal end-start",
            path.display()
        ));
    }

    if typed.elapsed_secs < typed.required_soak_duration_secs {
        problems.push(format!(
            "{}: elapsed_secs must be >= required_soak_duration_secs",
            path.display()
        ));
    }
    if typed.direct_remote_exit_ready != CHECK_PASS {
        problems.push(format!(
            "{}: direct_remote_exit_ready must equal pass",
            path.display()
        ));
    }
    if typed.post_soak_bypass_ready != CHECK_PASS {
        problems.push(format!(
            "{}: post_soak_bypass_ready must equal pass",
            path.display()
        ));
    }
    if typed.no_plaintext_passphrase_files != CHECK_PASS {
        problems.push(format!(
            "{}: no_plaintext_passphrase_files must equal pass",
            path.display()
        ));
    }
    if typed.long_soak_stable != CHECK_PASS {
        problems.push(format!(
            "{}: long_soak_stable must equal pass",
            path.display()
        ));
    }
    if typed.direct_samples != typed.samples {
        problems.push(format!(
            "{}: direct_samples must equal samples for authoritative direct-path soak evidence",
            path.display()
        ));
    }
    for (field, value) in [
        ("relay_samples", typed.relay_samples),
        ("fail_closed_samples", typed.fail_closed_samples),
        ("other_path_samples", typed.other_path_samples),
        ("path_transition_count", typed.path_transition_count),
        ("status_mismatch_samples", typed.status_mismatch_samples),
        ("route_mismatch_samples", typed.route_mismatch_samples),
        ("endpoint_mismatch_samples", typed.endpoint_mismatch_samples),
        ("dns_alarm_bad_samples", typed.dns_alarm_bad_samples),
        (
            "transport_identity_failures",
            typed.transport_identity_failures,
        ),
        ("failing_samples", typed.failing_samples),
        (
            "max_consecutive_failures_observed",
            typed.max_consecutive_failures_observed,
        ),
    ] {
        if value != 0 {
            problems.push(format!(
                "{}: {field} must equal 0 for authoritative direct-path soak evidence",
                path.display()
            ));
        }
    }
    if typed.first_non_direct_reason != "none" {
        problems.push(format!(
            "{}: first_non_direct_reason must equal none for authoritative direct-path soak evidence",
            path.display()
        ));
    }
    if typed.first_failure_reason != "none" {
        problems.push(format!(
            "{}: first_failure_reason must equal none for authoritative direct-path soak evidence",
            path.display()
        ));
    }
    if typed.last_path_mode != "direct_active" {
        problems.push(format!(
            "{}: last_path_mode must equal direct_active",
            path.display()
        ));
    }
    let trimmed_reason = typed.last_path_reason.trim();
    if trimmed_reason.is_empty() || trimmed_reason == "none" {
        problems.push(format!(
            "{}: last_path_reason must be a non-empty direct-path reason",
            path.display()
        ));
    }

    problems
}

/// X2: Phase A typed view for the top-level cross-network report
/// payload. Pins the required top-level scalars with serde typed
/// semantics (wrong-type values like a stringified `schema_version`
/// or numeric `git_commit` fail at deserialize with a precise
/// per-field error) while preserving the legacy "missing field
/// produces a domain-specific problem string" behaviour for fields
/// that the existing walker tolerates by `unwrap_or_default()`.
///
/// Nested sections (`participants`, `network_context`, `checks`,
/// `path_evidence`) and artifact lists (`source_artifacts`,
/// `log_artifacts`) keep their `Map<String, Value>` / `Vec<Value>`
/// shapes here. The downstream helpers (`artifact_list_has_basename`,
/// `path_evidence_from_*`, `resolve_artifact_by_basename`,
/// `value_as_non_empty_string`) still walk those sections directly,
/// which keeps this slice behaviour-preserving while pinning the
/// outermost shape.
///
/// Any extra keys ride through `#[serde(flatten)] extra` and
/// `into_value_map` re-injects the typed fields so any downstream
/// Map walker keeps working.
#[derive(Debug, Clone, serde::Deserialize)]
struct CrossNetworkReportPayloadView {
    /// `suite` is the only field that MUST be present at the type
    /// level — every caller pathway through `validate_report_payload`
    /// supplies it, and the function's first action is to dispatch on
    /// it. Missing or wrong-type here fails at deserialize with a
    /// precise serde error rather than the legacy
    /// `unwrap_or_default()` -> `unknown suite ""` shape.
    suite: String,
    /// Remaining top-level scalars stay `Option<T>` so that a missing
    /// key continues to surface the legacy domain-specific problem
    /// string (e.g. `git_commit must be a 40-character lowercase
    /// hex commit id`) rather than a parse error. Wrong-type values
    /// still fail at deserialize because `Option<T>` rejects type
    /// mismatches.
    #[serde(default)]
    schema_version: Option<i64>,
    #[serde(default)]
    phase: Option<String>,
    #[serde(default)]
    evidence_mode: Option<String>,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    captured_at_unix: Option<u64>,
    #[serde(default)]
    git_commit: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    failure_summary: Option<String>,
    /// Nested objects and arrays stay raw so behaviour-preserving
    /// helpers continue to walk them as before. The typed view only
    /// guarantees the SHAPE (object vs not, array vs not) — content
    /// validation still runs in `validate_report_payload`.
    #[serde(default)]
    participants: Option<Map<String, Value>>,
    #[serde(default)]
    network_context: Option<Map<String, Value>>,
    #[serde(default)]
    checks: Option<Map<String, Value>>,
    #[serde(default)]
    path_evidence: Option<Map<String, Value>>,
    #[serde(default)]
    source_artifacts: Option<Vec<Value>>,
    #[serde(default)]
    log_artifacts: Option<Vec<Value>>,
    #[allow(dead_code)]
    #[serde(flatten)]
    extra: Map<String, Value>,
}

/// X2: typed view over the `path_evidence` block inside a cross-
/// network report payload. The 15 typed slots correspond to every
/// `.get("...")` call the `validate_report_payload` walker makes
/// against `path_evidence`; the `extra` flatten preserves any
/// additional fields a future suite or reporter shape might add
/// (forward-compat).
///
/// Field-shape rules:
/// * String fields use `Option<String>`. A missing field deserialises
///   to `None`; a present-but-empty string deserialises to
///   `Some(String::new())`. The walker's call sites apply the
///   `non_empty_trimmed_string` helper to fold empty/whitespace
///   strings back to `None` (parity with the legacy
///   `value_as_non_empty_string` helper).
/// * Numeric/bool fields use `Option<u64>` / `Option<bool>`. A
///   wrong-type value (e.g. string in a u64 slot) surfaces as a
///   serde deserialisation error and the walker falls back to the
///   legacy untyped walk for that `path_evidence` block, so a bad
///   incoming report keeps producing the same domain-specific
///   problem strings it always did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(default)]
struct CrossNetworkPathEvidenceView {
    pub path_mode: Option<String>,
    pub path_reason: Option<String>,
    pub path_programmed_mode: Option<String>,
    pub path_live_proven: Option<bool>,
    pub path_latest_live_handshake_unix: Option<u64>,
    pub relay_session_state: Option<String>,
    pub traversal_alarm_state: Option<String>,
    pub traversal_alarm_reason: Option<String>,
    pub dns_alarm_state: Option<String>,
    pub dns_alarm_reason: Option<String>,
    pub traversal_error: Option<String>,
    pub transport_socket_identity_state: Option<String>,
    pub transport_socket_identity_error: Option<String>,
    pub transport_socket_identity_label: Option<String>,
    pub transport_socket_identity_local_addr: Option<String>,
    #[allow(dead_code)]
    #[serde(flatten)]
    extra: Map<String, Value>,
}

/// Fold an `Option<String>` from a typed-view slot through the same
/// empty/whitespace filter the legacy `value_as_non_empty_string`
/// helper applied. Returns `Some(trimmed)` only when the value is
/// present and contains non-whitespace.
fn non_empty_trimmed_string(opt: &Option<String>) -> Option<String> {
    opt.as_deref().and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_owned())
        }
    })
}

impl CrossNetworkReportPayloadView {
    /// Bridge the typed view back to a `Map<String, Value>` for any
    /// downstream helper that still walks the payload generically.
    /// Re-injects every typed field so callers observe the full
    /// payload shape. Exercised by the typed-view round-trip test.
    #[allow(dead_code)]
    fn into_value_map(self) -> Map<String, Value> {
        let mut m = self.extra;
        m.insert("suite".to_owned(), Value::String(self.suite));
        if let Some(v) = self.schema_version {
            m.insert("schema_version".to_owned(), Value::Number(v.into()));
        }
        if let Some(v) = self.phase {
            m.insert("phase".to_owned(), Value::String(v));
        }
        if let Some(v) = self.evidence_mode {
            m.insert("evidence_mode".to_owned(), Value::String(v));
        }
        if let Some(v) = self.environment {
            m.insert("environment".to_owned(), Value::String(v));
        }
        if let Some(v) = self.captured_at_unix {
            m.insert("captured_at_unix".to_owned(), Value::Number(v.into()));
        }
        if let Some(v) = self.git_commit {
            m.insert("git_commit".to_owned(), Value::String(v));
        }
        if let Some(v) = self.status {
            m.insert("status".to_owned(), Value::String(v));
        }
        if let Some(v) = self.failure_summary {
            m.insert("failure_summary".to_owned(), Value::String(v));
        }
        if let Some(v) = self.participants {
            m.insert("participants".to_owned(), Value::Object(v));
        }
        if let Some(v) = self.network_context {
            m.insert("network_context".to_owned(), Value::Object(v));
        }
        if let Some(v) = self.checks {
            m.insert("checks".to_owned(), Value::Object(v));
        }
        if let Some(v) = self.path_evidence {
            m.insert("path_evidence".to_owned(), Value::Object(v));
        }
        if let Some(v) = self.source_artifacts {
            m.insert("source_artifacts".to_owned(), Value::Array(v));
        }
        if let Some(v) = self.log_artifacts {
            m.insert("log_artifacts".to_owned(), Value::Array(v));
        }
        m
    }
}

fn validate_report_payload(
    report_path: &Path,
    payload: &Value,
    max_evidence_age_seconds: Option<u64>,
    now_unix_override: Option<u64>,
) -> Vec<String> {
    // X2: Phase A typed view migration. The report payload now parses
    // through `CrossNetworkReportPayloadView`, which pins the
    // outermost shape (object-ness, scalar types, nested object/array
    // shapes). Wrong-type values fail at deserialize with a precise
    // per-field serde error rather than silently flowing through
    // `as_str()`/`as_u64()` returning `None`. Missing optional
    // top-level scalars keep the legacy domain-specific problem
    // string for parity with the prior `Value`-walk behaviour.
    let mut problems = Vec::new();
    if !payload.is_object() {
        return vec![format!(
            "{}: report must be a JSON object",
            report_path.display()
        )];
    }
    let typed: CrossNetworkReportPayloadView = match serde_json::from_value(payload.clone()) {
        Ok(view) => view,
        Err(err) => {
            return vec![format!(
                "{}: invalid report payload ({err})",
                report_path.display()
            )];
        }
    };

    let suite = typed.suite.as_str();
    let Some(spec) = report_spec_by_suite(suite) else {
        let known = REPORT_SPECS
            .iter()
            .map(|entry| entry.suite)
            .collect::<Vec<_>>()
            .join(", ");
        return vec![format!(
            "{}: unknown suite {suite:?}; expected one of {known}",
            report_path.display()
        )];
    };

    if let Some(filename) = report_path.file_name().and_then(|value| value.to_str())
        && let Some(expected) = report_spec_by_filename(filename)
        && expected.suite != spec.suite
    {
        problems.push(format!(
            "filename {filename:?} does not match suite {:?}",
            spec.suite
        ));
    }

    if typed.schema_version != Some(SCHEMA_VERSION) {
        problems.push(format!("schema_version must equal {SCHEMA_VERSION}"));
    }
    if typed.phase.as_deref() != Some(PHASE_NAME) {
        problems.push(format!("phase must equal {PHASE_NAME:?}"));
    }
    if typed.evidence_mode.as_deref() != Some(EVIDENCE_MODE) {
        problems.push(format!("evidence_mode must equal {EVIDENCE_MODE:?}"));
    }

    if typed
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .is_none()
    {
        problems.push("environment must be a non-empty string".to_owned());
    }

    let captured_at_unix = typed.captured_at_unix.filter(|value| *value > 0);
    let now_unix = now_unix_override.unwrap_or_else(unix_now);
    match captured_at_unix {
        Some(captured) => {
            if captured > now_unix.saturating_add(300) {
                problems.push("captured_at_unix is too far in the future".to_owned());
            }
            if let Some(max_age) = max_evidence_age_seconds
                && now_unix.saturating_sub(captured) > max_age
            {
                problems.push("captured_at_unix is stale".to_owned());
            }
        }
        None => problems.push("captured_at_unix must be a positive integer".to_owned()),
    }

    let git_commit = typed.git_commit.as_deref().unwrap_or_default();
    if !is_lower_hex_commit(git_commit) {
        problems.push("git_commit must be a 40-character lowercase hex commit id".to_owned());
    }

    let status = typed.status.as_deref().unwrap_or_default();
    if status != CHECK_PASS && status != CHECK_FAIL {
        problems.push("status must be 'pass' or 'fail'".to_owned());
    }

    match typed.participants.as_ref() {
        Some(participants) => {
            for field in spec.required_participants {
                if value_as_non_empty_string(participants.get(*field)).is_none() {
                    problems.push(format!("participants.{field} must be a non-empty string"));
                }
            }
        }
        None => problems.push("participants must be an object".to_owned()),
    }

    match typed.network_context.as_ref() {
        Some(network_context) => {
            for field in spec.required_network_fields {
                if value_as_non_empty_string(network_context.get(*field)).is_none() {
                    problems.push(format!(
                        "network_context.{field} must be a non-empty string"
                    ));
                }
            }
            let client_network_id =
                value_as_non_empty_string(network_context.get("client_network_id"));
            let exit_network_id = value_as_non_empty_string(network_context.get("exit_network_id"));
            if let (Some(client), Some(exit)) = (client_network_id, exit_network_id)
                && client == exit
            {
                problems.push("client_network_id and exit_network_id must differ".to_owned());
            }
        }
        None => problems.push("network_context must be an object".to_owned()),
    }

    let report_dir = report_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let repo_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    for (field_name, entries_opt) in [
        ("source_artifacts", typed.source_artifacts.as_deref()),
        ("log_artifacts", typed.log_artifacts.as_deref()),
    ] {
        match entries_opt {
            Some(entries) if !entries.is_empty() => {
                for entry in entries {
                    let Some(raw_path) = entry.as_str() else {
                        problems.push(format!("{field_name} contains an invalid path entry"));
                        continue;
                    };
                    if raw_path.trim().is_empty() {
                        problems.push(format!("{field_name} contains an invalid path entry"));
                        continue;
                    }
                    if raw_path
                        .chars()
                        .any(|value| matches!(value, '\n' | '\r' | '\t'))
                    {
                        problems.push(format!(
                            "{field_name} contains control characters in path entry"
                        ));
                        continue;
                    }
                    let artifact_path = resolve_artifact_path(report_path, raw_path);
                    if !artifact_path.exists() {
                        problems.push(format!("{field_name} path does not exist: {raw_path}"));
                        continue;
                    }
                    match fs::symlink_metadata(&artifact_path) {
                        Ok(metadata) => {
                            if metadata.file_type().is_symlink() {
                                problems.push(format!(
                                    "{field_name} path must not be a symlink: {raw_path}"
                                ));
                                continue;
                            }
                            if !metadata.file_type().is_file() {
                                problems.push(format!(
                                    "{field_name} path must be a regular file: {raw_path}"
                                ));
                                continue;
                            }
                        }
                        Err(err) => {
                            problems.push(format!(
                                "{field_name} path metadata check failed ({raw_path}): {err}"
                            ));
                            continue;
                        }
                    }
                    if !path_is_within(&artifact_path, &report_dir)
                        && !path_is_within(&artifact_path, &repo_root)
                    {
                        problems.push(format!(
                            "{field_name} path must stay within report directory or repository root: {raw_path}"
                        ));
                    }
                }
            }
            _ => problems.push(format!("{field_name} must be a non-empty list")),
        }
    }

    let checks = typed.checks.as_ref();
    match checks {
        Some(check_map) => {
            for check_name in spec.required_checks {
                let value = check_map
                    .get(*check_name)
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if value != CHECK_PASS && value != CHECK_FAIL {
                    problems.push(format!(
                        "checks.{check_name} must be one of [\"fail\", \"pass\"], got {value:?}"
                    ));
                }
            }
        }
        None => problems.push("checks must be an object".to_owned()),
    }

    let failure_summary = typed.failure_summary.clone().unwrap_or_default();
    if status == CHECK_PASS {
        // A pass under a NAT label needs the judged witness of that NAT. The
        // label alone was accepted before, whatever the lab had applied.
        if let Some(network_context) = typed.network_context.as_ref() {
            problems.extend(crate::ops_cross_network_nat_witness::nat_witness_problems(
                spec.suite,
                network_context,
            ));
        }
        if let Some(check_map) = checks {
            let failing = spec
                .required_checks
                .iter()
                .filter(|name| check_map.get(**name).and_then(Value::as_str) != Some(CHECK_PASS))
                .copied()
                .collect::<Vec<_>>();
            if !failing.is_empty() {
                problems.push(format!(
                    "status=pass requires all required checks to pass; failing checks: {}",
                    failing.join(", ")
                ));
            }
        }
        if !failure_summary.trim().is_empty() {
            problems.push("failure_summary must be absent or empty when status=pass".to_owned());
        }
    } else if status == CHECK_FAIL {
        if failure_summary.trim().is_empty() {
            problems.push("failure_summary must be non-empty when status=fail".to_owned());
        }
        if let Some(check_map) = checks {
            let all_required_checks_pass = spec
                .required_checks
                .iter()
                .all(|name| check_map.get(*name).and_then(Value::as_str) == Some(CHECK_PASS));
            if all_required_checks_pass {
                problems
                    .push("status=fail requires at least one required check to fail".to_owned());
            }
        }
    }

    let path_evidence = typed.path_evidence.as_ref();
    let requires_live_path_evidence =
        status == CHECK_PASS && !matches!(spec.suite, "cross_network_traversal_adversarial");
    if requires_live_path_evidence && path_evidence.is_none() {
        problems.push("path_evidence must be present for pass reports".to_owned());
    }
    if let Some(path_evidence) = path_evidence {
        // X2: deserialise the path_evidence map once into the typed
        // view. If the deserialise fails (a wrong-type field
        // anywhere in the block), fall back to the legacy untyped
        // walk so the validator still surfaces the same per-field
        // problem strings instead of cascading "missing" failures
        // across the whole block.
        let typed_path_evidence: Option<CrossNetworkPathEvidenceView> =
            serde_json::from_value(Value::Object(path_evidence.clone())).ok();
        let (
            path_mode,
            path_reason,
            path_programmed_mode,
            path_live_proven,
            path_latest_live_handshake_unix,
            relay_session_state,
            traversal_alarm_state,
            traversal_alarm_reason,
            dns_alarm_state,
            dns_alarm_reason,
            traversal_error,
            transport_socket_identity_state,
            transport_socket_identity_error,
            transport_socket_identity_label,
            transport_socket_identity_local_addr,
        ) = if let Some(view) = typed_path_evidence.as_ref() {
            (
                non_empty_trimmed_string(&view.path_mode),
                non_empty_trimmed_string(&view.path_reason),
                non_empty_trimmed_string(&view.path_programmed_mode),
                view.path_live_proven,
                view.path_latest_live_handshake_unix
                    .filter(|value| *value > 0),
                non_empty_trimmed_string(&view.relay_session_state),
                non_empty_trimmed_string(&view.traversal_alarm_state),
                non_empty_trimmed_string(&view.traversal_alarm_reason),
                non_empty_trimmed_string(&view.dns_alarm_state),
                non_empty_trimmed_string(&view.dns_alarm_reason),
                non_empty_trimmed_string(&view.traversal_error),
                non_empty_trimmed_string(&view.transport_socket_identity_state),
                non_empty_trimmed_string(&view.transport_socket_identity_error),
                non_empty_trimmed_string(&view.transport_socket_identity_label),
                non_empty_trimmed_string(&view.transport_socket_identity_local_addr),
            )
        } else {
            (
                value_as_non_empty_string(path_evidence.get("path_mode")),
                value_as_non_empty_string(path_evidence.get("path_reason")),
                value_as_non_empty_string(path_evidence.get("path_programmed_mode")),
                path_evidence
                    .get("path_live_proven")
                    .and_then(Value::as_bool),
                path_evidence
                    .get("path_latest_live_handshake_unix")
                    .and_then(Value::as_u64)
                    .filter(|value| *value > 0),
                value_as_non_empty_string(path_evidence.get("relay_session_state")),
                value_as_non_empty_string(path_evidence.get("traversal_alarm_state")),
                value_as_non_empty_string(path_evidence.get("traversal_alarm_reason")),
                value_as_non_empty_string(path_evidence.get("dns_alarm_state")),
                value_as_non_empty_string(path_evidence.get("dns_alarm_reason")),
                value_as_non_empty_string(path_evidence.get("traversal_error")),
                value_as_non_empty_string(path_evidence.get("transport_socket_identity_state")),
                value_as_non_empty_string(path_evidence.get("transport_socket_identity_error")),
                value_as_non_empty_string(path_evidence.get("transport_socket_identity_label")),
                value_as_non_empty_string(
                    path_evidence.get("transport_socket_identity_local_addr"),
                ),
            )
        };

        if requires_live_path_evidence {
            if path_mode.is_none() {
                problems.push("path_evidence.path_mode must be a non-empty string".to_owned());
            }
            if path_reason.is_none() {
                problems.push("path_evidence.path_reason must be a non-empty string".to_owned());
            }
            if path_programmed_mode.is_none() {
                problems.push(
                    "path_evidence.path_programmed_mode must be a non-empty string".to_owned(),
                );
            }
            if path_live_proven != Some(true) {
                problems.push("path_evidence.path_live_proven must be true".to_owned());
            }
            if path_latest_live_handshake_unix.is_none() {
                problems.push(
                    "path_evidence.path_latest_live_handshake_unix must be a positive integer"
                        .to_owned(),
                );
            }
            if transport_socket_identity_state.as_deref()
                != Some("authoritative_backend_shared_transport")
            {
                problems.push(
                    "path_evidence.transport_socket_identity_state must equal authoritative_backend_shared_transport for pass reports".to_owned(),
                );
            }
            if transport_socket_identity_error.as_deref() != Some("none") {
                problems.push(
                    "path_evidence.transport_socket_identity_error must equal none for pass reports".to_owned(),
                );
            }
            if transport_socket_identity_label
                .as_deref()
                .is_none_or(|value| value == "none")
            {
                problems.push(
                    "path_evidence.transport_socket_identity_label must be a non-empty backend identity label".to_owned(),
                );
            }
            if transport_socket_identity_local_addr
                .as_deref()
                .is_none_or(|value| value == "none")
            {
                problems.push(
                    "path_evidence.transport_socket_identity_local_addr must be a non-empty backend local address".to_owned(),
                );
            }
            // These gates decide whether a cross-network run may be recorded
            // as a PASS. They used `is_some_and`, so an ABSENT field satisfied
            // its gate — fail-open on a trust-reporting surface, which §10.4
            // forbids: absence of evidence was read as evidence of absence.
            //
            // The four alarm fields below are emitted by BOTH `rustynet
            // netcheck` and `rustynet status`, so requiring their presence
            // cannot break any producer. `transport_socket_identity_local_addr`
            // above already has this shape.
            require_pass_gate_field(
                &mut problems,
                "traversal_alarm_state",
                traversal_alarm_state.as_deref(),
                |value| matches!(value, "critical" | "error" | "missing"),
                "path_evidence.traversal_alarm_state must not be critical|error|missing for pass reports",
            );
            require_pass_gate_field(
                &mut problems,
                "dns_alarm_state",
                dns_alarm_state.as_deref(),
                |value| matches!(value, "critical" | "error" | "missing"),
                "path_evidence.dns_alarm_state must not be critical|error|missing for pass reports",
            );
            require_pass_gate_field(
                &mut problems,
                "traversal_alarm_reason",
                traversal_alarm_reason.as_deref(),
                |value| value != "none",
                "path_evidence.traversal_alarm_reason must equal none for pass reports",
            );
            require_pass_gate_field(
                &mut problems,
                "dns_alarm_reason",
                dns_alarm_reason.as_deref(),
                |value| value != "none",
                "path_evidence.dns_alarm_reason must equal none for pass reports",
            );

            // `traversal_error` deliberately KEEPS the absence-tolerant shape,
            // and the reason is a real producer rather than caution.
            //
            // It is emitted by `netcheck` only — it is not on the `status`
            // line. Three of the four suites feed this validator
            // `rustynet netcheck` output, but the soak suite feeds
            // `rustynet status`
            // (live_linux_cross_network_remote_exit_soak_test.sh, via
            // `live_lab_status`). Requiring presence here would make that
            // suite permanently un-passable — its report would never be
            // written, and `collect_report_paths` requires it for readiness.
            // Turning a real green run into a hard generation error is a worse
            // outcome than the gap it would close.
            //
            // RESIDUAL, stated rather than hidden: a netcheck line truncated
            // between field 62 (`dns_alarm_reason`) and field 68
            // (`traversal_error`) still satisfies this one gate by absence.
            // The four gates above catch every truncation earlier than 62.
            // Closing this properly needs the producer recorded on the
            // evidence, or the soak suite switched to `netcheck` and proven in
            // the lab — neither belongs in a validator-only change.
            if traversal_error
                .as_deref()
                .is_some_and(|value| value != "none")
            {
                problems.push(
                    "path_evidence.traversal_error must equal none for pass reports".to_owned(),
                );
            }
        }

        if let Some(path_mode) = path_mode.as_deref() {
            if requires_live_path_evidence && path_mode.ends_with("_programmed") {
                problems.push(
                    "path_evidence.path_mode must represent a live path, not a programmed path"
                        .to_owned(),
                );
            }
            match spec.suite {
                "cross_network_direct_remote_exit" if status == CHECK_PASS => {
                    if path_mode != "direct_active" {
                        problems.push(
                            "direct remote-exit pass reports require path_evidence.path_mode=direct_active".to_owned(),
                        );
                    }
                }
                "cross_network_relay_remote_exit" if status == CHECK_PASS => {
                    if path_mode != "relay_active" {
                        problems.push(
                            "relay remote-exit pass reports require path_evidence.path_mode=relay_active".to_owned(),
                        );
                    }
                    if relay_session_state.as_deref() != Some("live") {
                        problems.push(
                            "relay remote-exit pass reports require path_evidence.relay_session_state=live".to_owned(),
                        );
                    }
                }
                "cross_network_failback_roaming"
                    if status == CHECK_PASS && path_mode != "direct_active" =>
                {
                    problems.push(
                        "failback pass reports require path_evidence.path_mode=direct_active"
                            .to_owned(),
                    );
                }
                _ => {}
            }
        }
    }

    if status == CHECK_PASS {
        if let Some(entries) = typed.source_artifacts.as_deref() {
            for basename in spec.required_pass_source_artifacts {
                if !artifact_list_has_basename(entries, basename) {
                    problems.push(format!(
                        "source_artifacts must include measured evidence file {basename:?}"
                    ));
                }
            }
            for basename in spec
                .required_pass_source_artifacts
                .iter()
                .copied()
                .filter(|basename| basename.ends_with("_ssh_trust_summary.txt"))
            {
                match resolve_artifact_by_basename(report_path, entries, basename) {
                    Ok(Some(path)) => {
                        problems.extend(validate_ssh_trust_summary_artifact(path.as_path()));
                    }
                    Ok(None) => {}
                    Err(err) => problems.push(err),
                }
            }
            if spec.suite == "cross_network_remote_exit_soak" {
                match resolve_artifact_by_basename(
                    report_path,
                    entries,
                    "cross_network_remote_exit_soak_monitor_summary.json",
                ) {
                    Ok(Some(path)) => {
                        problems.extend(validate_soak_monitor_summary_artifact(path.as_path()));
                    }
                    Ok(None) => {}
                    Err(err) => problems.push(err),
                }
            }
        }
        if let Some(entries) = typed.log_artifacts.as_deref() {
            for basename in spec.required_pass_log_artifacts {
                if !artifact_list_has_basename(entries, basename) {
                    problems.push(format!(
                        "log_artifacts must include measured evidence file {basename:?}"
                    ));
                }
            }
        }
    }

    problems
        .into_iter()
        .map(|problem| format!("{}: {problem}", report_path.display()))
        .collect()
}

fn collect_report_paths(
    reports: &[PathBuf],
    artifact_dir: Option<PathBuf>,
) -> Result<Vec<PathBuf>, String> {
    if !reports.is_empty() {
        let mut out = Vec::with_capacity(reports.len());
        for path in reports {
            out.push(resolve_path(path)?);
        }
        return Ok(out);
    }
    let base_dir = match artifact_dir {
        Some(path) => resolve_path(&path)?,
        None => resolve_path(Path::new(DEFAULT_ARTIFACT_DIR))?,
    };
    let mut out = Vec::with_capacity(REPORT_SPECS.len());
    for spec in REPORT_SPECS {
        out.push(base_dir.join(spec.filename));
    }
    Ok(out)
}

fn parse_report_payload(path: &Path) -> Result<Value, String> {
    let body = fs::read_to_string(path)
        .map_err(|err| format!("{}: read report failed: {err}", path.display()))?;
    let payload: Value = serde_json::from_str(&body)
        .map_err(|err| format!("{}: invalid JSON ({err})", path.display()))?;
    if !payload.is_object() {
        return Err(format!("{}: report must be a JSON object", path.display()));
    }
    Ok(payload)
}

fn markdown_for_schema_validation(report_paths: &[PathBuf], errors: &[String]) -> String {
    let mut lines = vec![
        "# Cross-Network Remote Exit Report Validation".to_owned(),
        String::new(),
        "## Reports".to_owned(),
        String::new(),
    ];
    for path in report_paths {
        lines.push(format!("- `{}`", path.display()));
    }
    lines.push(String::new());
    if errors.is_empty() {
        lines.push("## Result".to_owned());
        lines.push(String::new());
        lines.push(
            "All supplied cross-network remote-exit reports matched the required schema."
                .to_owned(),
        );
        lines.push(String::new());
    } else {
        lines.push("## Errors".to_owned());
        lines.push(String::new());
        for error in errors {
            lines.push(format!("- {error}"));
        }
        lines.push(String::new());
    }
    lines.join("\n")
}

fn parse_csv_unique(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for entry in raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if seen.insert(entry.to_owned()) {
            out.push(entry.to_owned());
        }
    }
    out
}

fn normalize_required_nat_profiles(required_nat_profiles: &[String]) -> Vec<String> {
    if required_nat_profiles.is_empty() {
        return parse_csv_unique(DEFAULT_REQUIRED_NAT_PROFILES);
    }
    let joined = required_nat_profiles.join(",");
    let parsed = parse_csv_unique(&joined);
    if parsed.is_empty() {
        parse_csv_unique(DEFAULT_REQUIRED_NAT_PROFILES)
    } else {
        parsed
    }
}

fn validate_report_paths(
    report_paths: &[PathBuf],
    max_evidence_age_seconds: u64,
    expected_git_commit: Option<&str>,
    require_pass_status: bool,
) -> Vec<String> {
    let mut errors = Vec::new();

    for path in report_paths {
        if !path.is_file() {
            errors.push(format!("{}: missing report file", path.display()));
            continue;
        }
        let payload = match parse_report_payload(path) {
            Ok(payload) => payload,
            Err(err) => {
                errors.push(err);
                continue;
            }
        };
        errors.extend(validate_report_payload(
            path,
            &payload,
            Some(max_evidence_age_seconds),
            None,
        ));

        // Re-parse the payload through the typed view to read the
        // git_commit + status slots without re-walking the Value
        // graph. The view's `suite` field is required but every
        // caller pathway here has a parsed payload that already
        // dispatched on suite, so the deserialize is expected to
        // succeed. If it doesn't (unusual — payload was already
        // validated as a JSON object upstream), surface the
        // typed-boundary error and continue with the rest of the
        // path list.
        let typed: CrossNetworkReportPayloadView = match serde_json::from_value(payload.clone()) {
            Ok(view) => view,
            Err(err) => {
                errors.push(format!(
                    "{}: typed-view deserialize failed: {err}",
                    path.display()
                ));
                continue;
            }
        };
        if let Some(expected) = expected_git_commit {
            let got = typed.git_commit.as_deref().unwrap_or_default();
            if got != expected {
                errors.push(format!(
                    "{}: git_commit {:?} does not match expected {:?}",
                    path.display(),
                    got,
                    expected
                ));
            }
        }
        if require_pass_status {
            let status = typed.status.as_deref().unwrap_or_default();
            if status != CHECK_PASS {
                errors.push(format!(
                    "{}: status must be 'pass' for gate usage",
                    path.display()
                ));
            }
        }
    }

    errors
}

fn collect_matrix_paths(
    reports: &[PathBuf],
    artifact_dir: Option<PathBuf>,
) -> Result<Vec<PathBuf>, String> {
    if !reports.is_empty() {
        let mut out = Vec::with_capacity(reports.len());
        for path in reports {
            out.push(resolve_path(path)?);
        }
        return Ok(out);
    }
    let base_dir = match artifact_dir {
        Some(path) => resolve_path(&path)?,
        None => resolve_path(Path::new(DEFAULT_ARTIFACT_DIR))?,
    };
    if !base_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    collect_json_paths(&base_dir, &mut out)?;
    out.sort();
    Ok(out)
}

/// Scenario stages write their reports one directory level down, at
/// `<artifact-dir>/<suite>/<suite>_report.json`, or
/// `<suite>_<profile>_report.json` for profile index > 0 (see
/// `stage_report_path_for_idx` in the orchestrator stage module), while
/// the phase10 harness writes the same filenames flat into the artifact
/// dir. Walk recursively so both layouts resolve; callers filter by
/// `REPORT_SPECS` suite name, so unrelated JSON files are ignored.
fn collect_json_paths(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("list artifact directory failed ({}): {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("read directory entry failed: {err}"))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|err| format!("read directory entry type failed: {err}"))?;
        if file_type.is_dir() {
            collect_json_paths(&path, out)?;
        } else if path.extension().and_then(|value| value.to_str()) == Some("json") {
            out.push(path);
        }
    }
    Ok(())
}

pub fn default_required_nat_profiles() -> Vec<String> {
    parse_csv_unique(DEFAULT_REQUIRED_NAT_PROFILES)
}

pub fn validate_cross_network_remote_exit_readiness(
    artifact_dir: &Path,
    max_evidence_age_seconds: u64,
    expected_git_commit: Option<&str>,
    required_nat_profiles: &[String],
) -> Result<(), String> {
    let report_paths = collect_report_paths(&[], Some(artifact_dir.to_path_buf()))?;
    let mut errors = validate_report_paths(
        &report_paths,
        max_evidence_age_seconds,
        expected_git_commit,
        true,
    );

    let matrix_paths = collect_matrix_paths(&[], Some(artifact_dir.to_path_buf()))?;
    let (records, matrix_errors) =
        discover_matrix_records(&matrix_paths, max_evidence_age_seconds, expected_git_commit);
    errors.extend(matrix_errors);

    let normalized_profiles = normalize_required_nat_profiles(required_nat_profiles);
    errors.extend(validate_matrix(&records, &normalized_profiles));

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

/// Reads the matrix records from report files. A report that does not pass
/// every per-report check still yields a record (so the matrix can say what it
/// saw) but an unjudged one, and its problems are in the returned errors.
fn discover_matrix_records(
    report_paths: &[PathBuf],
    max_evidence_age_seconds: u64,
    expected_git_commit: Option<&str>,
) -> (Vec<ReportRecord>, Vec<String>) {
    let known_suites = REPORT_SPECS
        .iter()
        .map(|spec| spec.suite)
        .collect::<HashSet<_>>();
    let mut records = Vec::new();
    let mut errors = Vec::new();

    for path in report_paths {
        if !path.is_file() {
            errors.push(format!("{}: missing report file", path.display()));
            continue;
        }
        let payload = match parse_report_payload(path) {
            Ok(payload) => payload,
            Err(err) => {
                errors.push(err);
                continue;
            }
        };
        let suite = payload
            .as_object()
            .and_then(|value| value.get("suite"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if !known_suites.contains(suite.as_str()) {
            continue;
        }

        let errors_before = errors.len();
        errors.extend(validate_report_payload(
            path,
            &payload,
            Some(max_evidence_age_seconds),
            None,
        ));
        if let Some(expected) = expected_git_commit {
            let got = payload
                .as_object()
                .and_then(|value| value.get("git_commit"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if got != expected {
                errors.push(format!(
                    "{}: git_commit {:?} does not match expected {:?}",
                    path.display(),
                    got,
                    expected
                ));
            }
        }
        let status = payload
            .as_object()
            .and_then(|value| value.get("status"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if status != CHECK_PASS {
            errors.push(format!(
                "{}: status must be 'pass' for matrix validation",
                path.display()
            ));
        }

        let Some(network_context) = payload
            .as_object()
            .and_then(|value| value.get("network_context"))
            .and_then(Value::as_object)
        else {
            errors.push(format!(
                "{}: network_context must be an object",
                path.display()
            ));
            continue;
        };
        let nat_profile = value_as_non_empty_string(network_context.get("nat_profile"));
        if nat_profile.is_none() {
            errors.push(format!(
                "{}: network_context.nat_profile must be non-empty",
                path.display()
            ));
            continue;
        }
        let impairment_profile =
            value_as_non_empty_string(network_context.get("impairment_profile"));
        if impairment_profile.is_none() {
            errors.push(format!(
                "{}: network_context.impairment_profile must be non-empty",
                path.display()
            ));
            continue;
        }
        records.push(ReportRecord {
            path: path.clone(),
            suite,
            nat_profile: nat_profile.unwrap_or_default(),
            impairment_profile: impairment_profile.unwrap_or_default(),
            status,
            nat_run_nonce: crate::ops_cross_network_nat_witness::nat_witness_run_nonce(
                network_context,
            ),
            judged: errors.len() == errors_before,
        });
    }

    (records, errors)
}

/// A cell is filled only by a JUDGED record whose report passed: a record whose
/// report failed the validator or the NAT witness judge, or whose status is not
/// pass, never counts, whatever the caller does with the loader's errors.
/// The NAT profile that needs no NAT: every suite is required under it.
const MATRIX_BASELINE_PROFILE: &str = "baseline_lan";

/// Whether the matrix must hold a judged pass for this (suite, NAT profile)
/// cell. `baseline_lan` always; any other profile only where the judge defines a
/// pass shape for the suite (`nat_path_expectation` answers a direct or a
/// relayed path, see `nat_expectation_defines_a_pass`). A cell the judge does not
/// define has no claim a report could prove, so demanding a pass for it can only
/// fail; it is not demanded, and it is not counted as proven either.
///
/// The one place the matrix reads which cells exist. It carries no table of its
/// own: the table is the judge's.
fn matrix_cell_required(suite: &str, profile: &str) -> bool {
    profile == MATRIX_BASELINE_PROFILE
        || crate::ops_cross_network_nat_witness::nat_path_expectation(suite, profile)
            .is_some_and(crate::ops_cross_network_nat_witness::nat_expectation_defines_a_pass)
}

fn validate_matrix(records: &[ReportRecord], required_nat_profiles: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    if required_nat_profiles.is_empty() {
        errors.push("required_nat_profiles must not be empty".to_owned());
        return errors;
    }

    // A profile with no required cell in any suite would demand nothing, and a
    // matrix that demands nothing proves nothing: a typo, or a profile the judge
    // defines no claim for, must fail here, not pass empty.
    for profile in required_nat_profiles {
        if !REPORT_SPECS
            .iter()
            .any(|spec| matrix_cell_required(spec.suite, profile))
        {
            errors.push(format!(
                "required NAT profile `{profile}` has no cell with a defined pass shape in any suite, so the matrix cannot prove it"
            ));
        }
    }

    for spec in REPORT_SPECS {
        for profile in required_nat_profiles {
            let in_cell = |record: &&ReportRecord| {
                record.suite == spec.suite && record.nat_profile == *profile
            };
            let found = records
                .iter()
                .filter(in_cell)
                .any(|record| record.judged && record.status == CHECK_PASS);
            if matrix_cell_required(spec.suite, profile) {
                if !found {
                    errors.push(format!(
                        "missing matrix evidence: suite={} nat_profile={}",
                        spec.suite, profile
                    ));
                }
            } else if !found && records.iter().any(|record| in_cell(&record)) {
                // Absence is tolerated for a cell the judge does not define; a
                // record that is present is not: it must be a judged pass like
                // any other, whatever the caller does with the loader's errors.
                errors.push(format!(
                    "matrix record for a cell with no defined pass shape is not a judged pass: suite={} nat_profile={}",
                    spec.suite, profile
                ));
            }
        }
    }

    // One witness fills one cell: a witness is collected per stage and
    // profile, so two reports with one run nonce are one piece of evidence
    // offered twice.
    let mut seen_nonces = HashSet::new();
    for record in records {
        if let Some(nonce) = record.nat_run_nonce.as_deref()
            && !seen_nonces.insert(nonce)
        {
            errors.push(format!(
                "{}: NAT witness run_nonce is also carried by another report; one witness cannot fill two matrix cells",
                record.path.display()
            ));
        }
    }

    errors
}

fn markdown_for_nat_matrix(
    report_paths: &[PathBuf],
    required_nat_profiles: &[String],
    records: &[ReportRecord],
    errors: &[String],
) -> String {
    let mut lines = vec![
        "# Cross-Network NAT Matrix Validation".to_owned(),
        String::new(),
        "## Required NAT Profiles".to_owned(),
        String::new(),
    ];
    for profile in required_nat_profiles {
        lines.push(format!("- `{profile}`"));
    }
    lines.push(String::new());
    lines.push("## Reports Considered".to_owned());
    lines.push(String::new());
    if report_paths.is_empty() {
        lines.push("- none".to_owned());
    } else {
        for path in report_paths {
            lines.push(format!("- `{}`", path.display()));
        }
    }
    lines.push(String::new());
    lines.push("## Matrix Records".to_owned());
    lines.push(String::new());
    if records.is_empty() {
        lines.push("- none".to_owned());
    } else {
        let mut sorted = records.iter().collect::<Vec<_>>();
        sorted.sort_by(|left, right| {
            left.suite
                .cmp(&right.suite)
                .then_with(|| left.nat_profile.cmp(&right.nat_profile))
                .then_with(|| left.path.cmp(&right.path))
        });
        for record in sorted {
            lines.push(format!(
                "- suite=`{}` nat_profile=`{}` impairment_profile=`{}` status=`{}` path=`{}`",
                record.suite,
                record.nat_profile,
                record.impairment_profile,
                record.status,
                record.path.display()
            ));
        }
    }
    lines.push(String::new());
    lines.push("## Result".to_owned());
    lines.push(String::new());
    if errors.is_empty() {
        lines.push("Matrix validation passed.".to_owned());
    } else {
        for error in errors {
            lines.push(format!("- {error}"));
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

fn write_markdown(path: &Path, body: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "create output parent directory failed ({}): {err}",
                parent.display()
            )
        })?;
    }
    fs::write(path, body).map_err(|err| format!("write output failed ({}): {err}", path.display()))
}

pub fn execute_ops_generate_cross_network_remote_exit_report(
    config: GenerateCrossNetworkRemoteExitReportConfig,
) -> Result<String, String> {
    let spec = report_spec_by_suite(config.suite.as_str());
    let unspecced_environment = unspecced_suite_environment(config.suite.as_str());
    if spec.is_none() && unspecced_environment.is_none() {
        let known = REPORT_SPECS
            .iter()
            .map(|entry| entry.suite)
            .chain(UNSPECCED_SUITES.iter().map(|(name, _)| *name))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "unknown suite {:?}; expected one of {known}",
            config.suite.as_str()
        ));
    }
    // Held as owned strings so the two arms agree on type; the suite name is
    // the config's own for an unspecced suite and the spec's canonical spelling
    // otherwise, which is the same value with the whitespace already trimmed.
    let suite = spec.map_or_else(
        || config.suite.trim().to_owned(),
        |spec| spec.suite.to_owned(),
    );
    let title = spec.map_or_else(|| suite.clone(), |spec| spec.title.to_owned());

    let status = config.status.trim().to_owned();
    if status != CHECK_PASS && status != CHECK_FAIL {
        return Err("status must be pass or fail".to_owned());
    }

    let report_path = resolve_path(&config.report_path)?;
    let log_path = resolve_path(&config.log_path)?;
    if let Some(parent) = report_path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "create report output directory failed ({}): {err}",
                parent.display()
            )
        })?;
    }
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "create log output directory failed ({}): {err}",
                parent.display()
            )
        })?;
    }
    if !log_path.exists() {
        fs::write(&log_path, "").map_err(|err| {
            format!(
                "initialize log artifact failed ({}): {err}",
                log_path.display()
            )
        })?;
    }

    let check_overrides = parse_check_overrides(&config.check_overrides)?;
    let mut checks = Map::new();
    // Seed the spec's required checks fail-closed first, so a caller that
    // forgot one emits `fail` rather than omitting the field. An unspecced
    // suite has no required set, so its report carries exactly the checks the
    // scenario recorded — which is what its bash original wrote too.
    for check in spec.map_or(&[][..], |spec| spec.required_checks) {
        checks.insert((*check).to_owned(), Value::String(CHECK_FAIL.to_owned()));
    }
    for (key, value) in check_overrides {
        checks.insert(key, Value::String(value));
    }

    let mut participants = Map::new();
    if let Some(value) = non_empty_option(config.client_host) {
        participants.insert("client_host".to_owned(), Value::String(value));
    }
    if let Some(value) = non_empty_option(config.exit_host) {
        participants.insert("exit_host".to_owned(), Value::String(value));
    }
    if let Some(value) = non_empty_option(config.relay_host) {
        participants.insert("relay_host".to_owned(), Value::String(value));
    }
    if let Some(value) = non_empty_option(config.probe_host) {
        participants.insert("probe_host".to_owned(), Value::String(value));
    }

    let mut network_context = Map::new();
    if let Some(value) = non_empty_option(config.client_network_id) {
        network_context.insert("client_network_id".to_owned(), Value::String(value));
    }
    if let Some(value) = non_empty_option(config.exit_network_id) {
        network_context.insert("exit_network_id".to_owned(), Value::String(value));
    }
    if let Some(value) = non_empty_option(config.relay_network_id) {
        network_context.insert("relay_network_id".to_owned(), Value::String(value));
    }
    if !config.nat_profile.trim().is_empty() {
        network_context.insert(
            "nat_profile".to_owned(),
            Value::String(config.nat_profile.trim().to_owned()),
        );
    }
    if !config.impairment_profile.trim().is_empty() {
        network_context.insert(
            "impairment_profile".to_owned(),
            Value::String(config.impairment_profile.trim().to_owned()),
        );
    }
    if let Some(witness) = config.nat_enforcement {
        network_context.insert("nat_enforcement".to_owned(), witness);
    }

    let mut source_artifact_inputs = Vec::with_capacity(config.source_artifacts.len());
    source_artifact_inputs.extend(config.source_artifacts.iter().cloned());
    let source_artifacts = collect_existing_artifacts(&source_artifact_inputs);

    let mut log_artifact_inputs = Vec::with_capacity(config.log_artifacts.len() + 1);
    log_artifact_inputs.push(log_path.clone());
    log_artifact_inputs.extend(config.log_artifacts.iter().cloned());
    let log_artifacts = collect_existing_artifacts(&log_artifact_inputs);

    let mut payload = json!({
        "schema_version": SCHEMA_VERSION,
        "phase": PHASE_NAME,
        "suite": suite,
        "environment": if config.environment.trim().is_empty() {
            // An unspecced suite falls back to the `environment` its bash
            // original wrote rather than the generic skeleton value, because
            // that string is the only place its report says which validator
            // produced it.
            unspecced_environment.unwrap_or("live_linux_skeleton").to_owned()
        } else { config.environment.trim().to_owned() },
        "evidence_mode": EVIDENCE_MODE,
        "captured_at_unix": unix_now(),
        "git_commit": current_git_commit()?,
        "status": status,
        "participants": Value::Object(participants),
        "network_context": Value::Object(network_context),
        "checks": Value::Object(checks),
        "source_artifacts": source_artifacts,
        "log_artifacts": log_artifacts,
        "implementation_state": if config.implementation_state.trim().is_empty() {
            "not_implemented".to_owned()
        } else {
            config.implementation_state.trim().to_owned()
        },
    });
    if let Some(path_evidence) = resolve_optional_path_evidence(
        &status,
        config.path_status_line,
        config.path_evidence_report,
    )? {
        // AQ-08: `payload` is built as `Value::Object` above, so the old
        // `.expect("payload object")` could not panic. The `if let` mirrors
        // the adjacent CHECK_FAIL insert below; behaviour identical.
        if let Some(object) = payload.as_object_mut() {
            object.insert("path_evidence".to_owned(), path_evidence);
        }
    }
    // katana-xnet-1280 follow-up: carry the entry node's own status line as
    // additive report evidence (raw line plus parsed key=value fields).
    // Additive only — no verdict, gate or schema check reads it, and an
    // absent or unparsable line simply omits the block.
    if let Some(line) = non_empty_option(config.entry_status_line) {
        let parsed = parse_entry_status_line(line.as_str());
        let mut entry_status = serde_json::json!({
            "raw": line,
            "fields": parsed.fields,
        });
        // Review note L1: a duplicated key is itself evidence — the daemon
        // never emits one, so carry the repeats (the raw line already holds
        // their values verbatim) instead of resolving them silently.
        if !parsed.duplicate_keys.is_empty() {
            if let Some(entry_object) = entry_status.as_object_mut() {
                entry_object.insert(
                    "duplicate_keys".to_owned(),
                    serde_json::json!(parsed.duplicate_keys),
                );
            }
        }
        if let Some(object) = payload.as_object_mut() {
            object.insert("entry_status".to_owned(), entry_status);
        }
    } else if let Some(reason) = non_empty_option(config.entry_status_uncaptured_reason.clone()) {
        // Review note L2: when the scenario fails before the steady-state
        // capture, the report must say so explicitly instead of leaving the
        // block's absence ambiguous.
        if let Some(object) = payload.as_object_mut() {
            object.insert(
                "entry_status".to_owned(),
                serde_json::json!({
                    "captured": false,
                    "reason": reason,
                }),
            );
        }
    }
    if !config.evidence_notes.is_empty() {
        if let Some(object) = payload.as_object_mut() {
            object.insert(
                "evidence_notes".to_owned(),
                serde_json::json!(config.evidence_notes),
            );
        }
    }
    if status == CHECK_FAIL {
        let failure_summary = if config.failure_summary.trim().is_empty() {
            format!("{title} is not implemented yet")
        } else {
            config.failure_summary.trim().to_owned()
        };
        if let Some(object) = payload.as_object_mut() {
            object.insert("failure_summary".to_owned(), Value::String(failure_summary));
        }
    }

    // Only a specced suite can be validated: `validate_report_payload` resolves
    // its rules from `REPORT_SPECS` by suite, and an unspecced one has none. Its
    // bash original was likewise never schema-checked.
    if spec.is_some() {
        let problems = validate_report_payload(&report_path, &payload, None, None);
        if !problems.is_empty() {
            return Err(problems.join("\n"));
        }
    }

    let rendered = serde_json::to_string_pretty(&payload)
        .map_err(|err| format!("serialize report failed: {err}"))?;
    fs::write(&report_path, format!("{rendered}\n"))
        .map_err(|err| format!("write report failed ({}): {err}", report_path.display()))?;

    Ok(format!(
        "cross-network report generated: suite={} status={} output={}",
        suite,
        status,
        report_path.display()
    ))
}

pub fn execute_ops_validate_cross_network_remote_exit_reports(
    config: ValidateCrossNetworkRemoteExitReportsConfig,
) -> Result<String, String> {
    let report_paths = collect_report_paths(&config.reports, config.artifact_dir)?;
    let expected_git_commit = config
        .expected_git_commit
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let errors = validate_report_paths(
        &report_paths,
        config.max_evidence_age_seconds,
        expected_git_commit.as_deref(),
        config.require_pass_status,
    );

    if let Some(output) = config.output {
        let output_path = resolve_path(&output)?;
        write_markdown(
            &output_path,
            markdown_for_schema_validation(&report_paths, &errors).as_str(),
        )?;
    }

    if errors.is_empty() {
        Ok("cross-network report schema validation passed".to_owned())
    } else {
        Err(errors.join("\n"))
    }
}

pub fn execute_ops_validate_cross_network_nat_matrix(
    config: ValidateCrossNetworkNatMatrixConfig,
) -> Result<String, String> {
    let report_paths = collect_matrix_paths(&config.reports, config.artifact_dir)?;
    let required_nat_profiles = normalize_required_nat_profiles(&config.required_nat_profiles);
    let expected_git_commit = config
        .expected_git_commit
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);

    let (records, mut errors) = discover_matrix_records(
        &report_paths,
        config.max_evidence_age_seconds,
        expected_git_commit.as_deref(),
    );
    errors.extend(validate_matrix(&records, &required_nat_profiles));

    if let Some(output) = config.output {
        let output_path = resolve_path(&output)?;
        write_markdown(
            &output_path,
            markdown_for_nat_matrix(&report_paths, &required_nat_profiles, &records, &errors)
                .as_str(),
        )?;
    }

    if errors.is_empty() {
        Ok("cross-network NAT matrix validation passed".to_owned())
    } else {
        Err(errors.join("\n"))
    }
}

pub fn default_max_evidence_age_seconds() -> u64 {
    DEFAULT_MAX_EVIDENCE_AGE_SECONDS
}

fn parse_ip_addr(label: &str, raw: &str) -> Result<IpAddr, String> {
    raw.trim()
        .parse::<IpAddr>()
        .map_err(|err| format!("invalid {label} {raw:?}: {err}"))
}

fn same_prefix(
    ip_a: IpAddr,
    ip_b: IpAddr,
    ipv4_prefix: u8,
    ipv6_prefix: u8,
) -> Result<bool, String> {
    match (ip_a, ip_b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if ipv4_prefix > 32 {
                return Err(format!("invalid IPv4 prefix length: {ipv4_prefix}"));
            }
            let mask = if ipv4_prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - ipv4_prefix)
            };
            let a_bits = u32::from(a);
            let b_bits = u32::from(b);
            Ok((a_bits & mask) == (b_bits & mask))
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if ipv6_prefix > 128 {
                return Err(format!("invalid IPv6 prefix length: {ipv6_prefix}"));
            }
            let mask = if ipv6_prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - ipv6_prefix)
            };
            let a_bits = u128::from_be_bytes(a.octets());
            let b_bits = u128::from_be_bytes(b.octets());
            Ok((a_bits & mask) == (b_bits & mask))
        }
        _ => Err("ip-a and ip-b must use the same IP family".to_owned()),
    }
}

pub fn execute_ops_classify_cross_network_topology(
    config: ClassifyCrossNetworkTopologyConfig,
) -> Result<String, String> {
    let ip_a = parse_ip_addr("ip-a", &config.ip_a)?;
    let ip_b = parse_ip_addr("ip-b", &config.ip_b)?;
    let same = same_prefix(ip_a, ip_b, config.ipv4_prefix, config.ipv6_prefix)?;
    Ok(if same {
        CHECK_FAIL.to_owned()
    } else {
        CHECK_PASS.to_owned()
    })
}

pub fn execute_ops_read_cross_network_report_fields(
    config: ReadCrossNetworkReportFieldsConfig,
) -> Result<String, String> {
    if !config.include_status && config.checks.is_empty() && config.network_fields.is_empty() {
        return Err(
            "at least one output selector is required (--include-status, --check, or --network-field)".to_owned(),
        );
    }

    let report_path = resolve_path(config.report_path.as_path())?;
    let payload = parse_report_payload(report_path.as_path())?;
    let object = payload
        .as_object()
        .ok_or_else(|| format!("{}: report must be a JSON object", report_path.display()))?;

    let default_value = if config.default_value.is_empty() {
        CHECK_FAIL.to_owned()
    } else {
        config.default_value
    };
    let mut values = Vec::new();
    if config.include_status {
        values.push(
            object
                .get("status")
                .and_then(Value::as_str)
                .map_or_else(|| default_value.clone(), str::to_string),
        );
    }

    let checks = object.get("checks").and_then(Value::as_object);
    for key in config.checks {
        let name = key.trim();
        if name.is_empty() {
            return Err("check selector must not be empty".to_owned());
        }
        values.push(
            checks
                .and_then(|items| items.get(name))
                .and_then(Value::as_str)
                .map_or_else(|| default_value.clone(), str::to_string),
        );
    }

    let network = object.get("network_context").and_then(Value::as_object);
    for key in config.network_fields {
        let name = key.trim();
        if name.is_empty() {
            return Err("network-field selector must not be empty".to_owned());
        }
        values.push(
            network
                .and_then(|items| items.get(name))
                .and_then(Value::as_str)
                .map_or_else(|| default_value.clone(), str::to_string),
        );
    }

    Ok(values.join("\n"))
}

pub fn execute_ops_choose_cross_network_roam_alias(
    config: ChooseCrossNetworkRoamAliasConfig,
) -> Result<String, String> {
    let exit_ip = parse_ip_addr("exit-ip", &config.exit_ip)?;
    match exit_ip {
        IpAddr::V4(exit_v4) => {
            if config.ipv4_prefix > 32 {
                return Err(format!(
                    "invalid IPv4 prefix length: {}",
                    config.ipv4_prefix
                ));
            }
            if config.ipv4_prefix == 32 {
                return Err(
                    "cannot choose roam alias in /32; IPv4 prefix must allow host space".to_owned(),
                );
            }
            let mut used = HashSet::new();
            for raw in &config.used_ips {
                let parsed = parse_ip_addr("used-ip", raw)?;
                let IpAddr::V4(value) = parsed else {
                    return Err("all --used-ip values must match exit-ip family".to_owned());
                };
                used.insert(u32::from(value));
            }

            let exit_bits = u32::from(exit_v4);
            used.insert(exit_bits);
            let mask = if config.ipv4_prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - config.ipv4_prefix)
            };
            let network = exit_bits & mask;
            let broadcast = network | !mask;
            for candidate in (network + 1..broadcast).rev() {
                if !used.contains(&candidate) {
                    let ip = std::net::Ipv4Addr::from(candidate);
                    return Ok(format!("{ip}\n{}", config.ipv4_prefix));
                }
            }
            Err("failed to find available IPv4 roam alias in selected prefix".to_owned())
        }
        IpAddr::V6(exit_v6) => {
            if config.ipv6_prefix > 128 {
                return Err(format!(
                    "invalid IPv6 prefix length: {}",
                    config.ipv6_prefix
                ));
            }
            if config.ipv6_prefix == 128 {
                return Err(
                    "cannot choose roam alias in /128; IPv6 prefix must allow host space"
                        .to_owned(),
                );
            }
            let mut used = HashSet::new();
            for raw in &config.used_ips {
                let parsed = parse_ip_addr("used-ip", raw)?;
                let IpAddr::V6(value) = parsed else {
                    return Err("all --used-ip values must match exit-ip family".to_owned());
                };
                used.insert(u128::from_be_bytes(value.octets()));
            }

            let exit_bits = u128::from_be_bytes(exit_v6.octets());
            used.insert(exit_bits);
            let mask = if config.ipv6_prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - config.ipv6_prefix)
            };
            let network = exit_bits & mask;
            let host_mask = !mask;
            let exit_host = exit_bits & host_mask;

            for offset in 0x100u128..=0x1_0000u128 {
                let host = exit_host.wrapping_add(offset) & host_mask;
                let candidate = network | host;
                if candidate != exit_bits && !used.contains(&candidate) {
                    let ip = std::net::Ipv6Addr::from(candidate.to_be_bytes());
                    return Ok(format!("{ip}\n{}", config.ipv6_prefix));
                }
            }
            Err("failed to find available IPv6 roam alias in selected prefix".to_owned())
        }
    }
}

pub fn execute_ops_validate_ipv4_address(
    config: ValidateIpv4AddressConfig,
) -> Result<String, String> {
    let parsed = config
        .ip
        .trim()
        .parse::<std::net::Ipv4Addr>()
        .map_err(|err| format!("invalid IPv4 address {:?}: {err}", config.ip))?;
    Ok(parsed.to_string())
}

pub fn execute_ops_write_cross_network_soak_monitor_summary(
    config: WriteCrossNetworkSoakMonitorSummaryConfig,
) -> Result<String, String> {
    let path = resolve_path(config.path.as_path())?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "create monitor summary parent directory failed ({}): {err}",
                parent.display()
            )
        })?;
    }
    let payload = json!({
        "samples": config.samples,
        "failing_samples": config.failing_samples,
        "max_consecutive_failures_observed": config.max_consecutive_failures_observed,
        "elapsed_secs": config.elapsed_secs,
        "required_soak_duration_secs": config.required_soak_duration_secs,
        "direct_remote_exit_ready": config.direct_remote_exit_ready,
        "post_soak_bypass_ready": config.post_soak_bypass_ready,
        "no_plaintext_passphrase_files": config.no_plaintext_passphrase_files,
        "direct_samples": config.direct_samples,
        "relay_samples": config.relay_samples,
        "fail_closed_samples": config.fail_closed_samples,
        "other_path_samples": config.other_path_samples,
        "path_transition_count": config.path_transition_count,
        "status_mismatch_samples": config.status_mismatch_samples,
        "route_mismatch_samples": config.route_mismatch_samples,
        "endpoint_mismatch_samples": config.endpoint_mismatch_samples,
        "dns_alarm_bad_samples": config.dns_alarm_bad_samples,
        "transport_identity_failures": config.transport_identity_failures,
        "endpoint_change_events_start": config.endpoint_change_events_start,
        "endpoint_change_events_end": config.endpoint_change_events_end,
        "endpoint_change_events_delta": config.endpoint_change_events_delta,
        "first_non_direct_reason": config.first_non_direct_reason,
        "last_path_mode": config.last_path_mode,
        "last_path_reason": config.last_path_reason,
        "first_failure_reason": config.first_failure_reason,
        "long_soak_stable": config.long_soak_stable,
    });
    fs::write(
        &path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&payload)
                .map_err(|err| format!("serialize monitor summary failed: {err}"))?
        ),
    )
    .map_err(|err| format!("write monitor summary failed ({}): {err}", path.display()))?;
    Ok(path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TEST_GIT_COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static TEST_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn create() -> Result<Self, String> {
            let path = std::env::temp_dir().join(format!(
                "rustynet-cross-network-tests-{}-{}-{}",
                std::process::id(),
                unix_now(),
                TEST_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path)
                .map_err(|err| format!("create temp dir failed ({}): {err}", path.display()))?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            self.path.as_path()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn report_payload_for_test(
        spec: &CrossNetworkReportSpec,
        artifact_dir: &Path,
        status: &str,
    ) -> Result<Value, String> {
        let source_path = artifact_dir.join(format!("{}_source.txt", spec.suite));
        let log_path = artifact_dir.join(format!("{}_log.txt", spec.suite));
        fs::write(&source_path, "measured source\n")
            .map_err(|err| format!("write source artifact failed: {err}"))?;
        fs::write(&log_path, "measured log\n")
            .map_err(|err| format!("write log artifact failed: {err}"))?;
        let mut source_artifacts = vec![source_path.display().to_string()];
        let mut log_artifacts = vec![log_path.display().to_string()];
        for basename in spec.required_pass_source_artifacts {
            let artifact_path = artifact_dir.join(basename);
            write_test_source_artifact(spec, artifact_path.as_path(), basename)?;
            source_artifacts.push(artifact_path.display().to_string());
        }
        for basename in spec.required_pass_log_artifacts {
            let artifact_path = artifact_dir.join(basename);
            fs::write(&artifact_path, format!("measured {basename}\n")).map_err(|err| {
                format!(
                    "write log artifact failed ({}): {err}",
                    artifact_path.display()
                )
            })?;
            log_artifacts.push(artifact_path.display().to_string());
        }

        let mut participants = Map::new();
        for field in spec.required_participants {
            participants.insert((*field).to_owned(), Value::String(format!("{field}-value")));
        }

        let mut network_context = Map::new();
        network_context.insert(
            "client_network_id".to_owned(),
            Value::String("net-client".to_owned()),
        );
        network_context.insert(
            "exit_network_id".to_owned(),
            Value::String("net-exit".to_owned()),
        );
        network_context.insert(
            "nat_profile".to_owned(),
            Value::String("baseline_lan".to_owned()),
        );
        network_context.insert(
            "impairment_profile".to_owned(),
            Value::String("none".to_owned()),
        );
        if spec.required_network_fields.contains(&"relay_network_id") {
            network_context.insert(
                "relay_network_id".to_owned(),
                Value::String("net-relay".to_owned()),
            );
        }

        let mut checks = Map::new();
        for check in spec.required_checks {
            checks.insert((*check).to_owned(), Value::String(CHECK_PASS.to_owned()));
        }

        let path_mode = match spec.suite {
            "cross_network_direct_remote_exit" => "direct_active",
            "cross_network_relay_remote_exit" => "relay_active",
            "cross_network_failback_roaming" => "direct_active",
            _ => "direct_active",
        };
        let path_programmed_mode = match spec.suite {
            "cross_network_relay_remote_exit" => "relay_programmed",
            _ => "direct_programmed",
        };
        let relay_session_state = if spec.suite == "cross_network_relay_remote_exit" {
            "live"
        } else {
            "unused"
        };

        let mut payload = json!({
            "schema_version": SCHEMA_VERSION,
            "phase": PHASE_NAME,
            "suite": spec.suite,
            "environment": "unit_test",
            "evidence_mode": EVIDENCE_MODE,
            "captured_at_unix": unix_now(),
            "git_commit": TEST_GIT_COMMIT,
            "status": status,
            "participants": Value::Object(participants),
            "network_context": Value::Object(network_context),
            "checks": Value::Object(checks),
            "source_artifacts": source_artifacts,
            "log_artifacts": log_artifacts,
            "implementation_state": "live_measured_validator",
        });
        if status == CHECK_PASS && spec.suite != "cross_network_traversal_adversarial" {
            payload.as_object_mut().expect("payload object").insert(
                "path_evidence".to_owned(),
                json!({
                    "path_mode": path_mode,
                    "path_reason": "fresh_handshake_observed",
                    "path_programmed_mode": path_programmed_mode,
                    "path_live_proven": true,
                    "path_latest_live_handshake_unix": unix_now(),
                    "relay_session_state": relay_session_state,
                    "traversal_alarm_state": "ok",
                    "traversal_alarm_reason": "none",
                    "dns_alarm_state": "ok",
                    "dns_alarm_reason": "none",
                    "traversal_error": "none",
                    "transport_socket_identity_state": "authoritative_backend_shared_transport",
                    "transport_socket_identity_error": "none",
                    "transport_socket_identity_label": "udp4:51820",
                    "transport_socket_identity_local_addr": "192.0.2.10:51820",
                    "traversal_probe_result": "pass",
                    "traversal_probe_reason": "fresh_handshake_observed",
                    "traversal_endpoint_change_events": 0,
                    "stun_transport_port_binding": "192.0.2.10:51820",
                }),
            );
        }
        if status == CHECK_FAIL {
            payload.as_object_mut().expect("payload object").insert(
                "failure_summary".to_owned(),
                Value::String("simulated failure".to_owned()),
            );
        }
        Ok(payload)
    }

    fn write_test_source_artifact(
        spec: &CrossNetworkReportSpec,
        artifact_path: &Path,
        basename: &str,
    ) -> Result<(), String> {
        let artifact_body = if basename.ends_with("_ssh_trust_summary.txt") {
            let target_count = spec.required_participants.len();
            let mut lines = vec![
                "schema_version=1".to_owned(),
                format!("generated_at_unix={}", unix_now()),
                "pinned_known_hosts_file=/tmp/rustynet-known_hosts".to_owned(),
                format!("pinned_known_hosts_sha256={}", "b".repeat(64)),
                format!("target_count={target_count}"),
            ];
            for index in 0..target_count {
                lines.push(format!("target[{index}].target=host-{index}"));
                lines.push(format!("target[{index}].configured_transport=utm"));
                lines.push(format!(
                    "target[{index}].checked_candidates=host-{index},192.0.2.{}",
                    index + 10
                ));
                lines.push(format!("target[{index}].matched_candidate=host-{index}"));
                lines.push(format!("target[{index}].host_key_status=pass"));
                lines.push(format!("target[{index}].passwordless_sudo_status=pass"));
            }
            lines.push("all_targets_pinned=true".to_owned());
            lines.push("all_targets_passwordless_sudo=true".to_owned());
            format!("{}\n", lines.join("\n"))
        } else if basename == "cross_network_remote_exit_soak_monitor_summary.json" {
            serde_json::to_string_pretty(&json!({
                "samples": 24,
                "failing_samples": 0,
                "max_consecutive_failures_observed": 0,
                "elapsed_secs": 120,
                "required_soak_duration_secs": 120,
                "direct_remote_exit_ready": "pass",
                "post_soak_bypass_ready": "pass",
                "no_plaintext_passphrase_files": "pass",
                "direct_samples": 24,
                "relay_samples": 0,
                "fail_closed_samples": 0,
                "other_path_samples": 0,
                "path_transition_count": 0,
                "status_mismatch_samples": 0,
                "route_mismatch_samples": 0,
                "endpoint_mismatch_samples": 0,
                "dns_alarm_bad_samples": 0,
                "transport_identity_failures": 0,
                "endpoint_change_events_start": 1,
                "endpoint_change_events_end": 1,
                "endpoint_change_events_delta": 0,
                "first_non_direct_reason": "none",
                "last_path_mode": "direct_active",
                "last_path_reason": "fresh_handshake_observed",
                "first_failure_reason": "none",
                "long_soak_stable": "pass",
            }))
            .map(|rendered| format!("{rendered}\n"))
            .map_err(|err| format!("serialize soak monitor summary failed: {err}"))?
        } else if basename.ends_with(".json") {
            "{\n  \"status\": \"pass\"\n}\n".to_owned()
        } else {
            format!("measured {basename}\n")
        };
        fs::write(artifact_path, artifact_body).map_err(|err| {
            format!(
                "write source artifact failed ({}): {err}",
                artifact_path.display()
            )
        })
    }

    fn write_valid_report(artifact_dir: &Path, suite: &str) -> Result<PathBuf, String> {
        let spec = report_spec_by_suite(suite).ok_or_else(|| format!("unknown suite {suite}"))?;
        let report_path = artifact_dir.join(spec.filename);
        let payload = report_payload_for_test(spec, artifact_dir, CHECK_PASS)?;
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|err| format!("serialize test report failed: {err}"))?;
        fs::write(&report_path, format!("{rendered}\n")).map_err(|err| {
            format!(
                "write test report failed ({}): {err}",
                report_path.display()
            )
        })?;
        Ok(report_path)
    }

    /// The offline form of "a run where the NAT was not applied": a valid
    /// baseline report whose label alone is changed must be rejected under
    /// every other label, for every suite.
    #[test]
    fn validate_report_payload_rejects_a_relabelled_baseline_pass_report() {
        let temp_dir = TempDir::create().expect("temp dir");
        for spec in REPORT_SPECS {
            let report_path = temp_dir.path().join(spec.filename);
            let mut payload =
                report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
            let now = Some(unix_now());
            assert_eq!(
                validate_report_payload(&report_path, &payload, Some(60), now),
                Vec::<String>::new(),
                "{}: the baseline fixture must be valid",
                spec.suite
            );
            for profile in [
                "full_cone",
                "port_restricted_cone",
                "symmetric",
                "double_nat_cgnat",
                "made_up",
            ] {
                payload["network_context"]["nat_profile"] = json!(profile);
                let errors = validate_report_payload(&report_path, &payload, Some(60), now);
                assert!(
                    errors.iter().any(|entry| entry.contains("nat_profile")),
                    "{} relabelled {profile} was accepted: {errors:?}",
                    spec.suite
                );
                // A fail report states no NAT claim that needs a witness.
                payload["status"] = json!(CHECK_FAIL);
                payload["failure_summary"] = json!("did not connect");
                let errors = validate_report_payload(&report_path, &payload, Some(60), now);
                assert!(
                    !errors.iter().any(|entry| entry.contains("nat_profile")),
                    "{errors:?}"
                );
                payload["status"] = json!(CHECK_PASS);
                payload["failure_summary"] = json!("");
            }
        }
    }

    /// The report a composed baseline writes inside a NAT bracket carries a
    /// reserved label that claims no NAT profile: it is valid only for the two
    /// baselines a stage composes and only without a witness, and every other
    /// report still has to carry a judged witness under its NAT label.
    #[test]
    fn validate_report_payload_takes_the_bracket_child_label_only_without_a_witness_and_only_for_its_suites()
     {
        use crate::ops_cross_network_nat_witness::{NAT_LABEL_BRACKET_CHILD, tests::good};
        let temp_dir = TempDir::create().expect("temp dir");
        let now = Some(unix_now());
        for spec in REPORT_SPECS {
            let report_path = temp_dir.path().join(spec.filename);
            let mut payload =
                report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
            payload["network_context"]["nat_profile"] = json!(NAT_LABEL_BRACKET_CHILD);
            let composable = matches!(
                spec.suite,
                "cross_network_direct_remote_exit" | "cross_network_relay_remote_exit"
            );
            let errors = validate_report_payload(&report_path, &payload, Some(60), now);
            assert_eq!(errors.is_empty(), composable, "{}: {errors:?}", spec.suite);
            if composable {
                // A witness cannot ride on the label, however good: that would
                // be a NAT claim, and a NAT claim is judged under a profile.
                payload["network_context"]["nat_enforcement"] = good("full_cone");
                let errors = validate_report_payload(&report_path, &payload, Some(60), now);
                assert!(
                    errors.iter().any(|entry| entry.contains("must not carry")),
                    "{}: {errors:?}",
                    spec.suite
                );
            }
            // The outer report of the same suite under a NAT label without a
            // witness is still refused, composable or not.
            let mut outer =
                report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
            outer["network_context"]["nat_profile"] = json!("full_cone");
            let errors = validate_report_payload(&report_path, &outer, Some(60), now);
            assert!(
                errors.iter().any(|entry| entry.contains("nat_profile")),
                "{}: {errors:?}",
                spec.suite
            );
        }
    }

    /// The child report sits in the same evidence directory as the stage's
    /// own report, and the matrix loader reads every report it finds there.
    /// The child must load as a valid record that fills no cell, and the
    /// label cannot be demanded as a profile.
    #[test]
    fn the_bracket_child_label_fills_no_matrix_cell_and_cannot_be_required() {
        use crate::ops_cross_network_nat_witness::NAT_LABEL_BRACKET_CHILD;
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_direct_remote_exit").expect("direct spec exists");
        let mut payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        payload["network_context"]["nat_profile"] = json!(NAT_LABEL_BRACKET_CHILD);
        let path = temp_dir.path().join(spec.filename);
        fs::write(
            &path,
            serde_json::to_string_pretty(&payload).expect("render"),
        )
        .expect("write report");
        let (records, loader_errors) = discover_matrix_records(&[path], 60, None);
        assert_eq!(
            loader_errors,
            Vec::<String>::new(),
            "the child is a valid record"
        );
        assert_eq!(records.len(), 1);
        for profile in ["baseline_lan", "full_cone", "port_restricted_cone"] {
            let errors = validate_matrix(&records, &[profile.to_owned()]);
            assert!(
                errors.iter().any(|entry| entry.contains(&format!(
                    "missing matrix evidence: suite=cross_network_direct_remote_exit nat_profile={profile}"
                ))),
                "{profile}: the child filled the cell: {errors:?}"
            );
        }
        let errors = validate_matrix(&records, &[NAT_LABEL_BRACKET_CHILD.to_owned()]);
        assert!(
            errors
                .iter()
                .any(|entry| entry.contains("has no cell with a defined pass shape")),
            "{errors:?}"
        );
    }

    /// The reserved label names no NAT profile: the profile parser refuses
    /// it, so it can never be demanded as a required profile (a survivor of
    /// mutant M15 of the glm-xrev-natcones-20261118 review, which added it to
    /// KNOWN_NAT_PROFILES). The parser lives in the vm-lab modules, so the test
    /// exists only in builds with that feature: the default-feature bin test
    /// target has no `crate::vm_lab` (the landing gate compiles it that way).
    #[cfg(feature = "vm-lab")]
    #[test]
    fn the_bracket_child_label_is_not_a_parseable_nat_profile() {
        use crate::ops_cross_network_nat_witness::NAT_LABEL_BRACKET_CHILD;
        use crate::vm_lab::orchestrator::stage::cross_network::substrate::NatProfileId;
        let err = NatProfileId::parse(NAT_LABEL_BRACKET_CHILD)
            .expect_err("the reserved label is not a NAT profile");
        assert!(err.contains("unknown NAT profile"), "{err}");
    }

    #[test]
    fn validate_report_payload_accepts_a_nat_label_only_with_its_judged_witness() {
        use crate::ops_cross_network_nat_witness::tests::good;
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_direct_remote_exit").expect("direct spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let mut payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        let now = Some(unix_now());
        payload["network_context"]["nat_profile"] = json!("full_cone");
        payload["network_context"]["nat_enforcement"] = good("full_cone");
        assert_eq!(
            validate_report_payload(&report_path, &payload, Some(60), now),
            Vec::<String>::new()
        );
        // The witness of another profile under this label.
        payload["network_context"]["nat_enforcement"] = good("port_restricted_cone");
        assert!(!validate_report_payload(&report_path, &payload, Some(60), now).is_empty());
        // One falsified observation: the site was seen from its LAN address.
        let mut witness = good("full_cone");
        witness["sites"][0]["probe_applied"]["observations"][0]["seen_src_addr"] =
            json!("10.1.11.2");
        payload["network_context"]["nat_enforcement"] = witness;
        let errors = validate_report_payload(&report_path, &payload, Some(60), now);
        assert!(
            errors.iter().any(|entry| entry.contains("B behaviour")),
            "{errors:?}"
        );
    }

    /// The matrix itself must not count a record whose report failed the judge,
    /// whatever a caller does with the loader's errors (design v0.3 4.1: a
    /// record counts toward a cell only if its report passed the judge in the
    /// same validation run). Before, only the two callers' habit of failing on
    /// the loader's errors kept such a record out of a cell.
    #[test]
    fn validate_matrix_does_not_count_a_record_whose_report_failed_the_judge() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_direct_remote_exit").expect("direct spec exists");
        let mut payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        // A pass under a NAT label with no witness: the judge refuses it.
        payload["network_context"]["nat_profile"] = json!("full_cone");
        let path = temp_dir.path().join(spec.filename);
        fs::write(
            &path,
            serde_json::to_string_pretty(&payload).expect("render"),
        )
        .expect("write report");
        let (records, loader_errors) = discover_matrix_records(&[path], 60, None);
        assert!(
            !loader_errors.is_empty(),
            "the loader must report the unjudged pass"
        );
        assert_eq!(records.len(), 1);
        // A caller that drops the loader's errors still gets no counted cell.
        let errors = validate_matrix(&records, &["full_cone".to_owned()]);
        assert!(
            errors.iter().any(|entry| entry.contains(
                "missing matrix evidence: suite=cross_network_direct_remote_exit nat_profile=full_cone"
            )),
            "{errors:?}"
        );
    }

    /// A record whose report did not pass is not matrix evidence, whatever the
    /// caller asked the loader to accept.
    #[test]
    fn validate_matrix_does_not_count_a_record_whose_status_is_not_pass() {
        let profiles = vec!["baseline_lan".to_owned()];
        let records: Vec<ReportRecord> = REPORT_SPECS
            .iter()
            .map(|spec| ReportRecord {
                path: PathBuf::from(format!("{}.json", spec.suite)),
                suite: spec.suite.to_owned(),
                nat_profile: "baseline_lan".to_owned(),
                impairment_profile: "none".to_owned(),
                status: CHECK_FAIL.to_owned(),
                nat_run_nonce: None,
                judged: true,
            })
            .collect();
        let errors = validate_matrix(&records, &profiles);
        assert_eq!(errors.len(), REPORT_SPECS.len(), "{errors:?}");
        assert!(
            errors
                .iter()
                .all(|entry| entry.starts_with("missing matrix evidence")),
            "{errors:?}"
        );
    }

    /// The CLI entry point has no "accept a failed report" mode any more: a
    /// report that did not pass is an error and never fills its matrix cell.
    #[test]
    fn nat_matrix_command_refuses_a_failed_report_and_does_not_count_it() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_direct_remote_exit").expect("direct spec exists");
        let mut payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_FAIL).expect("test payload");
        payload["network_context"]["nat_profile"] = json!("baseline_lan");
        let path = temp_dir.path().join(spec.filename);
        fs::write(
            &path,
            serde_json::to_string_pretty(&payload).expect("render"),
        )
        .expect("write report");
        let error =
            execute_ops_validate_cross_network_nat_matrix(ValidateCrossNetworkNatMatrixConfig {
                reports: vec![path],
                artifact_dir: None,
                required_nat_profiles: vec!["baseline_lan".to_owned()],
                max_evidence_age_seconds: 60,
                expected_git_commit: None,
                output: None,
            })
            .expect_err("a failed report must fail the NAT matrix command");
        assert!(
            error.contains("status must be 'pass' for matrix validation"),
            "{error}"
        );
        assert!(
            error.contains(
                "missing matrix evidence: suite=cross_network_direct_remote_exit nat_profile=baseline_lan"
            ),
            "the failed report must not fill its cell: {error}"
        );
    }

    #[test]
    fn validate_matrix_rejects_one_nat_witness_offered_for_two_cells() {
        let profiles = vec!["baseline_lan".to_owned()];
        let record = |suite: &str, nonce: Option<&str>| ReportRecord {
            path: PathBuf::from(format!("{suite}.json")),
            suite: suite.to_owned(),
            nat_profile: "baseline_lan".to_owned(),
            impairment_profile: "none".to_owned(),
            status: CHECK_PASS.to_owned(),
            nat_run_nonce: nonce.map(str::to_owned),
            judged: true,
        };
        let records = |nonces: &[Option<&str>]| -> Vec<ReportRecord> {
            REPORT_SPECS
                .iter()
                .zip(nonces.iter().cycle())
                .map(|(spec, nonce)| record(spec.suite, *nonce))
                .collect()
        };
        // No witness anywhere (today's baseline) and all-distinct nonces pass.
        assert_eq!(
            validate_matrix(&records(&[None]), &profiles),
            Vec::<String>::new()
        );
        let distinct = ["a", "b", "c", "d", "e", "f", "g", "h"].map(Some);
        assert_eq!(
            validate_matrix(&records(&distinct), &profiles),
            Vec::<String>::new()
        );
        let errors = validate_matrix(&records(&[Some("a"), None, Some("a")]), &profiles);
        assert!(
            errors
                .iter()
                .any(|entry| entry.contains("one witness cannot fill two matrix cells")),
            "{errors:?}"
        );
    }

    // ---- Which matrix cells are demanded -------------------------------------
    //
    // The matrix demands exactly the cells the judge defines (dossier 9.4):
    // `baseline_lan` for every suite, and under a NAT profile only the suites
    // whose claim has a pass shape there. The expectations below are written out
    // by hand so a change of the judge's table or of this rule shows up here;
    // `the_matrix_reads_the_judge_table_and_keeps_no_table_of_its_own` ties them
    // to `nat_path_expectation`.

    const SUITE_DIRECT: &str = "cross_network_direct_remote_exit";
    const SUITE_RELAY: &str = "cross_network_relay_remote_exit";
    const SUITE_FAILBACK: &str = "cross_network_failback_roaming";
    const SUITE_ADVERSARIAL: &str = "cross_network_traversal_adversarial";
    const SUITE_DNS: &str = "cross_network_remote_exit_dns";
    const SUITE_SOAK: &str = "cross_network_remote_exit_soak";

    /// The suites the matrix demands under a profile, by hand.
    fn demanded_suites(profile: &str) -> Vec<&'static str> {
        match profile {
            "baseline_lan" => vec![
                SUITE_DIRECT,
                SUITE_RELAY,
                SUITE_FAILBACK,
                SUITE_ADVERSARIAL,
                SUITE_DNS,
                SUITE_SOAK,
            ],
            "full_cone" | "port_restricted_cone" => {
                vec![SUITE_DIRECT, SUITE_ADVERSARIAL, SUITE_DNS, SUITE_SOAK]
            }
            "symmetric" => vec![SUITE_RELAY],
            _ => Vec::new(),
        }
    }

    fn matrix_record(
        suite: &str,
        profile: &str,
        status: &str,
        judged: bool,
        nonce: Option<&str>,
    ) -> ReportRecord {
        ReportRecord {
            path: PathBuf::from(format!("{suite}.{profile}.json")),
            suite: suite.to_owned(),
            nat_profile: profile.to_owned(),
            impairment_profile: "none".to_owned(),
            status: status.to_owned(),
            nat_run_nonce: nonce.map(str::to_owned),
            judged,
        }
    }

    fn passing(suite: &str, profile: &str) -> ReportRecord {
        matrix_record(suite, profile, CHECK_PASS, true, None)
    }

    fn profiles_of(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn missing(suite: &str, profile: &str) -> String {
        format!("missing matrix evidence: suite={suite} nat_profile={profile}")
    }

    /// `validate_matrix` as it was before the matrix demanded exactly the
    /// defined cells, verbatim, for the differential tests below.
    fn legacy_validate_matrix(
        records: &[ReportRecord],
        required_nat_profiles: &[String],
    ) -> Vec<String> {
        let mut errors = Vec::new();
        if required_nat_profiles.is_empty() {
            errors.push("required_nat_profiles must not be empty".to_owned());
            return errors;
        }

        for spec in REPORT_SPECS {
            for profile in required_nat_profiles {
                let found = records.iter().any(|record| {
                    record.judged
                        && record.status == CHECK_PASS
                        && record.suite == spec.suite
                        && record.nat_profile == *profile
                });
                if !found {
                    errors.push(format!(
                        "missing matrix evidence: suite={} nat_profile={}",
                        spec.suite, profile
                    ));
                }
            }
        }

        let mut seen_nonces = HashSet::new();
        for record in records {
            if let Some(nonce) = record.nat_run_nonce.as_deref()
                && !seen_nonces.insert(nonce)
            {
                errors.push(format!(
                    "{}: NAT witness run_nonce is also carried by another report; one witness cannot fill two matrix cells",
                    record.path.display()
                ));
            }
        }

        errors
    }

    /// Every (suite, profile) pair against the hand-written table: 15 of the 30
    /// cells under the five known profiles are demanded, and an unknown profile
    /// name demands nothing.
    #[test]
    fn the_matrix_demands_exactly_the_defined_cells() {
        let suites: Vec<&str> = REPORT_SPECS.iter().map(|spec| spec.suite).collect();
        assert_eq!(
            suites,
            vec![
                SUITE_DIRECT,
                SUITE_RELAY,
                SUITE_FAILBACK,
                SUITE_ADVERSARIAL,
                SUITE_DNS,
                SUITE_SOAK
            ],
            "a suite was added or removed: write its cells into `demanded_suites`"
        );
        let mut demanded = 0;
        for profile in [
            "baseline_lan",
            "full_cone",
            "port_restricted_cone",
            "symmetric",
            "double_nat_cgnat",
            "no_such_nat_profile",
        ] {
            let expected = demanded_suites(profile);
            for suite in &suites {
                let want = expected.contains(suite);
                assert_eq!(
                    matrix_cell_required(suite, profile),
                    want,
                    "{suite} x {profile}"
                );
                demanded += usize::from(want);
            }
        }
        assert_eq!(demanded, 6 + 4 + 4 + 1, "fifteen cells are demanded");
    }

    /// The rule is the judge's table and nothing else: a non-baseline cell is
    /// demanded exactly when `nat_path_expectation` answers a direct or a relayed
    /// path, and `NoPath` and no answer are not cells.
    #[test]
    fn the_matrix_reads_the_judge_table_and_keeps_no_table_of_its_own() {
        use crate::ops_cross_network_nat_witness::{NatPathExpectation, nat_path_expectation};
        for spec in REPORT_SPECS {
            for profile in [
                "full_cone",
                "port_restricted_cone",
                "symmetric",
                "double_nat_cgnat",
            ] {
                let defined = matches!(
                    nat_path_expectation(spec.suite, profile),
                    Some(NatPathExpectation::Direct | NatPathExpectation::Relay)
                );
                assert_eq!(
                    matrix_cell_required(spec.suite, profile),
                    defined,
                    "{} x {profile}",
                    spec.suite
                );
            }
            assert!(matrix_cell_required(spec.suite, "baseline_lan"));
        }
        // The one NoPath cell of the table is not a cell.
        assert_eq!(
            nat_path_expectation(SUITE_DIRECT, "symmetric"),
            Some(NatPathExpectation::NoPath)
        );
        assert!(!matrix_cell_required(SUITE_DIRECT, "symmetric"));
    }

    /// Default required set: behaviour is byte-identical to before. Golden for
    /// the empty matrix, and a differential against the verbatim old function
    /// over record sets that touch every branch.
    #[test]
    fn the_default_required_set_behaves_exactly_as_before() {
        let default = normalize_required_nat_profiles(&[]);
        assert_eq!(default, profiles_of(&["baseline_lan"]));
        assert_eq!(
            validate_matrix(&[], &default),
            vec![
                "missing matrix evidence: suite=cross_network_direct_remote_exit nat_profile=baseline_lan",
                "missing matrix evidence: suite=cross_network_relay_remote_exit nat_profile=baseline_lan",
                "missing matrix evidence: suite=cross_network_failback_roaming nat_profile=baseline_lan",
                "missing matrix evidence: suite=cross_network_traversal_adversarial nat_profile=baseline_lan",
                "missing matrix evidence: suite=cross_network_remote_exit_dns nat_profile=baseline_lan",
                "missing matrix evidence: suite=cross_network_remote_exit_soak nat_profile=baseline_lan",
            ]
        );

        let all_pass = || -> Vec<ReportRecord> {
            REPORT_SPECS
                .iter()
                .map(|spec| passing(spec.suite, "baseline_lan"))
                .collect()
        };
        let mut families: Vec<Vec<ReportRecord>> = vec![Vec::new(), all_pass()];
        for skipped in 0..REPORT_SPECS.len() {
            let mut records = all_pass();
            records.remove(skipped);
            families.push(records);
            let mut failing = all_pass();
            failing[skipped].status = CHECK_FAIL.to_owned();
            families.push(failing);
            let mut unjudged = all_pass();
            unjudged[skipped].judged = false;
            families.push(unjudged);
        }
        // One witness offered for two cells.
        let mut shared = all_pass();
        shared[0].nat_run_nonce = Some("n".to_owned());
        shared[1].nat_run_nonce = Some("n".to_owned());
        families.push(shared);
        // Records under profiles nobody asked for, in cells the judge defines
        // and in cells it does not: both versions ignore them.
        let mut stray = all_pass();
        for profile in ["full_cone", "symmetric", "double_nat_cgnat"] {
            for spec in REPORT_SPECS {
                stray.push(passing(spec.suite, profile));
                stray.push(matrix_record(spec.suite, profile, CHECK_FAIL, false, None));
            }
        }
        families.push(stray);
        for (idx, records) in families.iter().enumerate() {
            assert_eq!(
                validate_matrix(records, &default),
                legacy_validate_matrix(records, &default),
                "record set {idx}"
            );
        }
        assert_eq!(
            validate_matrix(&[], &[]),
            legacy_validate_matrix(&[], &[]),
            "an empty required set is still refused"
        );
    }

    /// Beyond the default set the only difference from the old function is that
    /// the cells the judge does not define are no longer demanded: every other
    /// line, in the same order, is the same.
    #[test]
    fn a_nat_request_differs_from_the_old_matrix_only_in_the_undefined_cells() {
        let required = profiles_of(&[
            "baseline_lan",
            "full_cone",
            "port_restricted_cone",
            "symmetric",
        ]);
        for records in [
            Vec::new(),
            REPORT_SPECS
                .iter()
                .map(|spec| passing(spec.suite, "baseline_lan"))
                .collect::<Vec<_>>(),
            vec![
                passing(SUITE_DIRECT, "full_cone"),
                matrix_record(SUITE_SOAK, "port_restricted_cone", CHECK_PASS, false, None),
            ],
        ] {
            let old = legacy_validate_matrix(&records, &required);
            let kept: Vec<String> = old
                .iter()
                .filter(|line| {
                    REPORT_SPECS.iter().all(|spec| {
                        required.iter().all(|profile| {
                            **line != missing(spec.suite, profile)
                                || matrix_cell_required(spec.suite, profile)
                        })
                    })
                })
                .cloned()
                .collect();
            assert_eq!(validate_matrix(&records, &required), kept);
            assert!(kept.len() <= old.len());
        }
    }

    #[test]
    fn symmetric_demands_only_the_relay_cell() {
        let required = profiles_of(&["symmetric"]);
        assert_eq!(
            validate_matrix(&[], &required),
            vec![missing(SUITE_RELAY, "symmetric")]
        );
        assert_eq!(
            validate_matrix(&[passing(SUITE_RELAY, "symmetric")], &required),
            Vec::<String>::new()
        );
        // Direct under symmetric is the judge's NoPath cell: not demanded, so a
        // run that passes only the relay claim fills the matrix for symmetric.
        assert!(
            !validate_matrix(&[], &required)
                .iter()
                .any(|line| line.contains(SUITE_DIRECT))
        );
    }

    #[test]
    fn the_cones_demand_direct_dns_soak_and_adversarial_but_not_relay_or_failback() {
        for profile in ["full_cone", "port_restricted_cone"] {
            let required = profiles_of(&[profile]);
            let errors = validate_matrix(&[], &required);
            assert_eq!(
                errors,
                vec![
                    missing(SUITE_DIRECT, profile),
                    missing(SUITE_ADVERSARIAL, profile),
                    missing(SUITE_DNS, profile),
                    missing(SUITE_SOAK, profile),
                ],
                "{profile}"
            );
            assert!(errors.contains(&format!(
                "missing matrix evidence: suite=cross_network_traversal_adversarial nat_profile={profile}"
            )));
            for suite in [SUITE_RELAY, SUITE_FAILBACK] {
                assert!(
                    !errors.iter().any(|line| line.contains(suite)),
                    "{suite} x {profile} is not a cell"
                );
            }
            // The four defined cells filled: the matrix is complete without
            // relay and failback.
            let filled: Vec<ReportRecord> =
                [SUITE_DIRECT, SUITE_ADVERSARIAL, SUITE_DNS, SUITE_SOAK]
                    .iter()
                    .map(|suite| passing(suite, profile))
                    .collect();
            assert_eq!(validate_matrix(&filled, &required), Vec::<String>::new());
            // ... and the adversarial cell alone missing still fails it (N12
            // keeps blocking while that stage is closed).
            let without_adversarial: Vec<ReportRecord> = [SUITE_DIRECT, SUITE_DNS, SUITE_SOAK]
                .iter()
                .map(|suite| passing(suite, profile))
                .collect();
            assert_eq!(
                validate_matrix(&without_adversarial, &required),
                vec![missing(SUITE_ADVERSARIAL, profile)]
            );
        }
    }

    /// `double_nat_cgnat` (and any name the judge defines nothing for) has no
    /// cell: a request for it must fail, never pass by demanding nothing.
    #[test]
    fn a_profile_with_no_defined_cell_cannot_be_required() {
        for profile in ["double_nat_cgnat", "no_such_nat_profile"] {
            let alone = validate_matrix(&[], &profiles_of(&[profile]));
            assert_eq!(
                alone,
                vec![format!(
                    "required NAT profile `{profile}` has no cell with a defined pass shape in any suite, so the matrix cannot prove it"
                )],
                "{profile}"
            );
            // Beside a complete baseline matrix the profile is still refused.
            let baseline: Vec<ReportRecord> = REPORT_SPECS
                .iter()
                .map(|spec| passing(spec.suite, "baseline_lan"))
                .collect();
            let mixed = validate_matrix(&baseline, &profiles_of(&["baseline_lan", profile]));
            assert_eq!(mixed.len(), 1, "{mixed:?}");
            assert!(mixed[0].contains(profile), "{mixed:?}");
        }
    }

    /// Absence is tolerated for an undefined cell; a record that is present is
    /// not ignored: it must be a judged pass, like a record of a demanded cell.
    #[test]
    fn a_present_record_of_an_undefined_cell_is_still_checked() {
        let required = profiles_of(&["full_cone"]);
        let defined = || -> Vec<ReportRecord> {
            [SUITE_DIRECT, SUITE_ADVERSARIAL, SUITE_DNS, SUITE_SOAK]
                .iter()
                .map(|suite| passing(suite, "full_cone"))
                .collect()
        };
        let with = |extra: ReportRecord| -> Vec<String> {
            let mut records = defined();
            records.push(extra);
            validate_matrix(&records, &required)
        };
        let bad = "matrix record for a cell with no defined pass shape is not a judged pass";
        // Not judged, not a pass, or both: refused, for relay and for failback.
        for suite in [SUITE_RELAY, SUITE_FAILBACK] {
            let unjudged = with(matrix_record(suite, "full_cone", CHECK_PASS, false, None));
            assert_eq!(
                unjudged,
                vec![format!("{bad}: suite={suite} nat_profile=full_cone")]
            );
            let failed = with(matrix_record(suite, "full_cone", CHECK_FAIL, true, None));
            assert_eq!(
                failed,
                vec![format!("{bad}: suite={suite} nat_profile=full_cone")]
            );
            // A judged pass is not an error (the judge itself decides whether
            // such a report can be judged at all).
            assert_eq!(
                with(passing(suite, "full_cone")),
                Vec::<String>::new(),
                "{suite}"
            );
        }
        // A record under a profile nobody required stays ignored, as before.
        assert_eq!(
            with(matrix_record(
                SUITE_RELAY,
                "symmetric",
                CHECK_FAIL,
                false,
                None
            )),
            Vec::<String>::new()
        );
        // A good record beside a bad one for the same undefined cell: the cell
        // has a judged pass, so it is not reported (the demanded-cell rule).
        let mut records = defined();
        records.push(matrix_record(
            SUITE_RELAY,
            "full_cone",
            CHECK_FAIL,
            false,
            None,
        ));
        records.push(passing(SUITE_RELAY, "full_cone"));
        assert_eq!(validate_matrix(&records, &required), Vec::<String>::new());
    }

    /// A missing demanded cell keeps its error line and still fails the
    /// command: `execute_ops_validate_cross_network_nat_matrix` returns Err, the
    /// process exits non-zero, and the stage maps that to Failed.
    #[test]
    fn a_missing_demanded_cell_still_fails_the_matrix_command() {
        let temp_dir = TempDir::create().expect("temp dir");
        let error =
            execute_ops_validate_cross_network_nat_matrix(ValidateCrossNetworkNatMatrixConfig {
                reports: Vec::new(),
                artifact_dir: Some(temp_dir.path().to_path_buf()),
                required_nat_profiles: profiles_of(&["symmetric"]),
                max_evidence_age_seconds: 60,
                expected_git_commit: None,
                output: None,
            })
            .expect_err("no report: the relay cell is missing");
        assert!(
            error.contains("missing matrix evidence: suite=cross_network_relay_remote_exit nat_profile=symmetric"),
            "{error}"
        );
        assert!(
            !error.contains(SUITE_DIRECT),
            "the NoPath cell is not demanded: {error}"
        );
        let vacuous =
            execute_ops_validate_cross_network_nat_matrix(ValidateCrossNetworkNatMatrixConfig {
                reports: Vec::new(),
                artifact_dir: Some(temp_dir.path().to_path_buf()),
                required_nat_profiles: profiles_of(&["double_nat_cgnat"]),
                max_evidence_age_seconds: 60,
                expected_git_commit: None,
                output: None,
            })
            .expect_err("a profile with no defined cell cannot pass empty");
        assert!(
            vacuous.contains("has no cell with a defined pass shape"),
            "{vacuous}"
        );
    }

    /// The same rule from report files on disk, through the loader the
    /// readiness and matrix commands use.
    #[test]
    fn matrix_records_carry_the_witness_nonce_from_the_report_files() {
        use crate::ops_cross_network_nat_witness::tests::good;
        let temp_dir = TempDir::create().expect("temp dir");
        let mut paths = Vec::new();
        for suite in [
            "cross_network_direct_remote_exit",
            "cross_network_remote_exit_soak",
        ] {
            let spec = report_spec_by_suite(suite).expect("spec exists");
            let mut payload =
                report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
            payload["network_context"]["nat_profile"] = json!("full_cone");
            payload["network_context"]["nat_enforcement"] = good("full_cone");
            let path = temp_dir.path().join(spec.filename);
            fs::write(
                &path,
                serde_json::to_string_pretty(&payload).expect("render"),
            )
            .expect("write report");
            paths.push(path);
        }
        let (records, errors) = discover_matrix_records(&paths, 60, None);
        assert_eq!(errors, Vec::<String>::new());
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|record| record.nat_run_nonce.is_some()));
        let errors = validate_matrix(&records, &["full_cone".to_owned()]);
        assert!(
            errors
                .iter()
                .any(|entry| entry.contains("one witness cannot fill two matrix cells")),
            "{errors:?}"
        );
    }

    #[test]
    fn validate_report_payload_rejects_pass_status_with_failed_required_check() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_direct_remote_exit").expect("direct spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let mut payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        payload["checks"]["direct_remote_exit_success"] = Value::String(CHECK_FAIL.to_owned());

        let errors = validate_report_payload(&report_path, &payload, Some(60), Some(unix_now()));

        assert!(
            errors.iter().any(|entry| entry.contains(
                "status=pass requires all required checks to pass; failing checks: direct_remote_exit_success"
            )),
            "expected pass-with-failing-check error, got: {errors:?}"
        );
    }

    #[test]
    fn validate_cross_network_remote_exit_readiness_rejects_missing_canonical_reports() {
        let temp_dir = TempDir::create().expect("temp dir");
        let err = validate_cross_network_remote_exit_readiness(
            temp_dir.path(),
            60,
            Some(TEST_GIT_COMMIT),
            &default_required_nat_profiles(),
        )
        .expect_err("missing canonical reports must fail");

        assert!(
            err.contains("cross_network_direct_remote_exit_report.json: missing report file"),
            "expected missing canonical direct report error, got: {err}"
        );
        assert!(
            err.contains(
                "missing matrix evidence: suite=cross_network_direct_remote_exit nat_profile=baseline_lan"
            ),
            "expected missing matrix coverage error, got: {err}"
        );
    }

    #[test]
    fn validate_report_payload_rejects_pass_status_without_live_path_evidence() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_direct_remote_exit").expect("direct spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let mut payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        payload
            .as_object_mut()
            .expect("payload object")
            .remove("path_evidence");

        let errors = validate_report_payload(&report_path, &payload, Some(60), Some(unix_now()));

        assert!(
            errors
                .iter()
                .any(|entry| entry.contains("path_evidence must be present")),
            "expected missing path evidence error, got: {errors:?}"
        );
    }

    #[test]
    fn validate_cross_network_remote_exit_readiness_accepts_complete_canonical_reports() {
        let temp_dir = TempDir::create().expect("temp dir");
        for spec in REPORT_SPECS {
            write_valid_report(temp_dir.path(), spec.suite).expect("write valid report");
        }

        validate_cross_network_remote_exit_readiness(
            temp_dir.path(),
            60,
            Some(TEST_GIT_COMMIT),
            &default_required_nat_profiles(),
        )
        .expect("complete canonical reports should validate");
    }

    #[test]
    fn collect_matrix_paths_finds_reports_nested_under_suite_dirs() {
        let temp_dir = TempDir::create().expect("temp dir");
        let suite_dir = temp_dir.path().join("cross_network_direct_remote_exit");
        fs::create_dir_all(&suite_dir).expect("create suite dir");
        let nested = suite_dir.join("cross_network_direct_remote_exit_report.json");
        fs::write(&nested, "{}\n").expect("write nested report");
        let nested_profile =
            suite_dir.join("cross_network_direct_remote_exit_baseline_lan_report.json");
        fs::write(&nested_profile, "{}\n").expect("write nested per-profile report");

        let paths =
            collect_matrix_paths(&[], Some(temp_dir.path().to_path_buf())).expect("collect paths");

        assert!(
            paths.iter().any(|path| path == &nested),
            "nested suite report must be discovered, got: {paths:?}"
        );
        assert!(
            paths.iter().any(|path| path == &nested_profile),
            "nested per-profile report must be discovered, got: {paths:?}"
        );
    }

    #[test]
    fn generate_fail_report_ignores_missing_inherited_path_evidence() {
        let temp_dir = TempDir::create().expect("temp dir");
        let child_report_path = temp_dir.path().join("child-fail-report.json");
        let source_path = temp_dir.path().join("source.log");
        let log_path = temp_dir.path().join("parent.log");
        let report_path = temp_dir.path().join("parent-report.json");
        fs::write(&source_path, "source\n").expect("write source artifact");
        fs::write(&child_report_path, "{\n  \"status\": \"fail\"\n}\n")
            .expect("write child fail report");

        let config = GenerateCrossNetworkRemoteExitReportConfig {
            suite: "cross_network_remote_exit_dns".to_owned(),
            report_path: report_path.clone(),
            log_path,
            status: CHECK_FAIL.to_owned(),
            failure_summary: "direct child failed before live path proof".to_owned(),
            environment: "unit_test".to_owned(),
            implementation_state: "live_measured_validator".to_owned(),
            source_artifacts: vec![source_path],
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
            check_overrides: Vec::new(),
            path_status_line: None,
            path_evidence_report: Some(child_report_path),
            entry_status_line: None,
            entry_status_uncaptured_reason: None,
            evidence_notes: Vec::new(),
            nat_enforcement: None,
        };

        execute_ops_generate_cross_network_remote_exit_report(config)
            .expect("fail report should still be written");

        let payload = parse_report_payload(report_path.as_path()).expect("parse generated report");
        assert_eq!(
            payload
                .get("status")
                .and_then(Value::as_str)
                .expect("status should be present"),
            CHECK_FAIL
        );
        assert!(
            payload.get("path_evidence").is_none(),
            "fail report should omit inherited path evidence when child evidence is unavailable"
        );
    }

    /// The generator records the NAT witness the bracket hands it under
    /// `network_context.nat_enforcement`, verbatim, and writes nothing there
    /// when it is given none. It judges nothing itself: a `pass` report is
    /// held to the witness by the validator (`nat_witness_problems`).
    #[test]
    fn generate_report_records_the_nat_witness_it_is_given_and_nothing_otherwise() {
        for witness in [
            None,
            Some(json!({"schema": 2, "marker": "witness-under-test"})),
        ] {
            let temp_dir = TempDir::create().expect("temp dir");
            let source_path = temp_dir.path().join("source.log");
            let report_path = temp_dir.path().join("report.json");
            fs::write(&source_path, "source\n").expect("write source artifact");
            let config = GenerateCrossNetworkRemoteExitReportConfig {
                suite: "cross_network_remote_exit_dns".to_owned(),
                report_path: report_path.clone(),
                log_path: temp_dir.path().join("report.log"),
                status: CHECK_FAIL.to_owned(),
                failure_summary: "scenario failed under NAT".to_owned(),
                environment: "unit_test".to_owned(),
                implementation_state: "live_measured_validator".to_owned(),
                source_artifacts: vec![source_path],
                log_artifacts: Vec::new(),
                client_host: Some("client-host".to_owned()),
                exit_host: Some("exit-host".to_owned()),
                relay_host: None,
                probe_host: None,
                client_network_id: Some("client-net".to_owned()),
                exit_network_id: Some("exit-net".to_owned()),
                relay_network_id: None,
                nat_profile: "full_cone".to_owned(),
                impairment_profile: "none".to_owned(),
                check_overrides: Vec::new(),
                path_status_line: None,
                path_evidence_report: None,
                entry_status_line: None,
                entry_status_uncaptured_reason: None,
                evidence_notes: Vec::new(),
                nat_enforcement: witness.clone(),
            };
            execute_ops_generate_cross_network_remote_exit_report(config)
                .expect("a fail report under a NAT label is written");
            let payload =
                parse_report_payload(report_path.as_path()).expect("parse generated report");
            let context = payload
                .get("network_context")
                .and_then(Value::as_object)
                .expect("network_context");
            assert_eq!(context.get("nat_profile"), Some(&json!("full_cone")));
            assert_eq!(context.get("nat_enforcement"), witness.as_ref());
        }
    }

    #[test]
    fn generate_pass_report_rejects_missing_inherited_path_evidence() {
        let temp_dir = TempDir::create().expect("temp dir");
        let child_report_path = temp_dir.path().join("child-fail-report.json");
        let source_path = temp_dir.path().join("source.log");
        let log_path = temp_dir.path().join("parent.log");
        let report_path = temp_dir.path().join("parent-report.json");
        let direct_report_path = temp_dir
            .path()
            .join("cross_network_remote_exit_dns_direct_remote_exit_report.json");
        let direct_log_path = temp_dir
            .path()
            .join("cross_network_remote_exit_dns_direct_remote_exit.log");
        let managed_dns_report_path = temp_dir
            .path()
            .join("cross_network_remote_exit_dns_managed_dns_report.json");
        let managed_dns_log_path = temp_dir
            .path()
            .join("cross_network_remote_exit_dns_managed_dns.log");
        fs::write(&source_path, "source\n").expect("write source artifact");
        fs::write(&child_report_path, "{\n  \"status\": \"fail\"\n}\n")
            .expect("write child fail report");
        fs::write(&direct_report_path, "child direct report\n").expect("write child direct report");
        fs::write(&direct_log_path, "child direct log\n").expect("write child direct log");
        fs::write(&managed_dns_report_path, "managed dns report\n")
            .expect("write managed dns report");
        fs::write(&managed_dns_log_path, "managed dns log\n").expect("write managed dns log");

        let config = GenerateCrossNetworkRemoteExitReportConfig {
            suite: "cross_network_remote_exit_dns".to_owned(),
            report_path,
            log_path,
            status: CHECK_PASS.to_owned(),
            failure_summary: String::new(),
            environment: "unit_test".to_owned(),
            implementation_state: "live_measured_validator".to_owned(),
            source_artifacts: vec![source_path, direct_report_path, managed_dns_report_path],
            log_artifacts: vec![direct_log_path, managed_dns_log_path],
            client_host: Some("client-host".to_owned()),
            exit_host: Some("exit-host".to_owned()),
            relay_host: None,
            probe_host: None,
            client_network_id: Some("client-net".to_owned()),
            exit_network_id: Some("exit-net".to_owned()),
            relay_network_id: None,
            nat_profile: "baseline_lan".to_owned(),
            impairment_profile: "none".to_owned(),
            check_overrides: vec![
                "managed_dns_resolution_success=pass".to_owned(),
                "remote_exit_dns_fail_closed=pass".to_owned(),
                "remote_exit_no_underlay_leak=pass".to_owned(),
            ],
            path_status_line: None,
            path_evidence_report: Some(child_report_path),
            entry_status_line: None,
            entry_status_uncaptured_reason: None,
            evidence_notes: Vec::new(),
            nat_enforcement: None,
        };

        let err = execute_ops_generate_cross_network_remote_exit_report(config)
            .expect_err("pass report must reject missing inherited live path evidence");
        assert!(
            err.contains("report is missing path_evidence"),
            "expected inherited path evidence failure, got: {err}"
        );
    }

    /// Verbatim `rustynet status` line from the katana-xnet-1280 entry node
    /// (`cross_network_failback_roaming.log` line 400): the stage passed while
    /// the entry was already FailClosed/Permanent, which is exactly the
    /// evidence this report field exists to carry.
    const KATANA_XNET_1280_ENTRY_STATUS_LINE: &str = "node_id=katana-entry-1-bootstrap node_role=admin state=FailClosed generation=2 exit_node=katana-exit-1-bootstrap selected_exit_peer_endpoint=none selected_exit_peer_endpoint_error=peer_is_not_managed_by_phase10 managed_peer_endpoints=none managed_peer_endpoints_error=none serving_exit_node=false lan_access=off restricted_safe_mode=true restriction_mode=Permanent bootstrap_error=reconcile failure threshold exceeded: 54 reconcile_attempts=655 reconcile_failures=54 last_reconcile_unix=1794137386 last_reconcile_error=reconcile dataplane apply failed: system error: route apply failed: route interface resolution failed for 198.18.10.4: non-unicast route: local 198.18.10.4 dev lo table local src 198.18.10.4 uid 0      cache <local> encrypted_key_store=true auto_tunnel_enforce=true path_mode=fail_closed path_reason=fail_closed path_programmed_mode=fail_closed path_programmed_reason=fail_closed path_live_proven=false path_programmed_peer_count=0 path_live_peer_count=0 path_programmed_direct_peers=0 path_programmed_relay_peers=0 path_live_direct_peers=0 path_live_relay_peers=0 path_latest_live_handshake_unix=none relay_session_configured=false relay_session_state=disabled relay_session_established_peers=0 relay_session_expired_peers=0 relay_session_next_expiry_unix=none transport_socket_identity_state=authoritative_backend_shared_transport transport_socket_identity_error=none transport_socket_identity_label=wireguard-linux-userspace-shared-authoritative-transport transport_socket_identity_local_addr=0.0.0.0:51820 dns_zone_state=invalid dns_zone_record_count=0 dns_zone_error=dns_zone_bundle_is_stale traversal_authority=enforced_v1 traversal_peer_count=2 traversal_probe_max_candidates=8 traversal_probe_max_pairs=24 traversal_probe_rounds=3 traversal_probe_round_spacing_ms=80 traversal_probe_relay_switch_after_failures=3 traversal_probe_handshake_freshness_secs=30 traversal_probe_reprobe_interval_secs=30 traversal_probe_result=none traversal_probe_reason=none traversal_probe_attempts=0 traversal_probe_endpoint=none traversal_probe_latest_handshake_unix=none traversal_probe_next_reprobe_unix=none traversal_probe_peer_count=0 traversal_probe_direct_peers=0 traversal_probe_relay_peers=0 traversal_preexpiry_refresh_events=0 traversal_last_preexpiry_refresh_unix=none traversal_stale_rejections=0 traversal_replay_rejections=0 traversal_future_dated_rejections=0 traversal_endpoint_change_events=1 traversal_endpoint_fingerprint=e2c19c8665b1317432a0d163193e391061a9dc536b698718fcad4e7780b8036c traversal_alarm_state=ok traversal_alarm_reason=none dns_alarm_state=error dns_alarm_reason=dns_zone_bundle_is_stale dns_preexpiry_refresh_events=6 dns_last_preexpiry_refresh_unix=1794136934 dns_stale_rejections=16 dns_replay_rejections=0 dns_future_dated_rejections=0 stun_candidate_local_addrs=none stun_transport_port_binding=none auto_port_forward_exit=false port_forward_external_port=none port_forward_error=none last_assignment=1794137292:1794137292612091510 membership_epoch=4 membership_active_nodes=4 dns_scoped_apply_degraded=false local_wg_public_key=CNPoX0V1b5edTC/FoRfhXTC/7gFD02jWPGWCF5OKfR8= gossip_state=active gossip_accepted_total=32 gossip_minted_total=25 gossip_push_failures_total=0 gossip_recv_errors_total=0 gossip_rejected_total=12 gossip_reject_reasons=unknown_source=12 gossip_peers_registered=2 gossip_local_epoch=4 gossip_identity_mismatch=false gossip_transport_error=none substrate_transit=lab-active overlay=rustynet-vx0 underlay=ens3 peers=3";

    #[test]
    fn parse_entry_status_line_reads_the_katana_xnet_1280_line_field_for_field() {
        let parsed = parse_entry_status_line(KATANA_XNET_1280_ENTRY_STATUS_LINE);
        assert!(
            parsed.duplicate_keys.is_empty(),
            "the real xnet-1280 line has no duplicated keys: {:?}",
            parsed.duplicate_keys
        );
        let fields = parsed.fields;
        assert_eq!(
            fields.get("node_id").map(String::as_str),
            Some("katana-entry-1-bootstrap")
        );
        assert_eq!(fields.get("state").map(String::as_str), Some("FailClosed"));
        assert_eq!(
            fields.get("restricted_safe_mode").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            fields.get("restriction_mode").map(String::as_str),
            Some("Permanent")
        );
        assert_eq!(
            fields.get("last_reconcile_unix").map(String::as_str),
            Some("1794137386")
        );
        let reconcile_error = fields
            .get("last_reconcile_error")
            .map(String::as_str)
            .expect("last_reconcile_error should parse");
        assert!(
            reconcile_error.starts_with("reconcile dataplane apply failed:"),
            "unexpected last_reconcile_error head: {reconcile_error}"
        );
        assert!(
            reconcile_error.ends_with("cache <local>"),
            "multi-word value must run to the next key boundary, got tail: {reconcile_error}"
        );
        assert_eq!(
            fields.get("encrypted_key_store").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            fields.get("path_mode").map(String::as_str),
            Some("fail_closed")
        );
        assert_eq!(
            fields.get("traversal_alarm_state").map(String::as_str),
            Some("ok")
        );
        assert_eq!(
            fields.get("dns_alarm_state").map(String::as_str),
            Some("error")
        );
        assert_eq!(fields.get("peers").map(String::as_str), Some("3"));
    }

    #[test]
    fn parse_entry_status_line_records_duplicate_keys_first_wins() {
        // Review note L1: the daemon never emits a duplicated key, so seeing
        // one is evidence — the FIRST occurrence wins and the repeat is
        // recorded once, never silently overwritten.
        let parsed = parse_entry_status_line("state=ok state=bad peers=3 peers=4");
        assert_eq!(parsed.fields.get("state").map(String::as_str), Some("ok"));
        assert_eq!(parsed.fields.get("peers").map(String::as_str), Some("3"));
        assert_eq!(
            parsed.duplicate_keys,
            vec!["state".to_owned(), "peers".to_owned()],
            "duplicates recorded once, in first-duplicate order"
        );

        let clean = parse_entry_status_line("state=ok peers=3");
        assert!(clean.duplicate_keys.is_empty());
    }

    #[test]
    fn parse_entry_status_line_is_total_on_truncated_and_foreign_lines() {
        // Keyless tokens after an open key are that key's value (values may
        // contain spaces), so trailing junk attaches to `state` instead of
        // fabricating fields or aborting.
        let fields = parse_entry_status_line("state=FailClosed dangling no-equals 9.9.9.9").fields;
        assert_eq!(
            fields.get("state").map(String::as_str),
            Some("FailClosed dangling no-equals 9.9.9.9")
        );
        assert_eq!(fields.len(), 1, "keyless tokens must not fabricate fields");

        assert!(
            parse_entry_status_line("   ").fields.is_empty(),
            "blank lines parse to no fields"
        );
        assert!(
            parse_entry_status_line("no keys at all").fields.is_empty(),
            "foreign lines parse to no fields"
        );
        let underscore_noise = parse_entry_status_line("state=ok _hidden=1").fields;
        assert_eq!(
            underscore_noise.get("state").map(String::as_str),
            Some("ok _hidden=1"),
            "underscore-led keys are not field boundaries"
        );
        assert_eq!(underscore_noise.len(), 1);
        assert!(
            parse_entry_status_line("State=ok").fields.is_empty(),
            "uppercase-led keys are not status fields"
        );

        // A value that itself contains `key=` shaped text (gossip reject
        // reasons) stays attached to its opening key; the boundary is the
        // FIRST plausible key of the token run, so nested `a=b` text splits
        // the value — acceptable lossiness, never an error.
        let nested =
            parse_entry_status_line("gossip_reject_reasons=unknown_source=12 state=ok").fields;
        assert_eq!(
            nested.get("gossip_reject_reasons").map(String::as_str),
            Some("unknown_source=12")
        );
        assert_eq!(nested.get("state").map(String::as_str), Some("ok"));
    }

    #[test]
    fn generated_report_carries_the_entry_status_block_verbatim() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec = report_spec_by_suite("cross_network_remote_exit_dns").expect("dns spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let source_path = temp_dir.path().join("source.json");
        let log_path = temp_dir.path().join("parent.log");
        fs::write(&source_path, "{}").expect("write source artifact");
        fs::write(&log_path, "log\n").expect("write log artifact");
        let config = GenerateCrossNetworkRemoteExitReportConfig {
            suite: "cross_network_remote_exit_dns".to_owned(),
            report_path: report_path.clone(),
            log_path,
            status: CHECK_FAIL.to_owned(),
            failure_summary: "entry FailClosed while the stage still passed".to_owned(),
            environment: "unit_test".to_owned(),
            implementation_state: "live_measured_validator".to_owned(),
            source_artifacts: vec![source_path],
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
            check_overrides: Vec::new(),
            path_status_line: None,
            path_evidence_report: None,
            entry_status_line: Some(
                "state=FailClosed restriction_mode=Permanent path_mode=fail_closed state=FailClosed"
                    .to_owned(),
            ),
            entry_status_uncaptured_reason: None,
            evidence_notes: vec![
                "entry-posture evidence write failed at relay_stage_enforced: disk full"
                    .to_owned(),
            ],
            nat_enforcement: None,
        };

        execute_ops_generate_cross_network_remote_exit_report(config)
            .expect("fail report with entry status should be written");

        let payload = parse_report_payload(report_path.as_path()).expect("parse generated report");
        let entry_status = payload
            .get("entry_status")
            .and_then(Value::as_object)
            .expect("entry_status block should be present");
        assert_eq!(
            entry_status.get("raw").and_then(Value::as_str),
            Some(
                "state=FailClosed restriction_mode=Permanent path_mode=fail_closed state=FailClosed",
            )
        );
        let fields = entry_status
            .get("fields")
            .and_then(Value::as_object)
            .expect("entry_status.fields should be present");
        assert_eq!(
            fields.get("restriction_mode").and_then(Value::as_str),
            Some("Permanent")
        );
        assert_eq!(
            fields.get("path_mode").and_then(Value::as_str),
            Some("fail_closed")
        );
        // Review note L1: the trailing duplicate is recorded, not silently
        // resolved; the first occurrence already carries the fields above.
        assert_eq!(
            entry_status.get("duplicate_keys").and_then(Value::as_array),
            Some(&vec![Value::String("state".to_owned())])
        );
        // Review note M5: a best-effort capture that could not write its
        // artifact surfaces as an `evidence_notes` array, never silently.
        assert_eq!(
            payload.get("evidence_notes").and_then(Value::as_array),
            Some(&vec![Value::String(
                "entry-posture evidence write failed at relay_stage_enforced: disk full".to_owned()
            )])
        );
    }

    #[test]
    fn generated_report_omits_the_entry_status_block_when_the_line_is_absent_or_blank() {
        for (label, entry_status_line) in [("absent", None), ("blank", Some("   ".to_owned()))] {
            let temp_dir = TempDir::create().expect("temp dir");
            let spec =
                report_spec_by_suite("cross_network_remote_exit_dns").expect("dns spec exists");
            let report_path = temp_dir.path().join(spec.filename);
            let source_path = temp_dir.path().join("source.json");
            let log_path = temp_dir.path().join("parent.log");
            fs::write(&source_path, "{}").expect("write source artifact");
            fs::write(&log_path, "log\n").expect("write log artifact");
            let config = GenerateCrossNetworkRemoteExitReportConfig {
                suite: "cross_network_remote_exit_dns".to_owned(),
                report_path: report_path.clone(),
                log_path,
                status: CHECK_FAIL.to_owned(),
                failure_summary: "direct child failed before live path proof".to_owned(),
                environment: "unit_test".to_owned(),
                implementation_state: "live_measured_validator".to_owned(),
                source_artifacts: vec![source_path],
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
                check_overrides: Vec::new(),
                path_status_line: None,
                path_evidence_report: None,
                entry_status_line,
                entry_status_uncaptured_reason: None,
                evidence_notes: Vec::new(),
                nat_enforcement: None,
            };

            execute_ops_generate_cross_network_remote_exit_report(config)
                .expect("fail report should still be written");

            let payload =
                parse_report_payload(report_path.as_path()).expect("parse generated report");
            assert!(
                payload.get("entry_status").is_none(),
                "{label}: entry_status block must be omitted"
            );
        }
    }

    #[test]
    fn generated_report_records_an_uncaptured_entry_status_with_its_reason() {
        // Review note L2: a scenario that fails before the steady-state
        // capture leaves an explicit `captured: false` block with the
        // reason, not an ambiguous absence.
        let temp_dir = TempDir::create().expect("temp dir");
        let spec = report_spec_by_suite("cross_network_remote_exit_dns").expect("dns spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let log_path = temp_dir.path().join("parent.log");
        let source_path = temp_dir.path().join("source.json");
        fs::write(&source_path, "{}").expect("write source artifact");
        fs::write(&log_path, "log\n").expect("write log artifact");
        let config = GenerateCrossNetworkRemoteExitReportConfig {
            suite: "cross_network_remote_exit_dns".to_owned(),
            report_path: report_path.clone(),
            log_path,
            status: CHECK_FAIL.to_owned(),
            failure_summary: "relay bootstrap failed, refusing to roam off it".to_owned(),
            environment: "unit_test".to_owned(),
            implementation_state: "live_measured_validator".to_owned(),
            source_artifacts: vec![source_path],
            log_artifacts: Vec::new(),
            client_host: Some("client-host".to_owned()),
            exit_host: Some("exit-host".to_owned()),
            relay_host: Some("relay-host".to_owned()),
            probe_host: None,
            client_network_id: Some("client-net".to_owned()),
            exit_network_id: Some("exit-net".to_owned()),
            relay_network_id: Some("net-relay".to_owned()),
            nat_profile: "baseline_lan".to_owned(),
            impairment_profile: "none".to_owned(),
            check_overrides: Vec::new(),
            path_status_line: None,
            path_evidence_report: None,
            entry_status_line: None,
            entry_status_uncaptured_reason: Some(
                "entry status was not captured: the scenario failed before the steady-state capture"
                    .to_owned(),
            ),
            evidence_notes: Vec::new(),
            nat_enforcement: None,
        };

        execute_ops_generate_cross_network_remote_exit_report(config)
            .expect("fail report should still be written");

        let payload = parse_report_payload(report_path.as_path()).expect("parse generated report");
        let entry_status = payload
            .get("entry_status")
            .and_then(Value::as_object)
            .expect("entry_status block must be present");
        assert_eq!(
            entry_status.get("captured").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(
            entry_status.get("reason").and_then(Value::as_str),
            Some(
                "entry status was not captured: the scenario failed before the steady-state capture"
            )
        );
    }

    #[test]
    fn validate_report_payload_rejects_failback_pass_without_measured_child_artifacts() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_failback_roaming").expect("failback spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let mut payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        let source_artifacts = payload
            .as_object_mut()
            .expect("payload object")
            .get_mut("source_artifacts")
            .and_then(Value::as_array_mut)
            .expect("source artifacts array");
        source_artifacts.retain(|entry| {
            let Some(raw_path) = entry.as_str() else {
                return true;
            };
            !raw_path.ends_with("cross_network_failback_roaming_relay_stage_report.json")
        });

        let errors = validate_report_payload(&report_path, &payload, Some(60), Some(unix_now()));

        assert!(
            errors.iter().any(|entry| entry.contains(
                "source_artifacts must include measured evidence file \"cross_network_failback_roaming_relay_stage_report.json\""
            )),
            "expected missing failback child artifact error, got: {errors:?}"
        );
    }

    #[test]
    fn validate_report_payload_rejects_pass_status_without_authoritative_transport_identity() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_direct_remote_exit").expect("direct spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let mut payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        payload["path_evidence"]["transport_socket_identity_state"] =
            Value::String("blocked_backend_opaque_socket".to_owned());

        let errors = validate_report_payload(&report_path, &payload, Some(60), Some(unix_now()));

        assert!(
            errors.iter().any(|entry| entry.contains(
                "path_evidence.transport_socket_identity_state must equal authoritative_backend_shared_transport"
            )),
            "expected authoritative shared transport rejection, got: {errors:?}"
        );
    }

    #[test]
    fn validate_report_payload_rejects_pass_status_with_failed_ssh_trust_summary() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_direct_remote_exit").expect("direct spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        let trust_summary_path = temp_dir
            .path()
            .join("cross_network_direct_remote_exit_ssh_trust_summary.txt");
        let summary = fs::read_to_string(&trust_summary_path).expect("read trust summary");
        let summary = summary.replace("all_targets_pinned=true", "all_targets_pinned=false");
        fs::write(&trust_summary_path, summary).expect("rewrite trust summary");

        let errors = validate_report_payload(&report_path, &payload, Some(60), Some(unix_now()));

        assert!(
            errors
                .iter()
                .any(|entry| entry.contains("all_targets_pinned must equal true")),
            "expected failed SSH trust summary rejection, got: {errors:?}"
        );
    }

    #[test]
    fn validate_report_payload_rejects_soak_pass_with_non_direct_samples() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_remote_exit_soak").expect("soak spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        let soak_summary_path = temp_dir
            .path()
            .join("cross_network_remote_exit_soak_monitor_summary.json");
        let mut soak_summary =
            parse_json_object_file(soak_summary_path.as_path(), "soak monitor summary")
                .expect("parse soak summary");
        soak_summary.insert("direct_samples".to_owned(), Value::from(23u64));
        soak_summary.insert("relay_samples".to_owned(), Value::from(1u64));
        soak_summary.insert(
            "first_non_direct_reason".to_owned(),
            Value::String("relay_selected_no_direct_candidate".to_owned()),
        );
        fs::write(
            &soak_summary_path,
            format!(
                "{}\n",
                serde_json::to_string_pretty(&Value::Object(soak_summary))
                    .expect("serialize soak summary")
            ),
        )
        .expect("rewrite soak summary");

        let errors = validate_report_payload(&report_path, &payload, Some(60), Some(unix_now()));

        assert!(
            errors.iter().any(|entry| entry.contains(
                "relay_samples must equal 0 for authoritative direct-path soak evidence"
            )),
            "expected soak relay-sample rejection, got: {errors:?}"
        );
    }

    /// The false-green this gate exists to stop. Each of the five pass-gating
    /// fields, when ABSENT, must be its own problem — previously `is_some_and`
    /// let absence satisfy the gate, so a netcheck line truncated after its
    /// mandatory prefix (`path_mode` is field 1; these are fields 59-68)
    /// recorded a PASS carrying no alarm evidence whatsoever.
    #[test]
    fn validate_report_payload_rejects_pass_status_with_a_missing_alarm_field() {
        // `traversal_error` is deliberately NOT in this list: it is
        // netcheck-only, and the soak suite legitimately supplies a
        // `rustynet status` line that lacks it. See the residual note at the
        // gate.
        for field in [
            "traversal_alarm_state",
            "dns_alarm_state",
            "traversal_alarm_reason",
            "dns_alarm_reason",
        ] {
            let temp_dir = TempDir::create().expect("temp dir");
            let spec = report_spec_by_suite("cross_network_direct_remote_exit")
                .expect("direct spec exists");
            let report_path = temp_dir.path().join(spec.filename);
            let mut payload =
                report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
            payload
                .as_object_mut()
                .expect("payload object")
                .get_mut("path_evidence")
                .and_then(Value::as_object_mut)
                .expect("path evidence object")
                .remove(field);

            let errors =
                validate_report_payload(&report_path, &payload, Some(60), Some(unix_now()));

            assert!(
                errors
                    .iter()
                    .any(|entry| entry.contains(&format!("path_evidence.{field} is missing"))),
                "a missing {field} must not satisfy a pass gate, got: {errors:?}"
            );
        }
    }

    /// The soak suite feeds this validator a `rustynet status` line, which
    /// carries the four alarm fields but NOT `traversal_error`. Requiring
    /// `traversal_error`'s presence would make that suite permanently
    /// un-passable — its report would never be written, and readiness requires
    /// it. This pins that a status-shaped payload still validates.
    ///
    /// Asserts `errors.is_empty()`, not merely the absence of one message: an
    /// earlier version checked only that a specific string was missing, which
    /// passed trivially when the fix was reverted and the string ceased to
    /// exist. It had no discriminating power at all.
    #[test]
    fn validate_report_payload_accepts_a_status_shaped_payload_without_traversal_error() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_remote_exit_soak").expect("soak spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let mut payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        payload
            .as_object_mut()
            .expect("payload object")
            .get_mut("path_evidence")
            .and_then(Value::as_object_mut)
            .expect("path evidence object")
            .remove("traversal_error");

        let errors = validate_report_payload(&report_path, &payload, Some(60), Some(unix_now()));

        assert!(
            errors.is_empty(),
            "a `rustynet status` shaped payload must still validate — the soak suite \
             supplies one and would otherwise be un-passable; got: {errors:?}"
        );
    }

    #[test]
    fn validate_report_payload_rejects_pass_status_with_critical_path_alarm() {
        let temp_dir = TempDir::create().expect("temp dir");
        let spec =
            report_spec_by_suite("cross_network_direct_remote_exit").expect("direct spec exists");
        let report_path = temp_dir.path().join(spec.filename);
        let mut payload =
            report_payload_for_test(spec, temp_dir.path(), CHECK_PASS).expect("test payload");
        payload
            .as_object_mut()
            .expect("payload object")
            .get_mut("path_evidence")
            .and_then(Value::as_object_mut)
            .expect("path evidence object")
            .insert(
                "traversal_alarm_state".to_owned(),
                Value::String("critical".to_owned()),
            );

        let errors = validate_report_payload(&report_path, &payload, Some(60), Some(unix_now()));

        assert!(
            errors.iter().any(|entry| entry.contains(
                "path_evidence.traversal_alarm_state must not be critical|error|missing for pass reports"
            )),
            "expected critical traversal alarm rejection, got: {errors:?}"
        );
    }

    /// Helper: build a clean soak-monitor-summary JSON `Value` whose
    /// shape matches the reviewed contract pinned by
    /// `CrossNetworkSoakMonitorSummaryView` (all 18 required counters,
    /// all 8 required status strings, plus an extra ride-through key
    /// to exercise `#[serde(flatten)] extra`).
    fn clean_soak_summary_value() -> Value {
        json!({
            "samples": 24u64,
            "failing_samples": 0u64,
            "max_consecutive_failures_observed": 0u64,
            "elapsed_secs": 120u64,
            "required_soak_duration_secs": 120u64,
            "direct_samples": 24u64,
            "relay_samples": 0u64,
            "fail_closed_samples": 0u64,
            "other_path_samples": 0u64,
            "path_transition_count": 0u64,
            "status_mismatch_samples": 0u64,
            "route_mismatch_samples": 0u64,
            "endpoint_mismatch_samples": 0u64,
            "dns_alarm_bad_samples": 0u64,
            "transport_identity_failures": 0u64,
            "endpoint_change_events_start": 1u64,
            "endpoint_change_events_end": 1u64,
            "endpoint_change_events_delta": 0u64,
            "direct_remote_exit_ready": "pass",
            "post_soak_bypass_ready": "pass",
            "no_plaintext_passphrase_files": "pass",
            "first_non_direct_reason": "none",
            "first_failure_reason": "none",
            "last_path_mode": "direct_active",
            "last_path_reason": "fresh_handshake_observed",
            "long_soak_stable": "pass",
            "extra_field": "ride-through",
        })
    }

    /// Clean fixture: a well-formed soak-monitor-summary deserializes
    /// into the typed view, every typed field lands in its slot, and
    /// the extra ride-through key flows into `#[serde(flatten)] extra`.
    #[test]
    fn cross_network_soak_monitor_summary_view_accepts_clean_artifact() {
        let payload = clean_soak_summary_value();
        let view: CrossNetworkSoakMonitorSummaryView = serde_json::from_value(payload)
            .expect("typed view accepts the clean soak monitor summary fixture");
        assert_eq!(view.samples, 24);
        assert_eq!(view.direct_samples, 24);
        assert_eq!(view.relay_samples, 0);
        assert_eq!(view.direct_remote_exit_ready, "pass");
        assert_eq!(view.last_path_mode, "direct_active");
        assert_eq!(view.last_path_reason, "fresh_handshake_observed");
        assert_eq!(
            view.extra.get("extra_field").and_then(Value::as_str),
            Some("ride-through"),
            "non-required keys must ride through #[serde(flatten)] extra"
        );
    }

    /// Missing required field rejected with a precise error that names
    /// the missing field. The serde error must mention `direct_samples`
    /// so the failure points to the source field — not a downstream
    /// "must be a non-negative integer" line.
    #[test]
    fn cross_network_soak_monitor_summary_view_rejects_missing_required_field() {
        let mut payload = clean_soak_summary_value();
        payload
            .as_object_mut()
            .expect("payload is an object")
            .remove("direct_samples");
        let err = serde_json::from_value::<CrossNetworkSoakMonitorSummaryView>(payload)
            .expect_err("missing direct_samples must be rejected at deserialize");
        let message = err.to_string();
        assert!(
            message.contains("direct_samples"),
            "error must name the missing required field: {message}"
        );
    }

    /// Wrong-type required field rejected at deserialize. `samples` is
    /// typed `u64`; supplying a string must fail at parse, not later
    /// via `as_u64()` returning `None` and downstream cross-field logic
    /// silently skipping.
    #[test]
    fn cross_network_soak_monitor_summary_view_rejects_wrong_type_required_field() {
        let mut payload = clean_soak_summary_value();
        payload
            .as_object_mut()
            .expect("payload is an object")
            .insert("samples".to_owned(), Value::String("twenty-four".into()));
        let err = serde_json::from_value::<CrossNetworkSoakMonitorSummaryView>(payload)
            .expect_err("string samples must be rejected at deserialize");
        let message = err.to_string();
        assert!(
            message.contains("samples") || message.contains("u64"),
            "error must point to the offending field or type: {message}"
        );
    }

    /// `into_value_map` round-trips: every typed field is re-injected
    /// at its original key and any flattened extras are preserved
    /// verbatim. This is the bridge downstream Map-walking helpers
    /// would rely on.
    #[test]
    fn cross_network_soak_monitor_summary_view_into_value_map_round_trips() {
        let payload = clean_soak_summary_value();
        let view: CrossNetworkSoakMonitorSummaryView =
            serde_json::from_value(payload).expect("typed view parses the clean fixture");
        let map = view.into_value_map();
        assert_eq!(
            map.get("samples").and_then(Value::as_u64),
            Some(24),
            "samples must round-trip"
        );
        assert_eq!(
            map.get("direct_samples").and_then(Value::as_u64),
            Some(24),
            "direct_samples must round-trip"
        );
        assert_eq!(
            map.get("endpoint_change_events_delta")
                .and_then(Value::as_u64),
            Some(0),
            "endpoint_change_events_delta must round-trip"
        );
        assert_eq!(
            map.get("direct_remote_exit_ready").and_then(Value::as_str),
            Some("pass"),
            "direct_remote_exit_ready must round-trip"
        );
        assert_eq!(
            map.get("last_path_reason").and_then(Value::as_str),
            Some("fresh_handshake_observed"),
            "last_path_reason must round-trip"
        );
        assert_eq!(
            map.get("extra_field").and_then(Value::as_str),
            Some("ride-through"),
            "scalar extras must be preserved verbatim"
        );
    }

    /// Helper: build a clean cross-network report payload value whose
    /// outermost shape matches the contract pinned by
    /// `CrossNetworkReportPayloadView` (typed required `suite`, all
    /// optional top-level scalars present, nested object/array
    /// sections present, plus an extra ride-through key to exercise
    /// `#[serde(flatten)] extra`).
    fn clean_report_payload_value() -> Value {
        json!({
            "schema_version": SCHEMA_VERSION,
            "phase": PHASE_NAME,
            "suite": "cross_network_direct_remote_exit",
            "environment": "unit_test",
            "evidence_mode": EVIDENCE_MODE,
            "captured_at_unix": 1_700_000_000u64,
            "git_commit": "a".repeat(40),
            "status": "pass",
            "failure_summary": "",
            "participants": {
                "client_host": "client",
                "exit_host": "exit",
            },
            "network_context": {
                "client_network_id": "net-client",
                "exit_network_id": "net-exit",
                "nat_profile": "baseline_lan",
                "impairment_profile": "none",
            },
            "checks": {
                "direct_remote_exit_success": "pass",
            },
            "path_evidence": {
                "path_mode": "direct_active",
            },
            "source_artifacts": ["source.txt"],
            "log_artifacts": ["log.txt"],
            "extra_field": "ride-through",
        })
    }

    /// Clean fixture: a well-formed report payload deserializes into
    /// the typed view, every typed field lands in its slot, and the
    /// extra ride-through key flows into `#[serde(flatten)] extra`.
    #[test]
    fn cross_network_report_payload_view_accepts_clean_payload() {
        let payload = clean_report_payload_value();
        let view: CrossNetworkReportPayloadView = serde_json::from_value(payload)
            .expect("typed view accepts the clean cross-network report payload fixture");
        assert_eq!(view.suite, "cross_network_direct_remote_exit");
        assert_eq!(view.schema_version, Some(SCHEMA_VERSION));
        assert_eq!(view.phase.as_deref(), Some(PHASE_NAME));
        assert_eq!(view.evidence_mode.as_deref(), Some(EVIDENCE_MODE));
        assert_eq!(view.environment.as_deref(), Some("unit_test"));
        assert_eq!(view.captured_at_unix, Some(1_700_000_000));
        assert_eq!(view.git_commit.as_deref(), Some("a".repeat(40).as_str()));
        assert_eq!(view.status.as_deref(), Some("pass"));
        assert_eq!(view.failure_summary.as_deref(), Some(""));
        assert!(
            view.participants
                .as_ref()
                .and_then(|m| m.get("client_host"))
                .and_then(Value::as_str)
                == Some("client"),
            "participants object must be retained"
        );
        assert!(
            view.network_context
                .as_ref()
                .and_then(|m| m.get("nat_profile"))
                .and_then(Value::as_str)
                == Some("baseline_lan"),
            "network_context object must be retained"
        );
        assert!(
            view.checks
                .as_ref()
                .and_then(|m| m.get("direct_remote_exit_success"))
                .and_then(Value::as_str)
                == Some("pass"),
            "checks object must be retained"
        );
        assert!(
            view.path_evidence
                .as_ref()
                .and_then(|m| m.get("path_mode"))
                .and_then(Value::as_str)
                == Some("direct_active"),
            "path_evidence object must be retained"
        );
        assert_eq!(
            view.source_artifacts.as_deref().map(<[Value]>::len),
            Some(1),
            "source_artifacts must be retained"
        );
        assert_eq!(
            view.log_artifacts.as_deref().map(<[Value]>::len),
            Some(1),
            "log_artifacts must be retained"
        );
        assert_eq!(
            view.extra.get("extra_field").and_then(Value::as_str),
            Some("ride-through"),
            "non-required keys must ride through #[serde(flatten)] extra"
        );
    }

    /// Missing required field rejected with a precise serde error
    /// that names the missing field. `suite` is the only field pinned
    /// as required-`String` (every caller pathway supplies it), so
    /// removing it must fail at deserialize.
    #[test]
    fn cross_network_report_payload_view_rejects_missing_required_field() {
        let mut payload = clean_report_payload_value();
        payload
            .as_object_mut()
            .expect("payload is an object")
            .remove("suite");
        let err = serde_json::from_value::<CrossNetworkReportPayloadView>(payload)
            .expect_err("missing suite must be rejected at deserialize");
        let message = err.to_string();
        assert!(
            message.contains("suite"),
            "error must name the missing required field: {message}"
        );
    }

    /// Wrong-type required field rejected at deserialize. `suite` is
    /// typed `String`; supplying a number must fail at parse, not
    /// later via `as_str()` returning `None` and the downstream
    /// `unknown suite` path silently catching it.
    #[test]
    fn cross_network_report_payload_view_rejects_wrong_type_required_field() {
        let mut payload = clean_report_payload_value();
        payload
            .as_object_mut()
            .expect("payload is an object")
            .insert("schema_version".to_owned(), Value::String("one".to_owned()));
        let err = serde_json::from_value::<CrossNetworkReportPayloadView>(payload)
            .expect_err("string schema_version must be rejected at deserialize");
        let message = err.to_string();
        assert!(
            message.contains("schema_version") || message.contains("i64"),
            "error must point to the offending field or type: {message}"
        );
    }

    /// `into_value_map` round-trips: every typed field is re-injected
    /// at its original key and any flattened extras are preserved
    /// verbatim. This is the bridge downstream Map-walking helpers
    /// would rely on.
    #[test]
    fn cross_network_report_payload_view_into_value_map_round_trips() {
        let payload = clean_report_payload_value();
        let view: CrossNetworkReportPayloadView =
            serde_json::from_value(payload).expect("typed view parses the clean fixture");
        let map = view.into_value_map();
        assert_eq!(
            map.get("suite").and_then(Value::as_str),
            Some("cross_network_direct_remote_exit"),
            "suite must round-trip"
        );
        assert_eq!(
            map.get("schema_version").and_then(Value::as_i64),
            Some(SCHEMA_VERSION),
            "schema_version must round-trip"
        );
        assert_eq!(
            map.get("captured_at_unix").and_then(Value::as_u64),
            Some(1_700_000_000),
            "captured_at_unix must round-trip"
        );
        assert_eq!(
            map.get("status").and_then(Value::as_str),
            Some("pass"),
            "status must round-trip"
        );
        assert!(
            map.get("participants")
                .and_then(Value::as_object)
                .and_then(|m| m.get("client_host"))
                .and_then(Value::as_str)
                == Some("client"),
            "participants object must round-trip"
        );
        assert!(
            map.get("source_artifacts")
                .and_then(Value::as_array)
                .is_some_and(|entries| entries.len() == 1),
            "source_artifacts array must round-trip"
        );
        assert_eq!(
            map.get("extra_field").and_then(Value::as_str),
            Some("ride-through"),
            "scalar extras must be preserved verbatim"
        );
    }

    /// Helper: build a clean `path_evidence` map populated for a live
    /// direct remote-exit pass report. Every typed slot is filled and
    /// an extra ride-through key exercises `#[serde(flatten)] extra`.
    fn clean_path_evidence_value() -> Value {
        json!({
            "path_mode": "direct_active",
            "path_reason": "live_handshake_observed",
            "path_programmed_mode": "direct",
            "path_live_proven": true,
            "path_latest_live_handshake_unix": 1_700_000_000u64,
            "relay_session_state": "live",
            "traversal_alarm_state": "ok",
            "traversal_alarm_reason": "none",
            "dns_alarm_state": "ok",
            "dns_alarm_reason": "none",
            "traversal_error": "none",
            "transport_socket_identity_state": "authoritative_backend_shared_transport",
            "transport_socket_identity_error": "none",
            "transport_socket_identity_label": "wireguard_backend",
            "transport_socket_identity_local_addr": "10.10.10.1:51820",
            "extra_field": "ride-through",
        })
    }

    /// Clean fixture: a well-formed `path_evidence` block deserializes
    /// into `CrossNetworkPathEvidenceView`, every typed slot is filled,
    /// and the ride-through key flows into `extra`.
    #[test]
    fn cross_network_path_evidence_view_accepts_clean_block() {
        let block = clean_path_evidence_value();
        let view: CrossNetworkPathEvidenceView = serde_json::from_value(block)
            .expect("typed view accepts the clean path_evidence fixture");
        assert_eq!(view.path_mode.as_deref(), Some("direct_active"));
        assert_eq!(view.path_reason.as_deref(), Some("live_handshake_observed"));
        assert_eq!(view.path_programmed_mode.as_deref(), Some("direct"));
        assert_eq!(view.path_live_proven, Some(true));
        assert_eq!(view.path_latest_live_handshake_unix, Some(1_700_000_000));
        assert_eq!(view.relay_session_state.as_deref(), Some("live"));
        assert_eq!(view.traversal_alarm_state.as_deref(), Some("ok"));
        assert_eq!(view.traversal_alarm_reason.as_deref(), Some("none"));
        assert_eq!(view.dns_alarm_state.as_deref(), Some("ok"));
        assert_eq!(view.dns_alarm_reason.as_deref(), Some("none"));
        assert_eq!(view.traversal_error.as_deref(), Some("none"));
        assert_eq!(
            view.transport_socket_identity_state.as_deref(),
            Some("authoritative_backend_shared_transport")
        );
        assert_eq!(
            view.transport_socket_identity_error.as_deref(),
            Some("none")
        );
        assert_eq!(
            view.transport_socket_identity_label.as_deref(),
            Some("wireguard_backend")
        );
        assert_eq!(
            view.transport_socket_identity_local_addr.as_deref(),
            Some("10.10.10.1:51820")
        );
        assert_eq!(
            view.extra.get("extra_field").and_then(Value::as_str),
            Some("ride-through"),
            "non-required keys must ride through #[serde(flatten)] extra"
        );
    }

    /// Missing required typed slots deserialize to `None` because every
    /// slot is `Option<...>` with `#[serde(default)]`. The walker's
    /// `requires_live_path_evidence` branch surfaces the per-field
    /// problem strings — verified at the validator level by the
    /// existing `validate_report_payload_*` tests; this test pins the
    /// typed-view contract that missing slots are `None`, not errors.
    #[test]
    fn cross_network_path_evidence_view_accepts_missing_optional_slots() {
        let block = json!({
            "path_mode": "direct_active",
        });
        let view: CrossNetworkPathEvidenceView =
            serde_json::from_value(block).expect("typed view tolerates missing optional slots");
        assert_eq!(view.path_mode.as_deref(), Some("direct_active"));
        assert!(view.path_reason.is_none(), "missing slots must be None");
        assert!(
            view.path_live_proven.is_none(),
            "missing bool slot must be None"
        );
        assert!(
            view.path_latest_live_handshake_unix.is_none(),
            "missing u64 slot must be None"
        );
    }

    /// Wrong-type slot fails deserialize at the typed layer. The walker
    /// catches the `Err(_)` and falls back to the legacy untyped walk
    /// so a single bad field does not cascade "missing" failures across
    /// every other slot in the block.
    #[test]
    fn cross_network_path_evidence_view_rejects_wrong_type_slot() {
        let mut block = clean_path_evidence_value();
        block
            .as_object_mut()
            .expect("path_evidence fixture is an object")
            .insert(
                "path_live_proven".to_owned(),
                Value::String("true".to_owned()),
            );
        let err = serde_json::from_value::<CrossNetworkPathEvidenceView>(block)
            .expect_err("string path_live_proven must be rejected at deserialize");
        let message = err.to_string();
        assert!(
            message.contains("path_live_proven") || message.contains("bool"),
            "error must point to the offending field or type: {message}"
        );
    }

    /// `non_empty_trimmed_string` pins parity with the legacy
    /// `value_as_non_empty_string` helper: `None`, empty, and
    /// whitespace-only inputs all fold to `None`; non-whitespace
    /// content is returned trimmed.
    #[test]
    fn non_empty_trimmed_string_folds_empty_and_whitespace_to_none() {
        assert!(non_empty_trimmed_string(&None).is_none());
        assert!(non_empty_trimmed_string(&Some(String::new())).is_none());
        assert!(non_empty_trimmed_string(&Some("   ".to_owned())).is_none());
        assert!(non_empty_trimmed_string(&Some("\t\n  ".to_owned())).is_none());
        assert_eq!(
            non_empty_trimmed_string(&Some("  direct_active  ".to_owned())).as_deref(),
            Some("direct_active"),
            "non-whitespace content must be returned trimmed"
        );
    }

    /// Walker integration: a wrong-type `path_live_proven` slot causes
    /// the typed deserialize to fail; the walker's legacy-fallback walk
    /// reads the remaining fields successfully so the validator emits
    /// the specific "`path_live_proven` must be true" problem string
    /// instead of cascading "missing" failures across every slot.
    #[test]
    fn validate_report_payload_falls_back_to_untyped_walk_on_wrong_type_slot() {
        let mut payload = clean_report_payload_value();
        let payload_map = payload.as_object_mut().expect("payload is an object");
        payload_map.insert("path_evidence".to_owned(), clean_path_evidence_value());
        let path_evidence_map = payload_map
            .get_mut("path_evidence")
            .and_then(Value::as_object_mut)
            .expect("path_evidence is an object");
        path_evidence_map.insert(
            "path_live_proven".to_owned(),
            Value::String("not_a_bool".to_owned()),
        );
        let problems =
            validate_report_payload(Path::new("/tmp/fake_report.json"), &payload, None, None);
        assert!(
            problems
                .iter()
                .any(|entry| entry.contains("path_live_proven must be true")),
            "fallback walk must still emit the per-field problem string: {problems:?}"
        );
        assert!(
            !problems
                .iter()
                .any(|entry| entry.contains("path_mode must be a non-empty string")),
            "wrong-type slot must not cascade into other slot failures: {problems:?}"
        );
    }

    /// Helper: build a clean key=value-text SSH trust summary as a
    /// `HashMap<String, String>` matching the contract pinned by
    /// `CrossNetworkSshTrustSummaryView`. The fixture covers the five
    /// top-level required scalars, two targets (each with all six
    /// per-target required scalars), and an extra ride-through key to
    /// exercise the `extra` map.
    fn clean_ssh_trust_summary_map() -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert("schema_version".to_owned(), "1".to_owned());
        m.insert(
            "pinned_known_hosts_file".to_owned(),
            "/tmp/rustynet-known_hosts".to_owned(),
        );
        m.insert("pinned_known_hosts_sha256".to_owned(), "b".repeat(64));
        m.insert("all_targets_pinned".to_owned(), "true".to_owned());
        m.insert(
            "all_targets_passwordless_sudo".to_owned(),
            "true".to_owned(),
        );
        m.insert("target_count".to_owned(), "2".to_owned());
        for index in 0..2usize {
            m.insert(format!("target[{index}].target"), format!("host-{index}"));
            m.insert(
                format!("target[{index}].configured_transport"),
                "utm".to_owned(),
            );
            m.insert(
                format!("target[{index}].checked_candidates"),
                format!("host-{index},192.0.2.{}", index + 10),
            );
            m.insert(
                format!("target[{index}].matched_candidate"),
                format!("host-{index}"),
            );
            m.insert(
                format!("target[{index}].host_key_status"),
                "pass".to_owned(),
            );
            m.insert(
                format!("target[{index}].passwordless_sudo_status"),
                "pass".to_owned(),
            );
        }
        m.insert("extra_field".to_owned(), "ride-through".to_owned());
        m
    }

    /// Clean fixture: a well-formed SSH trust summary populates every
    /// typed slot, all per-target slots are filled for `target_count`
    /// entries, and the extra ride-through key flows into `extra`.
    #[test]
    fn cross_network_ssh_trust_summary_view_accepts_clean_artifact() {
        let map = clean_ssh_trust_summary_map();
        let view = CrossNetworkSshTrustSummaryView::from_key_value(map);
        assert_eq!(view.schema_version.as_deref(), Some("1"));
        assert_eq!(
            view.pinned_known_hosts_file.as_deref(),
            Some("/tmp/rustynet-known_hosts")
        );
        assert_eq!(
            view.pinned_known_hosts_sha256.as_deref(),
            Some("b".repeat(64).as_str())
        );
        assert_eq!(view.all_targets_pinned.as_deref(), Some("true"));
        assert_eq!(view.all_targets_passwordless_sudo.as_deref(), Some("true"));
        assert_eq!(view.target_count, Some(2));
        assert_eq!(view.targets.len(), 2);
        assert_eq!(view.targets[0].target.as_deref(), Some("host-0"));
        assert_eq!(view.targets[0].configured_transport.as_deref(), Some("utm"));
        assert_eq!(
            view.targets[0].checked_candidates.as_deref(),
            Some("host-0,192.0.2.10")
        );
        assert_eq!(view.targets[0].matched_candidate.as_deref(), Some("host-0"));
        assert_eq!(view.targets[0].host_key_status.as_deref(), Some("pass"));
        assert_eq!(
            view.targets[0].passwordless_sudo_status.as_deref(),
            Some("pass")
        );
        assert_eq!(view.targets[1].target.as_deref(), Some("host-1"));
        assert_eq!(
            view.extra.get("extra_field").map(String::as_str),
            Some("ride-through"),
            "non-required keys must ride through extra"
        );
    }

    /// Missing required top-level field: when `pinned_known_hosts_file`
    /// is absent from the parsed key=value map, the typed view loads
    /// `None` into the typed slot and the validator surfaces the
    /// existing "must be a non-empty string" message — verifying that
    /// missing scalars are caught at the typed layer rather than via a
    /// raw `HashMap` lookup deep in the validator.
    #[test]
    fn cross_network_ssh_trust_summary_view_rejects_missing_required_field() {
        let mut map = clean_ssh_trust_summary_map();
        map.remove("pinned_known_hosts_file");
        let view = CrossNetworkSshTrustSummaryView::from_key_value(map);
        assert!(
            view.pinned_known_hosts_file.is_none(),
            "missing required key must land as None in the typed slot"
        );
        // Still populated (the missing field is independent).
        assert_eq!(view.schema_version.as_deref(), Some("1"));
        assert_eq!(view.target_count, Some(2));
    }

    /// Wrong-type / non-parseable scalar: when `target_count` is not a
    /// non-negative integer, the typed view's `target_count` slot lands
    /// as `None` (and the `target_count_raw` slot preserves the
    /// original string so the round-trip helper does not lose it).
    /// This pins the typed-layer rejection that previously lived in
    /// the validator's ad-hoc `parse::<usize>()` walk.
    #[test]
    fn cross_network_ssh_trust_summary_view_rejects_wrong_type_required_field() {
        let mut map = clean_ssh_trust_summary_map();
        map.insert("target_count".to_owned(), "not-a-number".to_owned());
        let view = CrossNetworkSshTrustSummaryView::from_key_value(map);
        assert!(
            view.target_count.is_none(),
            "non-integer target_count must reject at the typed layer"
        );
        assert_eq!(
            view.target_count_raw.as_deref(),
            Some("not-a-number"),
            "raw target_count value must be retained so the round-trip helper does not silently drop it"
        );
        // Because target_count is None, the typed loader emits no
        // per-target slots — preventing follow-on panics or N silent
        // per-target validator errors.
        assert!(
            view.targets.is_empty(),
            "no per-target slots are populated when target_count fails to parse"
        );
    }

    /// `into_key_value_map` round-trips: every typed scalar (top-level
    /// and per-target) is re-injected at its original key and any
    /// non-consumed keys ride through `extra` verbatim. This is the
    /// bridge downstream key=value walkers would rely on.
    #[test]
    fn cross_network_ssh_trust_summary_view_into_key_value_map_round_trips() {
        let map = clean_ssh_trust_summary_map();
        let view = CrossNetworkSshTrustSummaryView::from_key_value(map);
        let round_tripped = view.into_key_value_map();
        assert_eq!(
            round_tripped.get("schema_version").map(String::as_str),
            Some("1"),
            "schema_version must round-trip"
        );
        assert_eq!(
            round_tripped
                .get("pinned_known_hosts_file")
                .map(String::as_str),
            Some("/tmp/rustynet-known_hosts"),
            "pinned_known_hosts_file must round-trip"
        );
        assert_eq!(
            round_tripped
                .get("pinned_known_hosts_sha256")
                .map(String::as_str),
            Some("b".repeat(64).as_str()),
            "pinned_known_hosts_sha256 must round-trip"
        );
        assert_eq!(
            round_tripped.get("all_targets_pinned").map(String::as_str),
            Some("true"),
            "all_targets_pinned must round-trip"
        );
        assert_eq!(
            round_tripped
                .get("all_targets_passwordless_sudo")
                .map(String::as_str),
            Some("true"),
            "all_targets_passwordless_sudo must round-trip"
        );
        assert_eq!(
            round_tripped.get("target_count").map(String::as_str),
            Some("2"),
            "target_count must round-trip"
        );
        assert_eq!(
            round_tripped.get("target[0].target").map(String::as_str),
            Some("host-0"),
            "per-target target slot must round-trip"
        );
        assert_eq!(
            round_tripped
                .get("target[1].configured_transport")
                .map(String::as_str),
            Some("utm"),
            "per-target configured_transport must round-trip"
        );
        assert_eq!(
            round_tripped
                .get("target[1].host_key_status")
                .map(String::as_str),
            Some("pass"),
            "per-target host_key_status must round-trip"
        );
        assert_eq!(
            round_tripped.get("extra_field").map(String::as_str),
            Some("ride-through"),
            "scalar extras must be preserved verbatim"
        );
    }
}

#[cfg(test)]
mod aq08_6b_differential {
    //! AQ-08 6b part 2 differential harness for the `path_evidence` payload
    //! insert in the check-report builder.
    //!
    //! `payload` is constructed as `Value::Object` immediately before the
    //! insert, so the old `.expect("payload object")` could not panic. The
    //! helpers below mirror the old and new insert shapes; tests pin equality
    //! for object payloads (the only shape reachable at the call site).

    use super::*;
    use serde_json::json;

    fn old_insert_path_evidence(payload: &mut Value, path_evidence: Value) {
        payload
            .as_object_mut()
            .expect("payload object")
            .insert("path_evidence".to_owned(), path_evidence);
    }

    fn new_insert_path_evidence(payload: &mut Value, path_evidence: Value) {
        if let Some(object) = payload.as_object_mut() {
            object.insert("path_evidence".to_owned(), path_evidence);
        }
    }

    #[test]
    fn differential_path_evidence_insert() {
        for extra in [
            json!({}),
            json!({"participants": {}, "checks": {"reachability": "pass"}}),
            json!({"source_artifacts": [], "log_artifacts": [], "implementation_state": "not_implemented"}),
        ] {
            let evidence = json!({"probe": "icmp", "rtt_ms": 12});
            let mut old_payload = extra.clone();
            let mut new_payload = extra.clone();
            old_insert_path_evidence(&mut old_payload, evidence.clone());
            new_insert_path_evidence(&mut new_payload, evidence);
            assert_eq!(old_payload, new_payload, "divergence for base {extra}");
            assert!(old_payload.get("path_evidence").is_some());
        }
    }
}
