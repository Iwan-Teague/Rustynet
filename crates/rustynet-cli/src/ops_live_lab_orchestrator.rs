#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::fs;
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket,
};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::live_lab_results::{LiveLabWorkerResult, read_parallel_stage_results};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

const CHECK_PASS: &str = "pass";
const CHECK_FAIL: &str = "fail";
const CHECK_SKIPPED: &str = "skipped";
/// A check the CALLER declared does not apply to this topology. Only the
/// reboot-recovery two-hop checks accept it ([`parse_two_hop_check`]); like
/// `skipped` it is not a failure and is not counted as evidence of a pass.
const CHECK_NOT_APPLICABLE: &str = "not_applicable";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckLocalFileModeConfig {
    pub path: PathBuf,
    pub policy: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteCrossNetworkForensicsManifestConfig {
    pub stage: String,
    pub collected_at_utc: String,
    pub stage_dir: PathBuf,
    pub output: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteLiveLabStageArtifactIndexConfig {
    pub stage_name: String,
    pub stage_dir: PathBuf,
    pub output: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateCrossNetworkForensicsBundleConfig {
    pub nodes_tsv: PathBuf,
    pub stage_name: String,
    pub stage_dir: PathBuf,
    pub output: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sha256FileConfig {
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteCrossNetworkPreflightReportConfig {
    pub nodes_tsv: PathBuf,
    pub stage_dir: PathBuf,
    pub output: PathBuf,
    pub reference_unix: u64,
    pub max_clock_skew_secs: u64,
    pub discovery_max_age_secs: u64,
    pub signed_artifact_max_age_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteLiveLinuxRebootRecoveryReportConfig {
    pub report_path: PathBuf,
    pub observations_path: PathBuf,
    pub exit_pre: String,
    pub exit_post: String,
    pub client_pre: String,
    pub client_post: String,
    pub exit_return: String,
    pub exit_boot_change: String,
    pub post_exit_dns_refresh: String,
    pub post_exit_twohop: String,
    pub client_return: String,
    pub client_boot_change: String,
    pub post_client_dns_refresh: String,
    pub post_client_twohop: String,
    pub salvage_twohop: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteLiveLinuxLabRunSummaryConfig {
    pub nodes_tsv: PathBuf,
    pub stages_tsv: PathBuf,
    pub summary_json: PathBuf,
    pub summary_md: PathBuf,
    pub run_id: String,
    pub network_id: String,
    pub report_dir: String,
    pub overall_status: String,
    pub started_at_local: String,
    pub started_at_utc: String,
    pub started_at_unix: u64,
    pub finished_at_local: String,
    pub finished_at_utc: String,
    pub finished_at_unix: u64,
    pub elapsed_secs: u64,
    pub elapsed_human: String,
    pub run_note: String,
    pub git_commit: Option<String>,
    pub git_tree_clean: Option<bool>,
    pub source_mode: Option<String>,
    pub repo_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanIpv4PortRangeConfig {
    pub network_prefix: String,
    pub start_host: u8,
    pub end_host: u8,
    pub port: u16,
    pub timeout_ms: u64,
    pub output_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateRoleSwitchHostResultConfig {
    pub hosts_json_path: PathBuf,
    pub os_id: String,
    pub temp_role: String,
    pub switch_execution: String,
    pub post_switch_reconcile: String,
    pub policy_still_enforced: String,
    pub least_privilege_preserved: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRoleSwitchMatrixReportConfig {
    pub hosts_json_path: PathBuf,
    pub report_path: PathBuf,
    pub source_path: PathBuf,
    pub git_commit: String,
    pub captured_at_unix: u64,
    pub overall_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteLiveLinuxServerIpBypassReportConfig {
    pub report_path: PathBuf,
    pub allowed_management_cidrs: String,
    pub probe_from_client_status: String,
    pub probe_ip: String,
    pub probe_port: u16,
    pub client_internet_route: String,
    pub client_probe_route: String,
    pub client_table_51820: String,
    pub client_endpoints: String,
    pub probe_self_test: String,
    pub probe_from_client_output: String,
    pub captured_at_utc: String,
    pub captured_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteLiveLinuxControlSurfaceReportConfig {
    pub report_path: PathBuf,
    pub dns_bind_addr: String,
    pub remote_dns_probe_status: String,
    pub remote_dns_probe_output: String,
    pub work_dir: PathBuf,
    pub host_labels: Vec<String>,
    pub captured_at_utc: String,
    pub captured_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteAssignmentPeerEndpointIpConfig {
    pub assignment_path: PathBuf,
    pub endpoint_ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteAssignmentMeshCidrConfig {
    pub assignment_path: PathBuf,
    pub mesh_cidr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteLiveLinuxEndpointHijackReportConfig {
    pub report_path: PathBuf,
    pub rogue_endpoint_ip: String,
    pub baseline_status: String,
    pub baseline_netcheck: String,
    pub baseline_endpoints: String,
    pub status_after_hijack: String,
    pub netcheck_after_hijack: String,
    pub endpoints_after_hijack: String,
    pub status_after_recovery: String,
    pub endpoints_after_recovery: String,
    /// Where the three endpoint lists came from, for the report: `kernel_wg`
    /// (`wg show` printed peers) or `daemon_status` (the userspace-shared
    /// backend; see [`peer_endpoints_with_daemon_fallback`]). Empty is treated
    /// as unknown and recorded as such.
    pub endpoint_source: String,
    pub captured_at_utc: String,
    pub captured_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteLiveLinuxKeyCustodyReportConfig {
    pub report_path: PathBuf,
    pub initial_key_file_mode: String,
    pub initial_key_dir_mode: String,
    pub initial_mode_ok: String,
    pub daemon_rejected_bad_mode: String,
    pub daemon_recovered: String,
    pub final_mode_ok: String,
    pub overall_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteLiveLinuxSecretsNotInLogsReportConfig {
    pub report_path: PathBuf,
    pub log_lines_checked: u64,
    pub suspicious_matches: u64,
    pub hex64_matches: u64,
    pub hex32_matches: u64,
    pub b64_key_matches: u64,
    pub verdict: String,
    pub overall_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteLiveLinuxEnrollmentRestartReportConfig {
    pub report_path: PathBuf,
    pub admin_recovered: String,
    pub enrollment_outcome: String,
    pub membership_integrity: String,
    pub kill_timing_ms: u64,
    pub overall_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteLiveLinuxNetworkFlapReportConfig {
    pub report_path: PathBuf,
    pub baseline_handshake_age_s: u64,
    pub flap_duration_s: u64,
    pub disruption_confirmed: String,
    pub recovery_handshake_arrived: String,
    pub recovery_time_s: u64,
    pub gossip_recovered: String,
    pub membership_intact: String,
    pub overall_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRunStagesConfig {
    pub run_summary: PathBuf,
    pub status_filter: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffRunSummariesConfig {
    pub run_a: PathBuf,
    pub run_b: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRealWireguardExitnodeE2eReportConfig {
    pub report_path: PathBuf,
    pub exit_status: String,
    pub lan_off_status: String,
    pub lan_on_status: String,
    pub dns_up_status: String,
    pub kill_switch_status: String,
    pub dns_down_status: String,
    pub environment: String,
    pub captured_at_utc: String,
    pub captured_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRealWireguardNoLeakUnderLoadReportConfig {
    pub report_path: PathBuf,
    pub load_pcap: PathBuf,
    pub down_pcap: PathBuf,
    pub tunnel_up_status: String,
    pub load_ping_status: String,
    pub tunnel_down_block_status: String,
    pub environment: String,
    pub captured_at_utc: String,
    pub captured_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyNoLeakDataplaneReportConfig {
    pub report_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eDnsQueryConfig {
    pub server: String,
    pub port: u16,
    pub qname: String,
    pub timeout_ms: u64,
    pub fail_on_no_response: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eHttpProbeServerConfig {
    pub bind_ip: String,
    pub port: u16,
    pub response_body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eHttpProbeClientConfig {
    pub host: String,
    pub port: u16,
    pub timeout_ms: u64,
    pub expect_marker: String,
}

// The JSON-field / managed-dns-expected-ip parsers moved to the un-gated
// `crate::live_lab_extract` module so the always-built live-lab test bins can
// call them in-process (no `cargo run` subprocess, no copy). Re-exported here so
// the `ops_live_lab_orchestrator::` paths in the ops-command dispatch keep
// resolving unchanged. `unused_imports` allowed because the consumer is the
// binary's ops dispatch (main.rs), not seen by the library compilation.
#[allow(unused_imports)]
pub use crate::live_lab_extract::{
    ExtractManagedDnsExpectedIpConfig, ReadJsonFieldConfig,
    execute_ops_extract_managed_dns_expected_ip, execute_ops_read_json_field,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteActiveNetworkSignedStateTamperReportConfig {
    pub report_path: PathBuf,
    pub baseline_status: String,
    pub tamper_reject_status: String,
    pub fail_closed_status: String,
    pub netcheck_fail_closed_status: String,
    pub recovery_status: String,
    pub exit_host: String,
    pub client_host: String,
    pub status_after_tamper: String,
    pub netcheck_after_tamper: String,
    pub status_after_recovery: String,
    pub captured_at_utc: String,
    pub captured_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteActiveNetworkRoguePathHijackReportConfig {
    pub report_path: PathBuf,
    pub baseline_status: String,
    pub hijack_reject_status: String,
    pub fail_closed_status: String,
    pub netcheck_fail_closed_status: String,
    pub no_rogue_endpoint_status: String,
    pub recovery_status: String,
    pub recovery_endpoint_status: String,
    pub rogue_endpoint_ip: String,
    pub exit_host: String,
    pub client_host: String,
    pub endpoints_before: String,
    pub endpoints_after_hijack: String,
    pub endpoints_after_recovery: String,
    pub status_after_hijack: String,
    pub netcheck_after_hijack: String,
    pub status_after_recovery: String,
    pub captured_at_utc: String,
    pub captured_at_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileModePolicy {
    OwnerOnly,
    NoGroupWorldWrite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedCidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

fn parse_file_mode_policy(raw: &str) -> Result<FileModePolicy, String> {
    match raw.trim() {
        "owner-only" => Ok(FileModePolicy::OwnerOnly),
        "no-group-world-write" => Ok(FileModePolicy::NoGroupWorldWrite),
        other => Err(format!(
            "invalid --policy {other:?}; expected owner-only or no-group-world-write"
        )),
    }
}

fn resolve_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir()
        .map_err(|err| format!("resolve current directory failed: {err}"))?;
    Ok(cwd.join(path))
}

fn read_tsv_rows(path: &Path) -> Result<Vec<Vec<String>>, String> {
    let body = fs::read_to_string(path)
        .map_err(|err| format!("read tsv failed ({}): {err}", path.display()))?;
    Ok(body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            line.split('\t')
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>())
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "create output directory failed ({}): {err}",
                parent.display()
            )
        })?;
    }
    Ok(())
}

fn write_json_pretty(path: &Path, payload: &Value) -> Result<(), String> {
    ensure_parent_dir(path)?;
    let body = serde_json::to_string_pretty(payload)
        .map_err(|err| format!("serialize JSON failed: {err}"))?;
    fs::write(path, format!("{body}\n"))
        .map_err(|err| format!("write JSON failed ({}): {err}", path.display()))
}

fn absolute_path_string(path: &Path) -> Result<String, String> {
    Ok(resolve_path(path)?.display().to_string())
}

fn is_word_boundary(ch: Option<char>) -> bool {
    match ch {
        None => true,
        Some(value) => !(value.is_ascii_alphanumeric() || value == '_'),
    }
}

fn redact_first_keyword_value(line: &str, keyword: &str) -> Option<String> {
    let lowered = line.to_ascii_lowercase();
    let keyword_len = keyword.len();
    let mut search_from = 0usize;
    while search_from + keyword_len <= lowered.len() {
        let offset = lowered.get(search_from..)?.find(keyword)?;
        let start = search_from + offset;
        let end = start + keyword_len;
        let before = line
            .get(..start)
            .and_then(|prefix| prefix.chars().next_back());
        let after = line.get(end..).and_then(|suffix| suffix.chars().next());
        if !is_word_boundary(before) || !is_word_boundary(after) {
            search_from = end;
            continue;
        }
        let bytes = line.as_bytes();
        let mut sep_index = end;
        while sep_index < bytes.len()
            && bytes
                .get(sep_index)
                .copied()
                .is_some_and(|byte| byte.is_ascii_whitespace())
        {
            sep_index += 1;
        }
        if sep_index >= bytes.len() || !matches!(bytes.get(sep_index).copied(), Some(b':' | b'=')) {
            search_from = end;
            continue;
        }
        let mut value_start = sep_index + 1;
        while value_start < bytes.len()
            && bytes
                .get(value_start)
                .copied()
                .is_some_and(|byte| byte.is_ascii_whitespace())
        {
            value_start += 1;
        }
        if value_start >= bytes.len() {
            return None;
        }
        let mut value_end = value_start;
        while value_end < bytes.len()
            && !bytes
                .get(value_end)
                .copied()
                .is_some_and(|byte| byte.is_ascii_whitespace())
        {
            value_end += 1;
        }
        let mut out = String::with_capacity(line.len());
        out.push_str(line.get(..value_start)?);
        out.push_str("<redacted>");
        out.push_str(line.get(value_end..)?);
        return Some(out);
    }
    None
}

fn redact_forensics_line(line: &str) -> String {
    let upper = line.to_ascii_uppercase();
    if upper.contains("PRIVATE KEY-----")
        || (upper.contains("BEGIN ") && upper.contains("PRIVATE KEY"))
    {
        return "[REDACTED sensitive key material]".to_owned();
    }
    let mut out = line.to_owned();
    for keyword in ["passphrase", "password", "secret", "token"] {
        if let Some(updated) = redact_first_keyword_value(out.as_str(), keyword) {
            out = updated;
        }
    }
    out
}

fn redact_forensics_payload(input: &str) -> String {
    let mut lines = input
        .lines()
        .map(redact_forensics_line)
        .collect::<Vec<String>>();
    if lines.is_empty() {
        return String::new();
    }
    let mut body = lines.join("\n");
    if input.ends_with('\n') {
        body.push('\n');
    }
    lines.clear();
    body
}

fn parse_network_prefix(prefix: &str) -> Result<[u8; 3], String> {
    let parts = prefix.trim().split('.').map(str::trim).collect::<Vec<_>>();
    if parts.len() != 3 {
        return Err(format!(
            "invalid --network-prefix {prefix:?}; expected a.b.c"
        ));
    }
    let mut octets = [0u8; 3];
    for (slot, part) in octets.iter_mut().zip(parts.iter()) {
        *slot = part
            .parse::<u8>()
            .map_err(|err| format!("invalid --network-prefix {prefix:?}: {err}"))?;
    }
    Ok(octets)
}

fn reboot_reason_for_check(check: &str) -> Option<&'static str> {
    match check {
        "exit_reboot_returns" => Some("exit did not return on SSH after reboot"),
        "exit_boot_id_changes" => Some("exit reboot was not proven by a new boot_id"),
        "post_exit_reboot_managed_dns_refresh" => {
            Some("managed DNS refresh failed after exit reboot")
        }
        "post_exit_reboot_twohop" => Some("two-hop validation failed after exit reboot"),
        "client_reboot_returns" => Some("client did not return on SSH after reboot"),
        "client_boot_id_changes" => Some("client reboot was not proven by a new boot_id"),
        "post_client_reboot_managed_dns_refresh" => {
            Some("managed DNS refresh failed after client reboot")
        }
        "post_client_reboot_twohop" => Some("two-hop validation failed after client reboot"),
        "client_failure_salvage_twohop" => {
            Some("salvage two-hop validation failed after the client reboot outage")
        }
        _ => None,
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn iso8601_utc_from_unix(unix_secs: u64) -> String {
    let days_since_epoch = (unix_secs / 86400) as i64;
    let secs_of_day = (unix_secs % 86400) as u32;
    let z = days_since_epoch + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y_final = if m <= 2 { y + 1 } else { y };
    let h = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;
    format!("{y_final:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
}

fn collected_at_utc_now() -> String {
    iso8601_utc_from_unix(unix_now())
}

fn sha256_hex_for_file(path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|err| format!("read file failed ({}): {err}", path.display()))?;
    let digest = Sha256::digest(bytes.as_slice());
    Ok(format!("{digest:x}"))
}

fn walk_stage_files_recursive(
    root: &Path,
    current: &Path,
    excluded_output: Option<&Path>,
    files: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let mut entries = fs::read_dir(current)
        .map_err(|err| format!("read directory failed ({}): {err}", current.display()))?
        .filter_map(Result::ok)
        .collect::<Vec<_>>();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let resolved = resolve_path(path.as_path())?;
        if excluded_output == Some(resolved.as_path()) {
            continue;
        }
        let file_type = entry
            .file_type()
            .map_err(|err| format!("read file type failed ({}): {err}", entry.path().display()))?;
        if file_type.is_dir() {
            walk_stage_files_recursive(root, resolved.as_path(), excluded_output, files)?;
            continue;
        }
        if file_type.is_file() {
            if !resolved.starts_with(root) {
                return Err(format!(
                    "stage artifact escaped stage root: {} not under {}",
                    resolved.display(),
                    root.display()
                ));
            }
            files.push(resolved);
            continue;
        }
        if file_type.is_symlink() {
            return Err(format!(
                "stage artifact must not be a symlink: {}",
                resolved.display()
            ));
        }
        return Err(format!(
            "unsupported stage artifact type: {}",
            resolved.display()
        ));
    }
    Ok(())
}

fn expected_forensics_node_files() -> &'static [&'static str] {
    &[
        "service_snapshot.txt",
        "network_snapshot.txt",
        "route_policy.txt",
        "dns_state.txt",
        "time_snapshot.txt",
        "process_snapshot.txt",
        "socket_snapshot.txt",
        "permissions_snapshot.txt",
        "firewall.txt",
        "dns_zone.txt",
        "signed_state.txt",
        "secret_hygiene.txt",
        "node_snapshot.txt",
        "node_identity.txt",
    ]
}

fn parse_pass_fail(value: &str, label: &str) -> Result<String, String> {
    let normalized = value.trim();
    if normalized == CHECK_PASS || normalized == CHECK_FAIL {
        Ok(normalized.to_owned())
    } else {
        Err(format!("{label} must be pass or fail (got: {value:?})"))
    }
}

fn parse_pass_fail_skip(value: &str, label: &str) -> Result<String, String> {
    let normalized = value.trim();
    if normalized == CHECK_PASS || normalized == CHECK_FAIL || normalized == CHECK_SKIPPED {
        Ok(normalized.to_owned())
    } else {
        Err(format!(
            "{label} must be pass, fail, or skipped (got: {value:?})"
        ))
    }
}

/// A reboot-recovery two-hop check value: `pass`, `fail`, `skipped`, or the
/// typed `not_applicable` (the orchestrator stage declared that the topology
/// has no entry hop and second client). Every other check keeps the stricter
/// three-value [`parse_pass_fail_skip`], so `not_applicable` cannot be used to
/// wave through a reboot, boot-id or refresh check.
/// The observations line by which the reboot-recovery binary records that the
/// stage declared the two-hop checks not applicable
/// (`live_linux_reboot_recovery_test`: `two_hop_expectation=<mode>`).
const TWO_HOP_NOT_APPLICABLE_DECLARATION: &str = "two_hop_expectation=not_applicable";

fn parse_two_hop_check(value: &str, label: &str) -> Result<String, String> {
    if value.trim() == CHECK_NOT_APPLICABLE {
        Ok(CHECK_NOT_APPLICABLE.to_owned())
    } else {
        parse_pass_fail_skip(value, label).map_err(|_| {
            format!("{label} must be pass, fail, skipped, or not_applicable (got: {value:?})")
        })
    }
}

fn decode_tcpdump_lines(path: &Path) -> Result<Vec<String>, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| format!("stat pcap failed ({}): {err}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "pcap path must not be a symlink: {}",
            path.display()
        ));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "pcap path must be a regular file: {}",
            path.display()
        ));
    }
    let output = Command::new("tcpdump")
        .arg("-nn")
        .arg("-r")
        .arg(path)
        .output()
        .map_err(|err| format!("tcpdump decode failed ({}): {err}", path.display()))?;
    if !output.status.success() && output.status.code() != Some(1) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "tcpdump decode failed ({}): {}",
            path.display(),
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|err| format!("decode tcpdump output failed ({}): {err}", path.display()))?;
    Ok(stdout.lines().map(ToString::to_string).collect())
}

fn count_no_leak_tunnel_packets(lines: &[String]) -> u64 {
    lines
        .iter()
        .filter(|line| {
            line.contains("IP 172.16.10.2.") && line.contains(" > 172.16.10.1.51820: UDP")
        })
        .count() as u64
}

fn count_no_leak_cleartext_packets(lines: &[String]) -> u64 {
    lines
        .iter()
        .filter(|line| line.contains("IP 172.16.10.2") && line.contains(" > 198.18.0.1"))
        .count() as u64
}

fn validate_dns_qname(raw: &str) -> Result<String, String> {
    let qname = raw.trim().trim_end_matches('.').to_owned();
    if qname.is_empty() {
        return Err("qname must not be empty".to_owned());
    }
    if qname.len() > 253 {
        return Err("qname exceeds maximum DNS length".to_owned());
    }
    for label in qname.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label length in qname: {label:?}"));
        }
        if !label.bytes().all(|byte| {
            matches!(
                byte,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'
            )
        }) {
            return Err(format!("invalid DNS label in qname: {label:?}"));
        }
    }
    Ok(qname)
}

fn build_dns_query_packet(qname: &str) -> Vec<u8> {
    let mut packet = Vec::with_capacity(128);
    packet.extend_from_slice(&0x1337u16.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Result<usize, String> {
    let mut labels_seen = 0usize;
    loop {
        let Some(&len) = packet.get(offset) else {
            return Err("dns response truncated while reading name".to_owned());
        };
        if len & 0b1100_0000 == 0b1100_0000 {
            if offset + 1 >= packet.len() {
                return Err("dns response truncated while reading compression pointer".to_owned());
            }
            return Ok(offset + 2);
        }
        if len == 0 {
            return Ok(offset + 1);
        }
        if len & 0b1100_0000 != 0 {
            return Err("dns response contains invalid label encoding".to_owned());
        }
        let label_len = len as usize;
        if label_len > 63 {
            return Err("dns response contains oversized label".to_owned());
        }
        offset += 1;
        if offset + label_len > packet.len() {
            return Err("dns response truncated while reading label bytes".to_owned());
        }
        offset += label_len;
        labels_seen += 1;
        if labels_seen > 128 {
            return Err("dns response name parse exceeded label limit".to_owned());
        }
    }
}

fn decode_first_dns_answer(
    response: &[u8],
    rcode: i64,
    answer_count: u64,
) -> Result<(i64, u64, String, u64), String> {
    if response.len() < 12 {
        return Err("dns response header is too short".to_owned());
    }
    let mut offset = 12usize;
    offset = skip_dns_name(response, offset)?;
    if offset + 4 > response.len() {
        return Err("dns response truncated in question tail".to_owned());
    }
    offset += 4;

    let mut answer_ip = String::new();
    let mut answer_ttl = 0u64;
    if answer_count > 0 {
        offset = skip_dns_name(response, offset)?;
        if offset + 10 > response.len() {
            return Err("dns response truncated in answer header".to_owned());
        }
        let Some(answer_tail) = response.get(offset..offset + 10) else {
            return Err("dns response truncated in answer header".to_owned());
        };
        let &[
            type_high,
            type_low,
            class_high,
            class_low,
            ttl_a,
            ttl_b,
            ttl_c,
            ttl_d,
            rdlen_high,
            rdlen_low,
        ] = answer_tail
        else {
            return Err("dns response truncated in answer header".to_owned());
        };
        let rr_type = u16::from_be_bytes([type_high, type_low]);
        let rr_class = u16::from_be_bytes([class_high, class_low]);
        let ttl = u32::from_be_bytes([ttl_a, ttl_b, ttl_c, ttl_d]);
        let rdlen = u16::from_be_bytes([rdlen_high, rdlen_low]) as usize;
        offset += 10;
        if offset + rdlen > response.len() {
            return Err("dns response truncated in answer payload".to_owned());
        }
        if rr_type == 1 && rr_class == 1 && rdlen == 4 {
            let Some(answer_payload) = response.get(offset..offset + 4) else {
                return Err("dns response truncated in answer payload".to_owned());
            };
            let &[octet_a, octet_b, octet_c, octet_d] = answer_payload else {
                return Err("dns response truncated in answer payload".to_owned());
            };
            let addr = Ipv4Addr::new(octet_a, octet_b, octet_c, octet_d);
            answer_ip = addr.to_string();
            answer_ttl = u64::from(ttl);
        }
    }
    Ok((rcode, answer_count, answer_ip, answer_ttl))
}

/// X2: Phase A typed view for the no-leak dataplane report consumed by
/// `execute_ops_verify_no_leak_dataplane_report`. Pins the two fields the
/// gate actually inspects:
///   - `status` (`String`) is the top-level overall status — the gate
///     fails closed unless it equals `CHECK_PASS`.
///   - `checks` (`Map<String, Value>`) is the per-check map. Values stay
///     `Value` so the validator preserves the legacy behaviour of
///     treating any non-`"pass"` string *or* non-string value (number,
///     null, object) as a failed check, rather than rejecting the whole
///     report at parse time.
///
/// Unknown top-level fields ride through `extra` so existing report
/// envelopes (e.g. `phase`, `mode`, `metrics`, `source_artifacts`)
/// continue to parse. `into_value_map` re-injects the typed fields so
/// Map-walking consumers keep working.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LiveLabOrchestratorNoLeakReportView {
    status: String,
    checks: Map<String, Value>,
    #[serde(flatten, default)]
    extra: Map<String, Value>,
}

impl LiveLabOrchestratorNoLeakReportView {
    #[allow(dead_code)]
    fn into_value_map(self) -> Map<String, Value> {
        let mut m = self.extra;
        m.insert("status".to_owned(), Value::String(self.status));
        m.insert("checks".to_owned(), Value::Object(self.checks));
        m
    }
}

fn is_plaintext_no_leak_report(
    payload: &LiveLabOrchestratorNoLeakReportView,
) -> Result<(), String> {
    if payload.status != CHECK_PASS {
        return Err("no-leak dataplane report status must be pass".to_owned());
    }
    if payload.checks.is_empty() {
        return Err("no-leak dataplane report must contain non-empty checks".to_owned());
    }
    let failed = payload
        .checks
        .iter()
        .filter_map(|(key, value)| {
            if value.as_str() == Some(CHECK_PASS) {
                None
            } else {
                Some(key.clone())
            }
        })
        .collect::<Vec<_>>();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "no-leak dataplane checks failed: {}",
            failed.join(", ")
        ))
    }
}

/// X2: Phase A typed view for one entry in the live-lab run summary
/// `nodes` array. Required fields mirror the four columns of the nodes
/// TSV. Any extra keys ride through `extra`; `into_value_map` re-injects
/// the typed fields so Map-walking consumers keep working.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunSummaryNodeView {
    label: String,
    target: String,
    node_id: String,
    bootstrap_role: String,
    #[serde(flatten, default)]
    extra: Map<String, Value>,
}

impl RunSummaryNodeView {
    #[allow(dead_code)]
    fn into_value_map(self) -> Map<String, Value> {
        let mut m = self.extra;
        m.insert("label".to_owned(), Value::String(self.label));
        m.insert("target".to_owned(), Value::String(self.target));
        m.insert("node_id".to_owned(), Value::String(self.node_id));
        m.insert(
            "bootstrap_role".to_owned(),
            Value::String(self.bootstrap_role),
        );
        m
    }
}

/// X2: Phase A typed view for one entry in a stage's `worker_results`
/// array. Required fields mirror the worker-result TSV columns consumed
/// by `read_parallel_stage_results` and serialised by
/// `execute_ops_write_live_linux_lab_run_summary`. `rc` is `i64` to
/// match the worker schema; the remaining fields are strings. Extra
/// keys ride through `extra`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunSummaryWorkerView {
    label: String,
    target: String,
    node_id: String,
    role: String,
    rc: i64,
    started_at: String,
    finished_at: String,
    log_path: String,
    snapshot_path: String,
    route_policy_path: String,
    dns_state_path: String,
    primary_failure_reason: String,
    #[serde(flatten, default)]
    extra: Map<String, Value>,
}

impl RunSummaryWorkerView {
    #[allow(dead_code)]
    fn into_value_map(self) -> Map<String, Value> {
        let mut m = self.extra;
        m.insert("label".to_owned(), Value::String(self.label));
        m.insert("target".to_owned(), Value::String(self.target));
        m.insert("node_id".to_owned(), Value::String(self.node_id));
        m.insert("role".to_owned(), Value::String(self.role));
        m.insert("rc".to_owned(), Value::Number(self.rc.into()));
        m.insert("started_at".to_owned(), Value::String(self.started_at));
        m.insert("finished_at".to_owned(), Value::String(self.finished_at));
        m.insert("log_path".to_owned(), Value::String(self.log_path));
        m.insert(
            "snapshot_path".to_owned(),
            Value::String(self.snapshot_path),
        );
        m.insert(
            "route_policy_path".to_owned(),
            Value::String(self.route_policy_path),
        );
        m.insert(
            "dns_state_path".to_owned(),
            Value::String(self.dns_state_path),
        );
        m.insert(
            "primary_failure_reason".to_owned(),
            Value::String(self.primary_failure_reason),
        );
        m
    }
}

/// X2: Phase A typed view for one entry in the run-summary `stages`
/// array. Captures the full shape emitted by the run-summary writer: a
/// stage name and severity classifier, a status string, an `i64` return
/// code, the originating log path and free-form message, two
/// RFC-3339 timestamps, the `u64` failed-worker count, a primary
/// failure reason, and the nested `worker_results` typed view list.
/// `into_value_map` re-injects every typed field (including the nested
/// workers) so Map-walking consumers see the complete shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunSummaryStageView {
    stage: String,
    severity: String,
    status: String,
    rc: i64,
    log_path: String,
    message: String,
    started_at: String,
    finished_at: String,
    failed_worker_count: u64,
    primary_failure_reason: String,
    worker_results: Vec<RunSummaryWorkerView>,
    #[serde(flatten, default)]
    extra: Map<String, Value>,
}

impl RunSummaryStageView {
    #[allow(dead_code)]
    fn into_value_map(self) -> Map<String, Value> {
        let mut m = self.extra;
        m.insert("stage".to_owned(), Value::String(self.stage));
        m.insert("severity".to_owned(), Value::String(self.severity));
        m.insert("status".to_owned(), Value::String(self.status));
        m.insert("rc".to_owned(), Value::Number(self.rc.into()));
        m.insert("log_path".to_owned(), Value::String(self.log_path));
        m.insert("message".to_owned(), Value::String(self.message));
        m.insert("started_at".to_owned(), Value::String(self.started_at));
        m.insert("finished_at".to_owned(), Value::String(self.finished_at));
        m.insert(
            "failed_worker_count".to_owned(),
            Value::Number(self.failed_worker_count.into()),
        );
        m.insert(
            "primary_failure_reason".to_owned(),
            Value::String(self.primary_failure_reason),
        );
        m.insert(
            "worker_results".to_owned(),
            Value::Array(
                self.worker_results
                    .into_iter()
                    .map(|w| Value::Object(w.into_value_map()))
                    .collect(),
            ),
        );
        m
    }
}

/// X2: Phase A typed view for the live-lab run-summary top-level JSON
/// emitted by `execute_ops_write_live_linux_lab_run_summary`. Captures
/// the full envelope:
///   - `schema_version` (`u64`) pins the contract version
///   - `run_id`, `network_id`, `report_dir`, `overall_status` (`String`)
///     identify the run
///   - `started_at_*`, `finished_at_*`, `elapsed_*` track timing
///     (string locals/UTCs and `u64` unix-second counters + duration)
///   - `nodes` and `stages` are typed view lists
///
/// `into_value_map` re-injects every typed field (including the nested
/// arrays) so any downstream Map walker keeps working.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LiveLabRunSummaryView {
    schema_version: u64,
    run_id: String,
    network_id: String,
    report_dir: String,
    overall_status: String,
    started_at_local: String,
    started_at_utc: String,
    started_at_unix: u64,
    finished_at_local: String,
    finished_at_utc: String,
    finished_at_unix: u64,
    elapsed_secs: u64,
    elapsed_human: String,
    #[serde(default)]
    run_note: String,
    nodes: Vec<RunSummaryNodeView>,
    stages: Vec<RunSummaryStageView>,
    #[serde(flatten, default)]
    extra: Map<String, Value>,
}

impl LiveLabRunSummaryView {
    #[allow(dead_code)]
    fn into_value_map(self) -> Map<String, Value> {
        let mut m = self.extra;
        m.insert(
            "schema_version".to_owned(),
            Value::Number(self.schema_version.into()),
        );
        m.insert("run_id".to_owned(), Value::String(self.run_id));
        m.insert("network_id".to_owned(), Value::String(self.network_id));
        m.insert("report_dir".to_owned(), Value::String(self.report_dir));
        m.insert(
            "overall_status".to_owned(),
            Value::String(self.overall_status),
        );
        m.insert(
            "started_at_local".to_owned(),
            Value::String(self.started_at_local),
        );
        m.insert(
            "started_at_utc".to_owned(),
            Value::String(self.started_at_utc),
        );
        m.insert(
            "started_at_unix".to_owned(),
            Value::Number(self.started_at_unix.into()),
        );
        m.insert(
            "finished_at_local".to_owned(),
            Value::String(self.finished_at_local),
        );
        m.insert(
            "finished_at_utc".to_owned(),
            Value::String(self.finished_at_utc),
        );
        m.insert(
            "finished_at_unix".to_owned(),
            Value::Number(self.finished_at_unix.into()),
        );
        m.insert(
            "elapsed_secs".to_owned(),
            Value::Number(self.elapsed_secs.into()),
        );
        m.insert(
            "elapsed_human".to_owned(),
            Value::String(self.elapsed_human),
        );
        m.insert("run_note".to_owned(), Value::String(self.run_note));
        m.insert(
            "nodes".to_owned(),
            Value::Array(
                self.nodes
                    .into_iter()
                    .map(|n| Value::Object(n.into_value_map()))
                    .collect(),
            ),
        );
        m.insert(
            "stages".to_owned(),
            Value::Array(
                self.stages
                    .into_iter()
                    .map(|s| Value::Object(s.into_value_map()))
                    .collect(),
            ),
        );
        m
    }
}

/// X2: Phase A typed view for the cross-network failure-forensics
/// manifest produced by
/// `execute_ops_write_cross_network_forensics_manifest` and consumed by
/// `execute_ops_validate_cross_network_forensics_bundle`. Captures the
/// four manifest fields the validator inspects:
///   - `mode` — must be the cross-network forensics sentinel
///   - `stage` — must equal the validator's `--stage-name`
///   - `bundle_dir` — must equal the resolved stage directory
///   - `nodes` — the per-node array whose `.len()` is compared against
///     the topology row count
///
/// Every field carries `#[serde(default)]` so missing keys are tolerated
/// (the validator already converts each into an explicit
/// `unexpected …` warning rather than aborting). Unknown keys ride
/// through `extra`; `into_value_map` re-injects every typed field so
/// Map-walking consumers keep working.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CrossNetworkForensicsManifestView {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    stage: String,
    #[serde(default)]
    bundle_dir: String,
    #[serde(default)]
    nodes: Vec<Value>,
    #[serde(flatten, default)]
    extra: Map<String, Value>,
}

impl CrossNetworkForensicsManifestView {
    #[allow(dead_code)]
    fn into_value_map(self) -> Map<String, Value> {
        let mut m = self.extra;
        m.insert("mode".to_owned(), Value::String(self.mode));
        m.insert("stage".to_owned(), Value::String(self.stage));
        m.insert("bundle_dir".to_owned(), Value::String(self.bundle_dir));
        m.insert("nodes".to_owned(), Value::Array(self.nodes));
        m
    }
}

/// X2: Phase A typed view for one entry in the cross-network forensics
/// bundle validation report's `nodes` array. Mirrors the per-node JSON
/// emitted by `execute_ops_validate_cross_network_forensics_bundle`:
/// the four topology row columns (`label`, `target`, `node_id`,
/// `role`), the absolute `node_dir`, and the per-node
/// `missing_files`/`empty_files` lists scoped to that node's stage
/// directory. Extra keys ride through `extra`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CrossNetworkForensicsNodeReportView {
    label: String,
    target: String,
    node_id: String,
    role: String,
    node_dir: String,
    missing_files: Vec<String>,
    empty_files: Vec<String>,
    #[serde(flatten, default)]
    extra: Map<String, Value>,
}

impl CrossNetworkForensicsNodeReportView {
    #[allow(dead_code)]
    fn into_value_map(self) -> Map<String, Value> {
        let mut m = self.extra;
        m.insert("label".to_owned(), Value::String(self.label));
        m.insert("target".to_owned(), Value::String(self.target));
        m.insert("node_id".to_owned(), Value::String(self.node_id));
        m.insert("role".to_owned(), Value::String(self.role));
        m.insert("node_dir".to_owned(), Value::String(self.node_dir));
        m.insert(
            "missing_files".to_owned(),
            Value::Array(self.missing_files.into_iter().map(Value::String).collect()),
        );
        m.insert(
            "empty_files".to_owned(),
            Value::Array(self.empty_files.into_iter().map(Value::String).collect()),
        );
        m
    }
}

/// X2: Phase A typed view for the top-level JSON envelope emitted by
/// `execute_ops_validate_cross_network_forensics_bundle`. Captures
/// every field the writer pins:
///   - `schema_version` (`u64`) pins the contract version
///   - `mode`, `stage_name`, `stage_dir`, `collected_at_utc`,
///     `bundle_status` (`String`) identify the run
///   - `node_count` (`u64`) mirrors `nodes.len()`
///   - `required_stage_files`, `required_node_files` (`Vec<String>`)
///     pin the validator's mandatory-file lists
///   - `missing_file_count`, `empty_file_count`, `invalid_file_count`
///     (`u64`) summarise the failure surface
///   - `missing_files`, `empty_files`, `invalid_files` (`Vec<String>`)
///     enumerate the failing paths and reasons
///   - `nodes` is a typed view list
///
/// `into_value_map` re-injects every typed field so any downstream Map
/// walker keeps working.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CrossNetworkForensicsBundleValidationView {
    schema_version: u64,
    mode: String,
    stage_name: String,
    stage_dir: String,
    collected_at_utc: String,
    bundle_status: String,
    node_count: u64,
    required_stage_files: Vec<String>,
    required_node_files: Vec<String>,
    missing_file_count: u64,
    empty_file_count: u64,
    invalid_file_count: u64,
    missing_files: Vec<String>,
    empty_files: Vec<String>,
    invalid_files: Vec<String>,
    nodes: Vec<CrossNetworkForensicsNodeReportView>,
    #[serde(flatten, default)]
    extra: Map<String, Value>,
}

impl CrossNetworkForensicsBundleValidationView {
    #[allow(dead_code)]
    fn into_value_map(self) -> Map<String, Value> {
        let mut m = self.extra;
        m.insert(
            "schema_version".to_owned(),
            Value::Number(self.schema_version.into()),
        );
        m.insert("mode".to_owned(), Value::String(self.mode));
        m.insert("stage_name".to_owned(), Value::String(self.stage_name));
        m.insert("stage_dir".to_owned(), Value::String(self.stage_dir));
        m.insert(
            "collected_at_utc".to_owned(),
            Value::String(self.collected_at_utc),
        );
        m.insert(
            "bundle_status".to_owned(),
            Value::String(self.bundle_status),
        );
        m.insert(
            "node_count".to_owned(),
            Value::Number(self.node_count.into()),
        );
        m.insert(
            "required_stage_files".to_owned(),
            Value::Array(
                self.required_stage_files
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            ),
        );
        m.insert(
            "required_node_files".to_owned(),
            Value::Array(
                self.required_node_files
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            ),
        );
        m.insert(
            "missing_file_count".to_owned(),
            Value::Number(self.missing_file_count.into()),
        );
        m.insert(
            "empty_file_count".to_owned(),
            Value::Number(self.empty_file_count.into()),
        );
        m.insert(
            "invalid_file_count".to_owned(),
            Value::Number(self.invalid_file_count.into()),
        );
        m.insert(
            "missing_files".to_owned(),
            Value::Array(self.missing_files.into_iter().map(Value::String).collect()),
        );
        m.insert(
            "empty_files".to_owned(),
            Value::Array(self.empty_files.into_iter().map(Value::String).collect()),
        );
        m.insert(
            "invalid_files".to_owned(),
            Value::Array(self.invalid_files.into_iter().map(Value::String).collect()),
        );
        m.insert(
            "nodes".to_owned(),
            Value::Array(
                self.nodes
                    .into_iter()
                    .map(|n| Value::Object(n.into_value_map()))
                    .collect(),
            ),
        );
        m
    }
}

fn read_json_object_or_empty(path: &Path) -> Result<Map<String, Value>, String> {
    if !path.exists() {
        return Ok(Map::new());
    }
    let body = fs::read_to_string(path)
        .map_err(|err| format!("read JSON failed ({}): {err}", path.display()))?;
    if body.trim().is_empty() {
        return Ok(Map::new());
    }
    let parsed: Value = serde_json::from_str(body.as_str())
        .map_err(|err| format!("parse JSON failed ({}): {err}", path.display()))?;
    let object = parsed
        .as_object()
        .ok_or_else(|| format!("JSON root must be an object ({})", path.display()))?;
    Ok(object.clone())
}

fn parse_cidr(value: &str) -> Result<ParsedCidr, String> {
    let trimmed = value.trim();
    let (ip_raw, prefix_raw) = trimmed
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR {trimmed:?}"))?;
    let ip = ip_raw
        .parse::<IpAddr>()
        .map_err(|err| format!("invalid CIDR IP {ip_raw:?}: {err}"))?;
    let prefix = prefix_raw
        .parse::<u8>()
        .map_err(|err| format!("invalid CIDR prefix {prefix_raw:?}: {err}"))?;
    match ip {
        IpAddr::V4(ipv4) => {
            if prefix > 32 {
                return Err(format!("invalid IPv4 CIDR prefix: {prefix}"));
            }
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix)
            };
            let network = u32::from(ipv4) & mask;
            Ok(ParsedCidr::V4 { network, prefix })
        }
        IpAddr::V6(ipv6) => {
            if prefix > 128 {
                return Err(format!("invalid IPv6 CIDR prefix: {prefix}"));
            }
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix)
            };
            let network = u128::from_be_bytes(ipv6.octets()) & mask;
            Ok(ParsedCidr::V6 { network, prefix })
        }
    }
}

fn canonicalize_ipv4_cidr(raw: &str, label: &str) -> Result<String, String> {
    let parsed = parse_cidr(raw).map_err(|err| format!("invalid {label}: {err}"))?;
    match parsed {
        ParsedCidr::V4 { network, prefix } => {
            if prefix == 32 {
                return Err(format!("{label} must not be an IPv4 host route"));
            }
            Ok(format!("{}/{}", Ipv4Addr::from(network), prefix))
        }
        ParsedCidr::V6 { .. } => Err(format!("{label} must be an IPv4 CIDR")),
    }
}

fn cidr_is_host_route(cidr: &ParsedCidr) -> bool {
    match cidr {
        ParsedCidr::V4 { prefix, .. } => *prefix == 32,
        ParsedCidr::V6 { prefix, .. } => *prefix == 128,
    }
}

fn is_peer_endpoint_key(key: &str) -> bool {
    if !key.starts_with("peer.") || !key.ends_with(".endpoint") {
        return false;
    }
    let Some(middle) = key.strip_prefix("peer.") else {
        return false;
    };
    let Some(index) = middle.strip_suffix(".endpoint") else {
        return false;
    };
    !index.is_empty() && index.chars().all(|ch| ch.is_ascii_digit())
}

fn split_endpoint_host_port(value: &str) -> Option<(&str, &str)> {
    let trimmed = value.trim();
    let (host, port) = trimmed.rsplit_once(':')?;
    if host.trim().is_empty() || port.trim().is_empty() {
        return None;
    }
    Some((host.trim(), port.trim()))
}

pub fn execute_ops_check_local_file_mode(
    config: CheckLocalFileModeConfig,
) -> Result<String, String> {
    let path = resolve_path(config.path.as_path())?;
    let metadata = fs::symlink_metadata(path.as_path())
        .map_err(|err| format!("stat failed ({}): {err}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("path must not be a symlink: {}", path.display()));
    }
    if !metadata.file_type().is_file() && !metadata.file_type().is_socket() {
        return Err(format!("path must be a regular file: {}", path.display()));
    }
    let mode = metadata.mode() & 0o777;
    let label = if config.label.trim().is_empty() {
        "file".to_owned()
    } else {
        config.label.trim().to_owned()
    };
    match parse_file_mode_policy(config.policy.as_str())? {
        FileModePolicy::OwnerOnly => {
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{label} must be owner-only (0400/0600): {} ({mode:03o})",
                    path.display()
                ));
            }
        }
        FileModePolicy::NoGroupWorldWrite => {
            if mode & 0o022 != 0 {
                return Err(format!(
                    "{label} must not be group/world writable: {} ({mode:03o})",
                    path.display()
                ));
            }
        }
    }
    Ok(format!("{mode:03o}"))
}

pub fn execute_ops_redact_forensics_text() -> Result<String, String> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|err| format!("read stdin failed: {err}"))?;
    Ok(redact_forensics_payload(input.as_str()))
}

pub fn execute_ops_write_cross_network_forensics_manifest(
    config: WriteCrossNetworkForensicsManifestConfig,
) -> Result<String, String> {
    let stage_dir = resolve_path(config.stage_dir.as_path())?;
    let output = resolve_path(config.output.as_path())?;
    if !stage_dir.is_dir() {
        return Err(format!(
            "stage-dir must be an existing directory: {}",
            stage_dir.display()
        ));
    }

    let mut node_dirs = fs::read_dir(stage_dir.as_path())
        .map_err(|err| format!("read stage-dir failed ({}): {err}", stage_dir.display()))?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
        .collect::<Vec<_>>();
    node_dirs.sort_by_key(std::fs::DirEntry::file_name);

    let mut nodes = Vec::new();
    for node_dir in node_dirs {
        let node_path = node_dir.path();
        let mut files = fs::read_dir(node_path.as_path())
            .map_err(|err| {
                format!(
                    "read node forensics directory failed ({}): {err}",
                    node_path.display()
                )
            })?
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_type()
                    .map(|kind| kind.is_file())
                    .unwrap_or(false)
            })
            .map(|entry| {
                fs::canonicalize(entry.path()).unwrap_or_else(|_| {
                    resolve_path(entry.path().as_path()).unwrap_or_else(|_| entry.path())
                })
            })
            .collect::<Vec<_>>();
        files.sort();
        nodes.push(json!({
            "label": node_dir.file_name().to_string_lossy().to_string(),
            "files": files.into_iter().map(|path| path.display().to_string()).collect::<Vec<_>>(),
        }));
    }

    let payload = json!({
        "schema_version": 1,
        "mode": "cross_network_failure_forensics",
        "stage": config.stage,
        "collected_at_utc": config.collected_at_utc,
        "bundle_dir": absolute_path_string(stage_dir.as_path())?,
        "nodes": nodes,
    });
    write_json_pretty(output.as_path(), &payload)?;
    Ok(output.display().to_string())
}

pub fn execute_ops_write_live_lab_stage_artifact_index(
    config: WriteLiveLabStageArtifactIndexConfig,
) -> Result<String, String> {
    let stage_name = config.stage_name.trim();
    if stage_name.is_empty() {
        return Err("stage-name is required".to_owned());
    }

    let stage_dir = resolve_path(config.stage_dir.as_path())?;
    let output = resolve_path(config.output.as_path())?;
    if !stage_dir.is_dir() {
        return Err(format!(
            "stage-dir must be an existing directory: {}",
            stage_dir.display()
        ));
    }

    let mut files = Vec::new();
    walk_stage_files_recursive(
        stage_dir.as_path(),
        stage_dir.as_path(),
        Some(output.as_path()),
        &mut files,
    )?;

    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    for path in files {
        let metadata = fs::metadata(path.as_path())
            .map_err(|err| format!("stat failed ({}): {err}", path.display()))?;
        if !metadata.is_file() {
            return Err(format!(
                "stage artifact must be a regular file: {}",
                path.display()
            ));
        }
        let relative_path = path
            .strip_prefix(stage_dir.as_path())
            .unwrap_or(path.as_path())
            .display()
            .to_string();
        let size_bytes = metadata.len();
        total_bytes = total_bytes.saturating_add(size_bytes);
        entries.push(json!({
            "relative_path": relative_path,
            "size_bytes": size_bytes,
            "sha256": sha256_hex_for_file(path.as_path())?,
        }));
    }

    let payload = json!({
        "schema_version": 1,
        "mode": "live_lab_stage_artifact_index",
        "stage_name": stage_name,
        "stage_dir": stage_dir.display().to_string(),
        "collected_at_utc": collected_at_utc_now(),
        "file_count": entries.len(),
        "total_bytes": total_bytes,
        "files": entries,
    });
    write_json_pretty(output.as_path(), &payload)?;
    Ok(output.display().to_string())
}

pub fn execute_ops_sha256_file(config: Sha256FileConfig) -> Result<String, String> {
    let path = resolve_path(config.path.as_path())?;
    let bytes = fs::read(path.as_path())
        .map_err(|err| format!("read file failed ({}): {err}", path.display()))?;
    let digest = Sha256::digest(bytes.as_slice());
    Ok(format!("{digest:x}"))
}

pub fn execute_ops_validate_cross_network_forensics_bundle(
    config: ValidateCrossNetworkForensicsBundleConfig,
) -> Result<String, String> {
    let stage_name = config.stage_name.trim();
    if stage_name.is_empty() {
        return Err("stage-name is required".to_owned());
    }

    let nodes_tsv = resolve_path(config.nodes_tsv.as_path())?;
    let stage_dir = resolve_path(config.stage_dir.as_path())?;
    let output = resolve_path(config.output.as_path())?;
    if !stage_dir.is_dir() {
        return Err(format!(
            "stage-dir must be an existing directory: {}",
            stage_dir.display()
        ));
    }

    let rows = read_tsv_rows(nodes_tsv.as_path())?;
    if rows.is_empty() {
        return Err(format!(
            "nodes-tsv must contain at least one row: {}",
            nodes_tsv.display()
        ));
    }

    let required_stage_files = ["manifest.json", "route_matrix.txt", "cluster_snapshot.txt"];
    let mut missing_files = Vec::new();
    let mut empty_files = Vec::new();
    let mut invalid_files = Vec::new();
    let mut nodes = Vec::new();

    for file_name in required_stage_files {
        let path = stage_dir.join(file_name);
        if !path.exists() {
            missing_files.push(path.display().to_string());
            continue;
        }
        let metadata = fs::metadata(path.as_path())
            .map_err(|err| format!("stat failed ({}): {err}", path.display()))?;
        if metadata.len() == 0 {
            empty_files.push(path.display().to_string());
        }
    }

    let manifest_path = stage_dir.join("manifest.json");
    if manifest_path.exists() {
        let body = fs::read_to_string(manifest_path.as_path())
            .map_err(|err| format!("read JSON failed ({}): {err}", manifest_path.display()))?;
        if body.trim().is_empty() {
            empty_files.push(manifest_path.display().to_string());
        } else {
            match serde_json::from_str::<CrossNetworkForensicsManifestView>(body.as_str()) {
                Ok(manifest) => {
                    let manifest_nodes = manifest.nodes.len();
                    if manifest.mode != "cross_network_failure_forensics" {
                        invalid_files.push(format!(
                            "{}: unexpected mode {:?}",
                            manifest_path.display(),
                            manifest.mode
                        ));
                    }
                    if manifest.stage != stage_name {
                        invalid_files.push(format!(
                            "{}: unexpected stage {:?}",
                            manifest_path.display(),
                            manifest.stage
                        ));
                    }
                    if manifest.bundle_dir != stage_dir.display().to_string() {
                        invalid_files.push(format!(
                            "{}: unexpected bundle_dir {:?}",
                            manifest_path.display(),
                            manifest.bundle_dir
                        ));
                    }
                    if manifest_nodes != rows.len() {
                        invalid_files.push(format!(
                            "{}: manifest node count {manifest_nodes} does not match topology node count {}",
                            manifest_path.display(),
                            rows.len()
                        ));
                    }
                }
                Err(err) => {
                    invalid_files.push(format!(
                        "{}: parse JSON failed: {err}",
                        manifest_path.display()
                    ));
                }
            }
        }
    }

    for row in rows {
        if row.len() != 4 {
            return Err(format!(
                "nodes-tsv rows must contain 4 columns: {}",
                nodes_tsv.display()
            ));
        }

        let [label, target, node_id, role] = row.as_slice() else {
            return Err(format!(
                "nodes-tsv rows must contain 4 columns: {}",
                nodes_tsv.display()
            ));
        };
        let label = (*label).to_owned();
        let target = (*target).to_owned();
        let node_id = (*node_id).to_owned();
        let role = (*role).to_owned();
        let node_dir = stage_dir.join(label.as_str());
        let mut node_missing_files = Vec::new();
        let mut node_empty_files = Vec::new();

        for file_name in expected_forensics_node_files() {
            let path = node_dir.join(file_name);
            let relative_path = path
                .strip_prefix(stage_dir.as_path())
                .unwrap_or(path.as_path())
                .display()
                .to_string();
            if !path.exists() {
                node_missing_files.push(relative_path.clone());
                missing_files.push(relative_path);
                continue;
            }
            let metadata = fs::metadata(path.as_path())
                .map_err(|err| format!("stat failed ({}): {err}", path.display()))?;
            if metadata.len() == 0 {
                node_empty_files.push(relative_path.clone());
                empty_files.push(relative_path);
            }
        }

        nodes.push(CrossNetworkForensicsNodeReportView {
            label,
            target,
            node_id,
            role,
            node_dir: node_dir.display().to_string(),
            missing_files: node_missing_files,
            empty_files: node_empty_files,
            extra: Map::new(),
        });
    }

    let bundle_status =
        if missing_files.is_empty() && empty_files.is_empty() && invalid_files.is_empty() {
            CHECK_PASS
        } else {
            CHECK_FAIL
        };
    let node_count = nodes.len() as u64;
    let missing_file_count = missing_files.len() as u64;
    let empty_file_count = empty_files.len() as u64;
    let invalid_file_count = invalid_files.len() as u64;
    let payload_view = CrossNetworkForensicsBundleValidationView {
        schema_version: 1,
        mode: "cross_network_forensics_bundle_validation".to_owned(),
        stage_name: stage_name.to_owned(),
        stage_dir: stage_dir.display().to_string(),
        collected_at_utc: collected_at_utc_now(),
        bundle_status: bundle_status.to_owned(),
        node_count,
        required_stage_files: required_stage_files
            .iter()
            .map(std::string::ToString::to_string)
            .collect(),
        required_node_files: expected_forensics_node_files()
            .iter()
            .map(std::string::ToString::to_string)
            .collect(),
        missing_file_count,
        empty_file_count,
        invalid_file_count,
        missing_files,
        empty_files,
        invalid_files,
        nodes,
        extra: Map::new(),
    };
    let payload = Value::Object(payload_view.into_value_map());
    write_json_pretty(output.as_path(), &payload)?;
    if bundle_status != CHECK_PASS {
        return Err("cross-network forensics bundle validation failed".to_owned());
    }
    Ok(output.display().to_string())
}

pub fn execute_ops_write_cross_network_preflight_report(
    config: WriteCrossNetworkPreflightReportConfig,
) -> Result<String, String> {
    let nodes_tsv = resolve_path(config.nodes_tsv.as_path())?;
    let stage_dir = resolve_path(config.stage_dir.as_path())?;
    let output = resolve_path(config.output.as_path())?;
    let rows = read_tsv_rows(nodes_tsv.as_path())?;

    let mut nodes = Vec::new();
    for row in rows {
        let [label, target, node_id, role] = row.as_slice() else {
            continue;
        };
        let label = (*label).to_owned();
        let capability_file = stage_dir.join(format!("capabilities-{label}.txt"));
        nodes.push(json!({
            "label": label,
            "target": (*target).to_owned(),
            "node_id": (*node_id).to_owned(),
            "role": (*role).to_owned(),
            "capability_file": absolute_path_string(capability_file.as_path())?,
            "capability_file_exists": capability_file.exists(),
        }));
    }

    let payload = json!({
        "schema_version": 1,
        "mode": "cross_network_preflight",
        "reference_unix": config.reference_unix,
        "max_clock_skew_secs": config.max_clock_skew_secs,
        "discovery_max_age_secs": config.discovery_max_age_secs,
        "signed_artifact_max_age_secs": config.signed_artifact_max_age_secs,
        "nodes": nodes,
    });
    write_json_pretty(output.as_path(), &payload)?;
    Ok(output.display().to_string())
}

pub fn execute_ops_write_live_linux_reboot_recovery_report(
    config: WriteLiveLinuxRebootRecoveryReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let observations_path = resolve_path(config.observations_path.as_path())?;
    let exit_return = parse_pass_fail_skip(config.exit_return.as_str(), "--exit-return")?;
    let exit_boot_change =
        parse_pass_fail_skip(config.exit_boot_change.as_str(), "--exit-boot-change")?;
    let post_exit_dns_refresh = parse_pass_fail_skip(
        config.post_exit_dns_refresh.as_str(),
        "--post-exit-dns-refresh",
    )?;
    let post_exit_twohop =
        parse_two_hop_check(config.post_exit_twohop.as_str(), "--post-exit-twohop")?;
    let client_return = parse_pass_fail_skip(config.client_return.as_str(), "--client-return")?;
    let client_boot_change =
        parse_pass_fail_skip(config.client_boot_change.as_str(), "--client-boot-change")?;
    let post_client_dns_refresh = parse_pass_fail_skip(
        config.post_client_dns_refresh.as_str(),
        "--post-client-dns-refresh",
    )?;
    let post_client_twohop =
        parse_two_hop_check(config.post_client_twohop.as_str(), "--post-client-twohop")?;
    let salvage_twohop = parse_two_hop_check(config.salvage_twohop.as_str(), "--salvage-twohop")?;
    let observations = fs::read(observations_path.as_path())
        .map(|bytes| String::from_utf8_lossy(bytes.as_slice()).to_string())
        .unwrap_or_default();

    // `not_applicable` is a declaration, not an observation: it is accepted
    // only when the observations of this same run carry the stage's
    // declaration that the topology has no two-hop path. Without that line
    // (a missing or unreadable observations file included) the value is
    // refused, so a caller cannot take a two-hop check out of the verdict by
    // writing `not_applicable` on the command line alone.
    let claims_not_applicable = [&post_exit_twohop, &post_client_twohop, &salvage_twohop]
        .iter()
        .any(|value| value.as_str() == CHECK_NOT_APPLICABLE);
    let declared_not_applicable = observations
        .lines()
        .any(|line| line.trim() == TWO_HOP_NOT_APPLICABLE_DECLARATION);
    if claims_not_applicable && !declared_not_applicable {
        return Err(format!(
            "a two-hop check is {CHECK_NOT_APPLICABLE}, but the observations ({}) do not declare `{TWO_HOP_NOT_APPLICABLE_DECLARATION}`: refusing to write a report that leaves the two-hop checks out of the verdict",
            observations_path.display()
        ));
    }

    let checks = [
        ("exit_reboot_returns", exit_return),
        ("exit_boot_id_changes", exit_boot_change),
        (
            "post_exit_reboot_managed_dns_refresh",
            post_exit_dns_refresh,
        ),
        ("post_exit_reboot_twohop", post_exit_twohop),
        ("client_reboot_returns", client_return),
        ("client_boot_id_changes", client_boot_change),
        (
            "post_client_reboot_managed_dns_refresh",
            post_client_dns_refresh,
        ),
        ("post_client_reboot_twohop", post_client_twohop),
        ("client_failure_salvage_twohop", salvage_twohop),
    ];

    let relevant = checks
        .iter()
        .filter(|(_, value)| {
            value.as_str() != CHECK_SKIPPED && value.as_str() != CHECK_NOT_APPLICABLE
        })
        .collect::<Vec<_>>();
    let status = if !relevant.is_empty()
        && relevant
            .iter()
            .all(|(_, value)| value.as_str() == CHECK_PASS)
    {
        CHECK_PASS
    } else {
        CHECK_FAIL
    };

    let mut failure_reasons = checks
        .iter()
        .filter_map(|(name, value)| {
            if value.as_str() == CHECK_FAIL {
                reboot_reason_for_check(name).map(ToString::to_string)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();

    for line in observations
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        match line {
            "client_reboot_wait=fail" => {
                failure_reasons.push("client reboot wait timed out".to_owned());
            }
            "exit_reboot_wait=fail" => {
                failure_reasons.push("exit reboot wait timed out".to_owned());
            }
            "exit_post=" => {
                failure_reasons.push("exit post-reboot boot_id capture was empty".to_owned());
            }
            "client_post=" => {
                failure_reasons.push("client post-reboot boot_id capture was empty".to_owned());
            }
            _ => {}
        }
    }

    let checks_json = checks
        .iter()
        .map(|(name, value)| (name.to_string(), Value::String(value.clone())))
        .collect::<Map<_, _>>();
    let payload = json!({
        "schema_version": 1,
        "mode": "live_linux_reboot_recovery",
        "status": status,
        "checks": Value::Object(checks_json),
        "boot_ids": {
            "exit_pre": config.exit_pre,
            "exit_post": config.exit_post,
            "client_pre": config.client_pre,
            "client_post": config.client_post,
        },
        "failure_reasons": failure_reasons,
        "observations": observations.trim(),
    });

    write_json_pretty(report_path.as_path(), &payload)?;
    if status != CHECK_PASS {
        return Err("live_linux_reboot_recovery report status is fail".to_owned());
    }
    Ok(CHECK_PASS.to_owned())
}

pub fn execute_ops_write_live_linux_lab_run_summary(
    config: WriteLiveLinuxLabRunSummaryConfig,
) -> Result<String, String> {
    let nodes_tsv = resolve_path(config.nodes_tsv.as_path())?;
    let stages_tsv = resolve_path(config.stages_tsv.as_path())?;
    let summary_json = resolve_path(config.summary_json.as_path())?;
    let summary_md = resolve_path(config.summary_md.as_path())?;
    let report_dir = resolve_path(Path::new(config.report_dir.as_str()))?;

    let node_rows = read_tsv_rows(nodes_tsv.as_path())?;
    let stage_rows = read_tsv_rows(stages_tsv.as_path())?;

    let nodes: Vec<RunSummaryNodeView> = node_rows
        .into_iter()
        .filter_map(|row| {
            let [label, target, node_id, bootstrap_role, ..] = row.as_slice() else {
                return None;
            };
            let mut extra = Map::new();
            if let Some(platform) = row.get(4) {
                extra.insert("platform".to_owned(), Value::String((*platform).to_owned()));
            }
            if let Some(os_version) = row.get(5) {
                extra.insert(
                    "os_version".to_owned(),
                    Value::String((*os_version).to_owned()),
                );
            }
            Some(RunSummaryNodeView {
                label: (*label).to_owned(),
                target: (*target).to_owned(),
                node_id: (*node_id).to_owned(),
                bootstrap_role: (*bootstrap_role).to_owned(),
                extra,
            })
        })
        .collect();

    let stages: Vec<RunSummaryStageView> = stage_rows
        .into_iter()
        .filter_map(|row| {
            let [
                stage_cell,
                severity_cell,
                status_cell,
                rc_cell,
                log_path_cell,
                message_cell,
                started_at_cell,
                finished_at_cell,
            ] = row.as_slice()
            else {
                return None;
            };
            let stage_name = (*stage_cell).to_owned();
            let rc = rc_cell.parse::<i64>().unwrap_or(1);
            let worker_results =
                read_parallel_stage_results(report_dir.as_path(), stage_name.as_str());
            let failed_worker_count = worker_results
                .iter()
                .filter(|worker| worker.rc != 0)
                .count() as u64;
            let primary_failure_reason = worker_results
                .iter()
                .find(|worker| worker.rc != 0)
                .map(|worker| worker.primary_failure_reason.clone())
                .unwrap_or_default();
            let worker_views: Vec<RunSummaryWorkerView> = worker_results
                .into_iter()
                .map(|worker: LiveLabWorkerResult| RunSummaryWorkerView {
                    label: worker.label,
                    target: worker.target,
                    node_id: worker.node_id,
                    role: worker.role,
                    rc: worker.rc,
                    started_at: worker.started_at,
                    finished_at: worker.finished_at,
                    log_path: worker.log_path,
                    snapshot_path: worker.snapshot_path,
                    route_policy_path: worker.route_policy_path,
                    dns_state_path: worker.dns_state_path,
                    primary_failure_reason: worker.primary_failure_reason,
                    extra: Map::new(),
                })
                .collect();
            Some(RunSummaryStageView {
                stage: stage_name,
                severity: (*severity_cell).to_owned(),
                status: (*status_cell).to_owned(),
                rc,
                log_path: (*log_path_cell).to_owned(),
                message: (*message_cell).to_owned(),
                started_at: (*started_at_cell).to_owned(),
                finished_at: (*finished_at_cell).to_owned(),
                failed_worker_count,
                primary_failure_reason,
                worker_results: worker_views,
                extra: Map::new(),
            })
        })
        .collect();

    let mut extra = Map::new();
    if let Some(ref commit) = config.git_commit {
        extra.insert("git_commit".to_owned(), Value::String(commit.clone()));
    }
    if let Some(clean) = config.git_tree_clean {
        extra.insert("git_tree_clean".to_owned(), Value::Bool(clean));
    }
    if let Some(ref mode) = config.source_mode {
        extra.insert("source_mode".to_owned(), Value::String(mode.clone()));
    }
    if let Some(ref repo_ref) = config.repo_ref {
        extra.insert("repo_ref".to_owned(), Value::String(repo_ref.clone()));
    }

    let summary = LiveLabRunSummaryView {
        schema_version: 1,
        run_id: config.run_id.clone(),
        network_id: config.network_id.clone(),
        report_dir: report_dir.display().to_string(),
        overall_status: config.overall_status.clone(),
        started_at_local: config.started_at_local.clone(),
        started_at_utc: config.started_at_utc.clone(),
        started_at_unix: config.started_at_unix,
        finished_at_local: config.finished_at_local.clone(),
        finished_at_utc: config.finished_at_utc.clone(),
        finished_at_unix: config.finished_at_unix,
        elapsed_secs: config.elapsed_secs,
        elapsed_human: config.elapsed_human.clone(),
        run_note: config.run_note.clone(),
        nodes,
        stages,
        extra,
    };

    ensure_parent_dir(summary_json.as_path())?;
    let summary_body = serde_json::to_string_pretty(&summary)
        .map_err(|err| format!("serialize JSON failed: {err}"))?;
    fs::write(summary_json.as_path(), format!("{summary_body}\n"))
        .map_err(|err| format!("write JSON failed ({}): {err}", summary_json.display()))?;

    let mut lines = Vec::new();
    lines.push(format!(
        "# Live Linux Lab Orchestrator Summary ({})",
        summary.run_id
    ));
    lines.push(String::new());
    lines.push(format!("- overall_status: `{}`", summary.overall_status));
    lines.push(format!("- network_id: `{}`", summary.network_id));
    lines.push(format!("- report_dir: `{}`", summary.report_dir));
    lines.push(format!(
        "- started_at_local: `{}`",
        summary.started_at_local
    ));
    lines.push(format!("- started_at_utc: `{}`", summary.started_at_utc));
    lines.push(format!(
        "- finished_at_local: `{}`",
        summary.finished_at_local
    ));
    lines.push(format!("- finished_at_utc: `{}`", summary.finished_at_utc));
    lines.push(format!("- elapsed: `{}`", summary.elapsed_human));
    if !summary.run_note.is_empty() {
        lines.push(format!("- run_note: {}", summary.run_note));
    }
    lines.push(String::new());
    lines.push("## Nodes".to_owned());
    lines.push(String::new());
    for node in &summary.nodes {
        lines.push(format!(
            "- `{}`: `{}` (`{}`, bootstrap role `{}`)",
            node.label, node.target, node.node_id, node.bootstrap_role,
        ));
    }
    lines.push(String::new());
    lines.push("## Stages".to_owned());
    lines.push(String::new());
    for stage in &summary.stages {
        lines.push(format!(
            "- `{}` [{}] -> `{}` (rc={})",
            stage.stage, stage.severity, stage.status, stage.rc,
        ));
        lines.push(format!("  log: `{}`", stage.log_path));
        let detail = if stage.message.is_empty() {
            "stage detail unavailable"
        } else {
            stage.message.as_str()
        };
        lines.push(format!("  detail: {detail}"));
        if !stage.worker_results.is_empty() {
            lines.push(format!(
                "  workers: {}/{} failed",
                stage.failed_worker_count,
                stage.worker_results.len()
            ));
            if let Some(first_failed) = stage.worker_results.iter().find(|worker| worker.rc != 0) {
                let reason = if first_failed.primary_failure_reason.is_empty() {
                    "see worker log"
                } else {
                    first_failed.primary_failure_reason.as_str()
                };
                lines.push(format!(
                    "  first_failed_node: `{}` reason={}",
                    first_failed.label, reason
                ));
                if !first_failed.snapshot_path.is_empty() {
                    lines.push(format!("  snapshot: `{}`", first_failed.snapshot_path));
                }
            }
        }
    }
    ensure_parent_dir(summary_md.as_path())?;
    fs::write(summary_md.as_path(), lines.join("\n") + "\n").map_err(|err| {
        format!(
            "write markdown summary failed ({}): {err}",
            summary_md.display()
        )
    })?;

    Ok(format!(
        "live lab run summary generated: json={} md={}",
        summary_json.display(),
        summary_md.display()
    ))
}

pub fn execute_ops_scan_ipv4_port_range(config: ScanIpv4PortRangeConfig) -> Result<String, String> {
    if config.start_host == 0 {
        return Err("--start-host must be between 1 and 254".to_owned());
    }
    if config.end_host == 0 {
        return Err("--end-host must be between 1 and 254".to_owned());
    }
    if config.start_host > config.end_host {
        return Err("--start-host must be <= --end-host".to_owned());
    }
    let prefix = parse_network_prefix(config.network_prefix.as_str())?;
    let timeout = Duration::from_millis(config.timeout_ms.max(1));
    let output_key = if config.output_key.trim().is_empty() {
        "hosts=".to_owned()
    } else {
        config.output_key
    };
    let mut hits = Vec::new();
    for host in config.start_host..=config.end_host {
        let ip = Ipv4Addr::new(prefix[0], prefix[1], prefix[2], host);
        let addr = SocketAddr::V4(SocketAddrV4::new(ip, config.port));
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            hits.push(ip.to_string());
        }
    }
    Ok(format!("{output_key}{}", hits.join(",")))
}

pub fn execute_ops_update_role_switch_host_result(
    config: UpdateRoleSwitchHostResultConfig,
) -> Result<String, String> {
    let hosts_json_path = resolve_path(config.hosts_json_path.as_path())?;
    let os_id = config.os_id.trim();
    if os_id.is_empty() {
        return Err("--os-id must be non-empty".to_owned());
    }
    let temp_role = config.temp_role.trim();
    if temp_role.is_empty() {
        return Err("--temp-role must be non-empty".to_owned());
    }
    let switch_execution = parse_pass_fail(config.switch_execution.as_str(), "switch-execution")?;
    let post_switch_reconcile = parse_pass_fail(
        config.post_switch_reconcile.as_str(),
        "post-switch-reconcile",
    )?;
    let policy_still_enforced = parse_pass_fail(
        config.policy_still_enforced.as_str(),
        "policy-still-enforced",
    )?;
    let least_privilege_preserved = parse_pass_fail(
        config.least_privilege_preserved.as_str(),
        "least-privilege-preserved",
    )?;

    let mut payload = read_json_object_or_empty(hosts_json_path.as_path())?;
    payload.insert(
        os_id.to_owned(),
        json!({
            "transition": {
                "from_role": "client",
                "to_role": temp_role,
                "status": if switch_execution == CHECK_PASS { CHECK_PASS } else { CHECK_FAIL },
            },
            "checks": {
                "switch_execution": switch_execution,
                "post_switch_reconcile": post_switch_reconcile,
                "policy_still_enforced": policy_still_enforced,
                "least_privilege_preserved": least_privilege_preserved,
            },
        }),
    );
    write_json_pretty(hosts_json_path.as_path(), &Value::Object(payload))?;
    Ok(hosts_json_path.display().to_string())
}

pub fn execute_ops_write_role_switch_matrix_report(
    config: WriteRoleSwitchMatrixReportConfig,
) -> Result<String, String> {
    let hosts_json_path = resolve_path(config.hosts_json_path.as_path())?;
    let report_path = resolve_path(config.report_path.as_path())?;
    let source_path = resolve_path(config.source_path.as_path())?;
    let git_commit = config.git_commit.trim().to_ascii_lowercase();
    if git_commit.is_empty() {
        return Err("--git-commit must be non-empty".to_owned());
    }
    let overall_status = config.overall_status.trim();
    if overall_status != CHECK_PASS && overall_status != CHECK_FAIL {
        return Err(format!(
            "--overall-status must be pass or fail (got: {:?})",
            config.overall_status
        ));
    }
    let hosts = read_json_object_or_empty(hosts_json_path.as_path())?;
    let report = json!({
        "schema_version": 1,
        "evidence_mode": "measured",
        "git_commit": git_commit,
        "captured_at_unix": config.captured_at_unix,
        "status": overall_status,
        "hosts": Value::Object(hosts),
        "source_artifact": source_path.display().to_string(),
    });
    write_json_pretty(report_path.as_path(), &report)?;
    Ok(report_path.display().to_string())
}

/// Typed view for the per-check verdicts inside the server-IP-bypass
/// report. Each field is a fixed-shape `pass`/`fail` string emitted by
/// the writer; `overall_status_from_fields` AND the on-disk shape are
/// pinned by tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxServerIpBypassChecksView {
    pub internet_route_via_rustynet0: String,
    pub probe_host_self_service_reachable: String,
    pub probe_endpoint_route_direct_not_tunnelled: String,
    pub probe_service_blocked_from_client: String,
    pub no_unexpected_bypass_routes: String,
}

impl LiveLinuxServerIpBypassChecksView {
    fn overall_status(&self) -> &'static str {
        let all_pass = [
            self.internet_route_via_rustynet0.as_str(),
            self.probe_host_self_service_reachable.as_str(),
            self.probe_endpoint_route_direct_not_tunnelled.as_str(),
            self.probe_service_blocked_from_client.as_str(),
            self.no_unexpected_bypass_routes.as_str(),
        ]
        .iter()
        .all(|value| *value == CHECK_PASS);
        if all_pass { CHECK_PASS } else { CHECK_FAIL }
    }
}

/// Typed view for the raw evidence block emitted alongside the
/// summarized checks. Field order MUST stay in sync with the JSON
/// shape contract pinned by the round-trip tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxServerIpBypassEvidenceView {
    pub client_internet_route: String,
    pub client_probe_route: String,
    pub client_table_51820: String,
    pub client_endpoints: String,
    pub probe_self_test: String,
    pub client_probe_output: String,
    pub unexpected_bypass_routes: Vec<String>,
    pub allowed_management_cidrs: Vec<String>,
}

/// Typed view for the full server-IP-bypass report. Replaces the
/// previous `json!({...})` literal so the report shape and overall
/// status are pinned by the type system rather than walked as a
/// `serde_json::Value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxServerIpBypassReportView {
    pub phase: String,
    pub mode: String,
    pub evidence_mode: String,
    pub captured_at: String,
    pub captured_at_unix: u64,
    pub status: String,
    pub probe_host_ip: String,
    pub probe_port: u16,
    pub checks: LiveLinuxServerIpBypassChecksView,
    pub evidence: LiveLinuxServerIpBypassEvidenceView,
}

/// Verdict for `probe_service_blocked_from_client` from the outcome of running
/// the HTTP probe client on the client guest (TestQualityReview 5.7).
///
/// The stage used to score the check `pass` whenever the probe command failed
/// for ANY reason: an SSH error, a missing binary, a bad argument, or even
/// `probe marker missing from response`, which means the TCP connection
/// SUCCEEDED and the server answered. A block is only proven by the client's own
/// `TCP connect failed` error. Anything else that is not a clean success is a
/// harness fault, returned as `Err` so the stage aborts instead of recording a
/// verdict it did not measure.
// Called by the `live_linux_server_ip_bypass_test` binary through the library
// crate. The main `rustynet-cli` binary compiles this module privately and has
// no caller, so the dead-code lint fires there (same as the other items above
// that only the lab binaries use).
#[allow(dead_code)]
pub fn classify_blocked_probe_outcome(
    exit_success: bool,
    combined_output: &str,
) -> Result<&'static str, String> {
    if exit_success {
        // Connected and got the marker: the client CAN reach the service.
        return Ok(CHECK_FAIL);
    }
    if combined_output.contains("TCP connect failed") {
        return Ok(CHECK_PASS);
    }
    if combined_output.contains("probe marker missing from response") {
        // The connection was made; only the body was unexpected. Reachable.
        return Ok(CHECK_FAIL);
    }
    let excerpt: String = combined_output.chars().take(200).collect();
    Err(format!(
        "client probe failed for a reason that is not a network block (no 'TCP connect failed'); \
         refusing to score the service as blocked: {excerpt}"
    ))
}

pub fn execute_ops_write_live_linux_server_ip_bypass_report(
    config: WriteLiveLinuxServerIpBypassReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let probe_ip = config
        .probe_ip
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|err| format!("invalid probe IP {:?}: {err}", config.probe_ip))?;
    let probe_from_client_status = parse_pass_fail(
        config.probe_from_client_status.as_str(),
        "probe-from-client-status",
    )?;
    let captured_at_unix = if config.captured_at_unix == 0 {
        unix_now()
    } else {
        config.captured_at_unix
    };
    let captured_at = if config.captured_at_utc.trim().is_empty() {
        format!("{captured_at_unix}")
    } else {
        config.captured_at_utc.trim().to_owned()
    };

    let mut allowed_networks = Vec::new();
    for part in config
        .allowed_management_cidrs
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        allowed_networks.push((part.to_owned(), parse_cidr(part)?));
    }

    let internet_route_ok = config.client_internet_route.contains("dev rustynet0");
    let probe_route_direct = !config.client_probe_route.contains("dev rustynet0")
        && config
            .client_probe_route
            .contains(probe_ip.to_string().as_str());
    let probe_host_self_reachable = config.probe_self_test.contains("probe-ok");

    let tunnel_table_populated = config
        .client_table_51820
        .lines()
        .any(|line| line.contains("dev rustynet0"));
    let mut unexpected_bypass_routes = Vec::new();
    for raw_line in config.client_table_51820.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.contains("dev rustynet0") || line.starts_with("default ") {
            continue;
        }
        let Some(first) = line.split_whitespace().next() else {
            continue;
        };
        let parsed = match parse_cidr(first) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if cidr_is_host_route(&parsed) {
            continue;
        }
        let allowed = allowed_networks
            .iter()
            .any(|(_, allowed)| *allowed == parsed);
        if !allowed {
            unexpected_bypass_routes.push(line.to_owned());
        }
    }

    let checks = LiveLinuxServerIpBypassChecksView {
        internet_route_via_rustynet0: if internet_route_ok {
            CHECK_PASS
        } else {
            CHECK_FAIL
        }
        .to_owned(),
        probe_host_self_service_reachable: if probe_host_self_reachable {
            CHECK_PASS
        } else {
            CHECK_FAIL
        }
        .to_owned(),
        probe_endpoint_route_direct_not_tunnelled: if probe_route_direct {
            CHECK_PASS
        } else {
            CHECK_FAIL
        }
        .to_owned(),
        probe_service_blocked_from_client: probe_from_client_status,
        // TestQualityReview 5.7: "no unexpected routes" is only meaningful over a
        // table that was actually read. A failed capture reaches this writer as
        // an empty string, which has no unexpected lines and used to PASS. The
        // client under test routes through the tunnel (`internet_route_via_
        // rustynet0` is a separate required check), so its table 51820 must
        // carry at least one `dev rustynet0` line; without it the capture is
        // treated as failed and this check FAILS.
        no_unexpected_bypass_routes: if tunnel_table_populated
            && unexpected_bypass_routes.is_empty()
        {
            CHECK_PASS
        } else {
            CHECK_FAIL
        }
        .to_owned(),
    };
    let overall = checks.overall_status();

    let evidence = LiveLinuxServerIpBypassEvidenceView {
        client_internet_route: config.client_internet_route,
        client_probe_route: config.client_probe_route,
        client_table_51820: config.client_table_51820,
        client_endpoints: config.client_endpoints,
        probe_self_test: config.probe_self_test,
        client_probe_output: config.probe_from_client_output,
        unexpected_bypass_routes,
        allowed_management_cidrs: allowed_networks.into_iter().map(|(raw, _)| raw).collect(),
    };

    let report = LiveLinuxServerIpBypassReportView {
        phase: "phase10".to_owned(),
        mode: "live_linux_server_ip_bypass".to_owned(),
        evidence_mode: "measured".to_owned(),
        captured_at,
        captured_at_unix,
        status: overall.to_owned(),
        probe_host_ip: probe_ip.to_string(),
        probe_port: config.probe_port,
        checks,
        evidence,
    };

    let payload = serde_json::to_value(&report)
        .map_err(|err| format!("serialize server-ip-bypass report failed: {err}"))?;
    write_json_pretty(report_path.as_path(), &payload)?;
    Ok(report.status)
}

/// Typed view for the per-host pass/fail verdicts inside the control-
/// surface exposure report. Field order is the on-disk JSON shape
/// contract pinned by the round-trip tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxControlSurfaceHostChecksView {
    pub daemon_socket_secure: String,
    pub helper_socket_secure: String,
    pub no_rustynet_tcp_listener: String,
    pub rustynet_udp_loopback_only: String,
}

/// Typed view for the per-host evidence block (raw socket metadata
/// plus the matched listener lines used to compute the checks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxControlSurfaceHostEvidenceView {
    pub daemon_socket_meta: String,
    pub helper_socket_meta: String,
    pub managed_dns_service_state: String,
    pub rustynet_listener_lines: Vec<String>,
}

/// Typed view for one host entry under the report's `hosts` map.
/// Combining checks + evidence in the same shape lets callers
/// re-evaluate a single host without re-walking the JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxControlSurfaceHostResultView {
    pub checks: LiveLinuxControlSurfaceHostChecksView,
    pub evidence: LiveLinuxControlSurfaceHostEvidenceView,
}

/// Typed view for the report-level aggregate `checks` block. The
/// `all_*` fields are reductions over the per-host check fields;
/// `remote_underlay_dns_probe_blocked` is the orchestrator-supplied
/// probe verdict and follows the `pass`/`fail`/`skipped` contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxControlSurfaceAggregateChecksView {
    pub all_daemon_sockets_secure: String,
    pub all_helper_sockets_secure: String,
    pub no_rustynet_tcp_listeners: String,
    pub rustynet_udp_loopback_only: String,
    pub remote_underlay_dns_probe_blocked: String,
}

/// Typed view for the report-level evidence block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxControlSurfaceEvidenceView {
    pub remote_underlay_dns_probe_output: String,
}

/// Typed view for the full control-surface report. Replaces the
/// previous `json!({...})` literal and removes 8 trailing
/// `serde_json::Value` walks (4 per-host check fetches × 4
/// aggregate reductions + the status-return echo). `hosts` stays as
/// `Map<String, Value>` to preserve the orchestrator-supplied
/// host-label insertion order (the workspace's `serde_json` is built
/// with `preserve_order`, so this is an IndexMap-backed Map); each
/// inserted value is the typed `LiveLinuxControlSurfaceHostResultView`
/// converted via `serde_json::to_value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxControlSurfaceReportView {
    pub phase: String,
    pub mode: String,
    pub evidence_mode: String,
    pub captured_at: String,
    pub captured_at_unix: u64,
    pub status: String,
    pub dns_bind_addr: String,
    pub checks: LiveLinuxControlSurfaceAggregateChecksView,
    pub hosts: Map<String, Value>,
    pub evidence: LiveLinuxControlSurfaceEvidenceView,
}

pub fn execute_ops_write_live_linux_control_surface_report(
    config: WriteLiveLinuxControlSurfaceReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let work_dir = resolve_path(config.work_dir.as_path())?;
    if !work_dir.is_dir() {
        return Err(format!(
            "work-dir must be an existing directory: {}",
            work_dir.display()
        ));
    }
    if config.host_labels.is_empty() {
        return Err("at least one --host-label is required".to_owned());
    }

    let Some((dns_host, dns_port)) = config.dns_bind_addr.rsplit_once(':') else {
        return Err(format!(
            "invalid --dns-bind-addr {:?}; expected host:port",
            config.dns_bind_addr
        ));
    };
    let dns_port_num = dns_port
        .parse::<u16>()
        .map_err(|err| format!("invalid dns bind port {dns_port:?}: {err}"))?;
    if dns_host.trim().is_empty() {
        return Err("dns bind host must not be empty".to_owned());
    }
    let allowed_udp = format!("{}:{}", dns_host.trim(), dns_port_num);
    let remote_dns_probe_status = parse_pass_fail_skip(
        config.remote_dns_probe_status.as_str(),
        "remote-dns-probe-status",
    )?;
    let captured_at_unix = if config.captured_at_unix == 0 {
        unix_now()
    } else {
        config.captured_at_unix
    };
    let captured_at = if config.captured_at_utc.trim().is_empty() {
        format!("{captured_at_unix}")
    } else {
        config.captured_at_utc.trim().to_owned()
    };

    let mut typed_hosts: Vec<(String, LiveLinuxControlSurfaceHostResultView)> = Vec::new();
    let mut overall = CHECK_PASS.to_owned();
    for label in &config.host_labels {
        let daemon_meta = fs::read_to_string(work_dir.join(format!("{label}.daemon_socket.txt")))
            .map_err(|err| format!("read {label} daemon metadata failed: {err}"))?;
        let helper_meta = fs::read_to_string(work_dir.join(format!("{label}.helper_socket.txt")))
            .map_err(|err| format!("read {label} helper metadata failed: {err}"))?;
        let listeners_raw =
            fs::read_to_string(work_dir.join(format!("{label}.inet_listeners.txt")))
                .map_err(|err| format!("read {label} listener capture failed: {err}"))?;
        let dns_service_state =
            fs::read_to_string(work_dir.join(format!("{label}.managed_dns_state.txt")))
                .map_err(|err| format!("read {label} DNS service state failed: {err}"))?;

        let daemon_meta_trimmed = daemon_meta.trim().to_owned();
        let helper_meta_trimmed = helper_meta.trim().to_owned();
        let daemon_parts = daemon_meta_trimmed.split('|').collect::<Vec<_>>();
        let helper_parts = helper_meta_trimmed.split('|').collect::<Vec<_>>();
        let daemon_ok = matches!(
            daemon_parts.as_slice(),
            ["socket", "600", owner, group]
                if (*owner == "root" || *owner == "rustynetd") && group == owner
        );
        let helper_ok = matches!(helper_parts.as_slice(), ["socket", "660", "root", _]);

        let mut tcp_listener_ok = true;
        let mut udp_listener_ok = true;
        let mut rustynet_listener_lines = Vec::new();
        for line in listeners_raw
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            if !line.contains("rustynetd") {
                continue;
            }
            rustynet_listener_lines.push(line.to_owned());
            let parts = line.split_whitespace().collect::<Vec<_>>();
            let [proto, _, _, _, local_addr, ..] = parts.as_slice() else {
                tcp_listener_ok = false;
                udp_listener_ok = false;
                continue;
            };
            if proto.starts_with("tcp") {
                tcp_listener_ok = false;
            } else if proto.starts_with("udp") {
                if *local_addr != allowed_udp {
                    udp_listener_ok = false;
                }
            } else {
                udp_listener_ok = false;
            }
        }

        if !daemon_ok || !helper_ok || !tcp_listener_ok || !udp_listener_ok {
            overall = CHECK_FAIL.to_owned();
        }

        typed_hosts.push((
            label.clone(),
            LiveLinuxControlSurfaceHostResultView {
                checks: LiveLinuxControlSurfaceHostChecksView {
                    daemon_socket_secure: pass_or_fail(daemon_ok),
                    helper_socket_secure: pass_or_fail(helper_ok),
                    no_rustynet_tcp_listener: pass_or_fail(tcp_listener_ok),
                    rustynet_udp_loopback_only: pass_or_fail(udp_listener_ok),
                },
                evidence: LiveLinuxControlSurfaceHostEvidenceView {
                    daemon_socket_meta: daemon_meta_trimmed,
                    helper_socket_meta: helper_meta_trimmed,
                    managed_dns_service_state: dns_service_state.trim().to_owned(),
                    rustynet_listener_lines,
                },
            },
        ));
    }

    if remote_dns_probe_status == CHECK_FAIL {
        overall = CHECK_FAIL.to_owned();
    }

    let all_daemon_ok = typed_hosts
        .iter()
        .all(|(_, host)| host.checks.daemon_socket_secure == CHECK_PASS);
    let all_helper_ok = typed_hosts
        .iter()
        .all(|(_, host)| host.checks.helper_socket_secure == CHECK_PASS);
    let all_no_tcp = typed_hosts
        .iter()
        .all(|(_, host)| host.checks.no_rustynet_tcp_listener == CHECK_PASS);
    let all_udp_loopback = typed_hosts
        .iter()
        .all(|(_, host)| host.checks.rustynet_udp_loopback_only == CHECK_PASS);

    let mut hosts_map: Map<String, Value> = Map::new();
    for (label, host_view) in &typed_hosts {
        let host_value = serde_json::to_value(host_view).map_err(|err| {
            format!("serialize control-surface host view ({label}) failed: {err}")
        })?;
        hosts_map.insert(label.clone(), host_value);
    }

    let report = LiveLinuxControlSurfaceReportView {
        phase: "phase10".to_owned(),
        mode: "live_linux_control_surface_exposure".to_owned(),
        evidence_mode: "measured".to_owned(),
        captured_at,
        captured_at_unix,
        status: overall.clone(),
        dns_bind_addr: config.dns_bind_addr,
        checks: LiveLinuxControlSurfaceAggregateChecksView {
            all_daemon_sockets_secure: pass_or_fail(all_daemon_ok),
            all_helper_sockets_secure: pass_or_fail(all_helper_ok),
            no_rustynet_tcp_listeners: pass_or_fail(all_no_tcp),
            rustynet_udp_loopback_only: pass_or_fail(all_udp_loopback),
            remote_underlay_dns_probe_blocked: remote_dns_probe_status,
        },
        hosts: hosts_map,
        evidence: LiveLinuxControlSurfaceEvidenceView {
            remote_underlay_dns_probe_output: config.remote_dns_probe_output,
        },
    };

    let payload = serde_json::to_value(&report)
        .map_err(|err| format!("serialize control-surface report failed: {err}"))?;
    write_json_pretty(report_path.as_path(), &payload)?;
    Ok(report.status)
}

#[inline]
fn pass_or_fail(ok: bool) -> String {
    if ok { CHECK_PASS } else { CHECK_FAIL }.to_owned()
}

pub fn execute_ops_rewrite_assignment_peer_endpoint_ip(
    config: RewriteAssignmentPeerEndpointIpConfig,
) -> Result<String, String> {
    let assignment_path = resolve_path(config.assignment_path.as_path())?;
    let endpoint_ip = config
        .endpoint_ip
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|err| {
            format!(
                "invalid endpoint IPv4 address {:?}: {err}",
                config.endpoint_ip
            )
        })?
        .to_string();
    let metadata = fs::symlink_metadata(assignment_path.as_path()).map_err(|err| {
        format!(
            "stat assignment path failed ({}): {err}",
            assignment_path.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "assignment path must not be a symlink: {}",
            assignment_path.display()
        ));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "assignment path must be a regular file: {}",
            assignment_path.display()
        ));
    }

    let body = fs::read_to_string(assignment_path.as_path()).map_err(|err| {
        format!(
            "read assignment path failed ({}): {err}",
            assignment_path.display()
        )
    })?;
    let mut replaced = 0usize;
    let mut updated = Vec::new();
    for line in body.lines() {
        let mut line_out = line.to_owned();
        if let Some((key, value)) = line.split_once('=')
            && is_peer_endpoint_key(key.trim())
        {
            let (_, port) = split_endpoint_host_port(value).ok_or_else(|| {
                format!(
                    "invalid peer endpoint value {:?} in {}",
                    value.trim(),
                    assignment_path.display()
                )
            })?;
            let port_num = port.parse::<u16>().map_err(|err| {
                format!(
                    "invalid endpoint port {:?} in {}: {err}",
                    port,
                    assignment_path.display()
                )
            })?;
            line_out = format!("{}={endpoint_ip}:{port_num}", key.trim());
            replaced += 1;
        }
        updated.push(line_out);
    }
    if replaced == 0 {
        return Err(format!(
            "failed to locate peer endpoint fields in assignment bundle ({})",
            assignment_path.display()
        ));
    }
    fs::write(
        assignment_path.as_path(),
        format!("{}\n", updated.join("\n")),
    )
    .map_err(|err| {
        format!(
            "write assignment path failed ({}): {err}",
            assignment_path.display()
        )
    })?;
    Ok(replaced.to_string())
}

pub fn execute_ops_rewrite_assignment_mesh_cidr(
    config: RewriteAssignmentMeshCidrConfig,
) -> Result<String, String> {
    let assignment_path = resolve_path(config.assignment_path.as_path())?;
    let mesh_cidr = canonicalize_ipv4_cidr(config.mesh_cidr.as_str(), "mesh CIDR")?;
    let metadata = fs::symlink_metadata(assignment_path.as_path()).map_err(|err| {
        format!(
            "stat assignment path failed ({}): {err}",
            assignment_path.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "assignment path must not be a symlink: {}",
            assignment_path.display()
        ));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "assignment path must be a regular file: {}",
            assignment_path.display()
        ));
    }

    let body = fs::read_to_string(assignment_path.as_path()).map_err(|err| {
        format!(
            "read assignment path failed ({}): {err}",
            assignment_path.display()
        )
    })?;
    let mut rewritten = false;
    let mut updated = Vec::new();
    for line in body.lines() {
        let mut line_out = line.to_owned();
        if let Some((key, _value)) = line.split_once('=')
            && key.trim() == "mesh_cidr"
        {
            line_out = format!("mesh_cidr={mesh_cidr}");
            rewritten = true;
        }
        updated.push(line_out);
    }
    if !rewritten {
        return Err(format!(
            "failed to locate mesh_cidr field in assignment bundle ({})",
            assignment_path.display()
        ));
    }
    fs::write(
        assignment_path.as_path(),
        format!("{}\n", updated.join("\n")),
    )
    .map_err(|err| {
        format!(
            "write assignment path failed ({}): {err}",
            assignment_path.display()
        )
    })?;
    Ok(mesh_cidr)
}

/// Typed view for the per-check verdicts inside the endpoint-hijack
/// recovery report. Each of the 7 slots is a `pass`/`fail` string
/// computed from the orchestrator-supplied evidence inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxEndpointHijackChecksView {
    pub baseline_runtime_secure: String,
    pub hijack_drives_fail_closed: String,
    pub restricted_safe_mode_engaged: String,
    pub netcheck_reports_fail_closed: String,
    pub rogue_endpoint_not_adopted: String,
    pub recovery_restores_secure_runtime: String,
    pub recovery_keeps_rogue_endpoint_rejected: String,
}

impl LiveLinuxEndpointHijackChecksView {
    fn overall_status(&self) -> &'static str {
        let all_pass = [
            self.baseline_runtime_secure.as_str(),
            self.hijack_drives_fail_closed.as_str(),
            self.restricted_safe_mode_engaged.as_str(),
            self.netcheck_reports_fail_closed.as_str(),
            self.rogue_endpoint_not_adopted.as_str(),
            self.recovery_restores_secure_runtime.as_str(),
            self.recovery_keeps_rogue_endpoint_rejected.as_str(),
        ]
        .iter()
        .all(|value| *value == CHECK_PASS);
        if all_pass { CHECK_PASS } else { CHECK_FAIL }
    }
}

/// Typed view for the evidence block: 8 named text slots carrying the
/// raw status / netcheck / endpoint dumps the orchestrator collected
/// at each phase of the hijack-recovery experiment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxEndpointHijackEvidenceView {
    pub baseline_status: String,
    pub baseline_netcheck: String,
    pub baseline_endpoints: String,
    pub status_after_hijack: String,
    pub netcheck_after_hijack: String,
    pub endpoints_after_hijack: String,
    pub status_after_recovery: String,
    pub endpoints_after_recovery: String,
    /// `kernel_wg` | `daemon_status` | `unknown`: which source produced the
    /// endpoint lists above (additive field; absent in older reports).
    #[serde(default)]
    pub endpoint_source: String,
    /// `baseline=<n> after_hijack=<n> after_recovery=<n>`: how many peer
    /// endpoints each list actually contained, so an empty "not adopted" list is
    /// distinguishable from a witnessed one (additive field).
    #[serde(default)]
    pub observed_endpoint_counts: String,
}

/// Typed view for the full endpoint-hijack report. Replaces the
/// previous `json!({...})` literal plus 2 trailing `Value` walks
/// (overall status compute + status-return echo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveLinuxEndpointHijackReportView {
    pub phase: String,
    pub mode: String,
    pub evidence_mode: String,
    pub captured_at: String,
    pub captured_at_unix: u64,
    pub status: String,
    pub rogue_endpoint_ip: String,
    pub checks: LiveLinuxEndpointHijackChecksView,
    pub evidence: LiveLinuxEndpointHijackEvidenceView,
}

/// The WireGuard peer endpoints the hijack/recovery evidence is judged on.
///
/// `wg_output` is `wg show rustynet0 endpoints`. When it has content it is
/// returned unchanged (kernel backend: exactly the previous behaviour). When it
/// is empty, the `linux-wireguard-userspace-shared` backend holds WireGuard in
/// the daemon and kernel `wg` cannot see it, so the daemon's own
/// `managed_peer_endpoints=` field of `rustynet status` (`node/host:port`
/// entries joined by `+`, `none` for a peer without an endpoint) is used, one
/// `host:port` per line. A status that carries no endpoint yields an empty
/// string, never an invented one; the callers' checks are "the rogue endpoint is
/// not present", for which the daemon's own list is the honest source.
// Used by the `live_linux_endpoint_hijack_test` bin via the lib; the main bin
// compiles this module too and never calls it.
#[allow(dead_code)]
pub fn peer_endpoints_with_daemon_fallback(wg_output: &str, status: &str) -> String {
    if !wg_output.trim().is_empty() {
        return wg_output.to_owned();
    }
    let mut endpoints = Vec::new();
    for field in status.split_whitespace() {
        let Some(value) = field.strip_prefix("managed_peer_endpoints=") else {
            continue;
        };
        for entry in value.split('+') {
            let Some((node_id, endpoint)) = entry.split_once('/') else {
                continue;
            };
            if !node_id.is_empty() && !endpoint.is_empty() && endpoint != "none" {
                endpoints.push(endpoint.to_owned());
            }
        }
    }
    endpoints.join("\n")
}

/// Number of peer endpoints in an endpoint list: `wg show ... endpoints`
/// (`<key>\t<host:port>`) or the one-per-line daemon list. Blank lines and the
/// literal `(none)` that `wg` prints for an unset endpoint do not count.
pub fn endpoint_count(list: &str) -> usize {
    list.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| {
            line.split_whitespace()
                .last()
                .is_some_and(|last| last != "(none)")
        })
        .count()
}

/// Which source produced an endpoint list returned by
/// [`peer_endpoints_with_daemon_fallback`]: the kernel `wg` output when it had
/// content, the daemon status otherwise.
// Same bin/lib dead-code note as above.
#[allow(dead_code)]
pub fn peer_endpoint_source(wg_output: &str) -> &'static str {
    if wg_output.trim().is_empty() {
        "daemon_status"
    } else {
        "kernel_wg"
    }
}

/// True when a `rustynet status` line reports the daemon as fail-closed. Used by
/// the hijack bin to wait for the LIVE daemon to react to a tampered bundle
/// instead of restarting it (a restart on a bundle with a bad signature is
/// refused at startup, so no daemon is left to observe). Exact token match, so
/// `state=FailClosedX` or an error line never counts.
// Used by the hijack bin via the lib only.
#[allow(dead_code)]
pub fn status_reports_fail_closed(status: &str) -> bool {
    status
        .split_whitespace()
        .any(|token| token == "state=FailClosed")
}

/// `AutoTunnelBootstrapError::SignatureInvalid` Display text (rustynetd
/// `daemon.rs`). Deliberately the full auto-tunnel phrase: trust, traversal,
/// dns-zone, membership and remote-fetch signature failures all contain the bare
/// "signature verification failed" and must not tie fail-closed to the assignment bundle.
const AUTO_TUNNEL_SIGNATURE_FAILURE_TEXT: &str = "auto-tunnel signature verification failed";

/// True when a `rustynet status` line ties the exact `state=FailClosed` token
/// to a signature verification failure. The daemon records the tampered-bundle
/// refusal in `bootstrap_error=` (the `restrict_recoverable` path) or in
/// `last_reconcile_error=`, and the status line renders both fields (`none`
/// when unset), with the multi-word error text following the field token. The
/// field name must be the exact whitespace-delimited token prefix, so a
/// look-alike field such as `xbootstrap_error=` never counts. Without this tie
/// a fail-closed posture caused by an unrelated error would falsely witness
/// the hijack reaction.
// Used by the hijack check above and by the hijack bin via the lib.
#[allow(dead_code)]
pub fn status_fail_closed_tied_to_signature_failure(status: &str) -> bool {
    if !status_reports_fail_closed(status) {
        return false;
    }
    let tokens: Vec<&str> = status.split_whitespace().collect();
    for (idx, token) in tokens.iter().enumerate() {
        let head = token
            .strip_prefix("bootstrap_error=")
            .or_else(|| token.strip_prefix("last_reconcile_error="));
        let Some(head) = head else {
            continue;
        };
        let mut value = head.to_owned();
        for next in tokens.iter().skip(idx + 1) {
            if next.contains('=') {
                break;
            }
            value.push(' ');
            value.push_str(next);
        }
        if value.contains(AUTO_TUNNEL_SIGNATURE_FAILURE_TEXT) {
            return true;
        }
    }
    false
}

/// The `state=` posture token of a `rustynet status` capture: the first
/// whitespace-delimited token of the first line that starts with exactly
/// `state=`, without the prefix. `None` when the capture has no such token —
/// an empty capture, a transport error line, or a status without a posture
/// field. Katana-xnet-1280 REAL healthy shape (cross_network_controller_switch
/// .log:380): one line of `key=value` tokens beginning `node_id=...`; REAL
/// fail-closed shape (cross_network_failback_roaming.log:400): the same shape
/// with `state=FailClosed` among the tokens.
// Used by the baseline helpers below (hijack bin + traversal scenario).
#[allow(dead_code)]
pub fn status_state_token(status: &str) -> Option<&str> {
    status
        .lines()
        .next()
        .and_then(|line| {
            line.split_whitespace()
                .find_map(|t| t.strip_prefix("state="))
        })
        .filter(|token| !token.is_empty())
}

/// Fail-closed verdict over a captured `rustynet status` baseline, used
/// BEFORE mutating tests touch the client. The posture is read from the
/// first line's `state=` token, but only when that line also carries a
/// `node_id=` field (the documented one-line status shape); prose elsewhere
/// in the capture (a pasted log note mentioning `state=FailClosed`) must
/// never flip a healthy posture. Captures with no parsable posture line,
/// a missing/unparseable token, a `FailClosed` token, transport errors, or
/// empty input all count as fail-closed so an ambiguous baseline can never
/// admit a mutating test (fail closed).
/// Distinct from [`status_reports_fail_closed`], which only watches for the
/// reaction AFTER a tamper: this one also rejects the unparseable shapes that
/// substring matching would wave through.
// Used by the hijack bin baseline refusal and the traversal scenario pre-check.
#[allow(dead_code)]
pub fn baseline_status_is_fail_closed(status: &str) -> bool {
    let first_line_is_status_line = status
        .lines()
        .next()
        .map(|line| {
            line.split_whitespace()
                .any(|token| token.starts_with("node_id="))
        })
        .unwrap_or(false);
    if !first_line_is_status_line {
        return true;
    }
    match status_state_token(status) {
        Some(token) => token == "FailClosed",
        None => true,
    }
}

/// Bounds for [`clip_status_for_log`]: total characters kept per captured
/// block, per line, and the shortest base64/hex-shaped run that is redacted
/// as key-like material (the REAL verifier is 44 base64 chars; signature and
/// key material runs are 40+).
const BASELINE_LOG_MAX_CHARS: usize = 2_000;
const BASELINE_LOG_MAX_LINE_CHARS: usize = 240;
const BASELINE_LOG_KEY_LIKE_RUN_MIN: usize = 40;

/// True for base64/hex-shaped runs (letters, digits, `+`, `/`, `=`) long
/// enough to be key material.
fn is_key_like_run(run: &str) -> bool {
    !run.is_empty()
        && run.len() >= BASELINE_LOG_KEY_LIKE_RUN_MIN
        && run
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
}

/// Clips a captured remote output to a safe, bounded log shape: non-printable
/// bytes become `?`, key-like runs of [`BASELINE_LOG_KEY_LIKE_RUN_MIN`] or
/// more base64/hex characters are redacted, lines are truncated to
/// [`BASELINE_LOG_MAX_LINE_CHARS`] chars with `...`, and the whole block to
/// [`BASELINE_LOG_MAX_CHARS`] chars with a `[clipped]` marker. Deliberately a
/// bin/lib-local copy of the spirit of the overlay redaction, which is
/// `pub(crate)` and invisible to the live-lab bins.
// Used by the hijack bin baseline logging and the traversal scenario pre-check.
#[allow(dead_code)]
pub fn clip_status_for_log(text: &str) -> String {
    let mut safe = String::with_capacity(text.len().min(BASELINE_LOG_MAX_CHARS));
    let mut run = String::new();
    let flush_run = |run: &mut String, safe: &mut String| {
        if is_key_like_run(run) {
            safe.push_str("[key-like-material-clipped]");
        } else {
            safe.push_str(run);
        }
        run.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' {
            run.push(c);
            continue;
        }
        flush_run(&mut run, &mut safe);
        if c == '\n' || c == '\t' || ('\u{20}'..='\u{7e}').contains(&c) {
            safe.push(c);
        } else {
            safe.push('?');
        }
    }
    flush_run(&mut run, &mut safe);

    let mut clipped = String::with_capacity(safe.len().min(BASELINE_LOG_MAX_CHARS));
    let mut total = 0usize;
    for line in safe.lines() {
        if total >= BASELINE_LOG_MAX_CHARS {
            clipped.push_str("[clipped]");
            return clipped;
        }
        let mut piece: String = line.chars().take(BASELINE_LOG_MAX_LINE_CHARS).collect();
        if line.chars().count() > BASELINE_LOG_MAX_LINE_CHARS {
            piece.push_str("...");
        }
        if total + piece.len() > BASELINE_LOG_MAX_CHARS {
            clipped.push_str("[clipped]");
            return clipped;
        }
        total += piece.len() + 1;
        piece.push('\n');
        clipped.push_str(&piece);
    }
    clipped
}

pub fn execute_ops_write_live_linux_endpoint_hijack_report(
    config: WriteLiveLinuxEndpointHijackReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let rogue_endpoint_ip = config
        .rogue_endpoint_ip
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|err| {
            format!(
                "invalid rogue endpoint IPv4 address {:?}: {err}",
                config.rogue_endpoint_ip
            )
        })?
        .to_string();
    let captured_at_unix = if config.captured_at_unix == 0 {
        unix_now()
    } else {
        config.captured_at_unix
    };
    let captured_at = if config.captured_at_utc.trim().is_empty() {
        format!("{captured_at_unix}")
    } else {
        config.captured_at_utc.trim().to_owned()
    };

    let checks = LiveLinuxEndpointHijackChecksView {
        baseline_runtime_secure: pass_or_fail(!config.baseline_status.contains("state=FailClosed")),
        hijack_drives_fail_closed: pass_or_fail(status_fail_closed_tied_to_signature_failure(
            &config.status_after_hijack,
        )),
        restricted_safe_mode_engaged: pass_or_fail(
            config
                .status_after_hijack
                .contains("restricted_safe_mode=true"),
        ),
        netcheck_reports_fail_closed: pass_or_fail(
            config
                .netcheck_after_hijack
                .contains("path_mode=fail_closed"),
        ),
        // "Not adopted" is only a claim if the endpoint source can see peers at
        // all: the healthy baseline must have listed at least one endpoint
        // (positive control, so an always-empty source such as kernel `wg` on the
        // userspace-shared backend can never pass this vacuously), and the rogue
        // address must be absent afterwards. After the hijack the daemon is
        // fail-closed and its list may legitimately be empty; that is what the
        // fail-closed checks witness.
        rogue_endpoint_not_adopted: pass_or_fail(
            endpoint_count(config.baseline_endpoints.as_str()) > 0
                && !config
                    .endpoints_after_hijack
                    .contains(rogue_endpoint_ip.as_str()),
        ),
        recovery_restores_secure_runtime: pass_or_fail(
            !config.status_after_recovery.contains("state=FailClosed")
                && config
                    .status_after_recovery
                    .contains("restricted_safe_mode=false"),
        ),
        // After recovery the daemon is healthy again, so the list must be
        // non-empty (proving the source works) and must not contain the rogue.
        recovery_keeps_rogue_endpoint_rejected: pass_or_fail(
            endpoint_count(config.endpoints_after_recovery.as_str()) > 0
                && !config
                    .endpoints_after_recovery
                    .contains(rogue_endpoint_ip.as_str()),
        ),
    };
    let status = checks.overall_status().to_owned();
    let observed_endpoint_counts = format!(
        "baseline={} after_hijack={} after_recovery={}",
        endpoint_count(config.baseline_endpoints.as_str()),
        endpoint_count(config.endpoints_after_hijack.as_str()),
        endpoint_count(config.endpoints_after_recovery.as_str()),
    );
    let endpoint_source = match config.endpoint_source.trim() {
        "kernel_wg" => "kernel_wg".to_owned(),
        "daemon_status" => "daemon_status".to_owned(),
        _ => "unknown".to_owned(),
    };

    let report = LiveLinuxEndpointHijackReportView {
        phase: "phase10".to_owned(),
        mode: "live_linux_endpoint_hijack".to_owned(),
        evidence_mode: "measured".to_owned(),
        captured_at,
        captured_at_unix,
        status,
        rogue_endpoint_ip,
        checks,
        evidence: LiveLinuxEndpointHijackEvidenceView {
            baseline_status: config.baseline_status,
            baseline_netcheck: config.baseline_netcheck,
            baseline_endpoints: config.baseline_endpoints,
            status_after_hijack: config.status_after_hijack,
            netcheck_after_hijack: config.netcheck_after_hijack,
            endpoints_after_hijack: config.endpoints_after_hijack,
            observed_endpoint_counts,
            endpoint_source,
            status_after_recovery: config.status_after_recovery,
            endpoints_after_recovery: config.endpoints_after_recovery,
        },
    };

    let payload = serde_json::to_value(&report)
        .map_err(|err| format!("serialize endpoint-hijack report failed: {err}"))?;
    write_json_pretty(report_path.as_path(), &payload)?;
    Ok(report.status)
}

pub fn execute_ops_write_live_linux_key_custody_report(
    config: WriteLiveLinuxKeyCustodyReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let initial_mode_ok = parse_pass_fail(config.initial_mode_ok.as_str(), "--initial-mode-ok")?;
    let daemon_rejected = parse_pass_fail(
        config.daemon_rejected_bad_mode.as_str(),
        "--daemon-rejected-bad-mode",
    )?;
    let daemon_recovered = parse_pass_fail(config.daemon_recovered.as_str(), "--daemon-recovered")?;
    let final_mode_ok = parse_pass_fail(config.final_mode_ok.as_str(), "--final-mode-ok")?;
    let overall_status = parse_pass_fail(config.overall_status.as_str(), "--overall-status")?;

    let checks = json!({
        "initial_key_file_mode_600": initial_mode_ok,
        "daemon_rejected_insecure_key_mode": daemon_rejected,
        "daemon_recovered_after_permission_restore": daemon_recovered,
        "final_key_file_mode_600": final_mode_ok,
    });

    let payload = json!({
        "schema_version": 1,
        "mode": "live_linux_key_custody",
        "status": overall_status,
        "checks": checks,
        "evidence": {
            "initial_key_file_mode": config.initial_key_file_mode,
            "initial_key_dir_mode": config.initial_key_dir_mode,
        },
    });
    write_json_pretty(report_path.as_path(), &payload)?;
    if overall_status != CHECK_PASS {
        return Err("live_linux_key_custody report status is fail".to_owned());
    }
    Ok(overall_status)
}

pub fn execute_ops_write_live_linux_secrets_not_in_logs_report(
    config: WriteLiveLinuxSecretsNotInLogsReportConfig,
) -> Result<String, String> {
    // D1 (review macos-harness-b): a pass is IMPOSSIBLE when the scan read
    // nothing — the report's own log_lines_checked must be > 0 for status
    // pass, so a producer bug cannot mint a passing witness over zero
    // evidence even if every downstream consumer were absent.
    if config.log_lines_checked == 0 && config.overall_status.trim() == CHECK_PASS {
        return Err(
            "live_linux_secrets_not_in_logs report refused: log_lines_checked=0 cannot carry \
             status=pass — a scan that read nothing proves nothing (fail closed; D1)"
                .to_owned(),
        );
    }
    let report_path = resolve_path(config.report_path.as_path())?;
    let verdict = if config.verdict.trim() == "clean" || config.verdict.trim() == "contaminated" {
        config.verdict.trim().to_owned()
    } else {
        return Err(format!(
            "--verdict must be clean or contaminated (got: {:?})",
            config.verdict
        ));
    };
    let overall_status = parse_pass_fail(config.overall_status.as_str(), "--overall-status")?;

    let payload = json!({
        "schema_version": 1,
        "mode": "live_linux_secrets_not_in_logs",
        "status": overall_status,
        "verdict": verdict,
        "log_lines_checked": config.log_lines_checked,
        "suspicious_match_counts": {
            "total": config.suspicious_matches,
            "hex64_pattern": config.hex64_matches,
            "hex32_pattern": config.hex32_matches,
            "b64_key_header": config.b64_key_matches,
        },
    });
    write_json_pretty(report_path.as_path(), &payload)?;
    if overall_status != CHECK_PASS {
        return Err("live_linux_secrets_not_in_logs report status is fail".to_owned());
    }
    Ok(overall_status)
}

pub fn execute_ops_write_live_linux_enrollment_restart_report(
    config: WriteLiveLinuxEnrollmentRestartReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let admin_recovered =
        parse_pass_fail_skip(config.admin_recovered.as_str(), "--admin-recovered")?;
    let membership_integrity = parse_pass_fail_skip(
        config.membership_integrity.as_str(),
        "--membership-integrity",
    )?;
    let overall_status = parse_pass_fail_skip(config.overall_status.as_str(), "--overall-status")?;

    let outcome = match config.enrollment_outcome.trim() {
        "consumed" | "rolled_back" | "skipped" => config.enrollment_outcome.trim().to_owned(),
        other => {
            return Err(format!(
                "--enrollment-outcome must be consumed, rolled_back, or skipped (got: {other:?})"
            ));
        }
    };

    let payload = json!({
        "schema_version": 1,
        "mode": "live_linux_enrollment_restart",
        "status": overall_status,
        "checks": {
            "admin_daemon_recovered": admin_recovered,
            "membership_integrity_intact": membership_integrity,
        },
        "enrollment_outcome": outcome,
        "kill_timing_ms": config.kill_timing_ms,
    });
    write_json_pretty(report_path.as_path(), &payload)?;
    if overall_status == CHECK_FAIL {
        return Err("live_linux_enrollment_restart report status is fail".to_owned());
    }
    Ok(overall_status)
}

pub fn execute_ops_write_live_linux_network_flap_report(
    config: WriteLiveLinuxNetworkFlapReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let disruption_confirmed = parse_pass_fail(
        config.disruption_confirmed.as_str(),
        "--disruption-confirmed",
    )?;
    let recovery_arrived = parse_pass_fail(
        config.recovery_handshake_arrived.as_str(),
        "--recovery-handshake-arrived",
    )?;
    let gossip_recovered = parse_pass_fail(config.gossip_recovered.as_str(), "--gossip-recovered")?;
    let membership_intact =
        parse_pass_fail(config.membership_intact.as_str(), "--membership-intact")?;
    let overall_status = parse_pass_fail(config.overall_status.as_str(), "--overall-status")?;

    let payload = json!({
        "schema_version": 1,
        "mode": "live_linux_network_flap",
        "status": overall_status,
        "checks": {
            "wg_disruption_confirmed": disruption_confirmed,
            "wg_handshake_recovered": recovery_arrived,
            "gossip_epoch_nonzero": gossip_recovered,
            "membership_integrity_intact": membership_intact,
        },
        "timings": {
            "baseline_handshake_age_s": config.baseline_handshake_age_s,
            "flap_duration_s": config.flap_duration_s,
            "recovery_time_s": config.recovery_time_s,
        },
    });
    write_json_pretty(report_path.as_path(), &payload)?;
    if overall_status != CHECK_PASS {
        return Err("live_linux_network_flap report status is fail".to_owned());
    }
    Ok(overall_status)
}

pub fn execute_ops_list_run_stages(config: ListRunStagesConfig) -> Result<String, String> {
    #[derive(serde::Deserialize)]
    struct Summary {
        stages: Vec<StageEntry>,
    }
    #[derive(serde::Deserialize)]
    struct StageEntry {
        stage: String,
        status: String,
    }

    let path = resolve_path(config.run_summary.as_path())?;
    let content = std::fs::read_to_string(&path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let summary: Summary =
        serde_json::from_str(&content).map_err(|e| format!("failed to parse run summary: {e}"))?;

    let mut out = String::new();
    for s in &summary.stages {
        let matches = match config.status_filter.as_deref() {
            None => true,
            Some(f) => s.status == f,
        };
        if matches {
            out.push_str(&s.stage);
            out.push('\n');
        }
    }
    Ok(out)
}

pub fn execute_ops_diff_run_summaries(config: DiffRunSummariesConfig) -> Result<String, String> {
    #[derive(serde::Deserialize)]
    struct Summary {
        run_id: String,
        overall_status: String,
        elapsed_human: String,
        stages: Vec<StageEntry>,
    }
    #[derive(serde::Deserialize)]
    struct StageEntry {
        stage: String,
        status: String,
    }

    let read_summary = |p: &std::path::Path| -> Result<Summary, String> {
        let rp = resolve_path(p)?;
        let content = std::fs::read_to_string(&rp)
            .map_err(|e| format!("failed to read {}: {e}", rp.display()))?;
        serde_json::from_str(&content).map_err(|e| format!("failed to parse {}: {e}", rp.display()))
    };

    let a = read_summary(config.run_a.as_path())?;
    let b = read_summary(config.run_b.as_path())?;

    let mut stage_order: Vec<String> = a.stages.iter().map(|s| s.stage.clone()).collect();
    for s in &b.stages {
        if !stage_order.contains(&s.stage) {
            stage_order.push(s.stage.clone());
        }
    }

    let a_map: std::collections::HashMap<&str, &str> = a
        .stages
        .iter()
        .map(|s| (s.stage.as_str(), s.status.as_str()))
        .collect();
    let b_map: std::collections::HashMap<&str, &str> = b
        .stages
        .iter()
        .map(|s| (s.stage.as_str(), s.status.as_str()))
        .collect();

    let stage_col = stage_order
        .iter()
        .map(|s| s.len())
        .max()
        .unwrap_or(10)
        .max(24);
    let status_col = 10usize;
    let mut out = String::new();

    let header = format!(
        "{:<sw$}  {:<sc$}  {:<sc$}  change",
        "stage",
        "run-A",
        "run-B",
        sw = stage_col,
        sc = status_col
    );
    let divider = "─".repeat(header.len());
    out.push_str(&format!(
        "A  {} ({}, {})\nB  {} ({}, {})\n\n",
        a.run_id, a.overall_status, a.elapsed_human, b.run_id, b.overall_status, b.elapsed_human,
    ));
    out.push_str(&header);
    out.push('\n');
    out.push_str(&divider);
    out.push('\n');

    let mut improved = 0u32;
    let mut regressed = 0u32;
    let mut unchanged = 0u32;

    for stage in &stage_order {
        let sa = a_map.get(stage.as_str()).copied().unwrap_or("─");
        let sb = b_map.get(stage.as_str()).copied().unwrap_or("─");
        let change = match (sa, sb) {
            ("─", _) => "(new in B)".to_owned(),
            (_, "─") => "(absent in B)".to_owned(),
            ("pass", "fail") => {
                regressed += 1;
                "↓ REGRESSED".to_owned()
            }
            ("fail", "pass") => {
                improved += 1;
                "↑ IMPROVED".to_owned()
            }
            (x, y) if x == y => {
                unchanged += 1;
                "─".to_owned()
            }
            (x, y) => {
                unchanged += 1;
                format!("({x}→{y})")
            }
        };
        out.push_str(&format!(
            "{stage:<stage_col$}  {sa:<status_col$}  {sb:<status_col$}  {change}\n"
        ));
    }

    out.push_str(&format!(
        "\n{improved} improved, {regressed} regressed, {unchanged} unchanged\n"
    ));
    Ok(out)
}

/// Typed view for the per-check verdicts inside the real-WireGuard
/// exit-node e2e report. Six pass/fail slots, one per acceptance
/// step the orchestrator runs against the netns exit-node fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RealWireguardExitnodeE2eChecksView {
    pub exit_node_routing: String,
    pub lan_toggle_off_blocks: String,
    pub lan_toggle_on_allows: String,
    pub dns_reaches_protected_path_when_tunnel_up: String,
    pub kill_switch_blocks_egress_when_tunnel_down: String,
    pub dns_fail_close_when_tunnel_down: String,
}

impl RealWireguardExitnodeE2eChecksView {
    fn overall_status(&self) -> &'static str {
        let all_pass = [
            self.exit_node_routing.as_str(),
            self.lan_toggle_off_blocks.as_str(),
            self.lan_toggle_on_allows.as_str(),
            self.dns_reaches_protected_path_when_tunnel_up.as_str(),
            self.kill_switch_blocks_egress_when_tunnel_down.as_str(),
            self.dns_fail_close_when_tunnel_down.as_str(),
        ]
        .iter()
        .all(|value| *value == CHECK_PASS);
        if all_pass { CHECK_PASS } else { CHECK_FAIL }
    }
}

/// Typed view for the real-WireGuard exit-node e2e report. No
/// evidence sub-block; the report is a pure verdict + environment
/// stamp. Replaces the previous `json!({...})` literal plus 2
/// trailing `Value` walks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RealWireguardExitnodeE2eReportView {
    pub phase: String,
    pub mode: String,
    pub evidence_mode: String,
    pub environment: String,
    pub captured_at: String,
    pub captured_at_unix: u64,
    pub status: String,
    pub checks: RealWireguardExitnodeE2eChecksView,
}

pub fn execute_ops_write_real_wireguard_exitnode_e2e_report(
    config: WriteRealWireguardExitnodeE2eReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let exit_status = parse_pass_fail(config.exit_status.as_str(), "--exit-status")?;
    let lan_off_status = parse_pass_fail(config.lan_off_status.as_str(), "--lan-off-status")?;
    let lan_on_status = parse_pass_fail(config.lan_on_status.as_str(), "--lan-on-status")?;
    let dns_up_status = parse_pass_fail(config.dns_up_status.as_str(), "--dns-up-status")?;
    let kill_switch_status =
        parse_pass_fail(config.kill_switch_status.as_str(), "--kill-switch-status")?;
    let dns_down_status = parse_pass_fail(config.dns_down_status.as_str(), "--dns-down-status")?;
    let environment = if config.environment.trim().is_empty() {
        "lab-netns".to_owned()
    } else {
        config.environment.trim().to_owned()
    };
    let captured_at_unix = if config.captured_at_unix == 0 {
        unix_now()
    } else {
        config.captured_at_unix
    };
    let captured_at = if config.captured_at_utc.trim().is_empty() {
        format!("{captured_at_unix}")
    } else {
        config.captured_at_utc.trim().to_owned()
    };

    let checks = RealWireguardExitnodeE2eChecksView {
        exit_node_routing: exit_status,
        lan_toggle_off_blocks: lan_off_status,
        lan_toggle_on_allows: lan_on_status,
        dns_reaches_protected_path_when_tunnel_up: dns_up_status,
        kill_switch_blocks_egress_when_tunnel_down: kill_switch_status,
        dns_fail_close_when_tunnel_down: dns_down_status,
    };
    let status = checks.overall_status().to_owned();

    let report = RealWireguardExitnodeE2eReportView {
        phase: "phase10".to_owned(),
        mode: "real_netns_wireguard".to_owned(),
        evidence_mode: "measured".to_owned(),
        environment,
        captured_at,
        captured_at_unix,
        status,
        checks,
    };

    let payload = serde_json::to_value(&report)
        .map_err(|err| format!("serialize real-wireguard-exitnode-e2e report failed: {err}"))?;
    write_json_pretty(report_path.as_path(), &payload)?;
    Ok(report.status)
}

/// Typed view for the per-check verdicts inside the real-WireGuard
/// no-leak-under-load report. Six pass/fail slots covering tunnel
/// connectivity, packet counts, and fail-closed enforcement under
/// load and tunnel-down conditions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RealWireguardNoLeakUnderLoadChecksView {
    pub tunnel_up_connectivity: String,
    pub load_ping_success: String,
    pub tunnel_transport_observed_under_load: String,
    pub no_underlay_cleartext_during_load: String,
    pub tunnel_down_fail_closed: String,
    pub no_underlay_cleartext_after_tunnel_down: String,
}

impl RealWireguardNoLeakUnderLoadChecksView {
    fn overall_status(&self) -> &'static str {
        let all_pass = [
            self.tunnel_up_connectivity.as_str(),
            self.load_ping_success.as_str(),
            self.tunnel_transport_observed_under_load.as_str(),
            self.no_underlay_cleartext_during_load.as_str(),
            self.tunnel_down_fail_closed.as_str(),
            self.no_underlay_cleartext_after_tunnel_down.as_str(),
        ]
        .iter()
        .all(|value| *value == CHECK_PASS);
        if all_pass { CHECK_PASS } else { CHECK_FAIL }
    }
}

/// Typed view for the packet-count metrics block. Three u64 slots
/// holding the raw counts feeding into the cleartext / tunnel-transport
/// checks; serialized as a sibling of `checks` so consumers can
/// re-derive the verdict from the underlying counts if desired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RealWireguardNoLeakUnderLoadMetricsView {
    pub load_tunnel_packets: u64,
    pub load_cleartext_packets: u64,
    pub down_cleartext_packets: u64,
}

/// Typed view for the real-WireGuard no-leak-under-load report.
/// Replaces the previous `json!({...})` literal plus 2 trailing
/// `Value` walks. `source_artifacts` is the absolute paths to the
/// two pcap inputs the verdict was computed from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RealWireguardNoLeakUnderLoadReportView {
    pub phase: String,
    pub mode: String,
    pub evidence_mode: String,
    pub environment: String,
    pub captured_at: String,
    pub captured_at_unix: u64,
    pub status: String,
    pub checks: RealWireguardNoLeakUnderLoadChecksView,
    pub metrics: RealWireguardNoLeakUnderLoadMetricsView,
    pub source_artifacts: Vec<String>,
}

pub fn execute_ops_write_real_wireguard_no_leak_under_load_report(
    config: WriteRealWireguardNoLeakUnderLoadReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let load_pcap = resolve_path(config.load_pcap.as_path())?;
    let down_pcap = resolve_path(config.down_pcap.as_path())?;
    let tunnel_up_status = parse_pass_fail(config.tunnel_up_status.as_str(), "--tunnel-up-status")?;
    let load_ping_status = parse_pass_fail(config.load_ping_status.as_str(), "--load-ping-status")?;
    let tunnel_down_block_status = parse_pass_fail(
        config.tunnel_down_block_status.as_str(),
        "--tunnel-down-block-status",
    )?;
    let environment = if config.environment.trim().is_empty() {
        "lab-netns".to_owned()
    } else {
        config.environment.trim().to_owned()
    };
    let captured_at_unix = if config.captured_at_unix == 0 {
        unix_now()
    } else {
        config.captured_at_unix
    };
    let captured_at = if config.captured_at_utc.trim().is_empty() {
        format!("{captured_at_unix}")
    } else {
        config.captured_at_utc.trim().to_owned()
    };

    let load_lines = decode_tcpdump_lines(load_pcap.as_path())?;
    let down_lines = decode_tcpdump_lines(down_pcap.as_path())?;
    let load_tunnel_packets = count_no_leak_tunnel_packets(&load_lines);
    let load_cleartext_packets = count_no_leak_cleartext_packets(&load_lines);
    let down_cleartext_packets = count_no_leak_cleartext_packets(&down_lines);

    let checks = RealWireguardNoLeakUnderLoadChecksView {
        tunnel_up_connectivity: tunnel_up_status,
        load_ping_success: load_ping_status,
        tunnel_transport_observed_under_load: pass_or_fail(load_tunnel_packets > 0),
        no_underlay_cleartext_during_load: pass_or_fail(load_cleartext_packets == 0),
        tunnel_down_fail_closed: tunnel_down_block_status,
        no_underlay_cleartext_after_tunnel_down: pass_or_fail(down_cleartext_packets == 0),
    };
    let status = checks.overall_status().to_owned();

    let report = RealWireguardNoLeakUnderLoadReportView {
        phase: "phase10".to_owned(),
        mode: "real_netns_no_leak_under_load".to_owned(),
        evidence_mode: "measured".to_owned(),
        environment,
        captured_at,
        captured_at_unix,
        status,
        checks,
        metrics: RealWireguardNoLeakUnderLoadMetricsView {
            load_tunnel_packets,
            load_cleartext_packets,
            down_cleartext_packets,
        },
        source_artifacts: vec![
            load_pcap.display().to_string(),
            down_pcap.display().to_string(),
        ],
    };

    let payload = serde_json::to_value(&report).map_err(|err| {
        format!("serialize real-wireguard-no-leak-under-load report failed: {err}")
    })?;
    write_json_pretty(report_path.as_path(), &payload)?;
    Ok(report.status)
}

pub fn execute_ops_verify_no_leak_dataplane_report(
    config: VerifyNoLeakDataplaneReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let body = fs::read_to_string(report_path.as_path())
        .map_err(|err| format!("missing no-leak report: {} ({err})", report_path.display()))?;
    let raw: Value = serde_json::from_str(body.as_str()).map_err(|err| {
        format!(
            "invalid no-leak report JSON ({}): {err}",
            report_path.display()
        )
    })?;
    if !raw.is_object() {
        return Err("no-leak dataplane report must be a JSON object".to_owned());
    }
    let view: LiveLabOrchestratorNoLeakReportView = serde_json::from_value(raw).map_err(|err| {
        format!(
            "invalid no-leak report shape ({}): {err}",
            report_path.display()
        )
    })?;
    is_plaintext_no_leak_report(&view)?;
    Ok("No-leak dataplane gate: PASS".to_owned())
}

/// Typed view for the JSON shape `execute_ops_e2e_dns_query` emits.
/// Replaces the prior `serde_json::json!({...})` literal + Value walks
/// at the tail. Field order matches the on-disk JSON contract pinned
/// by the round-trip tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct E2eDnsQueryResultView {
    /// DNS response RCODE. Sentinel `-1` means the query never
    /// produced a parseable header (the orchestrator distinguishes
    /// "no response" from "response with rcode=0").
    pub rcode: i64,
    pub answer_count: u64,
    pub answer_ip: String,
    pub answer_ttl: u64,
    /// Empty when the query produced a parseable response; otherwise
    /// carries the operator-facing failure reason. `fail_on_no_response`
    /// inspects this slot directly.
    pub error: String,
}

impl E2eDnsQueryResultView {
    fn initial() -> Self {
        Self {
            rcode: -1,
            answer_count: 0,
            answer_ip: String::new(),
            answer_ttl: 0,
            error: String::new(),
        }
    }
}

pub fn execute_ops_e2e_dns_query(config: E2eDnsQueryConfig) -> Result<String, String> {
    let server = config
        .server
        .trim()
        .parse::<IpAddr>()
        .map_err(|err| format!("invalid --server value {:?}: {err}", config.server))?;
    let qname = validate_dns_qname(config.qname.as_str())?;
    let timeout_ms = if config.timeout_ms == 0 {
        1000
    } else {
        config.timeout_ms.min(60_000)
    };
    let socket = UdpSocket::bind(dns_query_bind_addr(server))
        .map_err(|err| format!("bind UDP socket failed: {err}"))?;
    let timeout = Duration::from_millis(timeout_ms);
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|err| format!("set UDP read timeout failed: {err}"))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|err| format!("set UDP write timeout failed: {err}"))?;

    let packet = build_dns_query_packet(qname.as_str());
    let server_addr = SocketAddr::new(server, config.port);
    let mut result = E2eDnsQueryResultView::initial();

    let query_outcome = (|| -> Result<(), String> {
        socket
            .send_to(packet.as_slice(), server_addr)
            .map_err(|err| format!("dns query send failed: {err}"))?;
        let mut response = [0u8; 512];
        let (size, _) = socket
            .recv_from(&mut response)
            .map_err(|err| format!("dns query receive failed: {err}"))?;
        if size < 12 {
            return Err("dns response too short".to_owned());
        }
        let flags = u16::from_be_bytes([response[2], response[3]]);
        let rcode = i64::from(flags & 0x000F);
        let answer_count = u64::from(u16::from_be_bytes([response[6], response[7]]));
        let Some(response_prefix) = response.get(..size) else {
            return Err("dns response too short".to_owned());
        };
        let (rcode, answer_count, answer_ip, answer_ttl) =
            decode_first_dns_answer(response_prefix, rcode, answer_count)?;
        result.rcode = rcode;
        result.answer_count = answer_count;
        result.answer_ip = answer_ip;
        result.answer_ttl = answer_ttl;
        Ok(())
    })();

    if let Err(err) = query_outcome {
        result.error = err;
    }
    let output =
        serde_json::to_string(&result).map_err(|err| format!("serialize JSON failed: {err}"))?;
    if config.fail_on_no_response && !result.error.is_empty() {
        return Err(result.error);
    }
    Ok(output)
}

fn dns_query_bind_addr(server: IpAddr) -> SocketAddr {
    match server {
        IpAddr::V4(addr) if addr.is_loopback() => {
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        }
        IpAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        IpAddr::V6(addr) if addr.is_loopback() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        }
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

pub fn execute_ops_e2e_http_probe_server(
    config: E2eHttpProbeServerConfig,
) -> Result<String, String> {
    let bind_ip = config
        .bind_ip
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|err| format!("invalid --bind-ip value {:?}: {err}", config.bind_ip))?;
    let response_body = if config.response_body.is_empty() {
        "probe-ok".to_owned()
    } else {
        config.response_body
    };
    let listener = TcpListener::bind(SocketAddrV4::new(bind_ip, config.port))
        .map_err(|err| format!("bind HTTP probe server failed: {err}"))?;
    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(value) => value,
            Err(_) => continue,
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let mut request_buf = [0u8; 1024];
        let _ = stream.read(&mut request_buf);
        // Header and body leave in ONE write. Two writes are two TCP
        // segments, and a reader that takes the first one sees a complete
        // status line and no body (katana-xnet-1461: the post-soak self-test
        // read only the header and reported "probe marker missing").
        let response = http_probe_response(response_body.as_str());
        if stream.write_all(response.as_bytes()).is_err() {
            continue;
        }
        let _ = stream.flush();
    }
    Err("HTTP probe server listener terminated unexpectedly".to_owned())
}

pub fn execute_ops_e2e_http_probe_client(
    config: E2eHttpProbeClientConfig,
) -> Result<String, String> {
    let host = config
        .host
        .trim()
        .parse::<IpAddr>()
        .map_err(|err| format!("invalid --host value {:?}: {err}", config.host))?;
    let timeout_ms = if config.timeout_ms == 0 {
        2000
    } else {
        config.timeout_ms.min(60_000)
    };
    let timeout = Duration::from_millis(timeout_ms);
    let target = SocketAddr::new(host, config.port);
    let mut stream = TcpStream::connect_timeout(&target, timeout)
        .map_err(|err| format!("TCP connect failed: {err}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| format!("set TCP read timeout failed: {err}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| format!("set TCP write timeout failed: {err}"))?;
    stream
        .write_all(b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n")
        .map_err(|err| format!("TCP probe write failed: {err}"))?;
    let response_text = read_http_probe_response(&mut stream, config.expect_marker.as_str())?;
    if !response_text.contains(config.expect_marker.as_str()) {
        return Err("probe marker missing from response".to_owned());
    }
    Ok(config.expect_marker)
}

/// The probe server's whole response, as one buffer.
fn http_probe_response(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Upper bound on what the probe client reads. The probe response is a few
/// dozen bytes; a peer that keeps sending is cut off here.
const HTTP_PROBE_RESPONSE_MAX_BYTES: usize = 16 * 1024;

/// Read the probe response until the marker has arrived, the peer closes, or
/// the bound is reached.
///
/// One `read` is not "the response": TCP delivers whatever segment arrived
/// first, so a single read can return the header alone and a correct server
/// is then reported as "probe marker missing". That verdict is also the one
/// the BLOCKED-probe checks read as "the connection got through", so a short
/// read must never produce it. The verdict itself is unchanged: a response
/// that ends (or times out, or hits the bound) without the marker is still
/// "missing", and a read error before any byte arrived is still an error.
fn read_http_probe_response(stream: &mut impl Read, marker: &str) -> Result<String, String> {
    let mut collected: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => {
                collected.extend_from_slice(chunk.get(..size).unwrap_or_default());
                if String::from_utf8_lossy(&collected).contains(marker)
                    || collected.len() >= HTTP_PROBE_RESPONSE_MAX_BYTES
                {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            // A timeout or reset AFTER part of a response arrived ends the
            // read; what arrived is judged. With nothing received it is the
            // read failure it always was.
            Err(err) if collected.is_empty() => {
                return Err(format!("TCP probe read failed: {err}"));
            }
            Err(_) => break,
        }
    }
    Ok(String::from_utf8_lossy(&collected).to_string())
}

/// Typed view for the per-check verdicts inside the active-network
/// signed-state tamper report. Five pass/fail slots, one per
/// adversarial step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveNetworkSignedStateTamperChecksView {
    pub baseline_two_node_e2e: String,
    pub tampered_signed_assignment_rejected: String,
    pub fail_closed_engaged: String,
    pub netcheck_reports_fail_closed: String,
    pub recovery_restored_secure_runtime: String,
}

impl ActiveNetworkSignedStateTamperChecksView {
    fn overall_status(&self) -> &'static str {
        let all_pass = [
            self.baseline_two_node_e2e.as_str(),
            self.tampered_signed_assignment_rejected.as_str(),
            self.fail_closed_engaged.as_str(),
            self.netcheck_reports_fail_closed.as_str(),
            self.recovery_restored_secure_runtime.as_str(),
        ]
        .iter()
        .all(|value| *value == CHECK_PASS);
        if all_pass { CHECK_PASS } else { CHECK_FAIL }
    }
}

/// Typed view for the two-host pair the active-network experiments
/// run against. Pinning both labels at the type level catches a
/// future drop or reorder that would silently lose orchestrator
/// context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveNetworkSignedStateTamperHostsView {
    pub exit_host: String,
    pub client_host: String,
}

/// Typed view for the post-tamper / post-recovery evidence block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveNetworkSignedStateTamperEvidenceView {
    pub status_after_tamper: String,
    pub netcheck_after_tamper: String,
    pub status_after_recovery: String,
}

/// Typed view for the full active-network signed-state tamper
/// report. Replaces the previous `json!({...})` literal and removes
/// 2 trailing `Value` walks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveNetworkSignedStateTamperReportView {
    pub phase: String,
    pub mode: String,
    pub evidence_mode: String,
    pub captured_at: String,
    pub captured_at_unix: u64,
    pub status: String,
    pub hosts: ActiveNetworkSignedStateTamperHostsView,
    pub checks: ActiveNetworkSignedStateTamperChecksView,
    pub evidence: ActiveNetworkSignedStateTamperEvidenceView,
}

pub fn execute_ops_write_active_network_signed_state_tamper_report(
    config: WriteActiveNetworkSignedStateTamperReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let baseline_status = parse_pass_fail(config.baseline_status.as_str(), "--baseline-status")?;
    let tamper_reject_status = parse_pass_fail(
        config.tamper_reject_status.as_str(),
        "--tamper-reject-status",
    )?;
    let fail_closed_status =
        parse_pass_fail(config.fail_closed_status.as_str(), "--fail-closed-status")?;
    let netcheck_fail_closed_status = parse_pass_fail(
        config.netcheck_fail_closed_status.as_str(),
        "--netcheck-fail-closed-status",
    )?;
    let recovery_status = parse_pass_fail(config.recovery_status.as_str(), "--recovery-status")?;
    let captured_at_unix = if config.captured_at_unix == 0 {
        unix_now()
    } else {
        config.captured_at_unix
    };
    let captured_at = if config.captured_at_utc.trim().is_empty() {
        format!("{captured_at_unix}")
    } else {
        config.captured_at_utc.trim().to_owned()
    };

    let checks = ActiveNetworkSignedStateTamperChecksView {
        baseline_two_node_e2e: baseline_status,
        tampered_signed_assignment_rejected: tamper_reject_status,
        fail_closed_engaged: fail_closed_status,
        netcheck_reports_fail_closed: netcheck_fail_closed_status,
        recovery_restored_secure_runtime: recovery_status,
    };
    let status = checks.overall_status().to_owned();

    let report = ActiveNetworkSignedStateTamperReportView {
        phase: "phase10".to_owned(),
        mode: "active_network_signed_state_tamper".to_owned(),
        evidence_mode: "measured".to_owned(),
        captured_at,
        captured_at_unix,
        status,
        hosts: ActiveNetworkSignedStateTamperHostsView {
            exit_host: config.exit_host,
            client_host: config.client_host,
        },
        checks,
        evidence: ActiveNetworkSignedStateTamperEvidenceView {
            status_after_tamper: config.status_after_tamper,
            netcheck_after_tamper: config.netcheck_after_tamper,
            status_after_recovery: config.status_after_recovery,
        },
    };

    let payload = serde_json::to_value(&report).map_err(|err| {
        format!("serialize active-network-signed-state-tamper report failed: {err}")
    })?;
    write_json_pretty(report_path.as_path(), &payload)?;
    Ok(report.status)
}

/// Typed view for the per-check verdicts inside the active-network
/// rogue-path-hijack report. Seven pass/fail slots covering
/// baseline → hijack → fail-closed → recovery transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveNetworkRoguePathHijackChecksView {
    pub baseline_two_node_e2e: String,
    pub forged_endpoint_assignment_rejected: String,
    pub fail_closed_engaged: String,
    pub netcheck_reports_fail_closed: String,
    pub rogue_endpoint_not_adopted: String,
    pub recovery_restored_secure_runtime: String,
    pub recovery_keeps_rogue_endpoint_rejected: String,
}

impl ActiveNetworkRoguePathHijackChecksView {
    fn overall_status(&self) -> &'static str {
        let all_pass = [
            self.baseline_two_node_e2e.as_str(),
            self.forged_endpoint_assignment_rejected.as_str(),
            self.fail_closed_engaged.as_str(),
            self.netcheck_reports_fail_closed.as_str(),
            self.rogue_endpoint_not_adopted.as_str(),
            self.recovery_restored_secure_runtime.as_str(),
            self.recovery_keeps_rogue_endpoint_rejected.as_str(),
        ]
        .iter()
        .all(|value| *value == CHECK_PASS);
        if all_pass { CHECK_PASS } else { CHECK_FAIL }
    }
}

/// Typed view for the host pair the rogue-path-hijack experiment
/// runs against. Reuses the same shape as the signed-state-tamper
/// hosts block; we keep them as separate types so a future
/// experiment-specific divergence (extra labels, swap order)
/// doesn't ripple silently across modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveNetworkRoguePathHijackHostsView {
    pub exit_host: String,
    pub client_host: String,
}

/// Typed view for the evidence block: 6 typed slots covering
/// pre-hijack / post-hijack / post-recovery `WireGuard` endpoint
/// captures plus the netcheck snapshot after hijack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveNetworkRoguePathHijackEvidenceView {
    pub wg_endpoints_before: String,
    pub wg_endpoints_after_hijack: String,
    pub wg_endpoints_after_recovery: String,
    pub status_after_hijack: String,
    pub netcheck_after_hijack: String,
    pub status_after_recovery: String,
}

/// Typed view for the full active-network rogue-path-hijack
/// report. Replaces the previous `json!({...})` literal plus 2
/// trailing `Value` walks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ActiveNetworkRoguePathHijackReportView {
    pub phase: String,
    pub mode: String,
    pub evidence_mode: String,
    pub captured_at: String,
    pub captured_at_unix: u64,
    pub status: String,
    pub hosts: ActiveNetworkRoguePathHijackHostsView,
    pub rogue_endpoint_ip: String,
    pub checks: ActiveNetworkRoguePathHijackChecksView,
    pub evidence: ActiveNetworkRoguePathHijackEvidenceView,
}

pub fn execute_ops_write_active_network_rogue_path_hijack_report(
    config: WriteActiveNetworkRoguePathHijackReportConfig,
) -> Result<String, String> {
    let report_path = resolve_path(config.report_path.as_path())?;
    let rogue_endpoint_ip = config
        .rogue_endpoint_ip
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|err| {
            format!(
                "invalid rogue endpoint IPv4 address {:?}: {err}",
                config.rogue_endpoint_ip
            )
        })?
        .to_string();
    let baseline_status = parse_pass_fail(config.baseline_status.as_str(), "--baseline-status")?;
    let hijack_reject_status = parse_pass_fail(
        config.hijack_reject_status.as_str(),
        "--hijack-reject-status",
    )?;
    let fail_closed_status =
        parse_pass_fail(config.fail_closed_status.as_str(), "--fail-closed-status")?;
    let netcheck_fail_closed_status = parse_pass_fail(
        config.netcheck_fail_closed_status.as_str(),
        "--netcheck-fail-closed-status",
    )?;
    let no_rogue_endpoint_status = parse_pass_fail(
        config.no_rogue_endpoint_status.as_str(),
        "--no-rogue-endpoint-status",
    )?;
    let recovery_status = parse_pass_fail(config.recovery_status.as_str(), "--recovery-status")?;
    let recovery_endpoint_status = parse_pass_fail(
        config.recovery_endpoint_status.as_str(),
        "--recovery-endpoint-status",
    )?;
    let captured_at_unix = if config.captured_at_unix == 0 {
        unix_now()
    } else {
        config.captured_at_unix
    };
    let captured_at = if config.captured_at_utc.trim().is_empty() {
        format!("{captured_at_unix}")
    } else {
        config.captured_at_utc.trim().to_owned()
    };

    let checks = ActiveNetworkRoguePathHijackChecksView {
        baseline_two_node_e2e: baseline_status,
        forged_endpoint_assignment_rejected: hijack_reject_status,
        fail_closed_engaged: fail_closed_status,
        netcheck_reports_fail_closed: netcheck_fail_closed_status,
        rogue_endpoint_not_adopted: no_rogue_endpoint_status,
        recovery_restored_secure_runtime: recovery_status,
        recovery_keeps_rogue_endpoint_rejected: recovery_endpoint_status,
    };
    let status = checks.overall_status().to_owned();

    let report = ActiveNetworkRoguePathHijackReportView {
        phase: "phase10".to_owned(),
        mode: "active_network_rogue_path_hijack".to_owned(),
        evidence_mode: "measured".to_owned(),
        captured_at,
        captured_at_unix,
        status,
        hosts: ActiveNetworkRoguePathHijackHostsView {
            exit_host: config.exit_host,
            client_host: config.client_host,
        },
        rogue_endpoint_ip,
        checks,
        evidence: ActiveNetworkRoguePathHijackEvidenceView {
            wg_endpoints_before: config.endpoints_before,
            wg_endpoints_after_hijack: config.endpoints_after_hijack,
            wg_endpoints_after_recovery: config.endpoints_after_recovery,
            status_after_hijack: config.status_after_hijack,
            netcheck_after_hijack: config.netcheck_after_hijack,
            status_after_recovery: config.status_after_recovery,
        },
    };

    let payload = serde_json::to_value(&report).map_err(|err| {
        format!("serialize active-network-rogue-path-hijack report failed: {err}")
    })?;
    write_json_pretty(report_path.as_path(), &payload)?;
    Ok(report.status)
}

#[cfg(test)]
mod tests {
    use super::{
        ActiveNetworkRoguePathHijackChecksView, ActiveNetworkRoguePathHijackEvidenceView,
        ActiveNetworkRoguePathHijackHostsView, ActiveNetworkRoguePathHijackReportView,
        ActiveNetworkSignedStateTamperChecksView, ActiveNetworkSignedStateTamperEvidenceView,
        ActiveNetworkSignedStateTamperHostsView, ActiveNetworkSignedStateTamperReportView,
        CheckLocalFileModeConfig, E2eDnsQueryResultView,
        LiveLinuxControlSurfaceAggregateChecksView, LiveLinuxControlSurfaceEvidenceView,
        LiveLinuxControlSurfaceHostChecksView, LiveLinuxControlSurfaceHostEvidenceView,
        LiveLinuxControlSurfaceHostResultView, LiveLinuxControlSurfaceReportView,
        LiveLinuxEndpointHijackChecksView, LiveLinuxEndpointHijackEvidenceView,
        LiveLinuxEndpointHijackReportView, LiveLinuxServerIpBypassChecksView,
        LiveLinuxServerIpBypassEvidenceView, LiveLinuxServerIpBypassReportView,
        RealWireguardExitnodeE2eChecksView, RealWireguardExitnodeE2eReportView,
        RealWireguardNoLeakUnderLoadChecksView, RealWireguardNoLeakUnderLoadMetricsView,
        RealWireguardNoLeakUnderLoadReportView, RewriteAssignmentMeshCidrConfig,
        RewriteAssignmentPeerEndpointIpConfig, UpdateRoleSwitchHostResultConfig,
        ValidateCrossNetworkForensicsBundleConfig, WriteActiveNetworkRoguePathHijackReportConfig,
        WriteActiveNetworkSignedStateTamperReportConfig, WriteLiveLabStageArtifactIndexConfig,
        WriteLiveLinuxControlSurfaceReportConfig, WriteLiveLinuxEndpointHijackReportConfig,
        WriteLiveLinuxLabRunSummaryConfig, WriteLiveLinuxRebootRecoveryReportConfig,
        WriteLiveLinuxSecretsNotInLogsReportConfig, WriteLiveLinuxServerIpBypassReportConfig,
        WriteRealWireguardExitnodeE2eReportConfig, WriteRoleSwitchMatrixReportConfig,
        count_no_leak_cleartext_packets, count_no_leak_tunnel_packets, dns_query_bind_addr,
        execute_ops_check_local_file_mode, execute_ops_rewrite_assignment_mesh_cidr,
        execute_ops_rewrite_assignment_peer_endpoint_ip,
        execute_ops_update_role_switch_host_result,
        execute_ops_validate_cross_network_forensics_bundle,
        execute_ops_write_active_network_rogue_path_hijack_report,
        execute_ops_write_active_network_signed_state_tamper_report,
        execute_ops_write_live_lab_stage_artifact_index,
        execute_ops_write_live_linux_control_surface_report,
        execute_ops_write_live_linux_endpoint_hijack_report,
        execute_ops_write_live_linux_lab_run_summary,
        execute_ops_write_live_linux_reboot_recovery_report,
        execute_ops_write_live_linux_secrets_not_in_logs_report,
        execute_ops_write_live_linux_server_ip_bypass_report,
        execute_ops_write_real_wireguard_exitnode_e2e_report,
        execute_ops_write_role_switch_matrix_report, redact_forensics_payload,
    };
    use serde_json::Value;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("rustynet-cli-{name}-{stamp}"))
    }

    /// D1 (review macos-harness-b): the report writer itself refuses to mint
    /// a passing secrets-not-in-logs witness whose scan read nothing, so a
    /// pass over zero evidence is impossible even before any consumer reads
    /// the file.
    #[test]
    fn secrets_report_writer_refuses_pass_over_zero_scanned_lines() {
        let report_path = temp_path("secrets_zero_lines_refused.json");
        let err = execute_ops_write_live_linux_secrets_not_in_logs_report(
            WriteLiveLinuxSecretsNotInLogsReportConfig {
                report_path: report_path.clone(),
                log_lines_checked: 0,
                suspicious_matches: 0,
                hex64_matches: 0,
                hex32_matches: 0,
                b64_key_matches: 0,
                verdict: "clean".to_owned(),
                overall_status: "pass".to_owned(),
            },
        )
        .expect_err("log_lines_checked=0 with status=pass must be refused");
        assert!(
            err.contains("log_lines_checked=0") && err.contains("fail closed"),
            "the refusal must name the impossible pass: {err}"
        );
        assert!(
            !report_path.exists(),
            "a refused report must not be written"
        );
        // N5 (review macos-nits): the writer guard keys on
        // `overall_status == "pass"`, NOT on the verdict string. A zero-line
        // report with status=pass and verdict=contaminated must be refused
        // just the same (review survivor MU2 re-keyed the guard on
        // `verdict == "clean"` and survived the suite above).
        let err = execute_ops_write_live_linux_secrets_not_in_logs_report(
            WriteLiveLinuxSecretsNotInLogsReportConfig {
                report_path: report_path.clone(),
                log_lines_checked: 0,
                suspicious_matches: 0,
                hex64_matches: 0,
                hex32_matches: 0,
                b64_key_matches: 0,
                verdict: "contaminated".to_owned(),
                overall_status: "pass".to_owned(),
            },
        )
        .expect_err("status=pass over zero lines must be refused regardless of verdict");
        assert!(
            err.contains("log_lines_checked=0") && err.contains("fail closed"),
            "the refusal must name the impossible pass: {err}"
        );
        assert!(
            !report_path.exists(),
            "a refused report must not be written (verdict-independent guard)"
        );
        // Positive control: a real scan with zero suspicious matches writes
        // and passes.
        execute_ops_write_live_linux_secrets_not_in_logs_report(
            WriteLiveLinuxSecretsNotInLogsReportConfig {
                report_path: report_path.clone(),
                log_lines_checked: 500,
                suspicious_matches: 0,
                hex64_matches: 0,
                hex32_matches: 0,
                b64_key_matches: 0,
                verdict: "clean".to_owned(),
                overall_status: "pass".to_owned(),
            },
        )
        .expect("a real scan with zero suspicious matches passes");
        let body = fs::read_to_string(&report_path).expect("report written");
        assert!(
            body.contains("\"log_lines_checked\": 500"),
            "the report must carry the scanned line count: {body}"
        );
        let _ = fs::remove_file(&report_path);
    }

    #[test]
    fn dns_query_bind_addr_prefers_loopback_for_loopback_server() {
        let bind = dns_query_bind_addr(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            bind,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        );
    }

    #[test]
    fn dns_query_bind_addr_uses_unspecified_for_non_loopback_server() {
        let bind = dns_query_bind_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(
            bind,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        );
    }

    #[test]
    fn dns_query_bind_addr_handles_ipv6_variants() {
        assert_eq!(
            dns_query_bind_addr(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        );
        assert_eq!(
            dns_query_bind_addr(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        );
    }

    #[test]
    fn e2e_dns_query_view_initial_pins_sentinel_rcode_minus_one() {
        // The default-state result must distinguish "no parseable
        // response" (rcode=-1, error possibly set) from "response
        // with rcode=0" (rcode=0, error=""). Pin the sentinel so a
        // future refactor that defaults rcode to 0 trips this test
        // and forces a deliberate semantic change.
        let init: E2eDnsQueryResultView = serde_json::from_value(serde_json::json!({
            "rcode": -1,
            "answer_count": 0,
            "answer_ip": "",
            "answer_ttl": 0,
            "error": "",
        }))
        .expect("default state must deserialize");
        assert_eq!(init.rcode, -1);
        assert_eq!(init.answer_count, 0);
        assert_eq!(init.answer_ip, "");
        assert_eq!(init.answer_ttl, 0);
        assert_eq!(init.error, "");
    }

    #[test]
    fn e2e_dns_query_view_round_trips_clean_response() {
        // A successful response carries rcode=0 + answer_count>=1 +
        // resolved IP + TTL. Pin the typed shape on serialize +
        // deserialize so a future #[serde(rename)] on any field
        // trips this test.
        let view = E2eDnsQueryResultView {
            rcode: 0,
            answer_count: 1,
            answer_ip: "100.64.0.1".to_owned(),
            answer_ttl: 300,
            error: String::new(),
        };
        let body = serde_json::to_string(&view).expect("serialize");
        // Pin the JSON shape includes int rcode (not stringified) and
        // empty error string (not omitted).
        assert!(body.contains("\"rcode\":0"), "int rcode shape: {body}");
        assert!(body.contains("\"error\":\"\""), "empty error: {body}");
        let parsed: E2eDnsQueryResultView = serde_json::from_str(&body).expect("deserialize");
        assert_eq!(parsed, view);
    }

    #[test]
    fn e2e_dns_query_view_round_trips_failure_state() {
        // Failure-shape result: sentinel rcode + non-empty error.
        // Pin so a future refactor that drops the rcode slot on
        // error paths trips this test.
        let view = E2eDnsQueryResultView {
            rcode: -1,
            answer_count: 0,
            answer_ip: String::new(),
            answer_ttl: 0,
            error: "dns query send failed: connection refused".to_owned(),
        };
        let body = serde_json::to_string(&view).expect("serialize");
        let parsed: E2eDnsQueryResultView = serde_json::from_str(&body).expect("deserialize");
        assert_eq!(parsed, view);
        assert_eq!(parsed.rcode, -1);
        assert!(!parsed.error.is_empty());
    }

    #[test]
    fn e2e_dns_query_view_rejects_wrong_type_for_rcode() {
        // The typed-view boundary must reject a string rcode (which
        // the previous untyped `result["rcode"] = Value::from(...)`
        // path would have silently accepted). Pin the i64 contract.
        let mut value = serde_json::to_value(E2eDnsQueryResultView::initial()).expect("to_value");
        value.as_object_mut().expect("object").insert(
            "rcode".to_owned(),
            serde_json::Value::String("zero".to_owned()),
        );
        let err = serde_json::from_value::<E2eDnsQueryResultView>(value)
            .expect_err("string rcode must fail closed");
        assert!(
            err.to_string().contains("i64"),
            "error must reference the i64 expected type: {err}"
        );
    }

    #[test]
    fn e2e_dns_query_view_rejects_missing_required_field() {
        // Missing `answer_ttl` must fail closed at the typed
        // boundary rather than fall through with a default value.
        let mut value = serde_json::to_value(E2eDnsQueryResultView::initial()).expect("to_value");
        value.as_object_mut().expect("object").remove("answer_ttl");
        let err = serde_json::from_value::<E2eDnsQueryResultView>(value)
            .expect_err("missing answer_ttl must fail closed");
        assert!(
            err.to_string().contains("answer_ttl"),
            "error must reference the missing field: {err}"
        );
    }

    #[test]
    fn owner_only_mode_check_rejects_group_bits() {
        let path = temp_path("mode-check");
        fs::write(path.as_path(), "secret").expect("write temp file");
        fs::set_permissions(path.as_path(), fs::Permissions::from_mode(0o640)).expect("set perms");
        let err = execute_ops_check_local_file_mode(CheckLocalFileModeConfig {
            path: path.clone(),
            policy: "owner-only".to_owned(),
            label: "file".to_owned(),
        })
        .expect_err("mode check should fail");
        assert!(err.contains("owner-only"));
        let _ = fs::remove_file(path.as_path());
    }

    #[test]
    fn redact_forensics_payload_hides_private_key_and_secret_values() {
        let input = "-----BEGIN PRIVATE KEY-----\npassword=abc123\ntoken: xyz\nsafe=value\n";
        let output = redact_forensics_payload(input);
        assert!(output.contains("[REDACTED sensitive key material]"));
        assert!(output.contains("password=<redacted>"));
        assert!(output.contains("token: <redacted>"));
        assert!(output.contains("safe=value"));
    }

    #[test]
    fn reboot_recovery_report_fails_when_client_reboot_missing() {
        let report_path = temp_path("reboot-report");
        let observations_path = temp_path("reboot-observations");
        fs::write(observations_path.as_path(), "client_reboot_wait=fail\n").expect("write obs");

        let err = execute_ops_write_live_linux_reboot_recovery_report(
            WriteLiveLinuxRebootRecoveryReportConfig {
                report_path: report_path.clone(),
                observations_path: observations_path.clone(),
                exit_pre: "a".to_owned(),
                exit_post: "b".to_owned(),
                client_pre: "c".to_owned(),
                client_post: String::new(),
                exit_return: "pass".to_owned(),
                exit_boot_change: "pass".to_owned(),
                post_exit_dns_refresh: "pass".to_owned(),
                post_exit_twohop: "pass".to_owned(),
                client_return: "fail".to_owned(),
                client_boot_change: "fail".to_owned(),
                post_client_dns_refresh: "skipped".to_owned(),
                post_client_twohop: "fail".to_owned(),
                salvage_twohop: "skipped".to_owned(),
            },
        )
        .expect_err("report should fail");
        assert!(err.contains("status is fail"));
        let body = fs::read_to_string(report_path.as_path()).expect("report present");
        assert!(body.contains("\"status\": \"fail\""));

        let _ = fs::remove_file(report_path.as_path());
        let _ = fs::remove_file(observations_path.as_path());
    }

    #[test]
    fn reboot_recovery_report_passes_when_dns_refresh_checks_are_skipped() {
        // Finding A (LiveLabFindings_2026-07-12): the focused lab setup does
        // not provision /etc/rustynet/assignment-refresh.env, so the
        // post-reboot refresh checks report `skipped`. A skipped refresh with
        // every executed check passing must yield a PASS report — skipped is
        // excluded, not counted as pass, and the reboot core is still proven.
        let report_path = temp_path("reboot-report-skip-refresh");
        let observations_path = temp_path("reboot-observations-skip-refresh");
        fs::write(observations_path.as_path(), "").expect("write obs");

        let status = execute_ops_write_live_linux_reboot_recovery_report(
            WriteLiveLinuxRebootRecoveryReportConfig {
                report_path: report_path.clone(),
                observations_path: observations_path.clone(),
                exit_pre: "a".to_owned(),
                exit_post: "b".to_owned(),
                client_pre: "c".to_owned(),
                client_post: "d".to_owned(),
                exit_return: "pass".to_owned(),
                exit_boot_change: "pass".to_owned(),
                post_exit_dns_refresh: "skipped".to_owned(),
                post_exit_twohop: "skipped".to_owned(),
                client_return: "pass".to_owned(),
                client_boot_change: "pass".to_owned(),
                post_client_dns_refresh: "skipped".to_owned(),
                post_client_twohop: "skipped".to_owned(),
                salvage_twohop: "skipped".to_owned(),
            },
        )
        .expect("skipped refresh checks must not fail the report");
        assert_eq!(status, "pass");
        let body = fs::read_to_string(report_path.as_path()).expect("report present");
        assert!(body.contains("\"status\": \"pass\""));
        assert!(body.contains("\"post_exit_reboot_managed_dns_refresh\": \"skipped\""));

        let _ = fs::remove_file(report_path.as_path());
        let _ = fs::remove_file(observations_path.as_path());
    }

    #[test]
    fn reboot_recovery_report_rejects_unknown_check_value() {
        let report_path = temp_path("reboot-report-invalid-check");
        let observations_path = temp_path("reboot-observations-invalid-check");
        fs::write(observations_path.as_path(), "").expect("write observations");

        let err = execute_ops_write_live_linux_reboot_recovery_report(
            WriteLiveLinuxRebootRecoveryReportConfig {
                report_path: report_path.clone(),
                observations_path: observations_path.clone(),
                exit_pre: "a".to_owned(),
                exit_post: "b".to_owned(),
                client_pre: "c".to_owned(),
                client_post: "d".to_owned(),
                exit_return: "pass".to_owned(),
                exit_boot_change: "pass".to_owned(),
                post_exit_dns_refresh: "invalid".to_owned(),
                post_exit_twohop: "pass".to_owned(),
                client_return: "pass".to_owned(),
                client_boot_change: "pass".to_owned(),
                post_client_dns_refresh: "pass".to_owned(),
                post_client_twohop: "pass".to_owned(),
                salvage_twohop: "skipped".to_owned(),
            },
        )
        .expect_err("invalid check state should fail");
        assert!(err.contains("--post-exit-dns-refresh"));
        assert!(
            !report_path.exists(),
            "report should not be emitted when check-state parsing fails"
        );

        let _ = fs::remove_file(observations_path.as_path());
    }

    fn reboot_report_config(
        report_path: &std::path::Path,
        observations_path: &std::path::Path,
    ) -> WriteLiveLinuxRebootRecoveryReportConfig {
        WriteLiveLinuxRebootRecoveryReportConfig {
            report_path: report_path.to_path_buf(),
            observations_path: observations_path.to_path_buf(),
            exit_pre: "a".to_owned(),
            exit_post: "b".to_owned(),
            client_pre: "c".to_owned(),
            client_post: "d".to_owned(),
            exit_return: "pass".to_owned(),
            exit_boot_change: "pass".to_owned(),
            post_exit_dns_refresh: "pass".to_owned(),
            post_exit_twohop: "pass".to_owned(),
            client_return: "pass".to_owned(),
            client_boot_change: "pass".to_owned(),
            post_client_dns_refresh: "pass".to_owned(),
            post_client_twohop: "pass".to_owned(),
            salvage_twohop: "skipped".to_owned(),
        }
    }

    /// C2: a two-hop check the stage declared not applicable is recorded as
    /// the typed `not_applicable`, not `skipped`, and neither fails nor is
    /// counted toward the pass. A FAILED two-hop check still fails the report.
    #[test]
    fn reboot_recovery_report_records_a_declared_not_applicable_two_hop() {
        let report_path = temp_path("reboot-report-twohop-na");
        let observations_path = temp_path("reboot-observations-twohop-na");
        fs::write(
            observations_path.as_path(),
            "two_hop_expectation=not_applicable\n",
        )
        .expect("write observations");
        let mut config = reboot_report_config(report_path.as_path(), observations_path.as_path());
        config.post_exit_twohop = "not_applicable".to_owned();
        config.post_client_twohop = "not_applicable".to_owned();
        let status = execute_ops_write_live_linux_reboot_recovery_report(config)
            .expect("not_applicable two-hop checks do not fail the report");
        assert_eq!(status, "pass");
        let body = fs::read_to_string(report_path.as_path()).expect("report present");
        assert!(
            body.contains("\"post_exit_reboot_twohop\": \"not_applicable\""),
            "{body}"
        );
        assert!(
            body.contains("\"post_client_reboot_twohop\": \"not_applicable\""),
            "{body}"
        );
        assert!(
            body.contains("two_hop_expectation=not_applicable"),
            "{body}"
        );
        let _ = fs::remove_file(report_path.as_path());

        // The required path: a failed two-hop check fails the whole report.
        let mut failing = reboot_report_config(report_path.as_path(), observations_path.as_path());
        failing.post_client_twohop = "fail".to_owned();
        let err = execute_ops_write_live_linux_reboot_recovery_report(failing)
            .expect_err("a failed required two-hop check must fail the report");
        assert!(err.contains("status is fail"), "{err}");

        let _ = fs::remove_file(report_path.as_path());
        let _ = fs::remove_file(observations_path.as_path());
    }

    /// GLM chaos review of 0007, finding F1: a `not_applicable` two-hop value
    /// needs the stage's declaration in the observations of the same run. An
    /// undeclared one (another mode, no line, no file) is refused and no
    /// report is written. MUTANT: drop the cross-check and each case here
    /// writes a passing report.
    #[test]
    fn reboot_recovery_report_refuses_an_undeclared_not_applicable_two_hop() {
        type Setter = fn(&mut WriteLiveLinuxRebootRecoveryReportConfig);
        let claims: [(&str, Setter); 3] = [
            ("post-exit", |c| {
                c.post_exit_twohop = "not_applicable".to_owned();
            }),
            ("post-client", |c| {
                c.post_client_twohop = "not_applicable".to_owned();
            }),
            ("salvage", |c| {
                c.salvage_twohop = "not_applicable".to_owned();
            }),
        ];
        let undeclared: [(&str, Option<&str>); 4] = [
            ("required", Some("two_hop_expectation=required\n")),
            ("inferred", Some("two_hop_expectation=inferred\n")),
            (
                "only a mention",
                Some("note: two_hop_expectation=not_applicable was considered\n"),
            ),
            ("no observations file", None),
        ];
        for (claim, set) in claims {
            for (label, observations) in undeclared {
                let report_path = temp_path("reboot-report-twohop-na-undeclared");
                let observations_path = temp_path("reboot-observations-twohop-na-undeclared");
                let _ = fs::remove_file(report_path.as_path());
                let _ = fs::remove_file(observations_path.as_path());
                if let Some(body) = observations {
                    fs::write(observations_path.as_path(), body).expect("write observations");
                }
                let mut config =
                    reboot_report_config(report_path.as_path(), observations_path.as_path());
                set(&mut config);
                let err = execute_ops_write_live_linux_reboot_recovery_report(config)
                    .expect_err("an undeclared not_applicable must be refused");
                assert!(
                    err.contains("do not declare `two_hop_expectation=not_applicable`"),
                    "{claim} / {label}: {err}"
                );
                assert!(
                    !report_path.exists(),
                    "{claim} / {label}: no report may be written"
                );
                let _ = fs::remove_file(observations_path.as_path());
            }
        }
    }

    /// `not_applicable` is accepted for the two-hop checks ONLY: it cannot be
    /// used to wave through a reboot, boot-id or refresh check, and a report
    /// whose every check is skipped or not applicable has proven nothing.
    #[test]
    fn reboot_recovery_report_refuses_not_applicable_outside_the_two_hop_checks() {
        let report_path = temp_path("reboot-report-na-misuse");
        let observations_path = temp_path("reboot-observations-na-misuse");
        fs::write(observations_path.as_path(), "").expect("write observations");
        type Setter = fn(&mut WriteLiveLinuxRebootRecoveryReportConfig);
        let misuses: [(&str, Setter); 6] = [
            ("--exit-return", |c| {
                c.exit_return = "not_applicable".to_owned()
            }),
            ("--exit-boot-change", |c| {
                c.exit_boot_change = "not_applicable".to_owned();
            }),
            ("--post-exit-dns-refresh", |c| {
                c.post_exit_dns_refresh = "not_applicable".to_owned();
            }),
            ("--client-return", |c| {
                c.client_return = "not_applicable".to_owned();
            }),
            ("--client-boot-change", |c| {
                c.client_boot_change = "not_applicable".to_owned();
            }),
            ("--post-client-dns-refresh", |c| {
                c.post_client_dns_refresh = "not_applicable".to_owned();
            }),
        ];
        for (flag, set) in misuses {
            let mut config =
                reboot_report_config(report_path.as_path(), observations_path.as_path());
            set(&mut config);
            let err = execute_ops_write_live_linux_reboot_recovery_report(config)
                .expect_err("not_applicable is a two-hop-only value");
            assert!(err.contains(flag), "{flag}: {err}");
            assert!(
                !report_path.exists(),
                "{flag}: no report on a refused value"
            );
        }
        // A misspelt two-hop value is still refused.
        let mut config = reboot_report_config(report_path.as_path(), observations_path.as_path());
        config.post_exit_twohop = "not-applicable".to_owned();
        let err = execute_ops_write_live_linux_reboot_recovery_report(config)
            .expect_err("only the exact token is accepted");
        assert!(err.contains("--post-exit-twohop"), "{err}");

        // Nothing but skipped / not_applicable: no evidence, so not a pass.
        // (The not_applicable values are DECLARED here, so this case reaches
        // the verdict and is not refused earlier by the declaration check.)
        fs::write(
            observations_path.as_path(),
            "two_hop_expectation=not_applicable\n",
        )
        .expect("write observations");
        let mut empty = reboot_report_config(report_path.as_path(), observations_path.as_path());
        for field in [
            &mut empty.exit_return,
            &mut empty.exit_boot_change,
            &mut empty.post_exit_dns_refresh,
            &mut empty.client_return,
            &mut empty.client_boot_change,
            &mut empty.post_client_dns_refresh,
        ] {
            *field = "skipped".to_owned();
        }
        empty.post_exit_twohop = "not_applicable".to_owned();
        empty.post_client_twohop = "not_applicable".to_owned();
        let err = execute_ops_write_live_linux_reboot_recovery_report(empty)
            .expect_err("a report with no executed check is not a pass");
        assert!(err.contains("status is fail"), "{err}");

        let _ = fs::remove_file(report_path.as_path());
        let _ = fs::remove_file(observations_path.as_path());
    }

    #[test]
    fn live_lab_run_summary_includes_parallel_worker_results() {
        let report_dir = temp_path("live-lab-summary");
        let state_dir = report_dir.join("state");
        fs::create_dir_all(state_dir.join("parallel-validate_baseline_runtime"))
            .expect("parallel stage dir");
        fs::write(
            state_dir.join("nodes.tsv"),
            "client\tdebian@client\tclient-1\tclient\n",
        )
        .expect("nodes write");
        fs::write(
            state_dir.join("stages.tsv"),
            "validate_baseline_runtime\thard\tfail\t1\t/tmp/stage.log\tbaseline validation failed\t2026-04-08T10:00:00Z\t2026-04-08T10:00:10Z\n",
        )
        .expect("stages write");
        fs::write(
            state_dir.join("parallel-validate_baseline_runtime/results.tsv"),
            "validate_baseline_runtime\tclient\tdebian@client\tclient-1\tclient\t1\t2026-04-08T10:00:00Z\t2026-04-08T10:00:10Z\t/tmp/client.log\t/tmp/snapshot.txt\t/tmp/route.txt\t/tmp/dns.txt\troute missing\n",
        )
        .expect("results write");

        let summary_json = report_dir.join("run_summary.json");
        let summary_md = report_dir.join("run_summary.md");
        execute_ops_write_live_linux_lab_run_summary(WriteLiveLinuxLabRunSummaryConfig {
            nodes_tsv: state_dir.join("nodes.tsv"),
            stages_tsv: state_dir.join("stages.tsv"),
            summary_json: summary_json.clone(),
            summary_md: summary_md.clone(),
            run_id: "run-1".to_owned(),
            network_id: "net-1".to_owned(),
            report_dir: report_dir.display().to_string(),
            overall_status: "fail".to_owned(),
            started_at_local: "2026-04-08 11:00:00 UTC".to_owned(),
            started_at_utc: "2026-04-08T10:00:00Z".to_owned(),
            started_at_unix: 1,
            finished_at_local: "2026-04-08 11:00:10 UTC".to_owned(),
            finished_at_utc: "2026-04-08T10:00:10Z".to_owned(),
            finished_at_unix: 11,
            elapsed_secs: 10,
            elapsed_human: "00m 10s".to_owned(),
            run_note: String::new(),
            git_commit: None,
            git_tree_clean: None,
            source_mode: None,
            repo_ref: None,
        })
        .expect("summary should write");

        let payload: Value =
            serde_json::from_str(&fs::read_to_string(summary_json).expect("summary json"))
                .expect("summary json parses");
        let stages = payload
            .get("stages")
            .and_then(Value::as_array)
            .expect("stages array present");
        assert_eq!(stages.len(), 1);
        assert_eq!(
            stages[0].get("failed_worker_count").and_then(Value::as_u64),
            Some(1)
        );
        let worker_results = stages[0]
            .get("worker_results")
            .and_then(Value::as_array)
            .expect("worker results present");
        assert_eq!(worker_results.len(), 1);
        assert_eq!(
            worker_results[0]
                .get("snapshot_path")
                .and_then(Value::as_str),
            Some("/tmp/snapshot.txt")
        );

        let markdown = fs::read_to_string(summary_md).expect("summary md");
        assert!(markdown.contains("workers: 1/1 failed"));
        assert!(markdown.contains("snapshot: `/tmp/snapshot.txt`"));

        let _ = fs::remove_dir_all(report_dir);
    }

    #[test]
    fn role_switch_host_result_writer_sets_expected_checks() {
        let hosts_path = temp_path("role-switch-hosts");
        fs::write(hosts_path.as_path(), "{}\n").expect("write hosts");
        execute_ops_update_role_switch_host_result(UpdateRoleSwitchHostResultConfig {
            hosts_json_path: hosts_path.clone(),
            os_id: "debian13".to_owned(),
            temp_role: "admin".to_owned(),
            switch_execution: "pass".to_owned(),
            post_switch_reconcile: "pass".to_owned(),
            policy_still_enforced: "pass".to_owned(),
            least_privilege_preserved: "pass".to_owned(),
        })
        .expect("update host result");

        let body = fs::read_to_string(hosts_path.as_path()).expect("read hosts");
        assert!(body.contains("\"debian13\""));
        assert!(body.contains("\"switch_execution\": \"pass\""));
        let _ = fs::remove_file(hosts_path.as_path());
    }

    #[test]
    fn role_switch_report_writer_emits_measured_report() {
        let hosts_path = temp_path("role-switch-hosts-report");
        let report_path = temp_path("role-switch-report");
        let source_path = temp_path("role-switch-source");
        fs::write(
            hosts_path.as_path(),
            "{ \"ubuntu\": { \"checks\": { \"switch_execution\": \"pass\" } } }\n",
        )
        .expect("write hosts");
        fs::write(source_path.as_path(), "# source\n").expect("write source");

        execute_ops_write_role_switch_matrix_report(WriteRoleSwitchMatrixReportConfig {
            hosts_json_path: hosts_path.clone(),
            report_path: report_path.clone(),
            source_path: source_path.clone(),
            git_commit: "abcdefabcdefabcdefabcdefabcdefabcdefabcd".to_owned(),
            captured_at_unix: 1_772_983_200,
            overall_status: "pass".to_owned(),
        })
        .expect("write report");

        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        assert!(body.contains("\"evidence_mode\": \"measured\""));
        assert!(body.contains("\"status\": \"pass\""));
        assert!(body.contains("\"ubuntu\""));

        let _ = fs::remove_file(hosts_path.as_path());
        let _ = fs::remove_file(report_path.as_path());
        let _ = fs::remove_file(source_path.as_path());
    }

    #[test]
    fn server_ip_bypass_report_marks_pass_with_expected_routes() {
        let report_path = temp_path("server-ip-bypass-report");
        let status = execute_ops_write_live_linux_server_ip_bypass_report(
            WriteLiveLinuxServerIpBypassReportConfig {
                report_path: report_path.clone(),
                allowed_management_cidrs: "192.168.1.0/24".to_owned(),
                probe_from_client_status: "pass".to_owned(),
                probe_ip: "192.168.1.10".to_owned(),
                probe_port: 18080,
                client_internet_route: "1.1.1.1 dev rustynet0".to_owned(),
                client_probe_route: "192.168.1.10 dev eth0".to_owned(),
                client_table_51820: "192.168.1.0/24 dev eth0\n10.0.0.0/8 dev rustynet0\n"
                    .to_owned(),
                client_endpoints: "peer endpoints".to_owned(),
                probe_self_test: "probe-ok".to_owned(),
                probe_from_client_output: "blocked".to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        assert_eq!(status, "pass");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        assert!(body.contains("\"status\": \"pass\""));
        let _ = fs::remove_file(report_path.as_path());
    }

    fn bypass_report_status_for_table(table: &str) -> (String, String) {
        let report_path = temp_path("server-ip-bypass-table");
        let status = execute_ops_write_live_linux_server_ip_bypass_report(
            WriteLiveLinuxServerIpBypassReportConfig {
                report_path: report_path.clone(),
                allowed_management_cidrs: "192.168.1.0/24".to_owned(),
                probe_from_client_status: "pass".to_owned(),
                probe_ip: "192.168.1.10".to_owned(),
                probe_port: 18080,
                client_internet_route: "1.1.1.1 dev rustynet0".to_owned(),
                client_probe_route: "192.168.1.10 dev eth0".to_owned(),
                client_table_51820: table.to_owned(),
                client_endpoints: "peer endpoints".to_owned(),
                probe_self_test: "probe-ok".to_owned(),
                probe_from_client_output: "TCP connect failed".to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        let _ = fs::remove_file(report_path.as_path());
        (status, body)
    }

    /// TestQualityReview 5.7: a failed `ip route show table 51820` capture
    /// reaches the writer as "" and used to satisfy `no_unexpected_bypass_routes`
    /// vacuously. It must FAIL, and the report must still be written.
    #[test]
    fn server_ip_bypass_report_fails_when_the_route_table_capture_is_empty() {
        for table in ["", "\n\n", "   \n"] {
            let (status, body) = bypass_report_status_for_table(table);
            assert_eq!(status, "fail", "an empty capture ({table:?}) must not pass");
            assert!(
                body.contains("\"no_unexpected_bypass_routes\": \"fail\""),
                "the unread table must fail this specific check: {body}"
            );
        }
        // A table that was read but carries no tunnel route is not the client we
        // are testing either.
        let (status, _) = bypass_report_status_for_table("192.168.1.0/24 dev eth0\n");
        assert_eq!(status, "fail");
        // The genuine case still passes.
        let (status, _) = bypass_report_status_for_table(
            "default dev rustynet0 scope link\n192.168.1.0/24 dev eth0\n",
        );
        assert_eq!(status, "pass");
    }

    /// TestQualityReview 5.7: only the probe client's own `TCP connect failed`
    /// proves the service is blocked.
    #[test]
    fn blocked_probe_is_proven_only_by_a_tcp_connect_failure() {
        // Blocked: the client could not open the connection.
        assert_eq!(
            super::classify_blocked_probe_outcome(false, "TCP connect failed: Connection refused"),
            Ok("pass")
        );
        assert_eq!(
            super::classify_blocked_probe_outcome(false, "TCP connect failed: timed out"),
            Ok("pass")
        );
        // Reachable: success, or connected-but-wrong-body. Neither is a block.
        assert_eq!(
            super::classify_blocked_probe_outcome(true, "probe-ok"),
            Ok("fail")
        );
        assert_eq!(
            super::classify_blocked_probe_outcome(false, "probe marker missing from response"),
            Ok("fail"),
            "connecting and getting a body means the service is reachable"
        );
        // Anything else is a harness fault, not a verdict.
        for fault in [
            "",
            "ssh: connect to host 192.0.2.1 port 22: Connection timed out",
            "sudo: a password is required",
            "invalid --host value \"x\": invalid IP address syntax",
            "unknown ops subcommand: e2e-http-probe-client",
        ] {
            let err = super::classify_blocked_probe_outcome(false, fault)
                .expect_err("an unrelated failure must not score as blocked");
            assert!(err.contains("not a network block"), "{err}");
        }
    }

    fn baseline_server_ip_bypass_pass_view() -> LiveLinuxServerIpBypassReportView {
        LiveLinuxServerIpBypassReportView {
            phase: "phase10".to_owned(),
            mode: "live_linux_server_ip_bypass".to_owned(),
            evidence_mode: "measured".to_owned(),
            captured_at: "2026-03-21T10:00:00Z".to_owned(),
            captured_at_unix: 1_772_983_200,
            status: "pass".to_owned(),
            probe_host_ip: "192.168.1.10".to_owned(),
            probe_port: 18080,
            checks: LiveLinuxServerIpBypassChecksView {
                internet_route_via_rustynet0: "pass".to_owned(),
                probe_host_self_service_reachable: "pass".to_owned(),
                probe_endpoint_route_direct_not_tunnelled: "pass".to_owned(),
                probe_service_blocked_from_client: "pass".to_owned(),
                no_unexpected_bypass_routes: "pass".to_owned(),
            },
            evidence: LiveLinuxServerIpBypassEvidenceView {
                client_internet_route: "1.1.1.1 dev rustynet0".to_owned(),
                client_probe_route: "192.168.1.10 dev eth0".to_owned(),
                client_table_51820: "192.168.1.0/24 dev eth0\n".to_owned(),
                client_endpoints: "peer endpoints".to_owned(),
                probe_self_test: "probe-ok".to_owned(),
                client_probe_output: "blocked".to_owned(),
                unexpected_bypass_routes: Vec::new(),
                allowed_management_cidrs: vec!["192.168.1.0/24".to_owned()],
            },
        }
    }

    #[test]
    fn server_ip_bypass_view_round_trips_through_serde() {
        let view = baseline_server_ip_bypass_pass_view();
        let serialized = serde_json::to_string(&view).expect("serialize");
        let parsed: LiveLinuxServerIpBypassReportView =
            serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed, view);
    }

    #[test]
    fn server_ip_bypass_checks_view_overall_status_is_pass_when_all_pass() {
        assert_eq!(
            baseline_server_ip_bypass_pass_view()
                .checks
                .overall_status(),
            "pass"
        );
    }

    #[test]
    fn server_ip_bypass_checks_view_overall_status_is_fail_when_any_check_fails() {
        let baseline = baseline_server_ip_bypass_pass_view().checks;
        // each check fail one at a time pins the per-slot contract — a future
        // refactor that silently dropped a field from `overall_status` would
        // trip the matching tweak case.
        for tweak in [
            |c: &mut LiveLinuxServerIpBypassChecksView| {
                c.internet_route_via_rustynet0 = "fail".to_owned();
            },
            |c: &mut LiveLinuxServerIpBypassChecksView| {
                c.probe_host_self_service_reachable = "fail".to_owned();
            },
            |c: &mut LiveLinuxServerIpBypassChecksView| {
                c.probe_endpoint_route_direct_not_tunnelled = "fail".to_owned();
            },
            |c: &mut LiveLinuxServerIpBypassChecksView| {
                c.probe_service_blocked_from_client = "fail".to_owned();
            },
            |c: &mut LiveLinuxServerIpBypassChecksView| {
                c.no_unexpected_bypass_routes = "fail".to_owned();
            },
        ] {
            let mut checks = baseline.clone();
            tweak(&mut checks);
            assert_eq!(checks.overall_status(), "fail");
        }
    }

    #[test]
    fn server_ip_bypass_view_rejects_missing_required_field() {
        let mut value =
            serde_json::to_value(baseline_server_ip_bypass_pass_view()).expect("to_value");
        value
            .as_object_mut()
            .expect("object")
            .remove("captured_at_unix");
        let err = serde_json::from_value::<LiveLinuxServerIpBypassReportView>(value)
            .expect_err("missing required captured_at_unix must fail closed at the typed boundary");
        assert!(
            err.to_string().contains("captured_at_unix"),
            "error names missing field: {err}"
        );
    }

    #[test]
    fn server_ip_bypass_view_rejects_wrong_type_for_probe_port() {
        let mut value =
            serde_json::to_value(baseline_server_ip_bypass_pass_view()).expect("to_value");
        value
            .as_object_mut()
            .expect("object")
            .insert("probe_port".to_owned(), Value::String("nope".to_owned()));
        let err = serde_json::from_value::<LiveLinuxServerIpBypassReportView>(value)
            .expect_err("string probe_port must fail closed at the typed boundary");
        let message = err.to_string();
        // serde_json's leaf error for an integer-mismatch names the expected
        // type, not the surrounding field. Pin the u16 type-mismatch shape so
        // a future schema bump that loosens probe_port to a string trips
        // this test.
        assert!(
            message.contains("u16"),
            "error references the u16 expected type: {message}"
        );
    }

    #[test]
    fn server_ip_bypass_report_fails_when_management_cidr_route_unexpected() {
        let report_path = temp_path("server-ip-bypass-report-fail");
        let status = execute_ops_write_live_linux_server_ip_bypass_report(
            WriteLiveLinuxServerIpBypassReportConfig {
                report_path: report_path.clone(),
                allowed_management_cidrs: "192.168.1.0/24".to_owned(),
                probe_from_client_status: "pass".to_owned(),
                probe_ip: "192.168.1.10".to_owned(),
                probe_port: 18080,
                client_internet_route: "1.1.1.1 dev rustynet0".to_owned(),
                client_probe_route: "192.168.1.10 dev eth0".to_owned(),
                // 10.99.0.0/16 not in allowed_management_cidrs → unexpected bypass route
                client_table_51820: "10.99.0.0/16 dev eth0\n10.0.0.0/8 dev rustynet0\n".to_owned(),
                client_endpoints: "peer endpoints".to_owned(),
                probe_self_test: "probe-ok".to_owned(),
                probe_from_client_output: "blocked".to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        assert_eq!(status, "fail");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        let parsed: LiveLinuxServerIpBypassReportView =
            serde_json::from_str(&body).expect("typed parse of own output");
        assert_eq!(parsed.status, "fail");
        assert_eq!(parsed.checks.no_unexpected_bypass_routes, "fail");
        assert_eq!(
            parsed.evidence.unexpected_bypass_routes,
            vec!["10.99.0.0/16 dev eth0".to_owned()]
        );
        let _ = fs::remove_file(report_path.as_path());
    }

    #[test]
    fn server_ip_bypass_writer_emits_typed_shape_parseable_by_view() {
        let report_path = temp_path("server-ip-bypass-shape-parse");
        let _ = execute_ops_write_live_linux_server_ip_bypass_report(
            WriteLiveLinuxServerIpBypassReportConfig {
                report_path: report_path.clone(),
                allowed_management_cidrs: "192.168.1.0/24".to_owned(),
                probe_from_client_status: "pass".to_owned(),
                probe_ip: "192.168.1.10".to_owned(),
                probe_port: 18080,
                client_internet_route: "1.1.1.1 dev rustynet0".to_owned(),
                client_probe_route: "192.168.1.10 dev eth0".to_owned(),
                client_table_51820: "192.168.1.0/24 dev eth0\n10.0.0.0/8 dev rustynet0\n"
                    .to_owned(),
                client_endpoints: "peer endpoints".to_owned(),
                probe_self_test: "probe-ok".to_owned(),
                probe_from_client_output: "blocked".to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        let parsed: LiveLinuxServerIpBypassReportView =
            serde_json::from_str(&body).expect("typed parse of writer output");
        assert_eq!(parsed.phase, "phase10");
        assert_eq!(parsed.mode, "live_linux_server_ip_bypass");
        assert_eq!(parsed.evidence_mode, "measured");
        assert_eq!(parsed.probe_host_ip, "192.168.1.10");
        assert_eq!(parsed.probe_port, 18080);
        assert_eq!(parsed.checks.overall_status(), parsed.status.as_str());
        assert!(parsed.evidence.unexpected_bypass_routes.is_empty());
        let _ = fs::remove_file(report_path.as_path());
    }

    #[test]
    fn control_surface_report_fails_on_tcp_listener() {
        let work_dir = temp_path("control-surface-work");
        fs::create_dir_all(work_dir.as_path()).expect("mkdir");
        fs::write(
            work_dir.join("client.daemon_socket.txt"),
            "socket|600|root|root\n",
        )
        .expect("write daemon");
        fs::write(
            work_dir.join("client.helper_socket.txt"),
            "socket|660|root|rustynetd\n",
        )
        .expect("write helper");
        fs::write(
            work_dir.join("client.inet_listeners.txt"),
            "tcp LISTEN 0 128 0.0.0.0:9000 0.0.0.0:* users:((\"rustynetd\",pid=1,fd=3))\n",
        )
        .expect("write listeners");
        fs::write(work_dir.join("client.managed_dns_state.txt"), "active\n").expect("write state");
        let report_path = temp_path("control-surface-report");
        let status = execute_ops_write_live_linux_control_surface_report(
            WriteLiveLinuxControlSurfaceReportConfig {
                report_path: report_path.clone(),
                dns_bind_addr: "127.0.0.1:53535".to_owned(),
                remote_dns_probe_status: "pass".to_owned(),
                remote_dns_probe_output: "{}".to_owned(),
                work_dir: work_dir.clone(),
                host_labels: vec!["client".to_owned()],
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        assert_eq!(status, "fail");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        assert!(body.contains("\"status\": \"fail\""));

        let _ = fs::remove_file(work_dir.join("client.daemon_socket.txt"));
        let _ = fs::remove_file(work_dir.join("client.helper_socket.txt"));
        let _ = fs::remove_file(work_dir.join("client.inet_listeners.txt"));
        let _ = fs::remove_file(work_dir.join("client.managed_dns_state.txt"));
        let _ = fs::remove_dir(work_dir.as_path());
        let _ = fs::remove_file(report_path.as_path());
    }

    #[test]
    fn control_surface_report_accepts_rustynetd_owned_daemon_socket() {
        let work_dir = temp_path("control-surface-rustynetd-owner-work");
        fs::create_dir_all(work_dir.as_path()).expect("mkdir");
        fs::write(
            work_dir.join("client.daemon_socket.txt"),
            "socket|600|rustynetd|rustynetd\n",
        )
        .expect("write daemon");
        fs::write(
            work_dir.join("client.helper_socket.txt"),
            "socket|660|root|rustynetd\n",
        )
        .expect("write helper");
        fs::write(
            work_dir.join("client.inet_listeners.txt"),
            "udp UNCONN 0 0 127.0.0.1:53535 0.0.0.0:* users:((\"rustynetd\",pid=1,fd=4))\n",
        )
        .expect("write listeners");
        fs::write(work_dir.join("client.managed_dns_state.txt"), "active\n").expect("write state");
        let report_path = temp_path("control-surface-rustynetd-owner-report");
        let status = execute_ops_write_live_linux_control_surface_report(
            WriteLiveLinuxControlSurfaceReportConfig {
                report_path: report_path.clone(),
                dns_bind_addr: "127.0.0.1:53535".to_owned(),
                remote_dns_probe_status: "pass".to_owned(),
                remote_dns_probe_output: "{}".to_owned(),
                work_dir: work_dir.clone(),
                host_labels: vec!["client".to_owned()],
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        assert_eq!(status, "pass");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        assert!(body.contains("\"status\": \"pass\""));
        let _ = fs::remove_file(report_path.as_path());
    }

    fn baseline_control_surface_pass_view() -> LiveLinuxControlSurfaceReportView {
        let mut hosts = serde_json::Map::new();
        let host = LiveLinuxControlSurfaceHostResultView {
            checks: LiveLinuxControlSurfaceHostChecksView {
                daemon_socket_secure: "pass".to_owned(),
                helper_socket_secure: "pass".to_owned(),
                no_rustynet_tcp_listener: "pass".to_owned(),
                rustynet_udp_loopback_only: "pass".to_owned(),
            },
            evidence: LiveLinuxControlSurfaceHostEvidenceView {
                daemon_socket_meta: "socket|600|root|root".to_owned(),
                helper_socket_meta: "socket|660|root|rustynetd".to_owned(),
                managed_dns_service_state: "active".to_owned(),
                rustynet_listener_lines: vec![
                    "udp UNCONN 0 0 127.0.0.1:53535 0.0.0.0:* users:((\"rustynetd\",pid=1,fd=4))"
                        .to_owned(),
                ],
            },
        };
        hosts.insert(
            "client".to_owned(),
            serde_json::to_value(&host).expect("to_value"),
        );
        LiveLinuxControlSurfaceReportView {
            phase: "phase10".to_owned(),
            mode: "live_linux_control_surface_exposure".to_owned(),
            evidence_mode: "measured".to_owned(),
            captured_at: "2026-03-21T10:00:00Z".to_owned(),
            captured_at_unix: 1_772_983_200,
            status: "pass".to_owned(),
            dns_bind_addr: "127.0.0.1:53535".to_owned(),
            checks: LiveLinuxControlSurfaceAggregateChecksView {
                all_daemon_sockets_secure: "pass".to_owned(),
                all_helper_sockets_secure: "pass".to_owned(),
                no_rustynet_tcp_listeners: "pass".to_owned(),
                rustynet_udp_loopback_only: "pass".to_owned(),
                remote_underlay_dns_probe_blocked: "pass".to_owned(),
            },
            hosts,
            evidence: LiveLinuxControlSurfaceEvidenceView {
                remote_underlay_dns_probe_output: "{}".to_owned(),
            },
        }
    }

    #[test]
    fn control_surface_view_round_trips_through_serde() {
        let view = baseline_control_surface_pass_view();
        let body = serde_json::to_string(&view).expect("serialize");
        let parsed: LiveLinuxControlSurfaceReportView =
            serde_json::from_str(&body).expect("deserialize");
        assert_eq!(parsed, view);
    }

    #[test]
    fn control_surface_view_rejects_missing_required_field() {
        let mut value =
            serde_json::to_value(baseline_control_surface_pass_view()).expect("to_value");
        value
            .as_object_mut()
            .expect("object")
            .remove("captured_at_unix");
        let err = serde_json::from_value::<LiveLinuxControlSurfaceReportView>(value)
            .expect_err("missing captured_at_unix must fail closed at the typed boundary");
        assert!(
            err.to_string().contains("captured_at_unix"),
            "error names missing field: {err}"
        );
    }

    #[test]
    fn control_surface_view_rejects_wrong_type_for_captured_at_unix() {
        let mut value =
            serde_json::to_value(baseline_control_surface_pass_view()).expect("to_value");
        value.as_object_mut().expect("object").insert(
            "captured_at_unix".to_owned(),
            Value::String("nope".to_owned()),
        );
        let err = serde_json::from_value::<LiveLinuxControlSurfaceReportView>(value)
            .expect_err("string captured_at_unix must fail closed at the typed boundary");
        let message = err.to_string();
        assert!(
            message.contains("u64"),
            "error references the u64 expected type: {message}"
        );
    }

    #[test]
    fn control_surface_host_view_round_trips_through_serde() {
        let host = LiveLinuxControlSurfaceHostResultView {
            checks: LiveLinuxControlSurfaceHostChecksView {
                daemon_socket_secure: "pass".to_owned(),
                helper_socket_secure: "fail".to_owned(),
                no_rustynet_tcp_listener: "pass".to_owned(),
                rustynet_udp_loopback_only: "pass".to_owned(),
            },
            evidence: LiveLinuxControlSurfaceHostEvidenceView {
                daemon_socket_meta: "socket|600|root|root".to_owned(),
                helper_socket_meta: "socket|660|world|rustynetd".to_owned(),
                managed_dns_service_state: "active".to_owned(),
                rustynet_listener_lines: Vec::new(),
            },
        };
        let body = serde_json::to_string(&host).expect("serialize");
        let parsed: LiveLinuxControlSurfaceHostResultView =
            serde_json::from_str(&body).expect("deserialize");
        assert_eq!(parsed, host);
    }

    #[test]
    fn control_surface_report_fails_when_remote_dns_probe_fails() {
        let work_dir = temp_path("control-surface-dns-probe-fail-work");
        fs::create_dir_all(work_dir.as_path()).expect("mkdir");
        fs::write(
            work_dir.join("client.daemon_socket.txt"),
            "socket|600|root|root\n",
        )
        .expect("write daemon");
        fs::write(
            work_dir.join("client.helper_socket.txt"),
            "socket|660|root|rustynetd\n",
        )
        .expect("write helper");
        fs::write(
            work_dir.join("client.inet_listeners.txt"),
            "udp UNCONN 0 0 127.0.0.1:53535 0.0.0.0:* users:((\"rustynetd\",pid=1,fd=4))\n",
        )
        .expect("write listeners");
        fs::write(work_dir.join("client.managed_dns_state.txt"), "active\n").expect("write state");
        let report_path = temp_path("control-surface-dns-probe-fail-report");
        let status = execute_ops_write_live_linux_control_surface_report(
            WriteLiveLinuxControlSurfaceReportConfig {
                report_path: report_path.clone(),
                dns_bind_addr: "127.0.0.1:53535".to_owned(),
                // probe failed → overall must flip to fail even though per-host checks pass
                remote_dns_probe_status: "fail".to_owned(),
                remote_dns_probe_output: "leak observed".to_owned(),
                work_dir: work_dir.clone(),
                host_labels: vec!["client".to_owned()],
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        assert_eq!(status, "fail");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        let parsed: LiveLinuxControlSurfaceReportView =
            serde_json::from_str(&body).expect("typed parse of writer output");
        assert_eq!(parsed.status, "fail");
        assert_eq!(parsed.checks.all_daemon_sockets_secure, "pass");
        assert_eq!(parsed.checks.remote_underlay_dns_probe_blocked, "fail");
        // host-level checks remain pass; overall flips because of the probe verdict
        assert_eq!(parsed.hosts.len(), 1);
        let _ = fs::remove_file(work_dir.join("client.daemon_socket.txt"));
        let _ = fs::remove_file(work_dir.join("client.helper_socket.txt"));
        let _ = fs::remove_file(work_dir.join("client.inet_listeners.txt"));
        let _ = fs::remove_file(work_dir.join("client.managed_dns_state.txt"));
        let _ = fs::remove_dir(work_dir.as_path());
        let _ = fs::remove_file(report_path.as_path());
    }

    #[test]
    fn control_surface_report_preserves_host_label_insertion_order() {
        // pin the orchestrator-supplied label order in the on-disk JSON
        // shape. The workspace's serde_json is built with `preserve_order`,
        // and a future Map<String, Value> -> BTreeMap swap would silently
        // alphabetise these labels.
        let work_dir = temp_path("control-surface-order-work");
        fs::create_dir_all(work_dir.as_path()).expect("mkdir");
        for label in ["zeta", "alpha", "mu"] {
            fs::write(
                work_dir.join(format!("{label}.daemon_socket.txt")),
                "socket|600|root|root\n",
            )
            .expect("write daemon");
            fs::write(
                work_dir.join(format!("{label}.helper_socket.txt")),
                "socket|660|root|rustynetd\n",
            )
            .expect("write helper");
            fs::write(
                work_dir.join(format!("{label}.inet_listeners.txt")),
                "udp UNCONN 0 0 127.0.0.1:53535 0.0.0.0:* users:((\"rustynetd\",pid=1,fd=4))\n",
            )
            .expect("write listeners");
            fs::write(
                work_dir.join(format!("{label}.managed_dns_state.txt")),
                "active\n",
            )
            .expect("write state");
        }
        let report_path = temp_path("control-surface-order-report");
        let _ = execute_ops_write_live_linux_control_surface_report(
            WriteLiveLinuxControlSurfaceReportConfig {
                report_path: report_path.clone(),
                dns_bind_addr: "127.0.0.1:53535".to_owned(),
                remote_dns_probe_status: "pass".to_owned(),
                remote_dns_probe_output: "{}".to_owned(),
                work_dir: work_dir.clone(),
                host_labels: vec!["zeta".to_owned(), "alpha".to_owned(), "mu".to_owned()],
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        let parsed: LiveLinuxControlSurfaceReportView =
            serde_json::from_str(&body).expect("typed parse");
        let observed_labels: Vec<&String> = parsed.hosts.keys().collect();
        assert_eq!(
            observed_labels,
            vec![&"zeta".to_owned(), &"alpha".to_owned(), &"mu".to_owned(),],
            "host iteration order MUST follow caller-supplied host_labels"
        );
        for label in ["zeta", "alpha", "mu"] {
            let _ = fs::remove_file(work_dir.join(format!("{label}.daemon_socket.txt")));
            let _ = fs::remove_file(work_dir.join(format!("{label}.helper_socket.txt")));
            let _ = fs::remove_file(work_dir.join(format!("{label}.inet_listeners.txt")));
            let _ = fs::remove_file(work_dir.join(format!("{label}.managed_dns_state.txt")));
        }
        let _ = fs::remove_dir(work_dir.as_path());
        let _ = fs::remove_file(report_path.as_path());
    }

    #[test]
    fn rewrite_assignment_peer_endpoint_ip_updates_peer_entries() {
        let assignment_path = temp_path("assignment-endpoint-rewrite");
        fs::write(
            assignment_path.as_path(),
            "node_id=client-1\npeer.0.endpoint=192.168.18.49:51820\npeer.1.endpoint=192.168.18.51:51820\npeer.1.node_id=exit-1\n",
        )
        .expect("write assignment");
        let replaced = execute_ops_rewrite_assignment_peer_endpoint_ip(
            RewriteAssignmentPeerEndpointIpConfig {
                assignment_path: assignment_path.clone(),
                endpoint_ip: "203.0.113.10".to_owned(),
            },
        )
        .expect("rewrite assignment");
        assert_eq!(replaced, "2");
        let body = fs::read_to_string(assignment_path.as_path()).expect("read assignment");
        assert!(body.contains("peer.0.endpoint=203.0.113.10:51820"));
        assert!(body.contains("peer.1.endpoint=203.0.113.10:51820"));
        let _ = fs::remove_file(assignment_path.as_path());
    }

    #[test]
    fn rewrite_assignment_mesh_cidr_updates_mesh_cidr_field() {
        let assignment_path = temp_path("assignment-mesh-cidr-rewrite");
        fs::write(
            assignment_path.as_path(),
            "node_id=client-1\nmesh_cidr=100.64.0.0/10\npeer.0.endpoint=192.168.18.49:51820\n",
        )
        .expect("write assignment");
        let rewritten = execute_ops_rewrite_assignment_mesh_cidr(RewriteAssignmentMeshCidrConfig {
            assignment_path: assignment_path.clone(),
            mesh_cidr: "100.128.0.0/10".to_owned(),
        })
        .expect("rewrite mesh cidr");
        assert_eq!(rewritten, "100.128.0.0/10");
        let body = fs::read_to_string(assignment_path.as_path()).expect("read assignment");
        assert!(body.contains("mesh_cidr=100.128.0.0/10"));
        let _ = fs::remove_file(assignment_path.as_path());
    }

    #[test]
    fn endpoint_hijack_report_marks_fail_when_rogue_endpoint_present() {
        let report_path = temp_path("endpoint-hijack-report");
        let status = execute_ops_write_live_linux_endpoint_hijack_report(
            WriteLiveLinuxEndpointHijackReportConfig {
                report_path: report_path.clone(),
                rogue_endpoint_ip: "192.168.18.77".to_owned(),
                baseline_status: "state=ExitActive restricted_safe_mode=false".to_owned(),
                baseline_netcheck: "path_mode=direct_active".to_owned(),
                baseline_endpoints: "peer-a=192.168.18.51:51820".to_owned(),
                status_after_hijack: "state=FailClosed restricted_safe_mode=true".to_owned(),
                netcheck_after_hijack: "path_mode=fail_closed".to_owned(),
                endpoints_after_hijack: "peer-a=192.168.18.77:51820".to_owned(),
                status_after_recovery: "state=ExitActive restricted_safe_mode=false".to_owned(),
                endpoints_after_recovery: "peer-a=192.168.18.51:51820".to_owned(),
                endpoint_source: "kernel_wg".to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        assert_eq!(status, "fail");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        assert!(body.contains("\"rogue_endpoint_not_adopted\": \"fail\""));
        let _ = fs::remove_file(report_path.as_path());
    }

    fn baseline_endpoint_hijack_pass_view() -> LiveLinuxEndpointHijackReportView {
        LiveLinuxEndpointHijackReportView {
            phase: "phase10".to_owned(),
            mode: "live_linux_endpoint_hijack".to_owned(),
            evidence_mode: "measured".to_owned(),
            captured_at: "2026-03-21T10:00:00Z".to_owned(),
            captured_at_unix: 1_772_983_200,
            status: "pass".to_owned(),
            rogue_endpoint_ip: "192.168.18.77".to_owned(),
            checks: LiveLinuxEndpointHijackChecksView {
                baseline_runtime_secure: "pass".to_owned(),
                hijack_drives_fail_closed: "pass".to_owned(),
                restricted_safe_mode_engaged: "pass".to_owned(),
                netcheck_reports_fail_closed: "pass".to_owned(),
                rogue_endpoint_not_adopted: "pass".to_owned(),
                recovery_restores_secure_runtime: "pass".to_owned(),
                recovery_keeps_rogue_endpoint_rejected: "pass".to_owned(),
            },
            evidence: LiveLinuxEndpointHijackEvidenceView {
                baseline_status: "state=ExitActive restricted_safe_mode=false".to_owned(),
                baseline_netcheck: "path_mode=direct_active".to_owned(),
                baseline_endpoints: "peer-a=192.168.18.51:51820".to_owned(),
                status_after_hijack: "state=FailClosed restricted_safe_mode=true".to_owned(),
                netcheck_after_hijack: "path_mode=fail_closed".to_owned(),
                endpoints_after_hijack: "peer-a=192.168.18.51:51820".to_owned(),
                status_after_recovery: "state=ExitActive restricted_safe_mode=false".to_owned(),
                endpoints_after_recovery: "peer-a=192.168.18.51:51820".to_owned(),
                endpoint_source: "kernel_wg".to_owned(),
                observed_endpoint_counts: "baseline=1 after_hijack=1 after_recovery=1".to_owned(),
            },
        }
    }

    #[test]
    fn endpoint_hijack_view_round_trips_through_serde() {
        let view = baseline_endpoint_hijack_pass_view();
        let serialized = serde_json::to_string(&view).expect("serialize");
        let parsed: LiveLinuxEndpointHijackReportView =
            serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed, view);
    }

    #[test]
    fn endpoint_hijack_checks_view_overall_status_is_pass_when_all_pass() {
        assert_eq!(
            baseline_endpoint_hijack_pass_view().checks.overall_status(),
            "pass"
        );
    }

    #[test]
    fn endpoint_hijack_checks_view_overall_status_is_fail_per_slot() {
        // pin per-slot contract: fail any single field, overall flips to fail.
        // a future refactor that drops a slot from overall_status would trip
        // the matching tweak.
        let baseline = baseline_endpoint_hijack_pass_view().checks;
        for tweak in [
            |c: &mut LiveLinuxEndpointHijackChecksView| {
                c.baseline_runtime_secure = "fail".to_owned();
            },
            |c: &mut LiveLinuxEndpointHijackChecksView| {
                c.hijack_drives_fail_closed = "fail".to_owned();
            },
            |c: &mut LiveLinuxEndpointHijackChecksView| {
                c.restricted_safe_mode_engaged = "fail".to_owned();
            },
            |c: &mut LiveLinuxEndpointHijackChecksView| {
                c.netcheck_reports_fail_closed = "fail".to_owned();
            },
            |c: &mut LiveLinuxEndpointHijackChecksView| {
                c.rogue_endpoint_not_adopted = "fail".to_owned();
            },
            |c: &mut LiveLinuxEndpointHijackChecksView| {
                c.recovery_restores_secure_runtime = "fail".to_owned();
            },
            |c: &mut LiveLinuxEndpointHijackChecksView| {
                c.recovery_keeps_rogue_endpoint_rejected = "fail".to_owned();
            },
        ] {
            let mut checks = baseline.clone();
            tweak(&mut checks);
            assert_eq!(checks.overall_status(), "fail");
        }
    }

    #[test]
    fn endpoint_hijack_view_rejects_missing_required_field() {
        let mut value =
            serde_json::to_value(baseline_endpoint_hijack_pass_view()).expect("to_value");
        value
            .as_object_mut()
            .expect("object")
            .remove("rogue_endpoint_ip");
        let err = serde_json::from_value::<LiveLinuxEndpointHijackReportView>(value)
            .expect_err("missing rogue_endpoint_ip must fail closed at the typed boundary");
        assert!(
            err.to_string().contains("rogue_endpoint_ip"),
            "error names missing field: {err}"
        );
    }

    #[test]
    fn endpoint_hijack_view_rejects_wrong_type_for_captured_at_unix() {
        let mut value =
            serde_json::to_value(baseline_endpoint_hijack_pass_view()).expect("to_value");
        value.as_object_mut().expect("object").insert(
            "captured_at_unix".to_owned(),
            Value::String("nope".to_owned()),
        );
        let err = serde_json::from_value::<LiveLinuxEndpointHijackReportView>(value)
            .expect_err("string captured_at_unix must fail closed at the typed boundary");
        let message = err.to_string();
        assert!(
            message.contains("u64"),
            "error references the u64 expected type: {message}"
        );
    }

    #[test]
    fn endpoint_hijack_writer_emits_typed_shape_parseable_by_view() {
        let report_path = temp_path("endpoint-hijack-shape-parse");
        let status = execute_ops_write_live_linux_endpoint_hijack_report(
            WriteLiveLinuxEndpointHijackReportConfig {
                report_path: report_path.clone(),
                rogue_endpoint_ip: "192.168.18.77".to_owned(),
                baseline_status: "state=ExitActive restricted_safe_mode=false".to_owned(),
                baseline_netcheck: "path_mode=direct_active".to_owned(),
                baseline_endpoints: "peer-a=192.168.18.51:51820".to_owned(),
                status_after_hijack:
                    "state=FailClosed bootstrap_error=auto-tunnel signature verification failed restricted_safe_mode=true"
                        .to_owned(),
                netcheck_after_hijack: "path_mode=fail_closed".to_owned(),
                endpoints_after_hijack: "peer-a=192.168.18.51:51820".to_owned(),
                status_after_recovery: "state=ExitActive restricted_safe_mode=false".to_owned(),
                endpoints_after_recovery: "peer-a=192.168.18.51:51820".to_owned(),
                endpoint_source: "kernel_wg".to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        assert_eq!(status, "pass");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        let parsed: LiveLinuxEndpointHijackReportView =
            serde_json::from_str(&body).expect("typed parse of writer output");
        assert_eq!(parsed.phase, "phase10");
        assert_eq!(parsed.mode, "live_linux_endpoint_hijack");
        assert_eq!(parsed.rogue_endpoint_ip, "192.168.18.77");
        assert_eq!(parsed.checks.overall_status(), parsed.status.as_str());
        assert_eq!(
            parsed.evidence.endpoints_after_hijack,
            parsed.evidence.baseline_endpoints
        );
        let _ = fs::remove_file(report_path.as_path());
    }

    #[test]
    fn real_wireguard_exitnode_report_marks_fail_when_dns_down_check_fails() {
        let report_path = temp_path("real-wireguard-exitnode-report");
        let status = execute_ops_write_real_wireguard_exitnode_e2e_report(
            WriteRealWireguardExitnodeE2eReportConfig {
                report_path: report_path.clone(),
                exit_status: "pass".to_owned(),
                lan_off_status: "pass".to_owned(),
                lan_on_status: "pass".to_owned(),
                dns_up_status: "pass".to_owned(),
                kill_switch_status: "pass".to_owned(),
                dns_down_status: "fail".to_owned(),
                environment: "lab-netns".to_owned(),
                captured_at_utc: "2026-03-21T12:00:00Z".to_owned(),
                captured_at_unix: 1_772_990_400,
            },
        )
        .expect("write report");
        assert_eq!(status, "fail");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        assert!(body.contains("\"mode\": \"real_netns_wireguard\""));
        assert!(body.contains("\"dns_fail_close_when_tunnel_down\": \"fail\""));
        let _ = fs::remove_file(report_path.as_path());
    }

    fn baseline_real_wireguard_exitnode_pass_view() -> RealWireguardExitnodeE2eReportView {
        RealWireguardExitnodeE2eReportView {
            phase: "phase10".to_owned(),
            mode: "real_netns_wireguard".to_owned(),
            evidence_mode: "measured".to_owned(),
            environment: "lab-netns".to_owned(),
            captured_at: "2026-03-21T12:00:00Z".to_owned(),
            captured_at_unix: 1_772_990_400,
            status: "pass".to_owned(),
            checks: RealWireguardExitnodeE2eChecksView {
                exit_node_routing: "pass".to_owned(),
                lan_toggle_off_blocks: "pass".to_owned(),
                lan_toggle_on_allows: "pass".to_owned(),
                dns_reaches_protected_path_when_tunnel_up: "pass".to_owned(),
                kill_switch_blocks_egress_when_tunnel_down: "pass".to_owned(),
                dns_fail_close_when_tunnel_down: "pass".to_owned(),
            },
        }
    }

    #[test]
    fn real_wireguard_exitnode_view_round_trips_through_serde() {
        let view = baseline_real_wireguard_exitnode_pass_view();
        let serialized = serde_json::to_string(&view).expect("serialize");
        let parsed: RealWireguardExitnodeE2eReportView =
            serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed, view);
    }

    #[test]
    fn real_wireguard_exitnode_checks_view_overall_status_is_pass_when_all_pass() {
        assert_eq!(
            baseline_real_wireguard_exitnode_pass_view()
                .checks
                .overall_status(),
            "pass"
        );
    }

    #[test]
    fn real_wireguard_exitnode_checks_view_overall_status_is_fail_per_slot() {
        let baseline = baseline_real_wireguard_exitnode_pass_view().checks;
        for tweak in [
            |c: &mut RealWireguardExitnodeE2eChecksView| c.exit_node_routing = "fail".to_owned(),
            |c: &mut RealWireguardExitnodeE2eChecksView| {
                c.lan_toggle_off_blocks = "fail".to_owned();
            },
            |c: &mut RealWireguardExitnodeE2eChecksView| c.lan_toggle_on_allows = "fail".to_owned(),
            |c: &mut RealWireguardExitnodeE2eChecksView| {
                c.dns_reaches_protected_path_when_tunnel_up = "fail".to_owned();
            },
            |c: &mut RealWireguardExitnodeE2eChecksView| {
                c.kill_switch_blocks_egress_when_tunnel_down = "fail".to_owned();
            },
            |c: &mut RealWireguardExitnodeE2eChecksView| {
                c.dns_fail_close_when_tunnel_down = "fail".to_owned();
            },
        ] {
            let mut checks = baseline.clone();
            tweak(&mut checks);
            assert_eq!(checks.overall_status(), "fail");
        }
    }

    #[test]
    fn real_wireguard_exitnode_view_rejects_missing_required_field() {
        let mut value =
            serde_json::to_value(baseline_real_wireguard_exitnode_pass_view()).expect("to_value");
        value.as_object_mut().expect("object").remove("environment");
        let err = serde_json::from_value::<RealWireguardExitnodeE2eReportView>(value)
            .expect_err("missing environment must fail closed at the typed boundary");
        assert!(
            err.to_string().contains("environment"),
            "error names missing field: {err}"
        );
    }

    #[test]
    fn real_wireguard_exitnode_writer_defaults_environment_when_empty() {
        let report_path = temp_path("real-wireguard-exitnode-env-default");
        let _ = execute_ops_write_real_wireguard_exitnode_e2e_report(
            WriteRealWireguardExitnodeE2eReportConfig {
                report_path: report_path.clone(),
                exit_status: "pass".to_owned(),
                lan_off_status: "pass".to_owned(),
                lan_on_status: "pass".to_owned(),
                dns_up_status: "pass".to_owned(),
                kill_switch_status: "pass".to_owned(),
                dns_down_status: "pass".to_owned(),
                // empty environment exercises the default lab-netns fallback;
                // pin it through the typed view so a future schema bump that
                // drops the default trips this test.
                environment: "   ".to_owned(),
                captured_at_utc: "2026-03-21T12:00:00Z".to_owned(),
                captured_at_unix: 1_772_990_400,
            },
        )
        .expect("write report");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        let parsed: RealWireguardExitnodeE2eReportView =
            serde_json::from_str(&body).expect("typed parse");
        assert_eq!(parsed.environment, "lab-netns");
        assert_eq!(parsed.status, "pass");
        assert_eq!(parsed.checks.overall_status(), "pass");
        let _ = fs::remove_file(report_path.as_path());
    }

    fn baseline_real_wireguard_no_leak_under_load_pass_view()
    -> RealWireguardNoLeakUnderLoadReportView {
        RealWireguardNoLeakUnderLoadReportView {
            phase: "phase10".to_owned(),
            mode: "real_netns_no_leak_under_load".to_owned(),
            evidence_mode: "measured".to_owned(),
            environment: "lab-netns".to_owned(),
            captured_at: "2026-03-21T12:00:00Z".to_owned(),
            captured_at_unix: 1_772_990_400,
            status: "pass".to_owned(),
            checks: RealWireguardNoLeakUnderLoadChecksView {
                tunnel_up_connectivity: "pass".to_owned(),
                load_ping_success: "pass".to_owned(),
                tunnel_transport_observed_under_load: "pass".to_owned(),
                no_underlay_cleartext_during_load: "pass".to_owned(),
                tunnel_down_fail_closed: "pass".to_owned(),
                no_underlay_cleartext_after_tunnel_down: "pass".to_owned(),
            },
            metrics: RealWireguardNoLeakUnderLoadMetricsView {
                load_tunnel_packets: 12,
                load_cleartext_packets: 0,
                down_cleartext_packets: 0,
            },
            source_artifacts: vec!["/tmp/load.pcap".to_owned(), "/tmp/down.pcap".to_owned()],
        }
    }

    #[test]
    fn real_wireguard_no_leak_under_load_view_round_trips_through_serde() {
        let view = baseline_real_wireguard_no_leak_under_load_pass_view();
        let serialized = serde_json::to_string(&view).expect("serialize");
        let parsed: RealWireguardNoLeakUnderLoadReportView =
            serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed, view);
    }

    #[test]
    fn real_wireguard_no_leak_under_load_checks_view_overall_status_is_pass_when_all_pass() {
        assert_eq!(
            baseline_real_wireguard_no_leak_under_load_pass_view()
                .checks
                .overall_status(),
            "pass"
        );
    }

    #[test]
    fn real_wireguard_no_leak_under_load_checks_view_overall_status_is_fail_per_slot() {
        let baseline = baseline_real_wireguard_no_leak_under_load_pass_view().checks;
        for tweak in [
            |c: &mut RealWireguardNoLeakUnderLoadChecksView| {
                c.tunnel_up_connectivity = "fail".to_owned();
            },
            |c: &mut RealWireguardNoLeakUnderLoadChecksView| {
                c.load_ping_success = "fail".to_owned();
            },
            |c: &mut RealWireguardNoLeakUnderLoadChecksView| {
                c.tunnel_transport_observed_under_load = "fail".to_owned();
            },
            |c: &mut RealWireguardNoLeakUnderLoadChecksView| {
                c.no_underlay_cleartext_during_load = "fail".to_owned();
            },
            |c: &mut RealWireguardNoLeakUnderLoadChecksView| {
                c.tunnel_down_fail_closed = "fail".to_owned();
            },
            |c: &mut RealWireguardNoLeakUnderLoadChecksView| {
                c.no_underlay_cleartext_after_tunnel_down = "fail".to_owned();
            },
        ] {
            let mut checks = baseline.clone();
            tweak(&mut checks);
            assert_eq!(checks.overall_status(), "fail");
        }
    }

    #[test]
    fn real_wireguard_no_leak_under_load_view_rejects_missing_required_field() {
        let mut value =
            serde_json::to_value(baseline_real_wireguard_no_leak_under_load_pass_view())
                .expect("to_value");
        value.as_object_mut().expect("object").remove("metrics");
        let err = serde_json::from_value::<RealWireguardNoLeakUnderLoadReportView>(value)
            .expect_err("missing metrics must fail closed at the typed boundary");
        assert!(
            err.to_string().contains("metrics"),
            "error names missing field: {err}"
        );
    }

    #[test]
    fn real_wireguard_no_leak_under_load_view_rejects_wrong_type_for_metrics_count() {
        let mut value =
            serde_json::to_value(baseline_real_wireguard_no_leak_under_load_pass_view())
                .expect("to_value");
        let metrics = value
            .get_mut("metrics")
            .and_then(Value::as_object_mut)
            .expect("metrics object");
        metrics.insert(
            "load_tunnel_packets".to_owned(),
            Value::String("twelve".to_owned()),
        );
        let err = serde_json::from_value::<RealWireguardNoLeakUnderLoadReportView>(value)
            .expect_err("string load_tunnel_packets must fail closed at the typed boundary");
        let message = err.to_string();
        assert!(
            message.contains("u64"),
            "error references the u64 expected type: {message}"
        );
    }

    #[test]
    fn real_wireguard_no_leak_under_load_view_rejects_unsupported_source_artifact_type() {
        let mut value =
            serde_json::to_value(baseline_real_wireguard_no_leak_under_load_pass_view())
                .expect("to_value");
        // numeric source_artifact would silently parse as Value::Number — but
        // the typed view pins Vec<String>, so this must fail closed.
        value.as_object_mut().expect("object").insert(
            "source_artifacts".to_owned(),
            serde_json::json!([42, "/tmp/down.pcap"]),
        );
        let err = serde_json::from_value::<RealWireguardNoLeakUnderLoadReportView>(value)
            .expect_err("numeric source_artifacts entry must fail closed at the typed boundary");
        let message = err.to_string();
        assert!(
            message.contains("string"),
            "error references the string expected type: {message}"
        );
    }

    #[test]
    fn no_leak_packet_counters_detect_expected_patterns() {
        let load_lines = vec![
            "IP 172.16.10.2.12345 > 172.16.10.1.51820: UDP, length 64".to_owned(),
            "IP 172.16.10.2.44444 > 198.18.0.1.53: UDP, length 32".to_owned(),
        ];
        let down_lines = vec![
            "IP 172.16.10.2.55555 > 198.18.0.1.53: UDP, length 32".to_owned(),
            "IP 172.16.10.2.66666 > 172.16.10.1.51820: UDP, length 64".to_owned(),
        ];
        assert_eq!(count_no_leak_tunnel_packets(&load_lines), 1);
        assert_eq!(count_no_leak_cleartext_packets(&load_lines), 1);
        assert_eq!(count_no_leak_cleartext_packets(&down_lines), 1);
    }

    #[test]
    fn signed_state_tamper_report_marks_pass_when_all_checks_pass() {
        let report_path = temp_path("signed-state-tamper-report");
        let status = execute_ops_write_active_network_signed_state_tamper_report(
            WriteActiveNetworkSignedStateTamperReportConfig {
                report_path: report_path.clone(),
                baseline_status: "pass".to_owned(),
                tamper_reject_status: "pass".to_owned(),
                fail_closed_status: "pass".to_owned(),
                netcheck_fail_closed_status: "pass".to_owned(),
                recovery_status: "pass".to_owned(),
                exit_host: "192.168.18.49".to_owned(),
                client_host: "192.168.18.50".to_owned(),
                status_after_tamper: "state=FailClosed".to_owned(),
                netcheck_after_tamper: "path_mode=fail_closed".to_owned(),
                status_after_recovery: "state=ExitActive".to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        assert_eq!(status, "pass");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        assert!(body.contains("\"mode\": \"active_network_signed_state_tamper\""));
        assert!(body.contains("\"status\": \"pass\""));
        let _ = fs::remove_file(report_path.as_path());
    }

    fn baseline_active_network_signed_state_tamper_pass_view()
    -> ActiveNetworkSignedStateTamperReportView {
        ActiveNetworkSignedStateTamperReportView {
            phase: "phase10".to_owned(),
            mode: "active_network_signed_state_tamper".to_owned(),
            evidence_mode: "measured".to_owned(),
            captured_at: "2026-03-21T10:00:00Z".to_owned(),
            captured_at_unix: 1_772_983_200,
            status: "pass".to_owned(),
            hosts: ActiveNetworkSignedStateTamperHostsView {
                exit_host: "192.168.18.49".to_owned(),
                client_host: "192.168.18.50".to_owned(),
            },
            checks: ActiveNetworkSignedStateTamperChecksView {
                baseline_two_node_e2e: "pass".to_owned(),
                tampered_signed_assignment_rejected: "pass".to_owned(),
                fail_closed_engaged: "pass".to_owned(),
                netcheck_reports_fail_closed: "pass".to_owned(),
                recovery_restored_secure_runtime: "pass".to_owned(),
            },
            evidence: ActiveNetworkSignedStateTamperEvidenceView {
                status_after_tamper: "state=FailClosed".to_owned(),
                netcheck_after_tamper: "path_mode=fail_closed".to_owned(),
                status_after_recovery: "state=ExitActive".to_owned(),
            },
        }
    }

    #[test]
    fn active_network_signed_state_tamper_view_round_trips_through_serde() {
        let view = baseline_active_network_signed_state_tamper_pass_view();
        let serialized = serde_json::to_string(&view).expect("serialize");
        let parsed: ActiveNetworkSignedStateTamperReportView =
            serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed, view);
    }

    #[test]
    fn active_network_signed_state_tamper_checks_view_overall_status_is_pass_when_all_pass() {
        assert_eq!(
            baseline_active_network_signed_state_tamper_pass_view()
                .checks
                .overall_status(),
            "pass"
        );
    }

    #[test]
    fn active_network_signed_state_tamper_checks_view_overall_status_is_fail_per_slot() {
        let baseline = baseline_active_network_signed_state_tamper_pass_view().checks;
        for tweak in [
            |c: &mut ActiveNetworkSignedStateTamperChecksView| {
                c.baseline_two_node_e2e = "fail".to_owned();
            },
            |c: &mut ActiveNetworkSignedStateTamperChecksView| {
                c.tampered_signed_assignment_rejected = "fail".to_owned();
            },
            |c: &mut ActiveNetworkSignedStateTamperChecksView| {
                c.fail_closed_engaged = "fail".to_owned();
            },
            |c: &mut ActiveNetworkSignedStateTamperChecksView| {
                c.netcheck_reports_fail_closed = "fail".to_owned();
            },
            |c: &mut ActiveNetworkSignedStateTamperChecksView| {
                c.recovery_restored_secure_runtime = "fail".to_owned();
            },
        ] {
            let mut checks = baseline.clone();
            tweak(&mut checks);
            assert_eq!(checks.overall_status(), "fail");
        }
    }

    #[test]
    fn active_network_signed_state_tamper_view_rejects_missing_hosts_block() {
        let mut value =
            serde_json::to_value(baseline_active_network_signed_state_tamper_pass_view())
                .expect("to_value");
        value.as_object_mut().expect("object").remove("hosts");
        let err = serde_json::from_value::<ActiveNetworkSignedStateTamperReportView>(value)
            .expect_err("missing hosts must fail closed at the typed boundary");
        assert!(
            err.to_string().contains("hosts"),
            "error names missing field: {err}"
        );
    }

    #[test]
    fn active_network_signed_state_tamper_view_rejects_wrong_type_for_client_host() {
        let mut value =
            serde_json::to_value(baseline_active_network_signed_state_tamper_pass_view())
                .expect("to_value");
        let hosts = value
            .get_mut("hosts")
            .and_then(Value::as_object_mut)
            .expect("hosts object");
        hosts.insert("client_host".to_owned(), Value::Bool(true));
        let err = serde_json::from_value::<ActiveNetworkSignedStateTamperReportView>(value)
            .expect_err("bool client_host must fail closed at the typed boundary");
        let message = err.to_string();
        assert!(
            message.contains("string"),
            "error references the string expected type: {message}"
        );
    }

    #[test]
    fn active_network_signed_state_tamper_writer_emits_typed_shape_parseable_by_view() {
        let report_path = temp_path("signed-state-tamper-shape-parse");
        let _ = execute_ops_write_active_network_signed_state_tamper_report(
            WriteActiveNetworkSignedStateTamperReportConfig {
                report_path: report_path.clone(),
                baseline_status: "pass".to_owned(),
                tamper_reject_status: "pass".to_owned(),
                fail_closed_status: "pass".to_owned(),
                netcheck_fail_closed_status: "pass".to_owned(),
                recovery_status: "pass".to_owned(),
                exit_host: "10.0.0.49".to_owned(),
                client_host: "10.0.0.50".to_owned(),
                status_after_tamper: "state=FailClosed".to_owned(),
                netcheck_after_tamper: "path_mode=fail_closed".to_owned(),
                status_after_recovery: "state=ExitActive".to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        let parsed: ActiveNetworkSignedStateTamperReportView =
            serde_json::from_str(&body).expect("typed parse");
        assert_eq!(parsed.hosts.exit_host, "10.0.0.49");
        assert_eq!(parsed.hosts.client_host, "10.0.0.50");
        assert_eq!(parsed.status, "pass");
        assert_eq!(parsed.checks.overall_status(), "pass");
        let _ = fs::remove_file(report_path.as_path());
    }

    #[test]
    fn rogue_path_hijack_report_marks_fail_when_endpoint_check_fails() {
        let report_path = temp_path("rogue-path-hijack-report");
        let status = execute_ops_write_active_network_rogue_path_hijack_report(
            WriteActiveNetworkRoguePathHijackReportConfig {
                report_path: report_path.clone(),
                baseline_status: "pass".to_owned(),
                hijack_reject_status: "pass".to_owned(),
                fail_closed_status: "pass".to_owned(),
                netcheck_fail_closed_status: "pass".to_owned(),
                no_rogue_endpoint_status: "fail".to_owned(),
                recovery_status: "pass".to_owned(),
                recovery_endpoint_status: "pass".to_owned(),
                rogue_endpoint_ip: "203.0.113.10".to_owned(),
                exit_host: "192.168.18.49".to_owned(),
                client_host: "192.168.18.50".to_owned(),
                endpoints_before: "peer-a=192.168.18.49:51820".to_owned(),
                endpoints_after_hijack: "peer-a=203.0.113.10:51820".to_owned(),
                endpoints_after_recovery: "peer-a=192.168.18.49:51820".to_owned(),
                status_after_hijack: "state=FailClosed".to_owned(),
                netcheck_after_hijack: "path_mode=fail_closed".to_owned(),
                status_after_recovery: "state=ExitActive".to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        assert_eq!(status, "fail");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        assert!(body.contains("\"mode\": \"active_network_rogue_path_hijack\""));
        assert!(body.contains("\"rogue_endpoint_not_adopted\": \"fail\""));
        let _ = fs::remove_file(report_path.as_path());
    }

    fn baseline_active_network_rogue_path_hijack_pass_view()
    -> ActiveNetworkRoguePathHijackReportView {
        ActiveNetworkRoguePathHijackReportView {
            phase: "phase10".to_owned(),
            mode: "active_network_rogue_path_hijack".to_owned(),
            evidence_mode: "measured".to_owned(),
            captured_at: "2026-03-21T10:00:00Z".to_owned(),
            captured_at_unix: 1_772_983_200,
            status: "pass".to_owned(),
            hosts: ActiveNetworkRoguePathHijackHostsView {
                exit_host: "192.168.18.49".to_owned(),
                client_host: "192.168.18.50".to_owned(),
            },
            rogue_endpoint_ip: "203.0.113.10".to_owned(),
            checks: ActiveNetworkRoguePathHijackChecksView {
                baseline_two_node_e2e: "pass".to_owned(),
                forged_endpoint_assignment_rejected: "pass".to_owned(),
                fail_closed_engaged: "pass".to_owned(),
                netcheck_reports_fail_closed: "pass".to_owned(),
                rogue_endpoint_not_adopted: "pass".to_owned(),
                recovery_restored_secure_runtime: "pass".to_owned(),
                recovery_keeps_rogue_endpoint_rejected: "pass".to_owned(),
            },
            evidence: ActiveNetworkRoguePathHijackEvidenceView {
                wg_endpoints_before: "peer-a=192.168.18.49:51820".to_owned(),
                wg_endpoints_after_hijack: "peer-a=192.168.18.49:51820".to_owned(),
                wg_endpoints_after_recovery: "peer-a=192.168.18.49:51820".to_owned(),
                status_after_hijack: "state=FailClosed".to_owned(),
                netcheck_after_hijack: "path_mode=fail_closed".to_owned(),
                status_after_recovery: "state=ExitActive".to_owned(),
            },
        }
    }

    #[test]
    fn active_network_rogue_path_hijack_view_round_trips_through_serde() {
        let view = baseline_active_network_rogue_path_hijack_pass_view();
        let serialized = serde_json::to_string(&view).expect("serialize");
        let parsed: ActiveNetworkRoguePathHijackReportView =
            serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed, view);
    }

    #[test]
    fn active_network_rogue_path_hijack_checks_view_overall_status_is_pass_when_all_pass() {
        assert_eq!(
            baseline_active_network_rogue_path_hijack_pass_view()
                .checks
                .overall_status(),
            "pass"
        );
    }

    #[test]
    fn active_network_rogue_path_hijack_checks_view_overall_status_is_fail_per_slot() {
        let baseline = baseline_active_network_rogue_path_hijack_pass_view().checks;
        for tweak in [
            |c: &mut ActiveNetworkRoguePathHijackChecksView| {
                c.baseline_two_node_e2e = "fail".to_owned();
            },
            |c: &mut ActiveNetworkRoguePathHijackChecksView| {
                c.forged_endpoint_assignment_rejected = "fail".to_owned();
            },
            |c: &mut ActiveNetworkRoguePathHijackChecksView| {
                c.fail_closed_engaged = "fail".to_owned();
            },
            |c: &mut ActiveNetworkRoguePathHijackChecksView| {
                c.netcheck_reports_fail_closed = "fail".to_owned();
            },
            |c: &mut ActiveNetworkRoguePathHijackChecksView| {
                c.rogue_endpoint_not_adopted = "fail".to_owned();
            },
            |c: &mut ActiveNetworkRoguePathHijackChecksView| {
                c.recovery_restored_secure_runtime = "fail".to_owned();
            },
            |c: &mut ActiveNetworkRoguePathHijackChecksView| {
                c.recovery_keeps_rogue_endpoint_rejected = "fail".to_owned();
            },
        ] {
            let mut checks = baseline.clone();
            tweak(&mut checks);
            assert_eq!(checks.overall_status(), "fail");
        }
    }

    #[test]
    fn active_network_rogue_path_hijack_view_rejects_missing_rogue_endpoint_ip() {
        let mut value = serde_json::to_value(baseline_active_network_rogue_path_hijack_pass_view())
            .expect("to_value");
        value
            .as_object_mut()
            .expect("object")
            .remove("rogue_endpoint_ip");
        let err = serde_json::from_value::<ActiveNetworkRoguePathHijackReportView>(value)
            .expect_err("missing rogue_endpoint_ip must fail closed at the typed boundary");
        assert!(
            err.to_string().contains("rogue_endpoint_ip"),
            "error names missing field: {err}"
        );
    }

    #[test]
    fn active_network_rogue_path_hijack_writer_emits_typed_shape_parseable_by_view() {
        let report_path = temp_path("rogue-path-hijack-shape-parse");
        let _ = execute_ops_write_active_network_rogue_path_hijack_report(
            WriteActiveNetworkRoguePathHijackReportConfig {
                report_path: report_path.clone(),
                baseline_status: "pass".to_owned(),
                hijack_reject_status: "pass".to_owned(),
                fail_closed_status: "pass".to_owned(),
                netcheck_fail_closed_status: "pass".to_owned(),
                no_rogue_endpoint_status: "pass".to_owned(),
                recovery_status: "pass".to_owned(),
                recovery_endpoint_status: "pass".to_owned(),
                rogue_endpoint_ip: "203.0.113.10".to_owned(),
                exit_host: "192.168.18.49".to_owned(),
                client_host: "192.168.18.50".to_owned(),
                endpoints_before: "peer-a=192.168.18.49:51820".to_owned(),
                endpoints_after_hijack: "peer-a=192.168.18.49:51820".to_owned(),
                endpoints_after_recovery: "peer-a=192.168.18.49:51820".to_owned(),
                status_after_hijack: "state=FailClosed".to_owned(),
                netcheck_after_hijack: "path_mode=fail_closed".to_owned(),
                status_after_recovery: "state=ExitActive".to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        let body = fs::read_to_string(report_path.as_path()).expect("read report");
        let parsed: ActiveNetworkRoguePathHijackReportView =
            serde_json::from_str(&body).expect("typed parse");
        assert_eq!(parsed.rogue_endpoint_ip, "203.0.113.10");
        assert_eq!(parsed.hosts.exit_host, "192.168.18.49");
        assert_eq!(parsed.hosts.client_host, "192.168.18.50");
        assert_eq!(parsed.checks.overall_status(), "pass");
        let _ = fs::remove_file(report_path.as_path());
    }

    #[test]
    fn live_lab_stage_artifact_index_writes_recursive_file_index() {
        let stage_dir = temp_path("stage-artifact-index");
        let nested_dir = stage_dir.join("nested");
        fs::create_dir_all(&nested_dir).expect("nested dir");
        fs::write(stage_dir.join("alpha.txt"), "alpha").expect("alpha write");
        fs::write(nested_dir.join("beta.txt"), "beta").expect("beta write");
        fs::write(stage_dir.join("artifact_index.json"), "stale output").expect("stale write");

        let output = stage_dir.join("artifact_index.json");
        execute_ops_write_live_lab_stage_artifact_index(WriteLiveLabStageArtifactIndexConfig {
            stage_name: "cross_network_direct_remote_exit".to_owned(),
            stage_dir: stage_dir.clone(),
            output: output.clone(),
        })
        .expect("artifact index should write");

        let payload: Value =
            serde_json::from_str(&fs::read_to_string(output.as_path()).expect("artifact json"))
                .expect("artifact json parses");
        assert_eq!(
            payload.get("mode").and_then(Value::as_str),
            Some("live_lab_stage_artifact_index")
        );
        assert_eq!(payload.get("file_count").and_then(Value::as_u64), Some(2));
        let files = payload
            .get("files")
            .and_then(Value::as_array)
            .expect("files array");
        assert_eq!(files.len(), 2);
        let relative_paths = files
            .iter()
            .filter_map(|entry| entry.get("relative_path").and_then(Value::as_str))
            .collect::<Vec<_>>();
        assert!(relative_paths.contains(&"alpha.txt"));
        assert!(relative_paths.contains(&"nested/beta.txt"));

        let _ = fs::remove_dir_all(stage_dir);
    }

    #[test]
    fn validate_cross_network_forensics_bundle_accepts_complete_bundle() {
        let stage_dir = temp_path("bundle-validation-pass");
        let node_dir = stage_dir.join("client");
        fs::create_dir_all(&node_dir).expect("node dir");
        fs::create_dir_all(stage_dir.join("nested")).expect("nested dir");
        fs::write(stage_dir.join("manifest.json"), r#"{"schema_version":1,"mode":"cross_network_failure_forensics","stage":"cross_network_direct_remote_exit","collected_at_utc":"2026-04-08T10:00:00Z","bundle_dir":"PLACEHOLDER","nodes":[{"label":"client","files":["client/service_snapshot.txt"]}]}"#).expect("manifest write");
        fs::write(
            stage_dir.join("route_matrix.txt"),
            "route_matrix_status=pass\n",
        )
        .expect("route matrix");
        fs::write(
            stage_dir.join("cluster_snapshot.txt"),
            "cluster_snapshot_status=pass\n",
        )
        .expect("cluster snapshot");

        for file_name in super::expected_forensics_node_files() {
            fs::write(node_dir.join(file_name), format!("{file_name}\n")).expect("node artifact");
        }

        let manifest_path = stage_dir.join("manifest.json");
        let manifest_body = fs::read_to_string(manifest_path.as_path()).expect("manifest read");
        let stage_dir_text = stage_dir.display().to_string();
        let manifest_body = manifest_body.replace("PLACEHOLDER", stage_dir_text.as_str());
        fs::write(manifest_path.as_path(), manifest_body).expect("manifest rewrite");

        fs::write(
            stage_dir.join("nodes.tsv"),
            "client\tdebian@client\tclient-1\tclient\n",
        )
        .expect("nodes write");

        let output = stage_dir.join("bundle_validation.json");
        execute_ops_validate_cross_network_forensics_bundle(
            ValidateCrossNetworkForensicsBundleConfig {
                nodes_tsv: stage_dir.join("nodes.tsv"),
                stage_name: "cross_network_direct_remote_exit".to_owned(),
                stage_dir: stage_dir.clone(),
                output: output.clone(),
            },
        )
        .expect("bundle validation should pass");

        let payload: Value =
            serde_json::from_str(&fs::read_to_string(output.as_path()).expect("validation json"))
                .expect("validation json parses");
        assert_eq!(
            payload.get("bundle_status").and_then(Value::as_str),
            Some("pass")
        );
        assert_eq!(
            payload.get("missing_file_count").and_then(Value::as_u64),
            Some(0)
        );
        assert_eq!(
            payload.get("empty_file_count").and_then(Value::as_u64),
            Some(0)
        );

        let _ = fs::remove_dir_all(stage_dir);
    }

    #[test]
    fn validate_cross_network_forensics_bundle_rejects_missing_artifacts() {
        let stage_dir = temp_path("bundle-validation-fail");
        let node_dir = stage_dir.join("client");
        fs::create_dir_all(&node_dir).expect("node dir");
        fs::write(
            stage_dir.join("manifest.json"),
            r#"{"schema_version":1,"mode":"cross_network_failure_forensics","stage":"cross_network_direct_remote_exit","collected_at_utc":"2026-04-08T10:00:00Z","bundle_dir":"PLACEHOLDER","nodes":[{"label":"client","files":["client/service_snapshot.txt"]}]}"#,
        )
        .expect("manifest write");
        fs::write(
            stage_dir.join("route_matrix.txt"),
            "route_matrix_status=pass\n",
        )
        .expect("route matrix");
        fs::write(
            stage_dir.join("cluster_snapshot.txt"),
            "cluster_snapshot_status=pass\n",
        )
        .expect("cluster snapshot");
        for file_name in super::expected_forensics_node_files() {
            if *file_name == "socket_snapshot.txt" {
                continue;
            }
            fs::write(node_dir.join(file_name), format!("{file_name}\n")).expect("node artifact");
        }

        let manifest_path = stage_dir.join("manifest.json");
        let manifest_body = fs::read_to_string(manifest_path.as_path()).expect("manifest read");
        let stage_dir_text = stage_dir.display().to_string();
        let manifest_body = manifest_body.replace("PLACEHOLDER", stage_dir_text.as_str());
        fs::write(manifest_path.as_path(), manifest_body).expect("manifest rewrite");

        fs::write(
            stage_dir.join("nodes.tsv"),
            "client\tdebian@client\tclient-1\tclient\n",
        )
        .expect("nodes write");

        let output = stage_dir.join("bundle_validation.json");
        let err = execute_ops_validate_cross_network_forensics_bundle(
            ValidateCrossNetworkForensicsBundleConfig {
                nodes_tsv: stage_dir.join("nodes.tsv"),
                stage_name: "cross_network_direct_remote_exit".to_owned(),
                stage_dir: stage_dir.clone(),
                output: output.clone(),
            },
        )
        .expect_err("bundle validation should fail");
        assert!(err.contains("bundle validation failed"));

        let payload: Value =
            serde_json::from_str(&fs::read_to_string(output.as_path()).expect("validation json"))
                .expect("validation json parses");
        assert_eq!(
            payload.get("bundle_status").and_then(Value::as_str),
            Some("fail")
        );
        assert!(
            payload
                .get("missing_file_count")
                .and_then(Value::as_u64)
                .unwrap_or_default()
                > 0
        );

        let _ = fs::remove_dir_all(stage_dir);
    }

    use super::{baseline_status_is_fail_closed, clip_status_for_log, status_state_token};

    /// REAL healthy client status shape, katana-xnet-1280
    /// cross_network_controller_switch.log:380 (one key=value line; posture
    /// token among the fields).
    const REAL_HEALTHY_NODE_STATUS: &str = "node_id=katana-client-1-bootstrap node_role=client state=ExitActive generation=1 exit_node=katana-exit-1-bootstrap exit_node_addr=10.10.0.3";

    /// REAL fail-closed client status shape, katana-xnet-1280
    /// cross_network_failback_roaming.log:400 (entry guest; reconciled route
    /// refused, posture FailClosed on the same key=value line shape).
    const REAL_FAIL_CLOSED_NODE_STATUS: &str = "node_id=katana-entry-1-bootstrap node_role=entry state=FailClosed generation=2 restriction_mode=Permanent bootstrap_error=reconcile failure threshold exceeded: 54";

    #[test]
    fn the_state_token_comes_from_the_first_line_of_real_captures() {
        assert_eq!(
            status_state_token(REAL_HEALTHY_NODE_STATUS),
            Some("ExitActive")
        );
        assert_eq!(
            status_state_token(REAL_FAIL_CLOSED_NODE_STATUS),
            Some("FailClosed")
        );
        // A transport error line has no posture token at all.
        assert_eq!(
            status_state_token("bash: rustynet: command not found"),
            None
        );
        assert_eq!(status_state_token(""), None);
        // A bare `state=` with no value is unparseable, not a posture.
        assert_eq!(status_state_token("state= node_id=x"), None);
    }

    #[test]
    fn the_baseline_verdict_reads_real_postures_and_fails_closed_on_ambiguity() {
        // REAL shapes.
        assert!(!baseline_status_is_fail_closed(REAL_HEALTHY_NODE_STATUS));
        assert!(baseline_status_is_fail_closed(REAL_FAIL_CLOSED_NODE_STATUS));
        // Ambiguity counts as fail-closed: empty, error line, bare state=,
        // and prose-only captures (even ones that mention the posture word).
        assert!(baseline_status_is_fail_closed(""));
        assert!(baseline_status_is_fail_closed("ssh: connect refused"));
        assert!(baseline_status_is_fail_closed("state= node_id=x"));
        assert!(baseline_status_is_fail_closed(
            "note: a previous run saw state=FailClosed on another guest"
        ));
        // Prose elsewhere in the capture does not flip a healthy posture.
        assert!(!baseline_status_is_fail_closed(&format!(
            "{REAL_HEALTHY_NODE_STATUS}\nnote: a previous run saw state=FailClosed on another guest"
        )));
    }

    #[test]
    fn clip_status_for_log_redacts_real_key_material_and_bounds_lines() {
        // REAL verifier transport from katana-xnet-1280
        // cross_network_relay_remote_exit.log:187-190 plus a healthy status.
        let real_transport = "NGRkNDI2ZGQ2NTE5MDIxNzljMjdlMmZmM2RkMjJkZGVjZmU5MjI0MDkxZDU2NWQyMDFmY2E0Y2RjNzY4MTY0Mwo=";
        let clipped = clip_status_for_log(&format!("{REAL_HEALTHY_NODE_STATUS}\n{real_transport}"));
        assert!(clipped.contains("state=ExitActive"));
        assert!(
            clipped.contains("[key-like-material-clipped]"),
            "the 100+ char base64 transport must be redacted"
        );
        assert!(
            !clipped.contains("NGRkNDI2ZGQ"),
            "raw verifier must not appear"
        );
        // Hex-shaped key runs of 40+ are redacted too; the REAL raw verifier
        // is 64 hex chars.
        let hex_clip = clip_status_for_loop_fixture();
        assert!(hex_clip.contains("[key-like-material-clipped]"));
        assert!(
            !hex_clip.contains("4dd426dd6519"),
            "raw hex must not appear"
        );
        // Line bound: a 1000-char plain prose line is cut with a marker (a
        // single 1000-char alnum run would be key-like and redacted instead).
        let long_line = "word ".repeat(200);
        let clipped_line = clip_status_for_log(&long_line);
        assert!(clipped_line.contains("..."));
        assert!(clipped_line.len() < 400);
    }

    fn clip_status_for_loop_fixture() -> String {
        clip_status_for_log(&format!(
            "pub {}",
            "4dd426dd651902179c27e2ff3dd22ddecfe9224091d565d201fca4cdc7681643"
        ))
    }
}

#[cfg(test)]
mod typed_parser_tests {
    use super::{
        CrossNetworkForensicsBundleValidationView, CrossNetworkForensicsManifestView,
        CrossNetworkForensicsNodeReportView, LiveLabOrchestratorNoLeakReportView,
        LiveLabRunSummaryView, RunSummaryNodeView, RunSummaryStageView, RunSummaryWorkerView,
        is_plaintext_no_leak_report,
    };
    use serde_json::{Value, json};

    fn clean_payload() -> Value {
        json!({
            "phase": "phase10",
            "mode": "real_netns_no_leak_under_load",
            "evidence_mode": "measured",
            "environment": "lab-netns",
            "captured_at": "2026-05-16T12:00:00Z",
            "captured_at_unix": 1_779_148_800_u64,
            "status": "pass",
            "checks": {
                "tunnel_up_connectivity": "pass",
                "load_ping_success": "pass",
                "tunnel_transport_observed_under_load": "pass",
                "no_underlay_cleartext_during_load": "pass",
                "tunnel_down_fail_closed": "pass",
                "no_underlay_cleartext_after_tunnel_down": "pass",
            },
            "metrics": {
                "load_tunnel_packets": 1_u64,
                "load_cleartext_packets": 0_u64,
                "down_cleartext_packets": 0_u64,
            },
            "source_artifacts": ["/tmp/load.pcap", "/tmp/down.pcap"],
        })
    }

    #[test]
    fn no_leak_report_view_parses_clean_fixture() {
        let view: LiveLabOrchestratorNoLeakReportView =
            serde_json::from_value(clean_payload()).expect("clean parse");
        assert_eq!(view.status, "pass");
        assert_eq!(view.checks.len(), 6);
        assert_eq!(
            view.checks
                .get("tunnel_up_connectivity")
                .and_then(Value::as_str),
            Some("pass")
        );
        // Unknown top-level fields ride through `extra`.
        assert_eq!(
            view.extra.get("phase").and_then(Value::as_str),
            Some("phase10")
        );
        assert_eq!(
            view.extra.get("mode").and_then(Value::as_str),
            Some("real_netns_no_leak_under_load")
        );
        assert!(view.extra.contains_key("metrics"));
        assert!(view.extra.contains_key("source_artifacts"));
        // The typed fields must NOT also appear under `extra` (serde
        // strips them before the flatten happens).
        assert!(!view.extra.contains_key("status"));
        assert!(!view.extra.contains_key("checks"));
    }

    #[test]
    fn no_leak_report_view_rejects_missing_status() {
        let mut payload = clean_payload();
        payload.as_object_mut().unwrap().remove("status");
        let err =
            serde_json::from_value::<LiveLabOrchestratorNoLeakReportView>(payload).unwrap_err();
        assert!(
            err.to_string().contains("status"),
            "missing-required-field message must name `status`: {err}"
        );
    }

    #[test]
    fn no_leak_report_view_rejects_missing_checks() {
        let mut payload = clean_payload();
        payload.as_object_mut().unwrap().remove("checks");
        let err =
            serde_json::from_value::<LiveLabOrchestratorNoLeakReportView>(payload).unwrap_err();
        assert!(
            err.to_string().contains("checks"),
            "missing-required-field message must name `checks`: {err}"
        );
    }

    #[test]
    fn no_leak_report_view_rejects_wrong_type_status() {
        let mut payload = clean_payload();
        payload.as_object_mut().unwrap()["status"] = json!(0_i64);
        let err =
            serde_json::from_value::<LiveLabOrchestratorNoLeakReportView>(payload).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("string"),
            "wrong-type message must mention `string`: {err}"
        );
    }

    #[test]
    fn no_leak_report_view_rejects_wrong_type_checks() {
        let mut payload = clean_payload();
        payload.as_object_mut().unwrap()["checks"] = json!("not-an-object");
        let err =
            serde_json::from_value::<LiveLabOrchestratorNoLeakReportView>(payload).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("map")
                || err.to_string().to_ascii_lowercase().contains("object"),
            "wrong-type message must mention map/object: {err}"
        );
    }

    #[test]
    fn no_leak_report_view_into_value_map_round_trips() {
        let view: LiveLabOrchestratorNoLeakReportView =
            serde_json::from_value(clean_payload()).expect("clean parse");
        let map = view.into_value_map();
        assert_eq!(map.get("status").and_then(Value::as_str), Some("pass"));
        let checks = map
            .get("checks")
            .and_then(Value::as_object)
            .expect("checks re-injected as object");
        assert_eq!(checks.len(), 6);
        assert_eq!(
            checks.get("tunnel_up_connectivity").and_then(Value::as_str),
            Some("pass")
        );
        // Extra fields preserved.
        assert_eq!(map.get("phase").and_then(Value::as_str), Some("phase10"));
        assert!(map.contains_key("metrics"));
        assert!(map.contains_key("source_artifacts"));
    }

    #[test]
    fn is_plaintext_no_leak_report_accepts_all_pass_payload() {
        let view: LiveLabOrchestratorNoLeakReportView =
            serde_json::from_value(clean_payload()).expect("clean parse");
        is_plaintext_no_leak_report(&view).expect("all-pass payload must validate");
    }

    #[test]
    fn is_plaintext_no_leak_report_rejects_top_level_non_pass_status() {
        let mut payload = clean_payload();
        payload.as_object_mut().unwrap()["status"] = json!("fail");
        let view: LiveLabOrchestratorNoLeakReportView =
            serde_json::from_value(payload).expect("clean parse");
        let err = is_plaintext_no_leak_report(&view).unwrap_err();
        assert_eq!(err, "no-leak dataplane report status must be pass");
    }

    #[test]
    fn is_plaintext_no_leak_report_rejects_empty_checks_map() {
        let mut payload = clean_payload();
        payload.as_object_mut().unwrap()["checks"] = json!({});
        let view: LiveLabOrchestratorNoLeakReportView =
            serde_json::from_value(payload).expect("clean parse");
        let err = is_plaintext_no_leak_report(&view).unwrap_err();
        assert_eq!(
            err,
            "no-leak dataplane report must contain non-empty checks"
        );
    }

    #[test]
    fn is_plaintext_no_leak_report_lists_failed_checks() {
        let mut payload = clean_payload();
        payload.as_object_mut().unwrap()["checks"] = json!({
            "tunnel_up_connectivity": "pass",
            "load_ping_success": "fail",
            "no_underlay_cleartext_during_load": "fail",
        });
        let view: LiveLabOrchestratorNoLeakReportView =
            serde_json::from_value(payload).expect("clean parse");
        let err = is_plaintext_no_leak_report(&view).unwrap_err();
        assert!(
            err.starts_with("no-leak dataplane checks failed:"),
            "error must list failures with the legacy prefix: {err}"
        );
        assert!(err.contains("load_ping_success"));
        assert!(err.contains("no_underlay_cleartext_during_load"));
        assert!(
            !err.contains("tunnel_up_connectivity"),
            "passed checks must not appear in the failure list: {err}"
        );
    }

    #[test]
    fn is_plaintext_no_leak_report_flags_non_string_check_values_as_failed() {
        // Legacy behaviour: non-string values (numbers, null, nested
        // objects) are treated as a failed check rather than aborting
        // the parse. Pin that here so future refactors do not regress
        // the typed view into a stricter shape.
        let mut payload = clean_payload();
        payload.as_object_mut().unwrap()["checks"] = json!({
            "tunnel_up_connectivity": 1_i64,
            "load_ping_success": Value::Null,
            "tunnel_transport_observed_under_load": "pass",
        });
        let view: LiveLabOrchestratorNoLeakReportView =
            serde_json::from_value(payload).expect("clean parse");
        let err = is_plaintext_no_leak_report(&view).unwrap_err();
        assert!(err.contains("tunnel_up_connectivity"));
        assert!(err.contains("load_ping_success"));
        assert!(!err.contains("tunnel_transport_observed_under_load"));
    }

    // -------------------------------------------------------------
    // X2 slice 2: run-summary typed views
    // -------------------------------------------------------------

    fn clean_node_payload() -> Value {
        json!({
            "label": "client",
            "target": "debian@client",
            "node_id": "client-1",
            "bootstrap_role": "client",
            // Unknown keys must ride through `extra`.
            "extra_hint": "future-field",
        })
    }

    fn clean_worker_payload() -> Value {
        json!({
            "label": "client",
            "target": "debian@client",
            "node_id": "client-1",
            "role": "client",
            "rc": 1_i64,
            "started_at": "2026-04-08T10:00:00Z",
            "finished_at": "2026-04-08T10:00:10Z",
            "log_path": "/tmp/client.log",
            "snapshot_path": "/tmp/snapshot.txt",
            "route_policy_path": "/tmp/route.txt",
            "dns_state_path": "/tmp/dns.txt",
            "primary_failure_reason": "route missing",
            "extra_hint": "future-field",
        })
    }

    fn clean_stage_payload() -> Value {
        json!({
            "stage": "validate_baseline_runtime",
            "severity": "hard",
            "status": "fail",
            "rc": 1_i64,
            "log_path": "/tmp/stage.log",
            "message": "baseline validation failed",
            "started_at": "2026-04-08T10:00:00Z",
            "finished_at": "2026-04-08T10:00:10Z",
            "failed_worker_count": 1_u64,
            "primary_failure_reason": "route missing",
            "worker_results": [clean_worker_payload()],
            "extra_hint": "future-field",
        })
    }

    fn clean_run_summary_payload() -> Value {
        json!({
            "schema_version": 1_u64,
            "run_id": "run-1",
            "network_id": "net-1",
            "report_dir": "/tmp/report",
            "overall_status": "fail",
            "started_at_local": "2026-04-08 11:00:00 UTC",
            "started_at_utc": "2026-04-08T10:00:00Z",
            "started_at_unix": 1_u64,
            "finished_at_local": "2026-04-08 11:00:10 UTC",
            "finished_at_utc": "2026-04-08T10:00:10Z",
            "finished_at_unix": 11_u64,
            "elapsed_secs": 10_u64,
            "elapsed_human": "00m 10s",
            "nodes": [clean_node_payload()],
            "stages": [clean_stage_payload()],
            // Unknown top-level keys must ride through `extra`.
            "tooling_hint": "future-field",
        })
    }

    // ---- RunSummaryNodeView ----

    #[test]
    fn run_summary_node_view_parses_clean_fixture() {
        let view: RunSummaryNodeView =
            serde_json::from_value(clean_node_payload()).expect("clean parse");
        assert_eq!(view.label, "client");
        assert_eq!(view.target, "debian@client");
        assert_eq!(view.node_id, "client-1");
        assert_eq!(view.bootstrap_role, "client");
        assert_eq!(
            view.extra.get("extra_hint").and_then(Value::as_str),
            Some("future-field")
        );
        // Typed fields must NOT also appear under `extra`.
        assert!(!view.extra.contains_key("label"));
    }

    #[test]
    fn run_summary_node_view_rejects_missing_label() {
        let mut payload = clean_node_payload();
        payload.as_object_mut().unwrap().remove("label");
        let err = serde_json::from_value::<RunSummaryNodeView>(payload).unwrap_err();
        assert!(
            err.to_string().contains("label"),
            "missing-required-field message must name `label`: {err}"
        );
    }

    #[test]
    fn run_summary_node_view_rejects_wrong_type_node_id() {
        let mut payload = clean_node_payload();
        payload.as_object_mut().unwrap()["node_id"] = json!(0_i64);
        let err = serde_json::from_value::<RunSummaryNodeView>(payload).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("string"),
            "wrong-type message must mention `string`: {err}"
        );
    }

    #[test]
    fn run_summary_node_view_into_value_map_round_trips() {
        let view: RunSummaryNodeView =
            serde_json::from_value(clean_node_payload()).expect("clean parse");
        let map = view.into_value_map();
        assert_eq!(map.get("label").and_then(Value::as_str), Some("client"));
        assert_eq!(
            map.get("target").and_then(Value::as_str),
            Some("debian@client")
        );
        assert_eq!(map.get("node_id").and_then(Value::as_str), Some("client-1"));
        assert_eq!(
            map.get("bootstrap_role").and_then(Value::as_str),
            Some("client")
        );
        assert_eq!(
            map.get("extra_hint").and_then(Value::as_str),
            Some("future-field")
        );
    }

    // ---- RunSummaryWorkerView ----

    #[test]
    fn run_summary_worker_view_parses_clean_fixture() {
        let view: RunSummaryWorkerView =
            serde_json::from_value(clean_worker_payload()).expect("clean parse");
        assert_eq!(view.label, "client");
        assert_eq!(view.rc, 1);
        assert_eq!(view.snapshot_path, "/tmp/snapshot.txt");
        assert_eq!(view.primary_failure_reason, "route missing");
        assert_eq!(
            view.extra.get("extra_hint").and_then(Value::as_str),
            Some("future-field")
        );
        assert!(!view.extra.contains_key("rc"));
    }

    #[test]
    fn run_summary_worker_view_rejects_missing_rc() {
        let mut payload = clean_worker_payload();
        payload.as_object_mut().unwrap().remove("rc");
        let err = serde_json::from_value::<RunSummaryWorkerView>(payload).unwrap_err();
        assert!(
            err.to_string().contains("rc"),
            "missing-required-field message must name `rc`: {err}"
        );
    }

    #[test]
    fn run_summary_worker_view_rejects_wrong_type_rc() {
        let mut payload = clean_worker_payload();
        payload.as_object_mut().unwrap()["rc"] = json!("not-a-number");
        let err = serde_json::from_value::<RunSummaryWorkerView>(payload).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("integer")
                || err.to_string().to_ascii_lowercase().contains("number"),
            "wrong-type message must mention integer/number: {err}"
        );
    }

    #[test]
    fn run_summary_worker_view_into_value_map_round_trips() {
        let view: RunSummaryWorkerView =
            serde_json::from_value(clean_worker_payload()).expect("clean parse");
        let map = view.into_value_map();
        assert_eq!(map.get("label").and_then(Value::as_str), Some("client"));
        assert_eq!(map.get("rc").and_then(Value::as_i64), Some(1));
        assert_eq!(
            map.get("snapshot_path").and_then(Value::as_str),
            Some("/tmp/snapshot.txt")
        );
        assert_eq!(
            map.get("primary_failure_reason").and_then(Value::as_str),
            Some("route missing")
        );
        assert_eq!(
            map.get("extra_hint").and_then(Value::as_str),
            Some("future-field")
        );
    }

    // ---- RunSummaryStageView ----

    #[test]
    fn run_summary_stage_view_parses_clean_fixture() {
        let view: RunSummaryStageView =
            serde_json::from_value(clean_stage_payload()).expect("clean parse");
        assert_eq!(view.stage, "validate_baseline_runtime");
        assert_eq!(view.severity, "hard");
        assert_eq!(view.status, "fail");
        assert_eq!(view.rc, 1);
        assert_eq!(view.failed_worker_count, 1);
        assert_eq!(view.worker_results.len(), 1);
        assert_eq!(view.worker_results[0].label, "client");
        assert_eq!(
            view.extra.get("extra_hint").and_then(Value::as_str),
            Some("future-field")
        );
        assert!(!view.extra.contains_key("worker_results"));
    }

    #[test]
    fn run_summary_stage_view_rejects_missing_failed_worker_count() {
        let mut payload = clean_stage_payload();
        payload
            .as_object_mut()
            .unwrap()
            .remove("failed_worker_count");
        let err = serde_json::from_value::<RunSummaryStageView>(payload).unwrap_err();
        assert!(
            err.to_string().contains("failed_worker_count"),
            "missing-required-field message must name `failed_worker_count`: {err}"
        );
    }

    #[test]
    fn run_summary_stage_view_rejects_wrong_type_worker_results() {
        let mut payload = clean_stage_payload();
        payload.as_object_mut().unwrap()["worker_results"] = json!("not-an-array");
        let err = serde_json::from_value::<RunSummaryStageView>(payload).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("sequence")
                || err.to_string().to_ascii_lowercase().contains("array"),
            "wrong-type message must mention sequence/array: {err}"
        );
    }

    #[test]
    fn run_summary_stage_view_into_value_map_round_trips() {
        let view: RunSummaryStageView =
            serde_json::from_value(clean_stage_payload()).expect("clean parse");
        let map = view.into_value_map();
        assert_eq!(
            map.get("stage").and_then(Value::as_str),
            Some("validate_baseline_runtime")
        );
        assert_eq!(map.get("rc").and_then(Value::as_i64), Some(1));
        assert_eq!(
            map.get("failed_worker_count").and_then(Value::as_u64),
            Some(1)
        );
        let workers = map
            .get("worker_results")
            .and_then(Value::as_array)
            .expect("worker_results re-injected");
        assert_eq!(workers.len(), 1);
        assert_eq!(
            workers[0].get("label").and_then(Value::as_str),
            Some("client")
        );
        assert_eq!(
            map.get("extra_hint").and_then(Value::as_str),
            Some("future-field")
        );
    }

    // ---- LiveLabRunSummaryView ----

    #[test]
    fn live_lab_run_summary_view_parses_clean_fixture() {
        let view: LiveLabRunSummaryView =
            serde_json::from_value(clean_run_summary_payload()).expect("clean parse");
        assert_eq!(view.schema_version, 1);
        assert_eq!(view.run_id, "run-1");
        assert_eq!(view.network_id, "net-1");
        assert_eq!(view.overall_status, "fail");
        assert_eq!(view.elapsed_secs, 10);
        assert_eq!(view.nodes.len(), 1);
        assert_eq!(view.stages.len(), 1);
        assert_eq!(view.stages[0].worker_results.len(), 1);
        assert_eq!(
            view.extra.get("tooling_hint").and_then(Value::as_str),
            Some("future-field")
        );
        assert!(!view.extra.contains_key("nodes"));
        assert!(!view.extra.contains_key("stages"));
    }

    #[test]
    fn live_lab_run_summary_view_rejects_missing_schema_version() {
        let mut payload = clean_run_summary_payload();
        payload.as_object_mut().unwrap().remove("schema_version");
        let err = serde_json::from_value::<LiveLabRunSummaryView>(payload).unwrap_err();
        assert!(
            err.to_string().contains("schema_version"),
            "missing-required-field message must name `schema_version`: {err}"
        );
    }

    #[test]
    fn live_lab_run_summary_view_rejects_wrong_type_nodes() {
        let mut payload = clean_run_summary_payload();
        payload.as_object_mut().unwrap()["nodes"] = json!("not-an-array");
        let err = serde_json::from_value::<LiveLabRunSummaryView>(payload).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("sequence")
                || err.to_string().to_ascii_lowercase().contains("array"),
            "wrong-type message must mention sequence/array: {err}"
        );
    }

    #[test]
    fn live_lab_run_summary_view_into_value_map_round_trips() {
        let view: LiveLabRunSummaryView =
            serde_json::from_value(clean_run_summary_payload()).expect("clean parse");
        let map = view.into_value_map();
        assert_eq!(map.get("schema_version").and_then(Value::as_u64), Some(1));
        assert_eq!(map.get("run_id").and_then(Value::as_str), Some("run-1"));
        assert_eq!(
            map.get("elapsed_human").and_then(Value::as_str),
            Some("00m 10s")
        );
        let nodes = map
            .get("nodes")
            .and_then(Value::as_array)
            .expect("nodes re-injected");
        assert_eq!(nodes.len(), 1);
        let stages = map
            .get("stages")
            .and_then(Value::as_array)
            .expect("stages re-injected");
        assert_eq!(stages.len(), 1);
        let workers = stages[0]
            .get("worker_results")
            .and_then(Value::as_array)
            .expect("worker_results round-tripped through stage view");
        assert_eq!(workers.len(), 1);
        assert_eq!(
            workers[0].get("snapshot_path").and_then(Value::as_str),
            Some("/tmp/snapshot.txt")
        );
        assert_eq!(
            map.get("tooling_hint").and_then(Value::as_str),
            Some("future-field")
        );
    }

    // -------------------------------------------------------------
    // X2 slice 3: cross-network forensics bundle validation views
    // -------------------------------------------------------------

    fn clean_manifest_payload() -> Value {
        json!({
            "schema_version": 1_u64,
            "mode": "cross_network_failure_forensics",
            "stage": "stage7_validate_failure_forensics",
            "collected_at_utc": "2026-05-16T12:00:00Z",
            "bundle_dir": "/tmp/bundle",
            "nodes": [
                {"label": "client", "files": ["/tmp/bundle/client/foo.txt"]},
                {"label": "exit", "files": ["/tmp/bundle/exit/bar.txt"]},
            ],
            // Unknown top-level fields must ride through `extra`.
            "tooling_hint": "future-field",
        })
    }

    fn clean_node_report_payload() -> Value {
        json!({
            "label": "client",
            "target": "debian@client",
            "node_id": "client-1",
            "role": "client",
            "node_dir": "/tmp/bundle/client",
            "missing_files": ["client/firewall.txt"],
            "empty_files": ["client/dns_state.txt"],
            // Unknown keys must ride through `extra`.
            "extra_hint": "future-field",
        })
    }

    fn clean_bundle_validation_payload() -> Value {
        json!({
            "schema_version": 1_u64,
            "mode": "cross_network_forensics_bundle_validation",
            "stage_name": "stage7_validate_failure_forensics",
            "stage_dir": "/tmp/bundle",
            "collected_at_utc": "2026-05-16T12:00:00Z",
            "bundle_status": "fail",
            "node_count": 1_u64,
            "required_stage_files": ["manifest.json", "route_matrix.txt", "cluster_snapshot.txt"],
            "required_node_files": ["service_snapshot.txt", "firewall.txt"],
            "missing_file_count": 1_u64,
            "empty_file_count": 1_u64,
            "invalid_file_count": 0_u64,
            "missing_files": ["client/firewall.txt"],
            "empty_files": ["client/dns_state.txt"],
            "invalid_files": [],
            "nodes": [clean_node_report_payload()],
            // Unknown top-level keys must ride through `extra`.
            "tooling_hint": "future-field",
        })
    }

    // ---- CrossNetworkForensicsManifestView ----

    #[test]
    fn cross_network_forensics_manifest_view_parses_clean_fixture() {
        let view: CrossNetworkForensicsManifestView =
            serde_json::from_value(clean_manifest_payload()).expect("clean parse");
        assert_eq!(view.mode, "cross_network_failure_forensics");
        assert_eq!(view.stage, "stage7_validate_failure_forensics");
        assert_eq!(view.bundle_dir, "/tmp/bundle");
        assert_eq!(view.nodes.len(), 2);
        // Unknown top-level fields ride through `extra`.
        assert_eq!(
            view.extra.get("tooling_hint").and_then(Value::as_str),
            Some("future-field")
        );
        // Typed fields must NOT also appear under `extra`.
        assert!(!view.extra.contains_key("mode"));
        assert!(!view.extra.contains_key("nodes"));
    }

    #[test]
    fn cross_network_forensics_manifest_view_tolerates_missing_optional_fields() {
        // Legacy behaviour: every manifest field is optional at parse
        // time. The validator translates a missing or unexpected value
        // into an explicit `unexpected …` warning rather than aborting.
        // Pin that here so a future refactor cannot make the parse
        // strict and silently change the validator's error surface.
        let payload = json!({});
        let view: CrossNetworkForensicsManifestView =
            serde_json::from_value(payload).expect("missing-field tolerant parse");
        assert_eq!(view.mode, "");
        assert_eq!(view.stage, "");
        assert_eq!(view.bundle_dir, "");
        assert!(view.nodes.is_empty());
    }

    #[test]
    fn cross_network_forensics_manifest_view_rejects_wrong_type_mode() {
        let mut payload = clean_manifest_payload();
        payload.as_object_mut().unwrap()["mode"] = json!(0_i64);
        let err = serde_json::from_value::<CrossNetworkForensicsManifestView>(payload).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("string"),
            "wrong-type message must mention `string`: {err}"
        );
    }

    #[test]
    fn cross_network_forensics_manifest_view_rejects_wrong_type_nodes() {
        let mut payload = clean_manifest_payload();
        payload.as_object_mut().unwrap()["nodes"] = json!("not-an-array");
        let err = serde_json::from_value::<CrossNetworkForensicsManifestView>(payload).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("sequence")
                || err.to_string().to_ascii_lowercase().contains("array"),
            "wrong-type message must mention sequence/array: {err}"
        );
    }

    #[test]
    fn cross_network_forensics_manifest_view_into_value_map_round_trips() {
        let view: CrossNetworkForensicsManifestView =
            serde_json::from_value(clean_manifest_payload()).expect("clean parse");
        let map = view.into_value_map();
        assert_eq!(
            map.get("mode").and_then(Value::as_str),
            Some("cross_network_failure_forensics")
        );
        assert_eq!(
            map.get("stage").and_then(Value::as_str),
            Some("stage7_validate_failure_forensics")
        );
        assert_eq!(
            map.get("bundle_dir").and_then(Value::as_str),
            Some("/tmp/bundle")
        );
        let nodes = map
            .get("nodes")
            .and_then(Value::as_array)
            .expect("nodes re-injected");
        assert_eq!(nodes.len(), 2);
        assert_eq!(
            map.get("tooling_hint").and_then(Value::as_str),
            Some("future-field")
        );
    }

    // ---- CrossNetworkForensicsNodeReportView ----

    #[test]
    fn cross_network_forensics_node_report_view_parses_clean_fixture() {
        let view: CrossNetworkForensicsNodeReportView =
            serde_json::from_value(clean_node_report_payload()).expect("clean parse");
        assert_eq!(view.label, "client");
        assert_eq!(view.target, "debian@client");
        assert_eq!(view.node_id, "client-1");
        assert_eq!(view.role, "client");
        assert_eq!(view.node_dir, "/tmp/bundle/client");
        assert_eq!(view.missing_files, vec!["client/firewall.txt".to_owned()]);
        assert_eq!(view.empty_files, vec!["client/dns_state.txt".to_owned()]);
        assert_eq!(
            view.extra.get("extra_hint").and_then(Value::as_str),
            Some("future-field")
        );
        assert!(!view.extra.contains_key("missing_files"));
    }

    #[test]
    fn cross_network_forensics_node_report_view_rejects_missing_node_dir() {
        let mut payload = clean_node_report_payload();
        payload.as_object_mut().unwrap().remove("node_dir");
        let err =
            serde_json::from_value::<CrossNetworkForensicsNodeReportView>(payload).unwrap_err();
        assert!(
            err.to_string().contains("node_dir"),
            "missing-required-field message must name `node_dir`: {err}"
        );
    }

    #[test]
    fn cross_network_forensics_node_report_view_rejects_wrong_type_missing_files() {
        let mut payload = clean_node_report_payload();
        payload.as_object_mut().unwrap()["missing_files"] = json!("not-an-array");
        let err =
            serde_json::from_value::<CrossNetworkForensicsNodeReportView>(payload).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("sequence")
                || err.to_string().to_ascii_lowercase().contains("array"),
            "wrong-type message must mention sequence/array: {err}"
        );
    }

    #[test]
    fn cross_network_forensics_node_report_view_into_value_map_round_trips() {
        let view: CrossNetworkForensicsNodeReportView =
            serde_json::from_value(clean_node_report_payload()).expect("clean parse");
        let map = view.into_value_map();
        assert_eq!(map.get("label").and_then(Value::as_str), Some("client"));
        assert_eq!(
            map.get("node_dir").and_then(Value::as_str),
            Some("/tmp/bundle/client")
        );
        let missing = map
            .get("missing_files")
            .and_then(Value::as_array)
            .expect("missing_files re-injected as array");
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].as_str(), Some("client/firewall.txt"));
        let empty = map
            .get("empty_files")
            .and_then(Value::as_array)
            .expect("empty_files re-injected as array");
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].as_str(), Some("client/dns_state.txt"));
        assert_eq!(
            map.get("extra_hint").and_then(Value::as_str),
            Some("future-field")
        );
    }

    // ---- CrossNetworkForensicsBundleValidationView ----

    #[test]
    fn cross_network_forensics_bundle_validation_view_parses_clean_fixture() {
        let view: CrossNetworkForensicsBundleValidationView =
            serde_json::from_value(clean_bundle_validation_payload()).expect("clean parse");
        assert_eq!(view.schema_version, 1);
        assert_eq!(view.mode, "cross_network_forensics_bundle_validation");
        assert_eq!(view.stage_name, "stage7_validate_failure_forensics");
        assert_eq!(view.bundle_status, "fail");
        assert_eq!(view.node_count, 1);
        assert_eq!(view.required_stage_files.len(), 3);
        assert_eq!(view.required_node_files.len(), 2);
        assert_eq!(view.missing_file_count, 1);
        assert_eq!(view.empty_file_count, 1);
        assert_eq!(view.invalid_file_count, 0);
        assert_eq!(view.missing_files, vec!["client/firewall.txt".to_owned()]);
        assert_eq!(view.empty_files, vec!["client/dns_state.txt".to_owned()]);
        assert!(view.invalid_files.is_empty());
        assert_eq!(view.nodes.len(), 1);
        assert_eq!(view.nodes[0].label, "client");
        assert_eq!(
            view.extra.get("tooling_hint").and_then(Value::as_str),
            Some("future-field")
        );
        assert!(!view.extra.contains_key("nodes"));
    }

    #[test]
    fn cross_network_forensics_bundle_validation_view_rejects_missing_schema_version() {
        let mut payload = clean_bundle_validation_payload();
        payload.as_object_mut().unwrap().remove("schema_version");
        let err = serde_json::from_value::<CrossNetworkForensicsBundleValidationView>(payload)
            .unwrap_err();
        assert!(
            err.to_string().contains("schema_version"),
            "missing-required-field message must name `schema_version`: {err}"
        );
    }

    #[test]
    fn cross_network_forensics_bundle_validation_view_rejects_missing_bundle_status() {
        let mut payload = clean_bundle_validation_payload();
        payload.as_object_mut().unwrap().remove("bundle_status");
        let err = serde_json::from_value::<CrossNetworkForensicsBundleValidationView>(payload)
            .unwrap_err();
        assert!(
            err.to_string().contains("bundle_status"),
            "missing-required-field message must name `bundle_status`: {err}"
        );
    }

    #[test]
    fn cross_network_forensics_bundle_validation_view_rejects_wrong_type_node_count() {
        let mut payload = clean_bundle_validation_payload();
        payload.as_object_mut().unwrap()["node_count"] = json!("not-a-number");
        let err = serde_json::from_value::<CrossNetworkForensicsBundleValidationView>(payload)
            .unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("integer")
                || err.to_string().to_ascii_lowercase().contains("number"),
            "wrong-type message must mention integer/number: {err}"
        );
    }

    #[test]
    fn cross_network_forensics_bundle_validation_view_rejects_wrong_type_nodes() {
        let mut payload = clean_bundle_validation_payload();
        payload.as_object_mut().unwrap()["nodes"] = json!("not-an-array");
        let err = serde_json::from_value::<CrossNetworkForensicsBundleValidationView>(payload)
            .unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("sequence")
                || err.to_string().to_ascii_lowercase().contains("array"),
            "wrong-type message must mention sequence/array: {err}"
        );
    }

    #[test]
    fn cross_network_forensics_bundle_validation_view_into_value_map_round_trips() {
        let view: CrossNetworkForensicsBundleValidationView =
            serde_json::from_value(clean_bundle_validation_payload()).expect("clean parse");
        let map = view.into_value_map();
        assert_eq!(map.get("schema_version").and_then(Value::as_u64), Some(1));
        assert_eq!(
            map.get("mode").and_then(Value::as_str),
            Some("cross_network_forensics_bundle_validation")
        );
        assert_eq!(
            map.get("bundle_status").and_then(Value::as_str),
            Some("fail")
        );
        assert_eq!(map.get("node_count").and_then(Value::as_u64), Some(1));
        let required_stage = map
            .get("required_stage_files")
            .and_then(Value::as_array)
            .expect("required_stage_files re-injected");
        assert_eq!(required_stage.len(), 3);
        let required_node = map
            .get("required_node_files")
            .and_then(Value::as_array)
            .expect("required_node_files re-injected");
        assert_eq!(required_node.len(), 2);
        assert_eq!(
            map.get("missing_file_count").and_then(Value::as_u64),
            Some(1)
        );
        let nodes = map
            .get("nodes")
            .and_then(Value::as_array)
            .expect("nodes re-injected");
        assert_eq!(nodes.len(), 1);
        assert_eq!(
            nodes[0].get("label").and_then(Value::as_str),
            Some("client")
        );
        // missing_files round-trips as a string array on the nested
        // node view.
        let nested_missing = nodes[0]
            .get("missing_files")
            .and_then(Value::as_array)
            .expect("nested missing_files re-injected");
        assert_eq!(nested_missing.len(), 1);
        assert_eq!(nested_missing[0].as_str(), Some("client/firewall.txt"));
        assert_eq!(
            map.get("tooling_hint").and_then(Value::as_str),
            Some("future-field")
        );
    }
}
#[cfg(test)]
mod aq08_6b_differential {
    //! AQ-08 bucket 6b part 1 (rustynet-cli/ops_live_lab_orchestrator.rs):
    //! seeded-mutation differential harness. Every `old_*` function is a
    //! verbatim copy of the corresponding pre-patch function body from the
    //! pre-patch tree (HEAD 53ba50956), renamed only; verbatim identity is
    //! checked by the lane's harness (brace-span extract + rename-normalized
    //! compare against `git show HEAD`). Pure text/byte parsers get a golden
    //! fixture plus 2000 deterministic mutations each; the TSV/report
    //! assembly entry points get golden old-vs-new comparisons over generated
    //! row fixtures (written to temp dirs, output files compared by bytes).
    //! Any divergence fails the test and names the parser and the input.

    use super::*;

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    const ALPHABET: &[char] = &[
        'a', 'Z', '_', '"', '\'', ':', '=', '/', '\\', '*', '+', '-', '.', '0', '1', '9', ' ',
        '\t', '\n', 'т', 'é', '|', '<', '>',
    ];

    const BYTE_ALPHABET: &[u8] = &[
        b'a', b'Z', b'0', b'9', b'\x00', b'\t', b'\n', b':', b'.', 0xC0, 0x16, 0x81, 0x01, 0x04,
        0xFF,
    ];

    fn check(
        parser: &str,
        old: impl std::fmt::Debug,
        new: impl std::fmt::Debug,
        input: &str,
    ) -> bool {
        let old_repr = format!("{old:?}");
        let new_repr = format!("{new:?}");
        if old_repr == new_repr {
            true
        } else {
            panic!("DIVERGENCE in {parser} on input {input:?}: old {old_repr} new {new_repr}");
        }
    }

    fn mutate_string(input: &str, rng: &mut Rng) -> String {
        let mut chars: Vec<char> = input.chars().collect();
        match rng.below(8) {
            0 => {
                let keep = rng.below(chars.len() + 2);
                chars.truncate(keep);
            }
            1 => {
                if !chars.is_empty() {
                    let at = rng.below(chars.len());
                    chars.remove(at);
                }
            }
            2 => {
                if !chars.is_empty() {
                    let at = rng.below(chars.len());
                    let taken = chars[at];
                    chars.insert(at, taken);
                }
            }
            3 => {
                if chars.len() >= 2 {
                    let at = rng.below(chars.len() - 1);
                    chars.swap(at, at + 1);
                }
            }
            4 => {
                let at = rng.below(chars.len() + 1);
                let letter = ALPHABET[rng.below(ALPHABET.len())];
                chars.insert(at, letter);
            }
            5 => {
                for _ in 0..(1 + rng.below(8)) {
                    let at = rng.below(chars.len() + 1);
                    let letter = ALPHABET[rng.below(ALPHABET.len())];
                    chars.insert(at, letter);
                }
            }
            6 => {
                if !chars.is_empty() {
                    let at = rng.below(chars.len());
                    let letter = ALPHABET[rng.below(ALPHABET.len())];
                    chars[at] = letter;
                }
            }
            _ => {
                let letter = ALPHABET[rng.below(ALPHABET.len())];
                chars.push(letter);
            }
        }
        chars.into_iter().collect()
    }

    fn mutate_bytes(input: &[u8], rng: &mut Rng) -> Vec<u8> {
        let mut bytes = input.to_vec();
        match rng.below(7) {
            0 => {
                let keep = rng.below(bytes.len() + 2);
                bytes.truncate(keep);
            }
            1 => {
                if !bytes.is_empty() {
                    let at = rng.below(bytes.len());
                    bytes.remove(at);
                }
            }
            2 => {
                if !bytes.is_empty() {
                    let at = rng.below(bytes.len());
                    let byte = BYTE_ALPHABET[rng.below(BYTE_ALPHABET.len())];
                    bytes[at] = byte;
                }
            }
            3 => {
                let at = rng.below(bytes.len() + 1);
                let byte = BYTE_ALPHABET[rng.below(BYTE_ALPHABET.len())];
                bytes.insert(at, byte);
            }
            4 => {
                if bytes.len() >= 2 {
                    let at = rng.below(bytes.len() - 1);
                    bytes.swap(at, at + 1);
                }
            }
            5 => {
                for _ in 0..(1 + rng.below(6)) {
                    let at = rng.below(bytes.len() + 1);
                    let byte = BYTE_ALPHABET[rng.below(BYTE_ALPHABET.len())];
                    bytes.insert(at, byte);
                }
            }
            _ => {
                let byte = BYTE_ALPHABET[rng.below(BYTE_ALPHABET.len())];
                bytes.push(byte);
            }
        }
        bytes
    }

    const MUTATIONS: usize = 2000;

    fn old_redact_first_keyword_value(line: &str, keyword: &str) -> Option<String> {
        let lowered = line.to_ascii_lowercase();
        let keyword_len = keyword.len();
        let mut search_from = 0usize;
        while search_from + keyword_len <= lowered.len() {
            let offset = lowered[search_from..].find(keyword)?;
            let start = search_from + offset;
            let end = start + keyword_len;
            let before = line[..start].chars().next_back();
            let after = line[end..].chars().next();
            if !is_word_boundary(before) || !is_word_boundary(after) {
                search_from = end;
                continue;
            }
            let bytes = line.as_bytes();
            let mut sep_index = end;
            while sep_index < bytes.len() && bytes[sep_index].is_ascii_whitespace() {
                sep_index += 1;
            }
            if sep_index >= bytes.len() || !matches!(bytes[sep_index], b':' | b'=') {
                search_from = end;
                continue;
            }
            let mut value_start = sep_index + 1;
            while value_start < bytes.len() && bytes[value_start].is_ascii_whitespace() {
                value_start += 1;
            }
            if value_start >= bytes.len() {
                return None;
            }
            let mut value_end = value_start;
            while value_end < bytes.len() && !bytes[value_end].is_ascii_whitespace() {
                value_end += 1;
            }
            let mut out = String::with_capacity(line.len());
            out.push_str(&line[..value_start]);
            out.push_str("<redacted>");
            out.push_str(&line[value_end..]);
            return Some(out);
        }
        None
    }
    fn old_redact_forensics_line(line: &str) -> String {
        let upper = line.to_ascii_uppercase();
        if upper.contains("PRIVATE KEY-----")
            || (upper.contains("BEGIN ") && upper.contains("PRIVATE KEY"))
        {
            return "[REDACTED sensitive key material]".to_owned();
        }
        let mut out = line.to_owned();
        for keyword in ["passphrase", "password", "secret", "token"] {
            if let Some(updated) = old_redact_first_keyword_value(out.as_str(), keyword) {
                out = updated;
            }
        }
        out
    }
    fn old_parse_network_prefix(prefix: &str) -> Result<[u8; 3], String> {
        let parts = prefix.trim().split('.').map(str::trim).collect::<Vec<_>>();
        if parts.len() != 3 {
            return Err(format!(
                "invalid --network-prefix {prefix:?}; expected a.b.c"
            ));
        }
        let mut octets = [0u8; 3];
        for (index, part) in parts.iter().enumerate() {
            octets[index] = part
                .parse::<u8>()
                .map_err(|err| format!("invalid --network-prefix {prefix:?}: {err}"))?;
        }
        Ok(octets)
    }
    fn old_skip_dns_name(packet: &[u8], mut offset: usize) -> Result<usize, String> {
        let mut labels_seen = 0usize;
        loop {
            if offset >= packet.len() {
                return Err("dns response truncated while reading name".to_owned());
            }
            let len = packet[offset];
            if len & 0b1100_0000 == 0b1100_0000 {
                if offset + 1 >= packet.len() {
                    return Err(
                        "dns response truncated while reading compression pointer".to_owned()
                    );
                }
                return Ok(offset + 2);
            }
            if len == 0 {
                return Ok(offset + 1);
            }
            if len & 0b1100_0000 != 0 {
                return Err("dns response contains invalid label encoding".to_owned());
            }
            let label_len = len as usize;
            if label_len > 63 {
                return Err("dns response contains oversized label".to_owned());
            }
            offset += 1;
            if offset + label_len > packet.len() {
                return Err("dns response truncated while reading label bytes".to_owned());
            }
            offset += label_len;
            labels_seen += 1;
            if labels_seen > 128 {
                return Err("dns response name parse exceeded label limit".to_owned());
            }
        }
    }
    fn old_decode_first_dns_answer(
        response: &[u8],
        rcode: i64,
        answer_count: u64,
    ) -> Result<(i64, u64, String, u64), String> {
        if response.len() < 12 {
            return Err("dns response header is too short".to_owned());
        }
        let mut offset = 12usize;
        offset = old_skip_dns_name(response, offset)?;
        if offset + 4 > response.len() {
            return Err("dns response truncated in question tail".to_owned());
        }
        offset += 4;

        let mut answer_ip = String::new();
        let mut answer_ttl = 0u64;
        if answer_count > 0 {
            offset = old_skip_dns_name(response, offset)?;
            if offset + 10 > response.len() {
                return Err("dns response truncated in answer header".to_owned());
            }
            let rr_type = u16::from_be_bytes([response[offset], response[offset + 1]]);
            let rr_class = u16::from_be_bytes([response[offset + 2], response[offset + 3]]);
            let ttl = u32::from_be_bytes([
                response[offset + 4],
                response[offset + 5],
                response[offset + 6],
                response[offset + 7],
            ]);
            let rdlen = u16::from_be_bytes([response[offset + 8], response[offset + 9]]) as usize;
            offset += 10;
            if offset + rdlen > response.len() {
                return Err("dns response truncated in answer payload".to_owned());
            }
            if rr_type == 1 && rr_class == 1 && rdlen == 4 {
                let addr = Ipv4Addr::new(
                    response[offset],
                    response[offset + 1],
                    response[offset + 2],
                    response[offset + 3],
                );
                answer_ip = addr.to_string();
                answer_ttl = u64::from(ttl);
            }
        }
        Ok((rcode, answer_count, answer_ip, answer_ttl))
    }
    fn old_execute_ops_validate_cross_network_forensics_bundle(
        config: ValidateCrossNetworkForensicsBundleConfig,
    ) -> Result<String, String> {
        let stage_name = config.stage_name.trim();
        if stage_name.is_empty() {
            return Err("stage-name is required".to_owned());
        }

        let nodes_tsv = resolve_path(config.nodes_tsv.as_path())?;
        let stage_dir = resolve_path(config.stage_dir.as_path())?;
        let output = resolve_path(config.output.as_path())?;
        if !stage_dir.is_dir() {
            return Err(format!(
                "stage-dir must be an existing directory: {}",
                stage_dir.display()
            ));
        }

        let rows = read_tsv_rows(nodes_tsv.as_path())?;
        if rows.is_empty() {
            return Err(format!(
                "nodes-tsv must contain at least one row: {}",
                nodes_tsv.display()
            ));
        }

        let required_stage_files = ["manifest.json", "route_matrix.txt", "cluster_snapshot.txt"];
        let mut missing_files = Vec::new();
        let mut empty_files = Vec::new();
        let mut invalid_files = Vec::new();
        let mut nodes = Vec::new();

        for file_name in required_stage_files {
            let path = stage_dir.join(file_name);
            if !path.exists() {
                missing_files.push(path.display().to_string());
                continue;
            }
            let metadata = fs::metadata(path.as_path())
                .map_err(|err| format!("stat failed ({}): {err}", path.display()))?;
            if metadata.len() == 0 {
                empty_files.push(path.display().to_string());
            }
        }

        let manifest_path = stage_dir.join("manifest.json");
        if manifest_path.exists() {
            let body = fs::read_to_string(manifest_path.as_path())
                .map_err(|err| format!("read JSON failed ({}): {err}", manifest_path.display()))?;
            if body.trim().is_empty() {
                empty_files.push(manifest_path.display().to_string());
            } else {
                match serde_json::from_str::<CrossNetworkForensicsManifestView>(body.as_str()) {
                    Ok(manifest) => {
                        let manifest_nodes = manifest.nodes.len();
                        if manifest.mode != "cross_network_failure_forensics" {
                            invalid_files.push(format!(
                                "{}: unexpected mode {:?}",
                                manifest_path.display(),
                                manifest.mode
                            ));
                        }
                        if manifest.stage != stage_name {
                            invalid_files.push(format!(
                                "{}: unexpected stage {:?}",
                                manifest_path.display(),
                                manifest.stage
                            ));
                        }
                        if manifest.bundle_dir != stage_dir.display().to_string() {
                            invalid_files.push(format!(
                                "{}: unexpected bundle_dir {:?}",
                                manifest_path.display(),
                                manifest.bundle_dir
                            ));
                        }
                        if manifest_nodes != rows.len() {
                            invalid_files.push(format!(
                                "{}: manifest node count {manifest_nodes} does not match topology node count {}",
                                manifest_path.display(),
                                rows.len()
                            ));
                        }
                    }
                    Err(err) => {
                        invalid_files.push(format!(
                            "{}: parse JSON failed: {err}",
                            manifest_path.display()
                        ));
                    }
                }
            }
        }

        for row in rows {
            if row.len() != 4 {
                return Err(format!(
                    "nodes-tsv rows must contain 4 columns: {}",
                    nodes_tsv.display()
                ));
            }

            let label = row[0].clone();
            let target = row[1].clone();
            let node_id = row[2].clone();
            let role = row[3].clone();
            let node_dir = stage_dir.join(label.as_str());
            let mut node_missing_files = Vec::new();
            let mut node_empty_files = Vec::new();

            for file_name in expected_forensics_node_files() {
                let path = node_dir.join(file_name);
                let relative_path = path
                    .strip_prefix(stage_dir.as_path())
                    .unwrap_or(path.as_path())
                    .display()
                    .to_string();
                if !path.exists() {
                    node_missing_files.push(relative_path.clone());
                    missing_files.push(relative_path);
                    continue;
                }
                let metadata = fs::metadata(path.as_path())
                    .map_err(|err| format!("stat failed ({}): {err}", path.display()))?;
                if metadata.len() == 0 {
                    node_empty_files.push(relative_path.clone());
                    empty_files.push(relative_path);
                }
            }

            nodes.push(CrossNetworkForensicsNodeReportView {
                label,
                target,
                node_id,
                role,
                node_dir: node_dir.display().to_string(),
                missing_files: node_missing_files,
                empty_files: node_empty_files,
                extra: Map::new(),
            });
        }

        let bundle_status =
            if missing_files.is_empty() && empty_files.is_empty() && invalid_files.is_empty() {
                CHECK_PASS
            } else {
                CHECK_FAIL
            };
        let node_count = nodes.len() as u64;
        let missing_file_count = missing_files.len() as u64;
        let empty_file_count = empty_files.len() as u64;
        let invalid_file_count = invalid_files.len() as u64;
        let payload_view = CrossNetworkForensicsBundleValidationView {
            schema_version: 1,
            mode: "cross_network_forensics_bundle_validation".to_owned(),
            stage_name: stage_name.to_owned(),
            stage_dir: stage_dir.display().to_string(),
            collected_at_utc: collected_at_utc_now(),
            bundle_status: bundle_status.to_owned(),
            node_count,
            required_stage_files: required_stage_files
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            required_node_files: expected_forensics_node_files()
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            missing_file_count,
            empty_file_count,
            invalid_file_count,
            missing_files,
            empty_files,
            invalid_files,
            nodes,
            extra: Map::new(),
        };
        let payload = Value::Object(payload_view.into_value_map());
        write_json_pretty(output.as_path(), &payload)?;
        if bundle_status != CHECK_PASS {
            return Err("cross-network forensics bundle validation failed".to_owned());
        }
        Ok(output.display().to_string())
    }
    fn old_execute_ops_write_cross_network_preflight_report(
        config: WriteCrossNetworkPreflightReportConfig,
    ) -> Result<String, String> {
        let nodes_tsv = resolve_path(config.nodes_tsv.as_path())?;
        let stage_dir = resolve_path(config.stage_dir.as_path())?;
        let output = resolve_path(config.output.as_path())?;
        let rows = read_tsv_rows(nodes_tsv.as_path())?;

        let mut nodes = Vec::new();
        for row in rows {
            if row.len() != 4 {
                continue;
            }
            let label = row[0].clone();
            let capability_file = stage_dir.join(format!("capabilities-{label}.txt"));
            nodes.push(json!({
                "label": row[0],
                "target": row[1],
                "node_id": row[2],
                "role": row[3],
                "capability_file": absolute_path_string(capability_file.as_path())?,
                "capability_file_exists": capability_file.exists(),
            }));
        }

        let payload = json!({
            "schema_version": 1,
            "mode": "cross_network_preflight",
            "reference_unix": config.reference_unix,
            "max_clock_skew_secs": config.max_clock_skew_secs,
            "discovery_max_age_secs": config.discovery_max_age_secs,
            "signed_artifact_max_age_secs": config.signed_artifact_max_age_secs,
            "nodes": nodes,
        });
        write_json_pretty(output.as_path(), &payload)?;
        Ok(output.display().to_string())
    }
    fn old_execute_ops_write_live_linux_lab_run_summary(
        config: WriteLiveLinuxLabRunSummaryConfig,
    ) -> Result<String, String> {
        let nodes_tsv = resolve_path(config.nodes_tsv.as_path())?;
        let stages_tsv = resolve_path(config.stages_tsv.as_path())?;
        let summary_json = resolve_path(config.summary_json.as_path())?;
        let summary_md = resolve_path(config.summary_md.as_path())?;
        let report_dir = resolve_path(Path::new(config.report_dir.as_str()))?;

        let node_rows = read_tsv_rows(nodes_tsv.as_path())?;
        let stage_rows = read_tsv_rows(stages_tsv.as_path())?;

        let nodes: Vec<RunSummaryNodeView> = node_rows
            .into_iter()
            .filter(|row| row.len() >= 4)
            .map(|row| {
                let mut extra = Map::new();
                if row.len() >= 5 {
                    extra.insert("platform".to_owned(), Value::String(row[4].clone()));
                }
                if row.len() >= 6 {
                    extra.insert("os_version".to_owned(), Value::String(row[5].clone()));
                }
                RunSummaryNodeView {
                    label: row[0].clone(),
                    target: row[1].clone(),
                    node_id: row[2].clone(),
                    bootstrap_role: row[3].clone(),
                    extra,
                }
            })
            .collect();

        let stages: Vec<RunSummaryStageView> = stage_rows
            .into_iter()
            .filter(|row| row.len() == 8)
            .map(|row| {
                let stage_name = row[0].clone();
                let rc = row[3].parse::<i64>().unwrap_or(1);
                let worker_results =
                    read_parallel_stage_results(report_dir.as_path(), stage_name.as_str());
                let failed_worker_count = worker_results
                    .iter()
                    .filter(|worker| worker.rc != 0)
                    .count() as u64;
                let primary_failure_reason = worker_results
                    .iter()
                    .find(|worker| worker.rc != 0)
                    .map(|worker| worker.primary_failure_reason.clone())
                    .unwrap_or_default();
                let worker_views: Vec<RunSummaryWorkerView> = worker_results
                    .into_iter()
                    .map(|worker: LiveLabWorkerResult| RunSummaryWorkerView {
                        label: worker.label,
                        target: worker.target,
                        node_id: worker.node_id,
                        role: worker.role,
                        rc: worker.rc,
                        started_at: worker.started_at,
                        finished_at: worker.finished_at,
                        log_path: worker.log_path,
                        snapshot_path: worker.snapshot_path,
                        route_policy_path: worker.route_policy_path,
                        dns_state_path: worker.dns_state_path,
                        primary_failure_reason: worker.primary_failure_reason,
                        extra: Map::new(),
                    })
                    .collect();
                RunSummaryStageView {
                    stage: stage_name,
                    severity: row[1].clone(),
                    status: row[2].clone(),
                    rc,
                    log_path: row[4].clone(),
                    message: row[5].clone(),
                    started_at: row[6].clone(),
                    finished_at: row[7].clone(),
                    failed_worker_count,
                    primary_failure_reason,
                    worker_results: worker_views,
                    extra: Map::new(),
                }
            })
            .collect();

        let mut extra = Map::new();
        if let Some(ref commit) = config.git_commit {
            extra.insert("git_commit".to_owned(), Value::String(commit.clone()));
        }
        if let Some(clean) = config.git_tree_clean {
            extra.insert("git_tree_clean".to_owned(), Value::Bool(clean));
        }
        if let Some(ref mode) = config.source_mode {
            extra.insert("source_mode".to_owned(), Value::String(mode.clone()));
        }
        if let Some(ref repo_ref) = config.repo_ref {
            extra.insert("repo_ref".to_owned(), Value::String(repo_ref.clone()));
        }

        let summary = LiveLabRunSummaryView {
            schema_version: 1,
            run_id: config.run_id.clone(),
            network_id: config.network_id.clone(),
            report_dir: report_dir.display().to_string(),
            overall_status: config.overall_status.clone(),
            started_at_local: config.started_at_local.clone(),
            started_at_utc: config.started_at_utc.clone(),
            started_at_unix: config.started_at_unix,
            finished_at_local: config.finished_at_local.clone(),
            finished_at_utc: config.finished_at_utc.clone(),
            finished_at_unix: config.finished_at_unix,
            elapsed_secs: config.elapsed_secs,
            elapsed_human: config.elapsed_human.clone(),
            run_note: config.run_note.clone(),
            nodes,
            stages,
            extra,
        };

        ensure_parent_dir(summary_json.as_path())?;
        let summary_body = serde_json::to_string_pretty(&summary)
            .map_err(|err| format!("serialize JSON failed: {err}"))?;
        fs::write(summary_json.as_path(), format!("{summary_body}\n"))
            .map_err(|err| format!("write JSON failed ({}): {err}", summary_json.display()))?;

        let mut lines = Vec::new();
        lines.push(format!(
            "# Live Linux Lab Orchestrator Summary ({})",
            summary.run_id
        ));
        lines.push(String::new());
        lines.push(format!("- overall_status: `{}`", summary.overall_status));
        lines.push(format!("- network_id: `{}`", summary.network_id));
        lines.push(format!("- report_dir: `{}`", summary.report_dir));
        lines.push(format!(
            "- started_at_local: `{}`",
            summary.started_at_local
        ));
        lines.push(format!("- started_at_utc: `{}`", summary.started_at_utc));
        lines.push(format!(
            "- finished_at_local: `{}`",
            summary.finished_at_local
        ));
        lines.push(format!("- finished_at_utc: `{}`", summary.finished_at_utc));
        lines.push(format!("- elapsed: `{}`", summary.elapsed_human));
        if !summary.run_note.is_empty() {
            lines.push(format!("- run_note: {}", summary.run_note));
        }
        lines.push(String::new());
        lines.push("## Nodes".to_owned());
        lines.push(String::new());
        for node in &summary.nodes {
            lines.push(format!(
                "- `{}`: `{}` (`{}`, bootstrap role `{}`)",
                node.label, node.target, node.node_id, node.bootstrap_role,
            ));
        }
        lines.push(String::new());
        lines.push("## Stages".to_owned());
        lines.push(String::new());
        for stage in &summary.stages {
            lines.push(format!(
                "- `{}` [{}] -> `{}` (rc={})",
                stage.stage, stage.severity, stage.status, stage.rc,
            ));
            lines.push(format!("  log: `{}`", stage.log_path));
            let detail = if stage.message.is_empty() {
                "stage detail unavailable"
            } else {
                stage.message.as_str()
            };
            lines.push(format!("  detail: {detail}"));
            if !stage.worker_results.is_empty() {
                lines.push(format!(
                    "  workers: {}/{} failed",
                    stage.failed_worker_count,
                    stage.worker_results.len()
                ));
                if let Some(first_failed) =
                    stage.worker_results.iter().find(|worker| worker.rc != 0)
                {
                    let reason = if first_failed.primary_failure_reason.is_empty() {
                        "see worker log"
                    } else {
                        first_failed.primary_failure_reason.as_str()
                    };
                    lines.push(format!(
                        "  first_failed_node: `{}` reason={}",
                        first_failed.label, reason
                    ));
                    if !first_failed.snapshot_path.is_empty() {
                        lines.push(format!("  snapshot: `{}`", first_failed.snapshot_path));
                    }
                }
            }
        }
        ensure_parent_dir(summary_md.as_path())?;
        fs::write(summary_md.as_path(), lines.join("\n") + "\n").map_err(|err| {
            format!(
                "write markdown summary failed ({}): {err}",
                summary_md.display()
            )
        })?;

        Ok(format!(
            "live lab run summary generated: json={} md={}",
            summary_json.display(),
            summary_md.display()
        ))
    }
    fn old_execute_ops_write_live_linux_control_surface_report(
        config: WriteLiveLinuxControlSurfaceReportConfig,
    ) -> Result<String, String> {
        let report_path = resolve_path(config.report_path.as_path())?;
        let work_dir = resolve_path(config.work_dir.as_path())?;
        if !work_dir.is_dir() {
            return Err(format!(
                "work-dir must be an existing directory: {}",
                work_dir.display()
            ));
        }
        if config.host_labels.is_empty() {
            return Err("at least one --host-label is required".to_owned());
        }

        let Some((dns_host, dns_port)) = config.dns_bind_addr.rsplit_once(':') else {
            return Err(format!(
                "invalid --dns-bind-addr {:?}; expected host:port",
                config.dns_bind_addr
            ));
        };
        let dns_port_num = dns_port
            .parse::<u16>()
            .map_err(|err| format!("invalid dns bind port {dns_port:?}: {err}"))?;
        if dns_host.trim().is_empty() {
            return Err("dns bind host must not be empty".to_owned());
        }
        let allowed_udp = format!("{}:{}", dns_host.trim(), dns_port_num);
        let remote_dns_probe_status = parse_pass_fail_skip(
            config.remote_dns_probe_status.as_str(),
            "remote-dns-probe-status",
        )?;
        let captured_at_unix = if config.captured_at_unix == 0 {
            unix_now()
        } else {
            config.captured_at_unix
        };
        let captured_at = if config.captured_at_utc.trim().is_empty() {
            format!("{captured_at_unix}")
        } else {
            config.captured_at_utc.trim().to_owned()
        };

        let mut typed_hosts: Vec<(String, LiveLinuxControlSurfaceHostResultView)> = Vec::new();
        let mut overall = CHECK_PASS.to_owned();
        for label in &config.host_labels {
            let daemon_meta =
                fs::read_to_string(work_dir.join(format!("{label}.daemon_socket.txt")))
                    .map_err(|err| format!("read {label} daemon metadata failed: {err}"))?;
            let helper_meta =
                fs::read_to_string(work_dir.join(format!("{label}.helper_socket.txt")))
                    .map_err(|err| format!("read {label} helper metadata failed: {err}"))?;
            let listeners_raw =
                fs::read_to_string(work_dir.join(format!("{label}.inet_listeners.txt")))
                    .map_err(|err| format!("read {label} listener capture failed: {err}"))?;
            let dns_service_state =
                fs::read_to_string(work_dir.join(format!("{label}.managed_dns_state.txt")))
                    .map_err(|err| format!("read {label} DNS service state failed: {err}"))?;

            let daemon_meta_trimmed = daemon_meta.trim().to_owned();
            let helper_meta_trimmed = helper_meta.trim().to_owned();
            let daemon_parts = daemon_meta_trimmed.split('|').collect::<Vec<_>>();
            let helper_parts = helper_meta_trimmed.split('|').collect::<Vec<_>>();
            let daemon_owner = daemon_parts.get(2).copied().unwrap_or_default();
            let daemon_group = daemon_parts.get(3).copied().unwrap_or_default();
            let daemon_owner_ok = daemon_owner == "root" || daemon_owner == "rustynetd";
            let daemon_ok = daemon_parts.len() == 4
                && daemon_parts[0] == "socket"
                && daemon_parts[1] == "600"
                && daemon_owner_ok
                && daemon_group == daemon_owner;
            let helper_ok = helper_parts.len() == 4
                && helper_parts[0] == "socket"
                && helper_parts[1] == "660"
                && helper_parts[2] == "root";

            let mut tcp_listener_ok = true;
            let mut udp_listener_ok = true;
            let mut rustynet_listener_lines = Vec::new();
            for line in listeners_raw
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
            {
                if !line.contains("rustynetd") {
                    continue;
                }
                rustynet_listener_lines.push(line.to_owned());
                let parts = line.split_whitespace().collect::<Vec<_>>();
                if parts.len() < 5 {
                    tcp_listener_ok = false;
                    udp_listener_ok = false;
                    continue;
                }
                let proto = parts[0];
                let local_addr = parts[4];
                if proto.starts_with("tcp") {
                    tcp_listener_ok = false;
                } else if proto.starts_with("udp") {
                    if local_addr != allowed_udp {
                        udp_listener_ok = false;
                    }
                } else {
                    udp_listener_ok = false;
                }
            }

            if !daemon_ok || !helper_ok || !tcp_listener_ok || !udp_listener_ok {
                overall = CHECK_FAIL.to_owned();
            }

            typed_hosts.push((
                label.clone(),
                LiveLinuxControlSurfaceHostResultView {
                    checks: LiveLinuxControlSurfaceHostChecksView {
                        daemon_socket_secure: pass_or_fail(daemon_ok),
                        helper_socket_secure: pass_or_fail(helper_ok),
                        no_rustynet_tcp_listener: pass_or_fail(tcp_listener_ok),
                        rustynet_udp_loopback_only: pass_or_fail(udp_listener_ok),
                    },
                    evidence: LiveLinuxControlSurfaceHostEvidenceView {
                        daemon_socket_meta: daemon_meta_trimmed,
                        helper_socket_meta: helper_meta_trimmed,
                        managed_dns_service_state: dns_service_state.trim().to_owned(),
                        rustynet_listener_lines,
                    },
                },
            ));
        }

        if remote_dns_probe_status == CHECK_FAIL {
            overall = CHECK_FAIL.to_owned();
        }

        let all_daemon_ok = typed_hosts
            .iter()
            .all(|(_, host)| host.checks.daemon_socket_secure == CHECK_PASS);
        let all_helper_ok = typed_hosts
            .iter()
            .all(|(_, host)| host.checks.helper_socket_secure == CHECK_PASS);
        let all_no_tcp = typed_hosts
            .iter()
            .all(|(_, host)| host.checks.no_rustynet_tcp_listener == CHECK_PASS);
        let all_udp_loopback = typed_hosts
            .iter()
            .all(|(_, host)| host.checks.rustynet_udp_loopback_only == CHECK_PASS);

        let mut hosts_map: Map<String, Value> = Map::new();
        for (label, host_view) in &typed_hosts {
            let host_value = serde_json::to_value(host_view).map_err(|err| {
                format!("serialize control-surface host view ({label}) failed: {err}")
            })?;
            hosts_map.insert(label.clone(), host_value);
        }

        let report = LiveLinuxControlSurfaceReportView {
            phase: "phase10".to_owned(),
            mode: "live_linux_control_surface_exposure".to_owned(),
            evidence_mode: "measured".to_owned(),
            captured_at,
            captured_at_unix,
            status: overall.clone(),
            dns_bind_addr: config.dns_bind_addr,
            checks: LiveLinuxControlSurfaceAggregateChecksView {
                all_daemon_sockets_secure: pass_or_fail(all_daemon_ok),
                all_helper_sockets_secure: pass_or_fail(all_helper_ok),
                no_rustynet_tcp_listeners: pass_or_fail(all_no_tcp),
                rustynet_udp_loopback_only: pass_or_fail(all_udp_loopback),
                remote_underlay_dns_probe_blocked: remote_dns_probe_status,
            },
            hosts: hosts_map,
            evidence: LiveLinuxControlSurfaceEvidenceView {
                remote_underlay_dns_probe_output: config.remote_dns_probe_output,
            },
        };

        let payload = serde_json::to_value(&report)
            .map_err(|err| format!("serialize control-surface report failed: {err}"))?;
        write_json_pretty(report_path.as_path(), &payload)?;
        Ok(report.status)
    }
    fn redact_golden_lines() -> Vec<&'static str> {
        vec![
            "password = hunter2",
            "API_KEY: abc123",
            "let secret = \"value\";",
            "my pass phrase here",
            "token=abc def",
            "Password\t hunter2\t extra",
            "no keyword line",
            "",
            "password",
            "password:",
            "password:   ",
            "значение password: токе#н",
            "password=<keep the rest here>",
            "xpassword=xpassword xpassword=xpassword",
        ]
    }

    #[test]
    fn redact_old_equals_new_over_mutations() {
        let mut rng = Rng(0x6B10_0000_0000_0011);
        let mut checked = 0usize;
        let keywords = ["passphrase", "password", "secret", "token", "api_key"];
        for base in redact_golden_lines() {
            for keyword in keywords {
                check(
                    "redact_first_keyword_value GOLDEN",
                    old_redact_first_keyword_value(base, keyword),
                    redact_first_keyword_value(base, keyword),
                    &format!("{keyword} in {base:?}"),
                );
                checked += 1;
            }
            check(
                "redact_forensics_line GOLDEN",
                old_redact_forensics_line(base),
                redact_forensics_line(base),
                base,
            );
            checked += 1;
            for _ in 0..MUTATIONS {
                let candidate = mutate_string(base, &mut rng);
                for keyword in keywords {
                    let old = old_redact_first_keyword_value(candidate.as_str(), keyword);
                    let new = redact_first_keyword_value(candidate.as_str(), keyword);
                    assert_eq!(
                        old, new,
                        "DIVERGENCE in redact_first_keyword_value keyword {keyword} on {candidate:?}"
                    );
                    checked += 1;
                }
                let old = old_redact_forensics_line(candidate.as_str());
                let new = redact_forensics_line(candidate.as_str());
                assert_eq!(
                    old, new,
                    "DIVERGENCE in redact_forensics_line on {candidate:?}"
                );
                checked += 1;
            }
        }
        assert!(checked >= 100_000, "mutation floor: only {checked}");
    }

    #[test]
    fn parse_network_prefix_old_equals_new_over_mutations() {
        let mut rng = Rng(0x6B11_0000_0000_0012);
        let bases = [
            "10.0.0",
            " 10.1.2 ",
            "0.0.0",
            "255.255.255",
            "10.0",
            "10.0.0.1",
            "a.b.c",
            "1.2.300",
            "",
            "1..2",
            "1.2.3.4.5",
            "300.1.2",
        ];
        let mut checked = 0usize;
        for base in bases {
            check(
                "parse_network_prefix GOLDEN",
                old_parse_network_prefix(base),
                parse_network_prefix(base),
                base,
            );
            checked += 1;
            for _ in 0..MUTATIONS {
                let candidate = mutate_string(base, &mut rng);
                let old = old_parse_network_prefix(candidate.as_str());
                let new = parse_network_prefix(candidate.as_str());
                check("parse_network_prefix", old, new, candidate.as_str());
                checked += 1;
            }
        }
        assert!(checked >= 15_000, "mutation floor: only {checked}");
    }

    fn golden_dns_response() -> Vec<u8> {
        let mut response = Vec::new();
        response.extend_from_slice(&[
            0x12, 0x34, // id
            0x81, 0x80, // flags: qr, rd, ra, rcode 0
            0x00, 0x01, // qdcount
            0x00, 0x01, // ancount
            0x00, 0x00, 0x00, 0x00, // nscount, arcount
        ]);
        for label in ["host", "foo", "com"] {
            response.push(label.len() as u8);
            response.extend_from_slice(label.as_bytes());
        }
        response.push(0);
        response.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // type A, class IN
        response.extend_from_slice(&[0xC0, 0x0C]); // answer name pointer
        response.extend_from_slice(&[
            0x00, 0x01, 0x00, 0x01, // type A, class IN
            0x00, 0x00, 0x00, 0x3C, // ttl 60
            0x00, 0x04, // rdlen 4
            10, 1, 2, 3, // 10.1.2.3
        ]);
        response
    }

    #[test]
    fn dns_parsers_old_equals_new_over_mutations() {
        let mut rng = Rng(0x6B12_0000_0000_0013);
        let golden = golden_dns_response();
        let mut checked = 0usize;
        for offset in [0usize, 12, 31, golden.len(), golden.len() + 7] {
            check(
                "skip_dns_name GOLDEN",
                old_skip_dns_name(golden.as_slice(), offset),
                skip_dns_name(golden.as_slice(), offset),
                &format!("offset {offset}"),
            );
            check(
                "decode_first_dns_answer GOLDEN",
                old_decode_first_dns_answer(golden.as_slice(), 0, 1),
                decode_first_dns_answer(golden.as_slice(), 0, 1),
                "golden response",
            );
            checked += 2;
        }
        check(
            "decode_first_dns_answer GOLDEN no-answers",
            old_decode_first_dns_answer(golden.as_slice(), 3, 0),
            decode_first_dns_answer(golden.as_slice(), 3, 0),
            "golden response, ancount 0",
        );
        checked += 1;
        for _ in 0..MUTATIONS {
            let candidate = mutate_bytes(golden.as_slice(), &mut rng);
            let old = old_decode_first_dns_answer(candidate.as_slice(), 0, 1);
            let new = decode_first_dns_answer(candidate.as_slice(), 0, 1);
            check("decode_first_dns_answer", old, new, "mutated response");
            for offset in [0usize, 1, 12, candidate.len(), candidate.len() + 3] {
                let old = old_skip_dns_name(candidate.as_slice(), offset);
                let new = skip_dns_name(candidate.as_slice(), offset);
                check(
                    "skip_dns_name",
                    old,
                    new,
                    &format!("mutated response offset {offset}"),
                );
                checked += 1;
            }
            checked += 1;
        }
        assert!(checked >= 12_000, "mutation floor: only {checked}");
    }
    struct Sandbox {
        root: PathBuf,
    }

    impl Sandbox {
        fn new(name: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "rustynet-aq08-6b-{name}-{stamp}-{}",
                std::process::id()
            ));
            fs::create_dir_all(&root).expect("sandbox root");
            Sandbox { root }
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn write_file(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("fixture parent dir");
        }
        fs::write(path, body).expect("fixture write");
    }

    fn compare_reports(
        label: &str,
        old: Result<String, String>,
        new: Result<String, String>,
        old_output: &Path,
        new_output: &Path,
    ) {
        match (old, new) {
            (Ok(_), Ok(_)) => {
                let old_body = fs::read(old_output).expect("old output readable");
                let new_body = fs::read(new_output).expect("new output readable");
                assert_eq!(old_body, new_body, "DIVERGENCE in {label}: output bytes");
            }
            (Err(old_error), Err(new_error)) => {
                assert_eq!(old_error, new_error, "DIVERGENCE in {label}: error text");
            }
            (old, new) => {
                panic!("DIVERGENCE in {label}: {old:?} vs {new:?}");
            }
        }
    }

    #[test]
    fn preflight_report_old_equals_new_over_generated_rows() {
        let sandbox = Sandbox::new("preflight");
        let nodes_tsv = sandbox.root.join("nodes.tsv");
        let stage_dir = sandbox.root.join("stage");
        fs::create_dir_all(&stage_dir).expect("stage dir");
        let base = [
            "node-a\troot@10.0.0.1\tid-a\tcontrol",
            "node-b\troot@10.0.0.2\tid-b\tworker",
            "node-c\troot@10.0.0.3\tid-c\tworker\tlinux\t6.8.0",
        ]
        .join("\n");
        write_file(&nodes_tsv, &format!("{base}\n"));
        let mut rng = Rng(0x6B13_0000_0000_0014);
        let mut checked = 0usize;
        for iteration in 0..=(MUTATIONS / 10) {
            let body = if iteration == 0 {
                format!("{base}\n")
            } else {
                mutate_string(base.as_str(), &mut rng)
            };
            write_file(&nodes_tsv, &body);
            let old_output = sandbox.root.join(format!("preflight-old-{iteration}.json"));
            let new_output = sandbox.root.join(format!("preflight-new-{iteration}.json"));
            let config = |output: PathBuf| WriteCrossNetworkPreflightReportConfig {
                nodes_tsv: nodes_tsv.clone(),
                stage_dir: stage_dir.clone(),
                output,
                reference_unix: 1_700_000_000,
                max_clock_skew_secs: 60,
                discovery_max_age_secs: 600,
                signed_artifact_max_age_secs: 600,
            };
            let old =
                old_execute_ops_write_cross_network_preflight_report(config(old_output.clone()));
            let new = execute_ops_write_cross_network_preflight_report(config(new_output.clone()));
            compare_reports("preflight_report", old, new, &old_output, &new_output);
            checked += 1;
        }
        assert!(checked >= 200, "fixture floor: only {checked}");
    }

    #[test]
    fn run_summary_old_equals_new_over_generated_rows() {
        let sandbox = Sandbox::new("run-summary");
        let nodes_tsv = sandbox.root.join("nodes.tsv");
        let stages_tsv = sandbox.root.join("stages.tsv");
        let report_dir = sandbox.root.join("report");
        let state_dir = report_dir.join("state").join("parallel-nightly");
        fs::create_dir_all(&state_dir).expect("state dir");
        write_file(
            state_dir.join("results.tsv").as_path(),
            "nightly\tworker-a\troot@10.0.0.2\tid-b\tworker\t1\tt0\tt1\tlog\tsnap\troute\tdns\tdns zone missing\nnode-x\troot@10.0.0.9\tid-x\tworker\t0\textra.log\n",
        );
        let nodes_base = "node-a\troot@10.0.0.1\tid-a\tcontrol\nnode-b\troot@10.0.0.2\tid-b\tworker\tlinux\nnode-c\troot@10.0.0.3\tid-c\tworker\tlinux\t6.8.0\n";
        let stages_base = "nightly\tmajor\tfail\t2\t/var/log/nightly.log\tdns zone missing\t2026-04-08T10:00:00Z\t2026-04-08T10:05:00Z\nbootstrap\tminor\tpass\t0\t/var/log/boot.log\tok\t2026-04-08T09:55:00Z\t2026-04-08T09:56:00Z\nshort\tminor\tpass";
        write_file(&nodes_tsv, nodes_base);
        write_file(&stages_tsv, stages_base);
        let mut rng = Rng(0x6B14_0000_0000_0015);
        let mut checked = 0usize;
        for iteration in 0..=(MUTATIONS / 10) {
            let stages_body = if iteration == 0 {
                stages_base.to_owned()
            } else {
                mutate_string(stages_base, &mut rng)
            };
            let nodes_body = if iteration == 0 {
                nodes_base.to_owned()
            } else {
                mutate_string(nodes_base, &mut rng)
            };
            write_file(&stages_tsv, &stages_body);
            write_file(&nodes_tsv, &nodes_body);
            let old_json = sandbox.root.join(format!("summary-old-{iteration}.json"));
            let new_json = sandbox.root.join(format!("summary-new-{iteration}.json"));
            let old_md = sandbox.root.join(format!("summary-old-{iteration}.md"));
            let new_md = sandbox.root.join(format!("summary-new-{iteration}.md"));
            let config =
                |summary_json: PathBuf, summary_md: PathBuf| WriteLiveLinuxLabRunSummaryConfig {
                    nodes_tsv: nodes_tsv.clone(),
                    stages_tsv: stages_tsv.clone(),
                    summary_json,
                    summary_md,
                    run_id: "run-1".to_owned(),
                    network_id: "net-1".to_owned(),
                    report_dir: report_dir.display().to_string(),
                    overall_status: "fail".to_owned(),
                    started_at_local: "2026-04-08 10:00:00".to_owned(),
                    started_at_utc: "2026-04-08T10:00:00Z".to_owned(),
                    started_at_unix: 1_700_000_000,
                    finished_at_local: "2026-04-08 10:05:00".to_owned(),
                    finished_at_utc: "2026-04-08T10:05:00Z".to_owned(),
                    finished_at_unix: 1_700_000_300,
                    elapsed_secs: 300,
                    elapsed_human: "5m".to_owned(),
                    run_note: "note".to_owned(),
                    git_commit: Some("deadbeef".to_owned()),
                    git_tree_clean: Some(true),
                    source_mode: Some("worktree".to_owned()),
                    repo_ref: Some("wt/submodule-migration".to_owned()),
                };
            let old = old_execute_ops_write_live_linux_lab_run_summary(config(
                old_json.clone(),
                old_md.clone(),
            ));
            let new = execute_ops_write_live_linux_lab_run_summary(config(
                new_json.clone(),
                new_md.clone(),
            ));
            match (&old, &new) {
                (Ok(_), Ok(_)) => {
                    for (old_path, new_path) in [(&old_json, &new_json), (&old_md, &new_md)] {
                        let old_body = fs::read(old_path).expect("old summary readable");
                        let new_body = fs::read(new_path).expect("new summary readable");
                        assert_eq!(
                            old_body, new_body,
                            "DIVERGENCE in run_summary output {old_path:?}"
                        );
                    }
                }
                (Err(old_error), Err(new_error)) => {
                    assert_eq!(old_error, new_error, "DIVERGENCE in run_summary error");
                }
                (old, new) => panic!("DIVERGENCE in run_summary: {old:?} vs {new:?}"),
            }
            checked += 1;
        }
        assert!(checked >= 200, "fixture floor: only {checked}");
    }

    #[test]
    fn forensics_bundle_old_equals_new_over_generated_rows() {
        let sandbox = Sandbox::new("forensics");
        let nodes_tsv = sandbox.root.join("nodes.tsv");
        let stage_dir = sandbox.root.join("stage");
        fs::create_dir_all(&stage_dir).expect("stage dir");
        write_file(stage_dir.join("route_matrix.txt").as_path(), "route\n");
        write_file(
            stage_dir.join("cluster_snapshot.txt").as_path(),
            "cluster\n",
        );
        let manifest = format!(
            "{{\"mode\":\"cross_network_failure_forensics\",\"stage\":\"nightly\",\"bundle_dir\":{:?},\"nodes\":[{{\"label\":\"node-a\"}},{{\"label\":\"node-b\"}}]}}",
            stage_dir.display().to_string()
        );
        write_file(stage_dir.join("manifest.json").as_path(), &manifest);
        let base = "node-a\troot@10.0.0.1\tid-a\tcontrol\nnode-b\troot@10.0.0.2\tid-b\tworker\n";
        write_file(&nodes_tsv, base);
        let mut rng = Rng(0x6B15_0000_0000_0016);
        let mut checked = 0usize;
        for iteration in 0..=(MUTATIONS / 10) {
            let body = if iteration == 0 {
                base.to_owned()
            } else {
                mutate_string(base, &mut rng)
            };
            write_file(&nodes_tsv, &body);
            let old_output = sandbox.root.join(format!("bundle-old-{iteration}.json"));
            let new_output = sandbox.root.join(format!("bundle-new-{iteration}.json"));
            let config = |output: PathBuf| ValidateCrossNetworkForensicsBundleConfig {
                nodes_tsv: nodes_tsv.clone(),
                stage_name: "nightly".to_owned(),
                stage_dir: stage_dir.clone(),
                output,
            };
            let old =
                old_execute_ops_validate_cross_network_forensics_bundle(config(old_output.clone()));
            let new =
                execute_ops_validate_cross_network_forensics_bundle(config(new_output.clone()));
            compare_reports("forensics_bundle", old, new, &old_output, &new_output);
            checked += 1;
        }
        // missing stage dir: error parity
        let config = |output: PathBuf| ValidateCrossNetworkForensicsBundleConfig {
            nodes_tsv: nodes_tsv.clone(),
            stage_name: "nightly".to_owned(),
            stage_dir: sandbox.root.join("does-not-exist"),
            output,
        };
        let old = old_execute_ops_validate_cross_network_forensics_bundle(config(
            sandbox.root.join("missing-old.json"),
        ));
        let new = execute_ops_validate_cross_network_forensics_bundle(config(
            sandbox.root.join("missing-new.json"),
        ));
        compare_reports(
            "forensics_bundle missing stage dir",
            old,
            new,
            &sandbox.root.join("missing-old.json"),
            &sandbox.root.join("missing-new.json"),
        );
        assert!(checked >= 200, "fixture floor: only {checked}");
    }

    #[test]
    fn control_surface_old_equals_new_over_generated_evidence() {
        let sandbox = Sandbox::new("control-surface");
        let work_dir = sandbox.root.join("work");
        fs::create_dir_all(&work_dir).expect("work dir");
        let daemon_base = "socket|600|root|root";
        let helper_base = "socket|660|root|root";
        let listeners_base =
            "udp 1 2 3 127.0.0.1:5353 rustynetd\ntcp 1 2 3 127.0.0.1:99 rustynetd\n";
        let dns_base = "active\n";
        let mut rng = Rng(0x6B16_0000_0000_0017);
        let mut checked = 0usize;
        for iteration in 0..=(MUTATIONS / 10) {
            let daemon = if iteration == 0 {
                daemon_base.to_owned()
            } else {
                mutate_string(daemon_base, &mut rng)
            };
            let helper = if iteration == 0 {
                helper_base.to_owned()
            } else {
                mutate_string(helper_base, &mut rng)
            };
            let listeners = if iteration == 0 {
                listeners_base.to_owned()
            } else {
                mutate_string(listeners_base, &mut rng)
            };
            write_file(work_dir.join("alpha.daemon_socket.txt").as_path(), &daemon);
            write_file(work_dir.join("alpha.helper_socket.txt").as_path(), &helper);
            write_file(
                work_dir.join("alpha.inet_listeners.txt").as_path(),
                &listeners,
            );
            write_file(
                work_dir.join("alpha.managed_dns_state.txt").as_path(),
                dns_base,
            );
            let old_report = sandbox.root.join(format!("control-old-{iteration}.json"));
            let new_report = sandbox.root.join(format!("control-new-{iteration}.json"));
            let config = |report_path: PathBuf| WriteLiveLinuxControlSurfaceReportConfig {
                report_path,
                dns_bind_addr: "127.0.0.1:5353".to_owned(),
                remote_dns_probe_status: "pass".to_owned(),
                remote_dns_probe_output: "blocked by policy".to_owned(),
                work_dir: work_dir.clone(),
                host_labels: vec!["alpha".to_owned()],
                captured_at_utc: "2026-04-08T10:00:00Z".to_owned(),
                captured_at_unix: 1_700_000_000,
            };
            let old =
                old_execute_ops_write_live_linux_control_surface_report(config(old_report.clone()));
            let new =
                execute_ops_write_live_linux_control_surface_report(config(new_report.clone()));
            match (&old, &new) {
                (Ok(old_status), Ok(new_status)) => {
                    assert_eq!(
                        old_status, new_status,
                        "DIVERGENCE in control_surface status on {iteration}"
                    );
                    let old_body = fs::read(&old_report).expect("old report readable");
                    let new_body = fs::read(&new_report).expect("new report readable");
                    assert_eq!(
                        old_body, new_body,
                        "DIVERGENCE in control_surface bytes on {iteration}"
                    );
                }
                (Err(old_error), Err(new_error)) => {
                    assert_eq!(
                        old_error, new_error,
                        "DIVERGENCE in control_surface error on {iteration}"
                    );
                }
                (old, new) => {
                    panic!("DIVERGENCE in control_surface on {iteration}: {old:?} vs {new:?}")
                }
            }
            checked += 1;
        }
        assert!(checked >= 200, "fixture floor: only {checked}");
    }
}

#[cfg(test)]
mod peer_endpoint_fallback_tests {
    use super::peer_endpoints_with_daemon_fallback;

    #[test]
    fn kernel_wg_output_is_returned_unchanged() {
        let wg = "key1\t192.0.2.7:51820\n";
        assert_eq!(
            peer_endpoints_with_daemon_fallback(wg, "managed_peer_endpoints=n/10.0.0.1:1"),
            wg
        );
    }

    #[test]
    fn empty_kernel_output_falls_back_to_the_daemons_managed_endpoints() {
        let status = "state=ExitActive managed_peer_endpoints=exit/192.168.123.222:51820+relay/192.168.122.57:51820 x=1";
        assert_eq!(
            peer_endpoints_with_daemon_fallback("", status),
            "192.168.123.222:51820\n192.168.122.57:51820"
        );
        assert_eq!(
            peer_endpoints_with_daemon_fallback("  \n", status),
            "192.168.123.222:51820\n192.168.122.57:51820"
        );
    }

    #[test]
    fn nothing_is_invented_when_the_daemon_has_no_endpoint() {
        for status in [
            "",
            "daemon unreachable: Connection refused",
            "managed_peer_endpoints=none",
            "managed_peer_endpoints=exit/none",
            "managed_peer_endpoints=/1.2.3.4:5",
        ] {
            assert_eq!(
                peer_endpoints_with_daemon_fallback("", status),
                "",
                "{status}"
            );
        }
    }
}

#[cfg(test)]
mod hijack_evidence_honesty_tests {
    use super::*;

    /// F1: the fail-closed posture in the shared fixture is tied to the
    /// tampered bundle via the daemon's signature-error rendering, so the
    /// remaining slots (adoption, recovery, source honesty) are what the tests
    /// below exercise.
    fn write(
        baseline: &str,
        after_hijack: &str,
        after_recovery: &str,
        source: &str,
    ) -> (String, serde_json::Value) {
        write_with_status(
            "state=FailClosed bootstrap_error=auto-tunnel signature verification failed restricted_safe_mode=true",
            baseline,
            after_hijack,
            after_recovery,
            source,
        )
    }

    fn write_with_status(
        status_after_hijack: &str,
        baseline: &str,
        after_hijack: &str,
        after_recovery: &str,
        source: &str,
    ) -> (String, serde_json::Value) {
        let path = std::env::temp_dir().join(format!(
            "rustynet-hijack-honesty-{}-{}.json",
            std::process::id(),
            baseline.len() * 31 + after_hijack.len() * 7 + after_recovery.len() + source.len()
        ));
        let status = execute_ops_write_live_linux_endpoint_hijack_report(
            WriteLiveLinuxEndpointHijackReportConfig {
                report_path: path.clone(),
                rogue_endpoint_ip: "192.168.18.77".to_owned(),
                baseline_status: "state=ExitActive restricted_safe_mode=false".to_owned(),
                baseline_netcheck: "path_mode=direct_active".to_owned(),
                baseline_endpoints: baseline.to_owned(),
                status_after_hijack: status_after_hijack.to_owned(),
                netcheck_after_hijack: "path_mode=fail_closed".to_owned(),
                endpoints_after_hijack: after_hijack.to_owned(),
                status_after_recovery: "state=ExitActive restricted_safe_mode=false".to_owned(),
                endpoints_after_recovery: after_recovery.to_owned(),
                endpoint_source: source.to_owned(),
                captured_at_utc: "2026-03-21T10:00:00Z".to_owned(),
                captured_at_unix: 1_772_983_200,
            },
        )
        .expect("write report");
        let body = fs::read_to_string(&path).expect("read report");
        let _ = fs::remove_file(&path);
        (status, serde_json::from_str(&body).expect("json"))
    }

    /// The healthy case on the userspace backend: endpoints come from the daemon,
    /// the fail-closed daemon legitimately lists none, and the report says so.
    #[test]
    fn a_witnessed_baseline_lets_an_empty_post_hijack_list_pass_and_is_recorded() {
        let listed = "192.168.122.57:51820\n192.168.123.222:51820";
        let (status, report) = write(listed, "", listed, "daemon_status");
        assert_eq!(status, "pass");
        assert_eq!(report["evidence"]["endpoint_source"], "daemon_status");
        assert_eq!(
            report["evidence"]["observed_endpoint_counts"],
            "baseline=2 after_hijack=0 after_recovery=2"
        );
    }

    /// F1: an endpoint source that cannot see peers (empty baseline) must not
    /// let "the rogue endpoint is absent" pass vacuously.
    #[test]
    fn an_empty_baseline_makes_rogue_not_adopted_fail() {
        let listed = "192.168.122.57:51820";
        let (status, report) = write("", "", listed, "kernel_wg");
        assert_eq!(status, "fail");
        assert_eq!(report["checks"]["rogue_endpoint_not_adopted"], "fail");
        assert_eq!(
            report["checks"]["recovery_keeps_rogue_endpoint_rejected"],
            "pass"
        );
    }

    #[test]
    fn an_empty_recovery_list_cannot_prove_the_rogue_stayed_rejected() {
        let listed = "192.168.122.57:51820";
        let (status, report) = write(listed, "", "", "daemon_status");
        assert_eq!(status, "fail");
        assert_eq!(
            report["checks"]["recovery_keeps_rogue_endpoint_rejected"],
            "fail"
        );
    }

    #[test]
    fn a_rogue_endpoint_after_hijack_or_recovery_still_fails() {
        let listed = "192.168.122.57:51820";
        let rogue = "192.168.18.77:51820";
        let (_, report) = write(listed, rogue, listed, "kernel_wg");
        assert_eq!(report["checks"]["rogue_endpoint_not_adopted"], "fail");
        let (_, report) = write(listed, "", rogue, "kernel_wg");
        assert_eq!(
            report["checks"]["recovery_keeps_rogue_endpoint_rejected"],
            "fail"
        );
    }

    #[test]
    fn an_unknown_source_is_recorded_as_unknown_never_invented() {
        let listed = "192.168.122.57:51820";
        let (_, report) = write(listed, "", listed, "");
        assert_eq!(report["evidence"]["endpoint_source"], "unknown");
        let (_, report) = write(listed, "", listed, "something-else");
        assert_eq!(report["evidence"]["endpoint_source"], "unknown");
    }

    #[test]
    fn endpoint_count_ignores_blank_lines_and_unset_wg_endpoints() {
        assert_eq!(endpoint_count(""), 0);
        assert_eq!(endpoint_count("  \n\n"), 0);
        assert_eq!(endpoint_count("key1\t(none)\n"), 0);
        assert_eq!(endpoint_count("key1\t192.0.2.7:51820\nkey2\t(none)\n"), 1);
        assert_eq!(endpoint_count("192.0.2.7:51820\n192.0.2.8:51820"), 2);
    }

    #[test]
    fn the_endpoint_source_follows_what_kernel_wg_printed() {
        assert_eq!(peer_endpoint_source("key\t192.0.2.7:51820\n"), "kernel_wg");
        assert_eq!(peer_endpoint_source(""), "daemon_status");
        assert_eq!(peer_endpoint_source("  \n"), "daemon_status");
    }

    #[test]
    fn only_an_exact_fail_closed_state_token_counts_as_fail_closed() {
        assert!(status_reports_fail_closed(
            "node_id=a state=FailClosed restricted_safe_mode=true"
        ));
        assert!(!status_reports_fail_closed(
            "state=ExitActive restricted_safe_mode=false"
        ));
        assert!(!status_reports_fail_closed("state=FailClosedX"));
        assert!(!status_reports_fail_closed(
            "last_reconcile_error=state=FailClosed"
        ));
        assert!(!status_reports_fail_closed(
            "error [transient_failure (70)]: daemon unreachable: connect failed"
        ));
        assert!(!status_reports_fail_closed(""));
    }

    /// F1: a fail-closed posture only witnesses the hijack when the daemon's
    /// own error fields tie it to the tampered bundle's signature.
    #[test]
    fn fail_closed_witnesses_the_hijack_only_when_the_error_cites_the_signature() {
        // Live rendering class: `restrict_recoverable` stores the tampered
        // bundle refusal in `bootstrap_error` and the multi-word text follows
        // the field token on the status line.
        assert!(status_fail_closed_tied_to_signature_failure(
            "node_id=c1 state=FailClosed bootstrap_error=auto-tunnel signature verification failed"
        ));
        // The reconcile path may surface the refusal via `last_reconcile_error`.
        assert!(status_fail_closed_tied_to_signature_failure(
            "node_id=c1 state=FailClosed last_reconcile_error=auto-tunnel reconcile failed: auto-tunnel signature verification failed encrypted_key_store=true"
        ));
        // Unrelated signature failures (trust, dns zone, traversal) do not tie to the assignment bundle.
        assert!(!status_fail_closed_tied_to_signature_failure(
            "state=FailClosed bootstrap_error=signed trust refresh failed: trust evidence signature verification failed reconcile_attempts=0"
        ));
        assert!(!status_fail_closed_tied_to_signature_failure(
            "state=FailClosed bootstrap_error=remote traversal fetch failed: signature verification failed: bad reconcile_attempts=0"
        ));
        // Live refresh rendering: wrapped message, next key terminates the value.
        assert!(status_fail_closed_tied_to_signature_failure(
            "state=FailClosed bootstrap_error=signed assignment refresh failed: auto-tunnel signature verification failed reconcile_attempts=0 reconcile_failures=0"
        ));
        // FailClosed without error text (unset fields render `none`) is no witness.
        assert!(!status_fail_closed_tied_to_signature_failure(
            "state=FailClosed restricted_safe_mode=true"
        ));
        assert!(!status_fail_closed_tied_to_signature_failure(
            "state=FailClosed bootstrap_error=none last_reconcile_error=none"
        ));
        // The signature text alone, without the exact FailClosed token, is no witness.
        assert!(!status_fail_closed_tied_to_signature_failure(
            "state=ExitActive bootstrap_error=auto-tunnel signature verification failed"
        ));
        // Look-alike field names never count.
        assert!(!status_fail_closed_tied_to_signature_failure(
            "state=FailClosed xbootstrap_error=auto-tunnel signature verification failed"
        ));
        assert!(!status_fail_closed_tied_to_signature_failure(
            "state=FailClosed my_last_reconcile_error=auto-tunnel signature verification failed"
        ));
        // The phrase in an unrelated field does not tie the posture to the bundle.
        assert!(!status_fail_closed_tied_to_signature_failure(
            "state=FailClosed dns_zone_error=auto-tunnel signature verification failed"
        ));
        assert!(!status_fail_closed_tied_to_signature_failure(""));
    }

    /// Report-level witness: the same FailClosed evidence passes with the
    /// signature tie and must fail without it (the old substring check let it
    /// pass on any fail-closed posture).
    #[test]
    fn hijack_drives_fail_closed_requires_the_signature_error_tie() {
        let listed = "192.168.122.57:51820";
        let (_, tied) = write(listed, "", listed, "daemon_status");
        assert_eq!(tied["checks"]["hijack_drives_fail_closed"], "pass");
        let (_, untied) = write_with_status(
            "state=FailClosed restricted_safe_mode=true",
            listed,
            "",
            listed,
            "daemon_status",
        );
        assert_eq!(untied["checks"]["hijack_drives_fail_closed"], "fail");
        assert_eq!(untied["status"], "fail");
    }
}

#[cfg(test)]
mod http_probe_tests {
    use super::*;
    use std::net::TcpListener;

    /// Serve one connection: `first`, a pause, then `second` (if any), close.
    fn serve_once(
        first: &'static str,
        second: Option<&'static str>,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            stream.write_all(first.as_bytes()).expect("first write");
            stream.flush().expect("flush");
            if let Some(second) = second {
                std::thread::sleep(Duration::from_millis(300));
                stream.write_all(second.as_bytes()).expect("second write");
            }
        });
        (port, handle)
    }

    fn probe(port: u16) -> Result<String, String> {
        execute_ops_e2e_http_probe_client(E2eHttpProbeClientConfig {
            host: "127.0.0.1".to_owned(),
            port,
            timeout_ms: 3000,
            expect_marker: "probe-ok".to_owned(),
        })
    }

    /// katana-xnet-1461, `cross_network_remote_exit_soak`: the header and the
    /// body arrived as two segments and the client judged the first one.
    #[test]
    fn a_body_that_arrives_after_the_header_is_still_read() {
        let (port, server) = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n",
            Some("probe-ok"),
        );
        assert_eq!(probe(port).as_deref(), Ok("probe-ok"));
        server.join().expect("server thread");
    }

    /// The verdict is not weakened: a complete response without the marker is
    /// still "missing", which the blocked-probe checks depend on.
    #[test]
    fn a_response_that_ends_without_the_marker_is_still_missing() {
        let (port, server) = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nother",
            None,
        );
        assert_eq!(
            probe(port),
            Err("probe marker missing from response".to_owned())
        );
        server.join().expect("server thread");
    }

    #[test]
    fn the_read_is_bounded_and_a_marker_split_across_reads_is_found() {
        struct Chunks(Vec<Vec<u8>>);
        impl Read for Chunks {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                let next = self.0.remove(0);
                buf[..next.len()].copy_from_slice(&next);
                Ok(next.len())
            }
        }
        let mut split = Chunks(vec![
            b"HTTP/1.1 200 OK\r\n\r\npro".to_vec(),
            b"be-ok".to_vec(),
        ]);
        assert!(
            read_http_probe_response(&mut split, "probe-ok")
                .expect("read")
                .contains("probe-ok")
        );
        // A peer that keeps sending without the marker is cut off at the
        // bound. The flood is finite (1 MiB) on purpose: if the bound is ever
        // removed this test fails on the length instead of eating memory.
        struct Flood {
            left: usize,
        }
        impl Read for Flood {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let size = buf.len().min(self.left);
                buf[..size].fill(b'x');
                self.left -= size;
                Ok(size)
            }
        }
        let mut flood = Flood { left: 1024 * 1024 };
        let text = read_http_probe_response(&mut flood, "probe-ok").expect("bounded read");
        assert!(text.len() >= HTTP_PROBE_RESPONSE_MAX_BYTES);
        assert!(text.len() <= HTTP_PROBE_RESPONSE_MAX_BYTES + 4096);
        assert!(flood.left > 0, "the reader stopped before the flood ended");
        assert!(!text.contains("probe-ok"));
    }

    #[test]
    fn the_server_response_is_one_buffer_with_the_body() {
        let response = http_probe_response("probe-ok");
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.contains("Content-Length: 8\r\n"));
        assert!(response.ends_with("\r\n\r\nprobe-ok"));
    }
}
