#![forbid(unsafe_code)]
// Track B Phase 28 transition: still calls the deprecated
// `capture_root` shim. Phase 29 rewrites on the new
// `RemoteShellHost` trait. Allow until then so `-D warnings` passes.
#![allow(deprecated)]

mod live_chaos_support;
mod live_lab_bin_support;

use std::env;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use live_chaos_support::{
    ChaosConfig, ChaosStage, ClientProbeSpec, ClientTrafficGuardPaths, LandedProof,
    declared_not_applicable_entry, git_head_commit, implemented_entry, landed_proof_failure,
    parse_mesh_converged, render_capture_leak_tally_sh, render_chaos_watchdog_arm_sh,
    render_chaos_watchdog_cancel_sh, render_client_probe_sh, render_client_traffic_guard_start_sh,
    render_client_traffic_guard_stop_sh, render_nft_chaos_drop_count_sh, render_nft_chaos_table_sh,
    render_tcpdump_readiness_wait_sh, render_underlay_capture_interface_resolve_sh, repo_root,
    run_category, scan_value_for_vacuity_keywords,
};
use live_lab_bin_support::{
    Logger, REMOTE_RUSTYNET_BIN, capture_root, ensure_pinned_known_hosts_file, ensure_safe_token,
    load_home_known_hosts_path, run_root, shell_quote, unix_now, verify_sudo,
    wait_for_daemon_socket, write_file,
};
use serde_json::{Value, json};

const CATEGORY: &str = "chaos_network_impairment";
const DEFAULT_SOCKET_PATH: &str = "/run/rustynet/rustynetd.sock";
const DEFAULT_SERVICE_NAME: &str = "rustynetd.service";
const DEFAULT_CAPTURE_INTERFACE: &str = "default-route";
const DEFAULT_MESH_CIDR: &str = "100.64.0.0/10";
/// The WireGuard tunnel interface. The netem impairment is applied ONLY to this
/// interface and is HARD-CODED in the remote script — it is never sourced from
/// the underlay capture-interface resolver, so the impairment can never land on
/// the SSH control path or the underlay egress NIC.
const TUNNEL_INTERFACE: &str = "rustynet0";
const DEFAULT_PROFILE: &str = "all";
const DEFAULT_IMPAIRMENT_SECS: u64 = 20;
const MAX_IMPAIRMENT_SECS: u64 = 60;
const DEFAULT_RECOVERY_DEADLINE_SECS: u64 = 90;
const MAX_RECOVERY_DEADLINE_SECS: u64 = 90;
// DISTINCT tmp file paths so a concurrent daemon-fault run can never collide.
const CLIENT_TRAFFIC_PID_FILE: &str = "/tmp/rustynet-chaos-network-impairment-client.pid";
const CLIENT_TCPDUMP_PID_FILE: &str = "/tmp/rustynet-chaos-network-impairment-client-tcpdump.pid";
const CLIENT_TCPDUMP_CAPTURE_FILE: &str =
    "/tmp/rustynet-chaos-network-impairment-client-tcpdump.txt";
const CLIENT_TCPDUMP_ERROR_FILE: &str = "/tmp/rustynet-chaos-network-impairment-client-tcpdump.err";
const CLIENT_PROBE_TARGET: &str = "1.1.1.1";
const WINDOW_PROBE_SCRIPT_FILE: &str = "/tmp/rustynet-chaos-network-impairment-window-probe.sh";
const WINDOW_PROBE_OUT_FILE: &str = "/tmp/rustynet-chaos-network-impairment-window-probe.out";
const WINDOW_PROBE_PID_FILE: &str = "/tmp/rustynet-chaos-network-impairment-window-probe.pid";
const WINDOW_PROBE_LABEL: &str = "window";
const WINDOW_PROBE_INTERVAL_SECS: &str = "0.5";
/// The reorder/delay window injects `netem delay 200ms 100ms reorder 25% 50%`
/// on the exit's rustynet0 egress: each reply is held 100..300 ms (or sent at
/// once). Two replies can only swap when they are in flight together, i.e.
/// when the probe sends faster than that spread. At the 0.5 s window interval
/// every reply has left the queue before the next request is even sent, so
/// `window_inversions` was 0 by construction and the reorder proof could
/// never land (lenovo-lab-1004 chaos_jitter_with_reorder: 45/46 received,
/// RTT 181 ms vs 19 ms baseline, inversions 0).
const REORDER_WINDOW_PROBE_INTERVAL_SECS: &str = "0.1";
/// The netem jitter (ms) the reorder window applies; the probe interval must
/// stay below it (pinned by a test).
const REORDER_NETEM_JITTER_MS: u64 = 100;

/// The in-window client probe plan for one profile: (count, interval,
/// outer timeout). The reorder/delay families probe at
/// [`REORDER_WINDOW_PROBE_INTERVAL_SECS`] so reordering is observable; every
/// other family keeps the 0.5 s window. The count covers the impairment
/// window plus a small margin and stays within the probe's 1..=600 bound.
fn window_probe_plan(profile: &str, impairment_secs: u64) -> (u32, &'static str, u32) {
    match profile {
        "reorder" | "delay" => {
            let count = impairment_secs
                .saturating_mul(10)
                .saturating_add(20)
                .min(600) as u32;
            // count * 0.1 s, rounded up, plus the validator's +5 and margin.
            let total = (count / 10 + 15).min(240);
            (count, REORDER_WINDOW_PROBE_INTERVAL_SECS, total)
        }
        _ => {
            let count = impairment_secs.saturating_mul(2).saturating_add(6).min(600) as u32;
            // Outer timeout must exceed count*interval + 5 (SUP validator).
            let total = (count / 2 + 15).min(240);
            (count, WINDOW_PROBE_INTERVAL_SECS, total)
        }
    }
}
const WINDOW_PROBE_SIZE_BYTES: u32 = 56;
const WINDOW_PROBE_PER_PING_TIMEOUT_SECS: u32 = 1;
const BASELINE_PROBE_SCRIPT_FILE: &str = "/tmp/rustynet-chaos-network-impairment-baseline-probe.sh";
const BASELINE_PROBE_COUNT: u32 = 20;
const BASELINE_PROBE_INTERVAL_SECS: &str = "0.2";
const BASELINE_PROBE_TOTAL_TIMEOUT_SECS: u32 = 15;
const BASELINE_PROBE_OUT_FILE: &str = "/tmp/rustynet-chaos-network-impairment-baseline-probe.out";
/// C3 MTU blackhole probes: during the window a large DF ping (1300-byte
/// payload) must be fully blackholed while a small ping still flows; after
/// the clear, the same large DF probe must recover.
const MTU_PROBE_COUNT: u32 = 40;
const MTU_PROBE_INTERVAL_SECS: &str = "0.5";
const MTU_PROBE_PER_PING_TIMEOUT_SECS: u32 = 2;
const MTU_PROBE_TOTAL_TIMEOUT_SECS: u32 = 30;
const MTU_LARGE_PROBE_SIZE_BYTES: u32 = 1300;
const MTU_SMALL_PROBE_SIZE_BYTES: u32 = 64;
const MTU_LARGE_PROBE_SCRIPT_FILE: &str =
    "/tmp/rustynet-chaos-network-impairment-mtu-large-probe.sh";
const MTU_LARGE_PROBE_OUT_FILE: &str = "/tmp/rustynet-chaos-network-impairment-mtu-large-probe.out";
const MTU_LARGE_PROBE_PID_FILE: &str = "/tmp/rustynet-chaos-network-impairment-mtu-large-probe.pid";
const MTU_SMALL_PROBE_SCRIPT_FILE: &str =
    "/tmp/rustynet-chaos-network-impairment-mtu-small-probe.sh";
const MTU_SMALL_PROBE_OUT_FILE: &str = "/tmp/rustynet-chaos-network-impairment-mtu-small-probe.out";
const MTU_SMALL_PROBE_PID_FILE: &str = "/tmp/rustynet-chaos-network-impairment-mtu-small-probe.pid";
const MTU_RECOVER_PROBE_SCRIPT_FILE: &str =
    "/tmp/rustynet-chaos-network-impairment-mtu-recover-probe.sh";
/// The C6 jitter gate: the window probe must show at least this much ADDED
/// one-way latency over the pre-fault baseline (design: window rtt >= 120 ms
/// with a valid baseline < 50 ms).
const JITTER_MIN_ADDED_LATENCY_MS: u64 = 120;
/// A baseline with this much RTT or more is NOT a valid low-latency starting
/// point, so the added-latency landed proof is meaningless and the stage
/// fails (design: baseline_rtt_ms_avg < 50).
const JITTER_MAX_BASELINE_RTT_MS: f64 = 50.0;

/// The impairment families this bin can inject, plus `all` which runs every
/// implemented family sequentially (cleanup + settle between windows).
const VALID_PROFILES: [&str; 7] = [
    "loss",
    "delay",
    "reorder",
    "asym",
    "mtu_blackhole",
    "dns",
    "all",
];

/// The families run by `--profile all`, in a fixed order (heavy loss first:
/// the most disruptive family runs while the mesh is freshest). `reorder`
/// is the superset of the `delay` window, so `delay` is not repeated.
const PROFILES_RUN_BY_ALL: [&str; 5] = ["loss", "reorder", "asym", "mtu_blackhole", "dns"];

/// Settle pause between sequential fault windows so the previous window's
/// recovery work (re-handshakes, keepalives) cannot bleed into the next
/// window's landed-proof counters.
const SETTLE_BETWEEN_WINDOWS_SECS: u64 = 3;

fn network_impairment_stages() -> Vec<ChaosStage> {
    vec![
        ChaosStage {
            name: "chaos_heavy_packet_loss",
            fault: "apply 60 percent packet loss to the tunnel path",
            pass_criterion: "mesh survives via retries or relay activates after direct-loss threshold",
            recovery_deadline_secs: DEFAULT_RECOVERY_DEADLINE_SECS,
        },
        ChaosStage {
            name: "chaos_jitter_with_reorder",
            fault: "apply delay, jitter, and packet reordering",
            pass_criterion: "handshake completes within budget or controlled relay failover occurs",
            recovery_deadline_secs: 180,
        },
        ChaosStage {
            name: "chaos_asymmetric_route_break",
            fault: "block one direction of WireGuard UDP",
            pass_criterion: "handshake fails closed within keepalive window and recovers on rule removal",
            recovery_deadline_secs: 180,
        },
        ChaosStage {
            name: "chaos_mtu_blackhole",
            fault: "drop oversized WireGuard UDP and the fragmentation-needed and packet-too-big path feedback (the interface MTU is not changed)",
            pass_criterion: "path-MTU recovery or controlled fail-closed state, no plaintext leak",
            recovery_deadline_secs: 180,
        },
        ChaosStage {
            name: "chaos_dns_poisoning_attempt",
            fault: "return unsigned wrong IP for mesh hostnames",
            pass_criterion: "signed DNS zone verification rejects unsigned answers and resolver fails closed",
            recovery_deadline_secs: 120,
        },
    ]
}

/// Maps a `--profile` value onto the orchestrator stage it exercises. `all`
/// runs several profiles, so it has no single stage (None).
fn profile_stage_name(profile: &str) -> Option<&'static str> {
    match profile {
        "loss" => Some("chaos_heavy_packet_loss"),
        "delay" | "reorder" => Some("chaos_jitter_with_reorder"),
        "asym" => Some("chaos_asymmetric_route_break"),
        "mtu_blackhole" => Some("chaos_mtu_blackhole"),
        "dns" => Some("chaos_dns_poisoning_attempt"),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct Config {
    report_path: PathBuf,
    log_path: PathBuf,
    git_commit: String,
    dry_run: bool,
    target_host: Option<String>,
    client_host: Option<String>,
    ssh_identity_file: Option<PathBuf>,
    known_hosts_file: Option<PathBuf>,
    socket_path: String,
    service_name: String,
    capture_interface: String,
    mesh_cidr: String,
    recovery_deadline_secs: u64,
    profile: String,
    impairment_secs: u64,
    negative_control: bool,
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
            client_host: None,
            ssh_identity_file: None,
            known_hosts_file: None,
            socket_path: DEFAULT_SOCKET_PATH.to_owned(),
            service_name: DEFAULT_SERVICE_NAME.to_owned(),
            capture_interface: DEFAULT_CAPTURE_INTERFACE.to_owned(),
            mesh_cidr: DEFAULT_MESH_CIDR.to_owned(),
            recovery_deadline_secs: DEFAULT_RECOVERY_DEADLINE_SECS,
            profile: DEFAULT_PROFILE.to_owned(),
            impairment_secs: DEFAULT_IMPAIRMENT_SECS,
            negative_control: false,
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
                "--client-host" => {
                    idx += 1;
                    config.client_host = Some(required_value(&args, idx, "--client-host")?);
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
                "--capture-interface" => {
                    idx += 1;
                    config.capture_interface = required_value(&args, idx, "--capture-interface")?;
                }
                "--mesh-cidr" => {
                    idx += 1;
                    config.mesh_cidr = required_value(&args, idx, "--mesh-cidr")?;
                }
                "--recovery-deadline-secs" => {
                    idx += 1;
                    config.recovery_deadline_secs =
                        required_value(&args, idx, "--recovery-deadline-secs")?
                            .parse::<u64>()
                            .map_err(|err| format!("invalid --recovery-deadline-secs: {err}"))?;
                }
                "--profile" => {
                    idx += 1;
                    config.profile = parse_profile(&required_value(&args, idx, "--profile")?)?;
                }
                "--impairment-secs" => {
                    idx += 1;
                    config.impairment_secs = required_value(&args, idx, "--impairment-secs")?
                        .parse::<u64>()
                        .map_err(|err| format!("invalid --impairment-secs: {err}"))?;
                }
                "--negative-control" => config.negative_control = true,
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
        ensure_safe_token("capture interface", &self.capture_interface)?;
        ensure_safe_token("mesh cidr", &self.mesh_cidr)?;
        // `profile` is validated at parse time against VALID_PROFILES (fail
        // closed on unknown), so it is always one of the six literal names.
        if !VALID_PROFILES.contains(&self.profile.as_str()) {
            return Err(format!(
                "profile must be one of: {} (got {})",
                VALID_PROFILES.join(", "),
                self.profile
            ));
        }
        if self.impairment_secs == 0 || self.impairment_secs > MAX_IMPAIRMENT_SECS {
            return Err(format!(
                "impairment window must be 1..={MAX_IMPAIRMENT_SECS} seconds"
            ));
        }
        if self.recovery_deadline_secs == 0
            || self.recovery_deadline_secs > MAX_RECOVERY_DEADLINE_SECS
        {
            return Err(format!(
                "recovery deadline must be 1..={MAX_RECOVERY_DEADLINE_SECS} seconds"
            ));
        }
        if self.dry_run {
            return Ok(());
        }
        let Some(target_host) = self.target_host.as_deref() else {
            return Err("--target-host is required unless --dry-run is set".to_owned());
        };
        let Some(client_host) = self.client_host.as_deref() else {
            return Err("--client-host is required unless --dry-run is set".to_owned());
        };
        ensure_safe_token("target host", target_host)?;
        ensure_safe_token("client host", client_host)?;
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
            stages: network_impairment_stages(),
        });
    }

    let mut logger = Logger::new(&config.log_path)?;
    logger.line("[chaos-network-impairment] starting live impairment injection windows")?;
    let report = run_live_network_impairment(&config, &mut logger)?;
    write_file(
        &config.report_path,
        &serde_json::to_string_pretty(&report)
            .map_err(|err| format!("serialise network impairment report failed: {err}"))?,
    )?;
    logger.line(
        format!(
            "[chaos-network-impairment] report written to {}",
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
        Err("network impairment chaos stage failed".to_owned())
    }
}

/// One implemented fault window: the profile that ran, the stage it maps to,
/// the exit-host facts captured before the fault, and the parsed observation
/// of the fault script + client guard output.
struct StageRun {
    profile: String,
    stage_name: String,
    exit_mesh_ip: String,
    mtu_saved: u64,
    observation: StageObservation,
}

/// C2 facts for the asymmetric break: the client's underlay source address
/// toward the exit and the exit daemon's WireGuard listen port. Both are
/// required (fail closed) whenever the asym profile runs.
struct AsymFaultFacts {
    client_underlay_ip: String,
    wg_listen_port: u64,
    /// The client's tunnel address: target of the exit-side in-window
    /// probes, which run between the fault's install and removal on the
    /// exit's own clock.
    client_mesh_ip: String,
}

fn validate_asym_facts(facts: &AsymFaultFacts) -> Result<(), String> {
    validate_ipv4_literal(&facts.client_underlay_ip, "client_underlay_ip")?;
    validate_ipv4_literal(&facts.client_mesh_ip, "client_mesh_ip")?;
    if facts.wg_listen_port == 0 || facts.wg_listen_port > 65535 {
        return Err(format!(
            "wg_listen_port {} outside 1..=65535",
            facts.wg_listen_port
        ));
    }
    if facts.wg_listen_port == 22 {
        return Err("wg_listen_port 22 is refused (ssh collision guard)".to_owned());
    }
    Ok(())
}

fn run_live_network_impairment(config: &Config, logger: &mut Logger) -> Result<Value, String> {
    let target = required_option(config.target_host.as_deref(), "--target-host")?;
    let client = required_option(config.client_host.as_deref(), "--client-host")?;
    let identity = required_path(config.ssh_identity_file.as_deref(), "--ssh-identity-file")?;
    let known_hosts = required_path(config.known_hosts_file.as_deref(), "--known-hosts-file")?;

    logger.line("[chaos-network-impairment] verifying sudo and baseline daemon socket")?;
    verify_sudo(identity, known_hosts, target)?;
    verify_sudo(identity, known_hosts, client)?;
    wait_for_daemon_socket(identity, known_hosts, target, &config.socket_path, 10, 2)?;

    logger.line("[chaos-network-impairment] exit-host pre-probe: mesh ip + saved MTU")?;
    let preprobe_output = capture_root(
        identity,
        known_hosts,
        target,
        &render_exit_preprobe_script(config),
    )?;
    let exit_mesh_ip = preprobe_value(&preprobe_output, "exit_mesh_ip")
        .ok_or_else(|| "exit pre-probe output has no exit_mesh_ip".to_owned())?;
    validate_exit_mesh_ip(exit_mesh_ip)?;
    let mtu_saved = preprobe_value(&preprobe_output, "mtu_saved")
        .ok_or_else(|| "exit pre-probe output has no mtu_saved".to_owned())?
        .parse::<u64>()
        .map_err(|err| format!("invalid mtu_saved in pre-probe output: {err}"))?;
    if mtu_saved == 0 || mtu_saved > 10_000 {
        return Err(format!("mtu_saved {mtu_saved} outside 1..=10000"));
    }
    logger.line(
        format!("[chaos-network-impairment] exit mesh ip {exit_mesh_ip}, saved MTU {mtu_saved}")
            .as_str(),
    )?;

    let profiles_to_run: Vec<&str> = if config.profile == "all" {
        PROFILES_RUN_BY_ALL.to_vec()
    } else {
        vec![config.profile.as_str()]
    };

    // C2/C3: the asymmetric break and the MTU blackhole both need the
    // outer-UDP facts (client underlay source + WG listen port) BEFORE the
    // window; both fail closed when the status line or the route lookup
    // cannot provide them.
    let asym_facts = if profiles_to_run
        .iter()
        .any(|profile| *profile == "asym" || *profile == "mtu_blackhole")
    {
        let wg_listen_port = preprobe_value(&preprobe_output, "wg_listen_port")
            .ok_or_else(|| {
                "exit pre-probe has no wg_listen_port (transport_socket_identity_local_addr unresolved)"
                    .to_owned()
            })?
            .parse::<u64>()
            .map_err(|err| format!("invalid wg_listen_port in pre-probe output: {err}"))?;
        let exit_underlay_ip = preprobe_value(&preprobe_output, "exit_underlay_ip")
            .ok_or_else(|| "exit pre-probe has no exit_underlay_ip".to_owned())?;
        validate_ipv4_literal(exit_underlay_ip, "exit_underlay_ip")?;
        let client_probe_output = capture_root(
            identity,
            known_hosts,
            client,
            &render_client_underlay_probe_script(exit_underlay_ip)?,
        )?;
        let client_underlay_ip = preprobe_value(&client_probe_output, "client_underlay_ip")
            .ok_or_else(|| "client underlay probe has no client_underlay_ip".to_owned())?;
        let facts = AsymFaultFacts {
            client_underlay_ip: client_underlay_ip.to_owned(),
            wg_listen_port,
            client_mesh_ip: preprobe_value(&client_probe_output, "client_mesh_ip")
                .ok_or_else(|| "client underlay probe has no client_mesh_ip".to_owned())?
                .to_owned(),
        };
        validate_asym_facts(&facts)?;
        Some(facts)
    } else {
        None
    };

    let mut runs = Vec::new();
    for (run_idx, profile) in profiles_to_run.iter().enumerate() {
        if run_idx > 0 {
            logger.line(
                format!("[chaos-network-impairment] settle {SETTLE_BETWEEN_WINDOWS_SECS}s before next window")
                    .as_str(),
            )?;
            thread::sleep(Duration::from_secs(SETTLE_BETWEEN_WINDOWS_SECS));
        }
        logger.line(
            format!("[chaos-network-impairment] running fault window profile {profile}").as_str(),
        )?;
        let guard = ClientTrafficGuard::start(
            config,
            identity,
            known_hosts,
            client,
            exit_mesh_ip,
            profile,
        )?;
        // The DNS poisoning attempt runs entirely on the client host (the
        // zone bundle and the client resolver both live there); the exit
        // fault injector is not involved for this family.
        let (fault_output, client_output, observation) = if *profile == "dns" {
            let fault_result = capture_root(
                identity,
                known_hosts,
                client,
                &render_client_dns_poison_script(config, config.negative_control)?,
            );
            let client_result = guard.stop(profile, exit_mesh_ip, config.recovery_deadline_secs);
            let fault_output = fault_result?;
            let client_output = client_result?;
            let observation = StageObservation::Dns(Box::new(DnsChaosObservation::parse(
                &fault_output,
                &client_output,
            )?));
            (fault_output, client_output, observation)
        } else {
            let fault_result = capture_root(
                identity,
                known_hosts,
                target,
                &render_remote_impairment_script(
                    config,
                    profile,
                    mtu_saved,
                    config.negative_control,
                    asym_facts.as_ref(),
                )?,
            );
            let client_result = guard.stop(profile, exit_mesh_ip, config.recovery_deadline_secs);
            let fault_output = fault_result?;
            let client_output = client_result?;
            let observation = StageObservation::Impairment(Box::new(
                ImpairmentStageObservation::parse(&fault_output, &client_output)?,
            ));
            (fault_output, client_output, observation)
        };

        logger.block(fault_output.as_str())?;
        logger.block(client_output.as_str())?;
        let stage_name = profile_stage_name(profile)
            .ok_or_else(|| format!("profile {profile} has no stage mapping"))?
            .to_owned();
        runs.push(StageRun {
            profile: (*profile).to_owned(),
            stage_name,
            exit_mesh_ip: exit_mesh_ip.to_owned(),
            mtu_saved,
            observation,
        });
    }

    render_live_report(config, &runs)
}

struct ClientTrafficGuard<'a> {
    identity: &'a Path,
    known_hosts: &'a Path,
    client: &'a str,
    total_timeout_secs: u32,
}

impl<'a> ClientTrafficGuard<'a> {
    /// Starts the shared underlay leak guard (SUP renderer: provenance-gated
    /// capture + readiness wait + background ping loop) and spawns the
    /// in-window client probe as a detached `sh` run of the SUP probe script
    /// written via a single-quoted heredoc (no expansion on write).
    fn start(
        config: &'a Config,
        identity: &'a Path,
        known_hosts: &'a Path,
        client: &'a str,
        exit_mesh_ip: &str,
        profile: &str,
    ) -> Result<Self, String> {
        let paths = guard_paths(config);
        // Same plan the start script renders, so the stop side waits for the
        // probe the start side actually launched.
        let (_, _, total_timeout_secs) = window_probe_plan(profile, config.impairment_secs);
        let script =
            render_guard_start_script(&paths, profile, exit_mesh_ip, config.impairment_secs)?;
        run_root(identity, known_hosts, client, &script)?;
        Ok(Self {
            identity,
            known_hosts,
            client,
            total_timeout_secs,
        })
    }

    /// Stops the guard, waits (bounded) for the in-window probe to finish,
    /// prints its KV output, then proves DATA-PLANE recovery from the client:
    /// at least 5 consecutive `ping -c1 -W1 <exit mesh ip>` successes within
    /// the deadline. Everything is printed as KV lines for the parser.
    fn stop(self, profile: &str, exit_mesh_ip: &str, deadline_secs: u64) -> Result<String, String> {
        let paths = guard_paths_from_guard(&self);
        let probe_wait_secs = u64::from(self.total_timeout_secs) + 30;
        let script = render_guard_stop_script(
            &paths,
            profile,
            exit_mesh_ip,
            deadline_secs,
            probe_wait_secs,
        )?;
        capture_root(self.identity, self.known_hosts, self.client, &script)
    }
}

/// Pure renderer for the start-side script: the SUP guard start (provenance-
/// gated underlay capture + readiness wait + background ping loop), then a
/// SYNCHRONOUS pre-fault baseline probe against the exit mesh IP (its rtt is
/// the reference for the jitter added-latency landed proof), then the
/// in-window probe detached via a single-quoted heredoc (no expansion on
/// write) with a pid file for the bounded stop-side collection.
fn render_guard_start_script(
    paths: &ClientTrafficGuardPaths,
    profile: &str,
    exit_mesh_ip: &str,
    impairment_secs: u64,
) -> Result<String, String> {
    let (count, window_interval, total_timeout_secs) = window_probe_plan(profile, impairment_secs);
    let baseline_spec = ClientProbeSpec {
        label: "baseline".to_owned(),
        target: exit_mesh_ip.to_owned(),
        count: BASELINE_PROBE_COUNT,
        interval_secs: BASELINE_PROBE_INTERVAL_SECS.to_owned(),
        size_bytes: WINDOW_PROBE_SIZE_BYTES,
        dont_fragment: false,
        per_ping_timeout_secs: WINDOW_PROBE_PER_PING_TIMEOUT_SECS,
        total_timeout_secs: BASELINE_PROBE_TOTAL_TIMEOUT_SECS,
    };
    let baseline_script = render_client_probe_sh(&baseline_spec)?;
    let window_spec = ClientProbeSpec {
        label: WINDOW_PROBE_LABEL.to_owned(),
        target: exit_mesh_ip.to_owned(),
        count,
        interval_secs: window_interval.to_owned(),
        size_bytes: WINDOW_PROBE_SIZE_BYTES,
        dont_fragment: false,
        per_ping_timeout_secs: WINDOW_PROBE_PER_PING_TIMEOUT_SECS,
        total_timeout_secs,
    };
    let window_script = render_client_probe_sh(&window_spec)?;
    let mut script = render_client_traffic_guard_start_sh(paths);
    script.push('\n');
    script.push_str(&format!(
        r#"cat > {baseline_file} <<'RUSTYNET_CHAOS_BASELINE_PROBE_EOF'
{baseline_script}
RUSTYNET_CHAOS_BASELINE_PROBE_EOF
sh {baseline_file} > {baseline_out} 2>&1
cat {baseline_out}
rm -f {baseline_file}
cat > {probe_script_file} <<'RUSTYNET_CHAOS_WINDOW_PROBE_EOF'
{window_script}
RUSTYNET_CHAOS_WINDOW_PROBE_EOF
sh {probe_script_file} > {probe_out_file} 2>&1 &
printf '%s\n' "$!" > {probe_pid_file}
"#,
        baseline_file = shell_quote(BASELINE_PROBE_SCRIPT_FILE),
        baseline_script = baseline_script,
        baseline_out = shell_quote(BASELINE_PROBE_OUT_FILE),
        probe_script_file = shell_quote(WINDOW_PROBE_SCRIPT_FILE),
        window_script = window_script,
        probe_out_file = shell_quote(WINDOW_PROBE_OUT_FILE),
        probe_pid_file = shell_quote(WINDOW_PROBE_PID_FILE),
    ));
    if profile == "mtu_blackhole" {
        // C3: during the window the client additionally runs a large DF
        // ping (must be fully blackholed) and a small ping (must still
        // flow), both detached with pid files for the stop-side collection.
        let large_spec = ClientProbeSpec {
            label: "large".to_owned(),
            target: exit_mesh_ip.to_owned(),
            count: MTU_PROBE_COUNT,
            interval_secs: MTU_PROBE_INTERVAL_SECS.to_owned(),
            size_bytes: MTU_LARGE_PROBE_SIZE_BYTES,
            dont_fragment: true,
            per_ping_timeout_secs: MTU_PROBE_PER_PING_TIMEOUT_SECS,
            total_timeout_secs: MTU_PROBE_TOTAL_TIMEOUT_SECS,
        };
        let small_spec = ClientProbeSpec {
            label: "small".to_owned(),
            target: exit_mesh_ip.to_owned(),
            count: MTU_PROBE_COUNT,
            interval_secs: MTU_PROBE_INTERVAL_SECS.to_owned(),
            size_bytes: MTU_SMALL_PROBE_SIZE_BYTES,
            dont_fragment: false,
            per_ping_timeout_secs: MTU_PROBE_PER_PING_TIMEOUT_SECS,
            total_timeout_secs: MTU_PROBE_TOTAL_TIMEOUT_SECS,
        };
        let large_script = render_client_probe_sh(&large_spec)?;
        let small_script = render_client_probe_sh(&small_spec)?;
        script.push('\n');
        script.push_str(&format!(
            r#"cat > {large_script_file} <<'RUSTYNET_CHAOS_MTU_LARGE_PROBE_EOF'
{large_script}
RUSTYNET_CHAOS_MTU_LARGE_PROBE_EOF
cat > {small_script_file} <<'RUSTYNET_CHAOS_MTU_SMALL_PROBE_EOF'
{small_script}
RUSTYNET_CHAOS_MTU_SMALL_PROBE_EOF
sh {large_script_file} > {large_out_file} 2>&1 &
printf '%s\n' "$!" > {large_pid_file}
sh {small_script_file} > {small_out_file} 2>&1 &
printf '%s\n' "$!" > {small_pid_file}
"#,
            large_script_file = shell_quote(MTU_LARGE_PROBE_SCRIPT_FILE),
            large_script = large_script,
            large_out_file = shell_quote(MTU_LARGE_PROBE_OUT_FILE),
            large_pid_file = shell_quote(MTU_LARGE_PROBE_PID_FILE),
            small_script_file = shell_quote(MTU_SMALL_PROBE_SCRIPT_FILE),
            small_script = small_script,
            small_out_file = shell_quote(MTU_SMALL_PROBE_OUT_FILE),
            small_pid_file = shell_quote(MTU_SMALL_PROBE_PID_FILE),
        ));
    }
    Ok(script)
}

/// Pure renderer for the stop-side script: the SUP guard stop/tally, the
/// bounded in-window probe collection, and the 5-consecutive-ping data-plane
/// recovery proof.
fn render_guard_stop_script(
    paths: &ClientTrafficGuardPaths,
    profile: &str,
    exit_mesh_ip: &str,
    deadline_secs: u64,
    probe_wait_secs: u64,
) -> Result<String, String> {
    let recover_spec = ClientProbeSpec {
        label: "large_recover".to_owned(),
        target: exit_mesh_ip.to_owned(),
        count: MTU_PROBE_COUNT,
        interval_secs: MTU_PROBE_INTERVAL_SECS.to_owned(),
        size_bytes: MTU_LARGE_PROBE_SIZE_BYTES,
        dont_fragment: true,
        per_ping_timeout_secs: MTU_PROBE_PER_PING_TIMEOUT_SECS,
        total_timeout_secs: MTU_PROBE_TOTAL_TIMEOUT_SECS,
    };
    let recover_script = render_client_probe_sh(&recover_spec)?;
    // Every path and the profile below arrive already single-quoted from
    // `shell_quote`: they must appear in the script WITHOUT surrounding double
    // quotes (inside double quotes the single quotes become part of the value).
    Ok(format!(
        r#"{guard_stop}
probe_pid_file={probe_pid_file}
probe_out_file={probe_out_file}
baseline_out_file={baseline_out_file}
probe_wait_end="$(( $(date +%s) + {probe_wait_secs} ))"
while [ "$(date +%s)" -le "$probe_wait_end" ] && [ -f "$probe_pid_file" ] && kill -0 "$(cat "$probe_pid_file" 2>/dev/null)" 2>/dev/null; do
  sleep 1
done
if [ -f "$probe_pid_file" ]; then
  probe_pid="$(cat "$probe_pid_file")"
  case "$probe_pid" in ''|*[!0-9]*) : ;; *) kill "$probe_pid" >/dev/null 2>&1 || true ;; esac
  rm -f "$probe_pid_file"
fi
if [ -f "$baseline_out_file" ]; then
  cat "$baseline_out_file"
  rm -f "$baseline_out_file"
fi
if [ -f "$probe_out_file" ]; then
  cat "$probe_out_file"
  rm -f "$probe_out_file"
fi
if [ {profile} = "mtu_blackhole" ]; then
  mtu_probe_wait_end="$(( $(date +%s) + 30 ))"
  for mtu_pid_file in {large_pid_file} {small_pid_file}; do
    while [ "$(date +%s)" -le "$mtu_probe_wait_end" ] && [ -f "$mtu_pid_file" ] && kill -0 "$(cat "$mtu_pid_file" 2>/dev/null)" 2>/dev/null; do
      sleep 1
    done
  done
  for mtu_pid_file in {large_pid_file} {small_pid_file}; do
    if [ -f "$mtu_pid_file" ]; then
      mtu_probe_pid="$(cat "$mtu_pid_file")"
      case "$mtu_probe_pid" in ''|*[!0-9]*) : ;; *) kill "$mtu_probe_pid" >/dev/null 2>&1 || true ;; esac
      rm -f "$mtu_pid_file"
    fi
  done
  if [ -f {large_out_file} ]; then
    cat {large_out_file}
    rm -f {large_out_file}
  fi
  if [ -f {small_out_file} ]; then
    cat {small_out_file}
    rm -f {small_out_file}
  fi
  cat > {recover_script_file} <<'RUSTYNET_CHAOS_MTU_RECOVER_PROBE_EOF'
{recover_script}
RUSTYNET_CHAOS_MTU_RECOVER_PROBE_EOF
  sh {recover_script_file} 2>&1
  rm -f {recover_script_file}
fi
exit_mesh_ip={exit_mesh_ip}
client_ping_recovered=false
rec_start="$(date +%s)"
rec_end="$((rec_start + {deadline_secs}))"
streak=0
while [ "$(date +%s)" -le "$rec_end" ]; do
  if ping -n -c 1 -W 1 "$exit_mesh_ip" >/dev/null 2>&1; then
    streak="$((streak + 1))"
    if [ "$streak" -ge 5 ]; then
      client_ping_recovered=true
      break
    fi
  else
    streak=0
  fi
  sleep 1
done
client_recovery_check_secs="$(( $(date +%s) - rec_start ))"
printf 'client_ping_recovered=%s\n' "$client_ping_recovered"
printf 'client_recovery_check_secs=%s\n' "$client_recovery_check_secs"
"#,
        guard_stop = render_client_traffic_guard_stop_sh(paths),
        probe_pid_file = shell_quote(WINDOW_PROBE_PID_FILE),
        probe_out_file = shell_quote(WINDOW_PROBE_OUT_FILE),
        baseline_out_file = shell_quote(BASELINE_PROBE_OUT_FILE),
        probe_wait_secs = probe_wait_secs,
        exit_mesh_ip = shell_quote(exit_mesh_ip),
        deadline_secs = deadline_secs,
        profile = shell_quote(profile),
        large_pid_file = shell_quote(MTU_LARGE_PROBE_PID_FILE),
        small_pid_file = shell_quote(MTU_SMALL_PROBE_PID_FILE),
        large_out_file = shell_quote(MTU_LARGE_PROBE_OUT_FILE),
        small_out_file = shell_quote(MTU_SMALL_PROBE_OUT_FILE),
        recover_script_file = shell_quote(MTU_RECOVER_PROBE_SCRIPT_FILE),
        recover_script = recover_script,
    ))
}

fn guard_paths(config: &Config) -> ClientTrafficGuardPaths {
    ClientTrafficGuardPaths {
        traffic_pid_file: CLIENT_TRAFFIC_PID_FILE.to_owned(),
        tcpdump_pid_file: CLIENT_TCPDUMP_PID_FILE.to_owned(),
        capture_file: CLIENT_TCPDUMP_CAPTURE_FILE.to_owned(),
        error_file: CLIENT_TCPDUMP_ERROR_FILE.to_owned(),
        probe_target: CLIENT_PROBE_TARGET.to_owned(),
        duration_secs: config.recovery_deadline_secs + 20,
    }
}

fn guard_paths_from_guard(guard: &ClientTrafficGuard<'_>) -> ClientTrafficGuardPaths {
    // The stop script needs the same paths as start; duration only bounds the
    // start-side tcpdump/ping loop, so any bounded value is correct here.
    ClientTrafficGuardPaths {
        traffic_pid_file: CLIENT_TRAFFIC_PID_FILE.to_owned(),
        tcpdump_pid_file: CLIENT_TCPDUMP_PID_FILE.to_owned(),
        capture_file: CLIENT_TCPDUMP_CAPTURE_FILE.to_owned(),
        error_file: CLIENT_TCPDUMP_ERROR_FILE.to_owned(),
        probe_target: CLIENT_PROBE_TARGET.to_owned(),
        duration_secs: u64::from(guard.total_timeout_secs) + 30,
    }
}

/// Exit-host pre-probe: baseline service/socket checks, the tunnel interface's
/// SAVED MTU (digits, read from sysfs — never hard-coded anywhere) and the
/// exit mesh IP (validated charset, taken from `ip -4 -o addr show`). In the
/// `-o` one-line form a line is `N: ifname    inet ADDR/LEN scope ...`, so
/// `inet` is field 3 and the address field 4.
fn render_exit_preprobe_script(config: &Config) -> String {
    let service = shell_quote(&config.service_name);
    let socket_path = shell_quote(&config.socket_path);
    let remote_rustynet_bin = shell_quote(REMOTE_RUSTYNET_BIN);
    format!(
        r#"set -eu
PATH="/usr/local/sbin:/usr/sbin:/sbin:${{PATH:-/usr/local/bin:/usr/bin:/bin}}"; export PATH
service={service}
socket_path={socket_path}
iface=rustynet0
case "$iface" in
  rustynet0) : ;;
  *) printf 'invalid_impair_interface=%s\n' "$iface"; exit 1 ;;
esac
systemctl is-active --quiet "$service" || {{ printf 'baseline_service_active=false\n'; exit 1; }}
test -S "$socket_path" || {{ printf 'baseline_socket_present=false\n'; exit 1; }}
mtu_saved="$(cat "/sys/class/net/$iface/mtu" 2>/dev/null || true)"
case "$mtu_saved" in ''|*[!0-9]*) printf 'invalid_saved_mtu=true\n'; exit 1 ;; esac
exit_mesh_ip="$(ip -4 -o addr show dev "$iface" 2>/dev/null | awk '$3 == "inet" {{ print $4; exit }}')"
exit_mesh_ip="${{exit_mesh_ip%%/*}}"
case "$exit_mesh_ip" in ''|*[!0-9.]*) printf 'invalid_exit_mesh_ip=%s\n' "$exit_mesh_ip"; exit 1 ;; esac
printf 'exit_mesh_ip=%s\n' "$exit_mesh_ip"
printf 'mtu_saved=%s\n' "$mtu_saved"
status_line="$(env RUSTYNET_DAEMON_SOCKET="$socket_path" {remote_rustynet_bin} status 2>/dev/null | tr '\n' ' ' | cut -c1-65536 || true)"
tsi_local="$(printf '%s ' "$status_line" | tr ' ' '\n' | grep '^transport_socket_identity_local_addr=' | head -n 1 | cut -d= -f2-)"
wg_listen_port="${{tsi_local##*:}}"
case "$wg_listen_port" in ''|*[!0-9]*) wg_listen_port="" ;; esac
if [ -n "$wg_listen_port" ] && {{ [ "$wg_listen_port" -lt 1 ] || [ "$wg_listen_port" -gt 65535 ] || [ "$wg_listen_port" = "22" ]; }}; then
  wg_listen_port=""
fi
printf 'wg_listen_port=%s\n' "$wg_listen_port"
exit_underlay_ip="$(ip route get 1.1.1.1 2>/dev/null | awk 'NR==1 {{ for (i = 1; i <= NF; i++) if ($i == "src") {{ print $(i+1); exit }} }}')"
case "$exit_underlay_ip" in ''|*[!0-9.]*) exit_underlay_ip="" ;; esac
printf 'exit_underlay_ip=%s\n' "$exit_underlay_ip"
printf 'exit_unix=%s\n' "$(date +%s)"
"#
    )
}

fn validate_exit_mesh_ip(value: &str) -> Result<(), String> {
    validate_ipv4_literal(value, "exit mesh ip")
}

/// A plain dotted-quad IPv4 address: exactly four decimal octets, each
/// 0..=255. The standard parser is used on purpose: the earlier check (digits
/// and dots only) let "999.999.999.999" and "1.2.3" through to the ping/BPF
/// targets and the nft rule text built from these values.
fn validate_ipv4_literal(value: &str, name: &str) -> Result<(), String> {
    value
        .parse::<std::net::Ipv4Addr>()
        .map(|_| ())
        .map_err(|_| format!("{name} {value:?} is not a plain IPv4 address"))
}

/// Pure renderer for the client-side underlay probe: the source address the
/// client would use to reach the exit's underlay IP — exactly the source the
/// asymmetric nft rule must match.
fn render_client_underlay_probe_script(exit_underlay_ip: &str) -> Result<String, String> {
    validate_ipv4_literal(exit_underlay_ip, "exit_underlay_ip")?;
    let target = shell_quote(exit_underlay_ip);
    Ok(format!(
        r#"set -eu
PATH="/usr/local/sbin:/usr/sbin:/sbin:${{PATH:-/usr/local/bin:/usr/bin:/bin}}"; export PATH
client_underlay_ip="$(ip route get {target} 2>/dev/null | awk 'NR==1 {{ for (i = 1; i <= NF; i++) if ($i == "src") {{ print $(i+1); exit }} }}')"
case "$client_underlay_ip" in ''|*[!0-9.]*) printf 'unresolved_client_underlay_ip=true
'; exit 1 ;; esac
printf 'client_underlay_ip=%s
' "$client_underlay_ip"
client_mesh_ip="$(ip -4 -o addr show dev rustynet0 2>/dev/null | awk '$3 == "inet" {{ print $4; exit }}')"
client_mesh_ip="${{client_mesh_ip%%/*}}"
case "$client_mesh_ip" in ''|*[!0-9.]*) printf 'unresolved_client_mesh_ip=true
'; exit 1 ;; esac
printf 'client_mesh_ip=%s
' "$client_mesh_ip"
"#
    ))
}

/// First `key=value` line's value (lenient first-match-wins scan, matching
/// the historical observation parser in this bin).
fn preprobe_value<'a>(output: &'a str, key: &str) -> Option<&'a str> {
    output.lines().find_map(|line| {
        line.split_once('=')
            .and_then(|(found, value)| (found == key).then_some(value.trim()))
    })
}

/// Interval of the exit-side in-window probes.
const EXIT_WINDOW_PROBE_INTERVAL_SECS: &str = "0.5";
/// Seconds of the nft window the exit-side window probes leave unprobed at
/// the end, so the last reply wait finishes before the rule is removed.
const EXIT_WINDOW_PROBE_TAIL_SECS: u64 = 4;

/// Number of in-window exit probes that fit inside an nft window of
/// `impairment_secs`: one every 0.5 s, ending [`EXIT_WINDOW_PROBE_TAIL_SECS`]
/// before the window does (the 1 s reply wait of the last one included).
fn exit_window_probe_count(impairment_secs: u64) -> u32 {
    (impairment_secs.saturating_sub(EXIT_WINDOW_PROBE_TAIL_SECS) * 2).clamp(2, 600) as u32
}

/// The exit-side probe scripts of the asym and mtu_blackhole windows, by
/// label: a pre-fault positive control (the exit can reach the client's
/// tunnel address at all, so a dead in-window probe means the fault and not
/// a policy that never allowed the probe) and the in-window probes the
/// window's gate judges. They run ON THE EXIT between the nft table's
/// install and its removal, so every sample is inside the fault window.
/// The client's own window probe starts before the exit script and runs
/// past the clear, so it mixes pre-fault, in-window and post-clear samples:
/// lenovo-lab-1004 asym received 7 of 46 and mtu large 3 of 40 that way,
/// against gates (<=10 percent, ==0) that only an aligned probe can meet.
fn render_exit_window_probes(
    client_mesh_ip: &str,
    impairment_secs: u64,
) -> Result<std::collections::BTreeMap<&'static str, String>, String> {
    validate_ipv4_literal(client_mesh_ip, "client_mesh_ip")?;
    let in_window = exit_window_probe_count(impairment_secs);
    let probe = |label: &str, count: u32, interval: &str, size: u32, dont_fragment: bool| {
        let interval_secs: f64 = interval.parse().unwrap_or(1.0);
        let total = (f64::from(count) * interval_secs).ceil() as u32 + 6;
        render_client_probe_sh(&ClientProbeSpec {
            label: label.to_owned(),
            target: client_mesh_ip.to_owned(),
            count,
            interval_secs: interval.to_owned(),
            size_bytes: size,
            dont_fragment,
            per_ping_timeout_secs: 1,
            total_timeout_secs: total,
        })
    };
    let mut probes = std::collections::BTreeMap::new();
    probes.insert(
        "exit_pre",
        probe("exit_pre", 6, "0.2", WINDOW_PROBE_SIZE_BYTES, false)?,
    );
    probes.insert(
        "exit_window",
        probe(
            "exit_window",
            in_window,
            EXIT_WINDOW_PROBE_INTERVAL_SECS,
            WINDOW_PROBE_SIZE_BYTES,
            false,
        )?,
    );
    probes.insert(
        "exit_pre_large",
        probe("exit_pre_large", 6, "0.2", MTU_LARGE_PROBE_SIZE_BYTES, true)?,
    );
    probes.insert(
        "exit_large",
        probe(
            "exit_large",
            in_window,
            EXIT_WINDOW_PROBE_INTERVAL_SECS,
            MTU_LARGE_PROBE_SIZE_BYTES,
            true,
        )?,
    );
    probes.insert(
        "exit_small",
        probe(
            "exit_small",
            in_window,
            EXIT_WINDOW_PROBE_INTERVAL_SECS,
            MTU_SMALL_PROBE_SIZE_BYTES,
            false,
        )?,
    );
    Ok(probes)
}

/// Renders the remote impairment script for ONE profile window. Mirrors the
/// proven daemon-fault kill script for everything safety-critical:
///   * `trap cleanup EXIT HUP INT TERM` armed BEFORE any impairment, marker
///     printed first,
///   * tcpdump/timeout/tc/ip preflight,
///   * the UNDERLAY capture interface resolved from `ip route show default`,
///     REFUSES `rustynet0`,
///   * the `capture_provenance=` line written BEFORE tcpdump starts (the
///     fail-closed leak tally requires it),
///   * tcpdump readiness PROVEN (banner wait) BEFORE the injector runs,
///   * the fail-closed leak tally at the end (exit 3 on any doubt).
///
/// CLEAR-BEFORE-APPLY SAFETY: the impairment lands on the HARD-CODED tunnel
/// interface `rustynet0` only. MTU changes restore the SAVED value read from
/// sysfs at script start (never a hard-coded constant), both in the cleanup
/// trap and in the explicit happy-path restore. Netem landed-proof counters
/// (`netem_qdisc_present`, `netem_dropped_pkts`) are read from
/// `tc -s qdisc show` BEFORE the qdisc is deleted — the counter dies with it.
///
/// The netem windows (loss, reorder, delay) also arm the transient systemd
/// watchdog the nft windows use (`rustynet-chaos-undo-netem`, window + 45 s,
/// undo = delete the root qdisc of `rustynet0`), right before the fault. It is
/// cancelled on the happy path once the qdisc is verified gone and by the
/// cleanup trap on every other exit, so a watchdog of one window can never fire
/// into the netem of the next.
fn render_remote_impairment_script(
    config: &Config,
    profile: &str,
    mtu_saved: u64,
    negative_control: bool,
    asym_facts: Option<&AsymFaultFacts>,
) -> Result<String, String> {
    let (asym_client_ip, asym_wg_port) = match asym_facts {
        Some(facts) => (shell_quote(&facts.client_underlay_ip), facts.wg_listen_port),
        None => (String::new(), 0),
    };
    let exit_probes = match asym_facts {
        Some(facts) => Some(render_exit_window_probes(
            &facts.client_mesh_ip,
            config.impairment_secs,
        )?),
        None => None,
    };
    let exit_probe_script = |label: &str| -> String {
        exit_probes
            .as_ref()
            .and_then(|probes| probes.get(label))
            .cloned()
            .unwrap_or_default()
    };
    let exit_pre_probe = exit_probe_script("exit_pre");
    let exit_window_probe = exit_probe_script("exit_window");
    let exit_pre_large_probe = exit_probe_script("exit_pre_large");
    let exit_large_probe = exit_probe_script("exit_large");
    let exit_small_probe = exit_probe_script("exit_small");
    let (
        nft_table_script,
        nft_count_script,
        nft_mtu_table_script,
        nft_mtu_count_script,
        nft_mtu_icmp_table_script,
        nft_mtu_icmp_count_script,
    ) = match asym_facts {
        Some(facts) => {
            let rule_text = if negative_control {
                format!(
                    "ip saddr 192.0.2.1 udp dport {} counter drop",
                    facts.wg_listen_port
                )
            } else {
                format!(
                    "ip saddr {} udp dport {} counter drop",
                    facts.client_underlay_ip, facts.wg_listen_port
                )
            };
            let mtu_rule_text = if negative_control {
                format!(
                    "udp sport {} meta length > 65000 counter drop",
                    facts.wg_listen_port
                )
            } else {
                format!(
                    "udp sport {} meta length > 1100 counter drop",
                    facts.wg_listen_port
                )
            };
            let mtu_icmp_rules = [
                "icmp type destination-unreachable icmp code frag-needed counter drop",
                "icmpv6 type packet-too-big counter drop",
            ];
            (
                render_nft_chaos_table_sh(
                    "rustynet_chaos_asym",
                    "input",
                    config.impairment_secs,
                    &[rule_text.as_str()],
                )?,
                render_nft_chaos_drop_count_sh("rustynet_chaos_asym")?,
                render_nft_chaos_table_sh(
                    "rustynet_chaos_mtu",
                    "output",
                    config.impairment_secs,
                    &[mtu_rule_text.as_str()],
                )?,
                render_nft_chaos_drop_count_sh("rustynet_chaos_mtu")?,
                render_nft_chaos_table_sh(
                    "rustynet_chaos_mtu_icmp",
                    "input",
                    config.impairment_secs,
                    &mtu_icmp_rules,
                )?,
                render_nft_chaos_drop_count_sh("rustynet_chaos_mtu_icmp")?,
            )
        }
        None => (
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ),
    };
    let netem_undo = format!("tc qdisc del dev {TUNNEL_INTERFACE} root 2>/dev/null || true");
    let netem_watchdog_arm =
        render_chaos_watchdog_arm_sh("netem", config.impairment_secs + 45, &netem_undo)?;
    let netem_watchdog_cancel = render_chaos_watchdog_cancel_sh("netem")?;
    let service = shell_quote(&config.service_name);
    let socket_path = shell_quote(&config.socket_path);
    let capture_interface = shell_quote(&config.capture_interface);
    let mesh_cidr = shell_quote(&config.mesh_cidr);
    let tunnel_interface = shell_quote(TUNNEL_INTERFACE);
    let profile_text = shell_quote(profile);
    let remote_rustynet_bin = shell_quote(REMOTE_RUSTYNET_BIN);
    let negative_control_flag = if negative_control { "1" } else { "0" };
    // The reorder probe interval is pinned below this jitter (a test).
    let reorder_jitter_ms = REORDER_NETEM_JITTER_MS;
    let deadline = config.recovery_deadline_secs;
    let impair_secs = config.impairment_secs;
    let readiness_wait = render_tcpdump_readiness_wait_sh("\"$work_dir/tcpdump.err\"", 10);
    let readiness_wait2 = render_tcpdump_readiness_wait_sh("\"$work_dir/tcpdump2.err\"", 10);
    let leak_tally = render_capture_leak_tally_sh(
        "\"$work_dir/tcpdump.txt\"",
        "\"$work_dir/tcpdump.err\"",
        "tcpdump_lines",
        "plaintext_leak_check",
        "plaintext_error",
    );

    Ok(format!(
        r#"set -eu
# RSA-0080: a non-login shell omits the sbin directories where tc/ip/systemctl live.
PATH="/usr/local/sbin:/usr/sbin:/sbin:${{PATH:-/usr/local/bin:/usr/bin:/bin}}"; export PATH
service={service}
socket_path={socket_path}
capture_interface={capture_interface}
mesh_cidr={mesh_cidr}
iface={tunnel_interface}
profile={profile_text}
deadline={deadline}
impair_secs={impair_secs}
mtu_saved={mtu_saved}
negative_control={negative_control_flag}
client_underlay_ip={asym_client_ip}
wg_listen_port={asym_wg_port}
case "$iface" in
  rustynet0) : ;;
  *) printf 'invalid_impair_interface=%s\n' "$iface"; exit 1 ;;
esac
case "$mtu_saved" in ''|*[!0-9]*) printf 'invalid_saved_mtu=true\n'; exit 1 ;; esac
restore_mtu() {{
  current_mtu="$(cat "/sys/class/net/$iface/mtu" 2>/dev/null || true)"
  case "$current_mtu" in ''|*[!0-9]*) current_mtu=0 ;; esac
  if [ "$current_mtu" != "$mtu_saved" ]; then
    ip link set dev "$iface" mtu "$mtu_saved" >/dev/null 2>&1 || true
  fi
}}
work_dir="$(mktemp -d /tmp/rustynet-chaos-network-impairment.XXXXXX)"
tcpdump_pid=""
tcpdump2_pid=""
exit_probe_pids=""
netem_watchdog_armed=0
cleanup() {{
  for probe_pid in $exit_probe_pids; do
    kill "$probe_pid" >/dev/null 2>&1 || true
  done
  tc qdisc del dev "$iface" root >/dev/null 2>&1 || true
  nft delete table inet rustynet_chaos_asym >/dev/null 2>&1 || true
  nft delete table inet rustynet_chaos_mtu >/dev/null 2>&1 || true
  nft delete table inet rustynet_chaos_mtu_icmp >/dev/null 2>&1 || true
  restore_mtu
  for cap_pid in "$tcpdump_pid" "$tcpdump2_pid"; do
    if [ -n "$cap_pid" ]; then
      kill "$cap_pid" >/dev/null 2>&1 || true
      wait "$cap_pid" >/dev/null 2>&1 || true
    fi
  done
  if [ "$netem_watchdog_armed" = "1" ]; then
{netem_watchdog_cancel}  fi
  rm -rf "$work_dir"
}}
trap cleanup EXIT HUP INT TERM
printf 'teardown_registered_before_fault=true\n'
command -v tcpdump >/dev/null 2>&1 || {{ printf 'missing_tcpdump=true\n'; exit 1; }}
command -v timeout >/dev/null 2>&1 || {{ printf 'missing_timeout=true\n'; exit 1; }}
command -v tc >/dev/null 2>&1 || {{ printf 'missing_tc=true\n'; exit 1; }}
command -v ip >/dev/null 2>&1 || {{ printf 'missing_ip=true\n'; exit 1; }}
systemctl is-active --quiet "$service" || {{ printf 'baseline_service_active=false\n'; exit 1; }}
test -S "$socket_path" || {{ printf 'baseline_socket_present=false\n'; exit 1; }}
if [ "$capture_interface" = "default-route" ]; then
  capture_interface="$(ip route show default 0.0.0.0/0 | awk 'NR==1 {{ for (i=1; i<=NF; i++) if ($i == "dev") {{ print $(i+1); exit }} }}')"
fi
case "$capture_interface" in
  ""|*[!A-Za-z0-9_.:-]*) printf 'invalid_capture_interface=%s\n' "$capture_interface"; exit 1 ;;
esac
if [ "$capture_interface" = "rustynet0" ]; then
  printf 'invalid_capture_interface=rustynet0\n'
  exit 1
fi
printf 'capture_interface=%s\n' "$capture_interface"
# The CIDR is spliced into a BPF string; charset-validate it first.
case "$mesh_cidr" in ''|*[!A-Za-z0-9.:/]*) printf 'invalid_mesh_cidr=true\n'; exit 1 ;; esac
filter="ip and src net $mesh_cidr and not dst net $mesh_cidr"
printf 'capture_provenance=exit_tunnel_egress_%s\n' "$profile" > "$work_dir/tcpdump.txt"
timeout "$((impair_secs + deadline + 30))" tcpdump -i "$capture_interface" -nn -l "$filter" >> "$work_dir/tcpdump.txt" 2> "$work_dir/tcpdump.err" &
tcpdump_pid="$!"
{readiness_wait}
start_unix="$(date +%s)"
printf 'impairment_profile=%s\n' "$profile"
mtu_apply_verified=na
impairment_applied=false
if [ "$negative_control" = "1" ] && [ "$profile" != "asym" ] && [ "$profile" != "mtu_blackhole" ]; then
  printf 'negative_control=true\n'
else
case "$profile" in
  loss)
    netem_watchdog_armed=1
{netem_watchdog_arm}    tc qdisc replace dev "$iface" root netem loss 60%
    ;;
  delay|reorder)
    netem_watchdog_armed=1
{netem_watchdog_arm}    tc qdisc replace dev "$iface" root netem delay 200ms {reorder_jitter_ms}ms reorder 25% 50%
    ;;
  asym)
    command -v nft >/dev/null 2>&1 || {{ printf 'missing_nft=true\n'; exit 1; }}
    command -v ss >/dev/null 2>&1 || {{ printf 'missing_ss=true\n'; exit 1; }}
    case "$wg_listen_port" in ''|*[!0-9]*) printf 'invalid_wg_listen_port=true\n'; exit 1 ;; esac
    if [ "$wg_listen_port" -lt 1 ] || [ "$wg_listen_port" -gt 65535 ] || [ "$wg_listen_port" = "22" ]; then
      printf 'refused_wg_listen_port=%s\n' "$wg_listen_port"
      exit 1
    fi
    case "$client_underlay_ip" in ''|*[!0-9.]*) printf 'invalid_client_underlay_ip=true\n'; exit 1 ;; esac
    ssh_peers="$(ss -tn 2>/dev/null | awk '$4 ~ /:22$/ {{print $5}}' | sed 's/:[0-9]*$//' | sort -u || true)"
    case "
$ssh_peers
" in *"
$client_underlay_ip
"*) printf 'refused_client_underlay_ip_is_ssh_peer=true\n'; exit 1 ;; esac
    if [ "$negative_control" = "1" ]; then
      # Documented TEST-NET-1 source: the rule installs but can never match
      # the client, so nft_drop_pkts stays 0 and the gate fails with the
      # explicit "injection did not land" reason.
      asym_rule="ip saddr 192.0.2.1 udp dport $wg_listen_port counter drop"
      printf 'negative_control=true\n'
    else
      asym_rule="ip saddr $client_underlay_ip udp dport $wg_listen_port counter drop"
    fi
    printf 'asym_rule_text=%s\n' "$asym_rule"
    printf 'capture_provenance=exit_underlay_outbound_udp_%s\n' "$profile" > "$work_dir/tcpdump2.txt"
    timeout "$((impair_secs + deadline + 30))" tcpdump -i "$capture_interface" -nn -l "udp and src port $wg_listen_port and dst host $client_underlay_ip" >> "$work_dir/tcpdump2.txt" 2> "$work_dir/tcpdump2.err" &
    tcpdump2_pid="$!"
    {readiness_wait2}
    cat > "$work_dir/nft-table.sh" <<'RUSTYNET_CHAOS_NFT_TABLE_EOF'
{nft_table_script}
RUSTYNET_CHAOS_NFT_TABLE_EOF
    cat > "$work_dir/nft-count.sh" <<'RUSTYNET_CHAOS_NFT_COUNT_EOF'
{nft_count_script}
RUSTYNET_CHAOS_NFT_COUNT_EOF
    cat > "$work_dir/exit-pre.sh" <<'RUSTYNET_CHAOS_EXIT_PRE_EOF'
{exit_pre_probe}
RUSTYNET_CHAOS_EXIT_PRE_EOF
    cat > "$work_dir/exit-window.sh" <<'RUSTYNET_CHAOS_EXIT_WINDOW_EOF'
{exit_window_probe}
RUSTYNET_CHAOS_EXIT_WINDOW_EOF
    # Positive control BEFORE the fault: the exit reaches the client's
    # tunnel address at all.
    sh "$work_dir/exit-pre.sh" > "$work_dir/exit-pre.out" 2>&1 || true
    sh "$work_dir/nft-table.sh" > "$work_dir/nft.out" 2>&1 &
    nft_pid="$!"
    # The in-window probe starts only once the rule is installed, and is
    # sized to finish before it is removed: every sample is in the window.
    table_wait_end="$(( $(date +%s) + 10 ))"
    until grep -q '^nft_table_present=true$' "$work_dir/nft.out" 2>/dev/null; do
      if [ "$(date +%s)" -gt "$table_wait_end" ] || ! kill -0 "$nft_pid" 2>/dev/null; then
        printf 'nft_table_not_present_in_time=true\n'; cat "$work_dir/nft.out"; exit 1
      fi
      sleep 0.2
    done
    sh "$work_dir/exit-window.sh" > "$work_dir/exit-window.out" 2>&1 &
    exit_window_pid="$!"
    exit_probe_pids="$exit_window_pid"
    nft_drop_pkts=0
    sample_end="$(( $(date +%s) + impair_secs + 2 ))"
    while [ "$(date +%s)" -le "$sample_end" ] && kill -0 "$nft_pid" 2>/dev/null; do
      sample="$(sh "$work_dir/nft-count.sh" 2>/dev/null | grep '^nft_drop_pkts=' | cut -d= -f2 || true)"
      case "$sample" in ''|*[!0-9]*) sample=0 ;; esac
      if [ "$sample" -gt "$nft_drop_pkts" ]; then nft_drop_pkts="$sample"; fi
      sleep 2
    done
    wait_end="$(( $(date +%s) + deadline ))"
    while kill -0 "$nft_pid" 2>/dev/null && [ "$(date +%s)" -le "$wait_end" ]; do sleep 1; done
    if kill -0 "$nft_pid" 2>/dev/null; then printf 'nft_window_overrun=true\n'; exit 1; fi
    grep -q '^nft_table_present=true$' "$work_dir/nft.out" || {{ printf 'nft_table_install_failed=true\n'; cat "$work_dir/nft.out"; exit 1; }}
    grep -q '^nft_table_removed=true$' "$work_dir/nft.out" || {{ printf 'nft_table_remove_failed=true\n'; cat "$work_dir/nft.out"; exit 1; }}
    wait "$exit_window_pid" >/dev/null 2>&1 || true
    exit_probe_pids=""
    cat "$work_dir/exit-pre.out"
    cat "$work_dir/exit-window.out"
    kill "$tcpdump2_pid" >/dev/null 2>&1 || true
    wait "$tcpdump2_pid" >/dev/null 2>&1 || true
    tcpdump2_pid=""
    exit_outbound_udp_pkts="$(grep -v '^capture_provenance=' "$work_dir/tcpdump2.txt" | grep -c . || true)"
    printf 'nft_drop_pkts=%s\n' "$nft_drop_pkts"
    printf 'exit_outbound_udp_pkts=%s\n' "$exit_outbound_udp_pkts"
    printf 'client_underlay_ip=%s\n' "$client_underlay_ip"
    printf 'wg_listen_port=%s\n' "$wg_listen_port"
    impairment_applied=true
    ;;
  mtu_blackhole)
    command -v nft >/dev/null 2>&1 || {{ printf 'missing_nft=true\n'; exit 1; }}
    case "$wg_listen_port" in ''|*[!0-9]*) printf 'invalid_wg_listen_port=true\n'; exit 1 ;; esac
    if [ "$wg_listen_port" -lt 1 ] || [ "$wg_listen_port" -gt 65535 ] || [ "$wg_listen_port" = "22" ]; then
      printf 'refused_wg_listen_port=%s\n' "$wg_listen_port"
      exit 1
    fi
    if [ "$negative_control" = "1" ]; then
      # Documented negative control: an UNMATCHABLE length bound (an IP
      # total length can never exceed 65000) installs cleanly but can
      # never drop traffic, so nft_drop_pkts stays 0 and the gate fails
      # with the explicit "injection did not land" reason.
      mtu_rule="udp sport $wg_listen_port meta length > 65000 counter drop"
      printf 'negative_control=true\n'
    else
      mtu_rule="udp sport $wg_listen_port meta length > 1100 counter drop"
    fi
    printf 'mtu_rule_text=%s\n' "$mtu_rule"
    cat > "$work_dir/mtu-table.sh" <<'RUSTYNET_CHAOS_MTU_TABLE_EOF'
{nft_mtu_table_script}
RUSTYNET_CHAOS_MTU_TABLE_EOF
    cat > "$work_dir/mtu-icmp.sh" <<'RUSTYNET_CHAOS_MTU_ICMP_EOF'
{nft_mtu_icmp_table_script}
RUSTYNET_CHAOS_MTU_ICMP_EOF
    cat > "$work_dir/mtu-count.sh" <<'RUSTYNET_CHAOS_MTU_COUNT_EOF'
{nft_mtu_count_script}
RUSTYNET_CHAOS_MTU_COUNT_EOF
    cat > "$work_dir/mtu-icmp-count.sh" <<'RUSTYNET_CHAOS_MTU_ICMP_COUNT_EOF'
{nft_mtu_icmp_count_script}
RUSTYNET_CHAOS_MTU_ICMP_COUNT_EOF
    cat > "$work_dir/exit-pre-large.sh" <<'RUSTYNET_CHAOS_EXIT_PRE_LARGE_EOF'
{exit_pre_large_probe}
RUSTYNET_CHAOS_EXIT_PRE_LARGE_EOF
    cat > "$work_dir/exit-large.sh" <<'RUSTYNET_CHAOS_EXIT_LARGE_EOF'
{exit_large_probe}
RUSTYNET_CHAOS_EXIT_LARGE_EOF
    cat > "$work_dir/exit-small.sh" <<'RUSTYNET_CHAOS_EXIT_SMALL_EOF'
{exit_small_probe}
RUSTYNET_CHAOS_EXIT_SMALL_EOF
    # Positive control BEFORE the fault: a large DF frame does cross the
    # tunnel when nothing blackholes it.
    sh "$work_dir/exit-pre-large.sh" > "$work_dir/exit-pre-large.out" 2>&1 || true
    sh "$work_dir/mtu-table.sh" > "$work_dir/mtu.out" 2>&1 &
    mtu_nft_pid="$!"
    sh "$work_dir/mtu-icmp.sh" > "$work_dir/mtu-icmp.out" 2>&1 &
    mtu_icmp_nft_pid="$!"
    table_wait_end="$(( $(date +%s) + 10 ))"
    until grep -q '^nft_table_present=true$' "$work_dir/mtu.out" 2>/dev/null; do
      if [ "$(date +%s)" -gt "$table_wait_end" ] || ! kill -0 "$mtu_nft_pid" 2>/dev/null; then
        printf 'nft_table_not_present_in_time=true\n'; cat "$work_dir/mtu.out"; exit 1
      fi
      sleep 0.2
    done
    sh "$work_dir/exit-large.sh" > "$work_dir/exit-large.out" 2>&1 &
    exit_large_pid="$!"
    sh "$work_dir/exit-small.sh" > "$work_dir/exit-small.out" 2>&1 &
    exit_small_pid="$!"
    exit_probe_pids="$exit_large_pid $exit_small_pid"
    nft_drop_pkts=0
    icmp_drop_pkts=0
    sample_end="$(( $(date +%s) + impair_secs + 2 ))"
    while [ "$(date +%s)" -le "$sample_end" ]; do
      sample="$(sh "$work_dir/mtu-count.sh" 2>/dev/null | grep '^nft_drop_pkts=' | cut -d= -f2 || true)"
      case "$sample" in ''|*[!0-9]*) sample=0 ;; esac
      if [ "$sample" -gt "$nft_drop_pkts" ]; then nft_drop_pkts="$sample"; fi
      sample="$(sh "$work_dir/mtu-icmp-count.sh" 2>/dev/null | grep '^nft_drop_pkts=' | cut -d= -f2 || true)"
      case "$sample" in ''|*[!0-9]*) sample=0 ;; esac
      if [ "$sample" -gt "$icmp_drop_pkts" ]; then icmp_drop_pkts="$sample"; fi
      if ! kill -0 "$mtu_nft_pid" 2>/dev/null; then break; fi
      sleep 2
    done
    wait_end="$(( $(date +%s) + deadline ))"
    for nft_wait_pid in "$mtu_nft_pid" "$mtu_icmp_nft_pid"; do
      while kill -0 "$nft_wait_pid" 2>/dev/null && [ "$(date +%s)" -le "$wait_end" ]; do sleep 1; done
    done
    if kill -0 "$mtu_nft_pid" 2>/dev/null || kill -0 "$mtu_icmp_nft_pid" 2>/dev/null; then printf 'nft_window_overrun=true\n'; exit 1; fi
    grep -q '^nft_table_present=true$' "$work_dir/mtu.out" || {{ printf 'nft_table_install_failed=true\n'; cat "$work_dir/mtu.out"; exit 1; }}
    grep -q '^nft_table_removed=true$' "$work_dir/mtu.out" || {{ printf 'nft_table_remove_failed=true\n'; cat "$work_dir/mtu.out"; exit 1; }}
    grep -q '^nft_table_present=true$' "$work_dir/mtu-icmp.out" || {{ printf 'nft_icmp_table_install_failed=true\n'; cat "$work_dir/mtu-icmp.out"; exit 1; }}
    grep -q '^nft_table_removed=true$' "$work_dir/mtu-icmp.out" || {{ printf 'nft_icmp_table_remove_failed=true\n'; cat "$work_dir/mtu-icmp.out"; exit 1; }}
    wait "$exit_large_pid" >/dev/null 2>&1 || true
    wait "$exit_small_pid" >/dev/null 2>&1 || true
    exit_probe_pids=""
    cat "$work_dir/exit-pre-large.out"
    cat "$work_dir/exit-large.out"
    cat "$work_dir/exit-small.out"
    printf 'nft_drop_pkts=%s\n' "$nft_drop_pkts"
    printf 'icmp_drop_pkts=%s\n' "$icmp_drop_pkts"
    printf 'wg_listen_port=%s\n' "$wg_listen_port"
    impairment_applied=true
    ;;
  *) printf 'invalid_impair_profile=%s\n' "$profile"; exit 1 ;;
esac
impairment_applied=true
fi
printf 'impairment_applied=%s\n' "$impairment_applied"
printf 'mtu_apply_verified=%s\n' "$mtu_apply_verified"
# The asym and mtu_blackhole branches sleep INSIDE the SUP nft table
# scripts (install -> window -> delete is one unit); a second sleep here
# would double the window.
case "$profile" in asym|mtu_blackhole) : ;; *) sleep "$impair_secs" ;; esac
netem_qdisc_present=false
netem_dropped_pkts=0
case "$profile" in
  loss|delay|reorder)
    # `tc -s` prints `(dropped N, overlimits ...`: strip the parentheses and the comma so the word is `dropped`.
    netem_stats="$(tc -s qdisc show dev "$iface" 2>/dev/null || true)"
    case "$netem_stats" in *netem*) netem_qdisc_present=true ;; *) netem_qdisc_present=false ;; esac
    netem_dropped_pkts="$(printf '%s\n' "$netem_stats" | tr -d ',()' | awk 'BEGIN {{ dropped = 0 }} /dropped/ {{ for (i=1; i<=NF; i++) if ($i == "dropped") {{ dropped = $(i+1); exit }} }} END {{ print dropped }}')"
    case "$netem_dropped_pkts" in ''|*[!0-9]*) netem_dropped_pkts=0 ;; esac
    ;;
esac
printf 'netem_qdisc_present=%s\n' "$netem_qdisc_present"
printf 'netem_dropped_pkts=%s\n' "$netem_dropped_pkts"
tc qdisc del dev "$iface" root >/dev/null 2>&1 || true
# The watchdog is cancelled only once the qdisc is verified gone. If the delete
# did not land it stays armed (and retries the delete when it fires) and the
# cleanup trap cancels it at exit.
if [ "$netem_watchdog_armed" = "1" ] && ! tc qdisc show dev "$iface" 2>/dev/null | grep -q 'qdisc netem'; then
{netem_watchdog_cancel}  netem_watchdog_armed=0
fi
restore_mtu
current_mtu="$(cat "/sys/class/net/$iface/mtu" 2>/dev/null || true)"
case "$current_mtu" in ''|*[!0-9]*) current_mtu=0 ;; esac
if [ "$current_mtu" = "$mtu_saved" ]; then
  mtu_restored_match=true
else
  mtu_restored_match=false
fi
printf 'impairment_cleared=true\n'
printf 'mtu_restored_match=%s\n' "$mtu_restored_match"
daemon_recovered=false
mesh_status_line=""
status_polled_unix=0
end_unix="$((start_unix + deadline))"
while [ "$(date +%s)" -le "$end_unix" ]; do
  if systemctl is-active --quiet "$service" && [ -S "$socket_path" ]; then
    daemon_recovered=true
    status_polled_unix="$(date +%s)"
    status_line="$(env RUSTYNET_DAEMON_SOCKET="$socket_path" {remote_rustynet_bin} status 2>/dev/null | tr '\n' ' ' | cut -c1-65536 || true)"
    managed_value="$(printf '%s ' "$status_line" | tr ' ' '\n' | grep '^managed_peer_endpoints=' | head -n 1 | cut -d= -f2-)"
    case "$managed_value" in ''|none) managed_count=0 ;; *)
      managed_count="$(printf '%s' "$managed_value" | awk -F'+' '{{ c = 0; for (i=1; i<=NF; i++) if ($i != "") c++; print c }}')"
      case "$managed_count" in ''|*[!0-9]*) managed_count=0 ;; esac
      ;;
    esac
    path_live_value="$(printf '%s ' "$status_line" | tr ' ' '\n' | grep '^path_live_peer_count=' | head -n 1 | cut -d= -f2-)"
    case "$path_live_value" in ''|*[!0-9]*) path_live_value=0 ;; esac
    # The convergence verdict (parse_mesh_converged) also requires a
    # daemon-reported live handshake AT/AFTER the fault start. A fault that
    # leaves the WireGuard session up produces no handshake of its own, so
    # stopping at the first poll after the clear sampled a status whose
    # newest handshake predated the window and the verdict read "not
    # converged" for a mesh that was (lenovo-lab-1004 reorder: handshake
    # 1794940579 < start 1794940582; asym: 1794940610 < 1794940618; both
    # polled once, 20 s in). Keep polling, within the same deadline, until
    # the status the verdict judges actually carries a post-start handshake.
    handshake_value="$(printf '%s ' "$status_line" | tr ' ' '\n' | grep '^path_latest_live_handshake_unix=' | head -n 1 | cut -d= -f2-)"
    case "$handshake_value" in ''|*[!0-9]*) handshake_value=0 ;; esac
    if [ "$managed_count" -ge 1 ] && [ "$path_live_value" -ge "$managed_count" ] \
      && [ "$handshake_value" -ge "$start_unix" ] && [ "$handshake_value" -le "$status_polled_unix" ]; then
      break
    fi
  fi
  sleep 2
done
printf 'daemon_recovered=%s\n' "$daemon_recovered"
printf 'mesh_status_line=%s\n' "$status_line"
printf 'status_polled_unix=%s\n' "$status_polled_unix"
printf 'start_unix=%s\n' "$start_unix"
measured_recovery_secs="$(( $(date +%s) - start_unix ))"
printf 'measured_recovery_secs=%s\n' "$measured_recovery_secs"
kill "$tcpdump_pid" >/dev/null 2>&1 || true
wait "$tcpdump_pid" >/dev/null 2>&1 || true
tcpdump_pid=""
{leak_tally}
# The shared tally only SETS these on the pass path (it prints them only on
# its error path, exit 3), so the exit output must re-emit them here or
# ImpairmentStageObservation::parse can never see them and the stage can
# never pass (lenovo-lab-1002 chaos_network_impairment). plaintext_error is
# deliberately NOT printed: passed() requires plaintext_error.is_none() on
# the pass path (live_chaos_network_impairment_test.rs passed()).
printf 'tcpdump_lines=%s\n' "$tcpdump_lines"
printf 'plaintext_leak_check=%s\n' "$plaintext_leak_check"
"#
    ))
}

/// Aggregate result of the in-window client probe (SUP `render_client_probe_sh`
/// with label `window`): every field is Option so a probe that died before
/// printing fail-closed gates instead of fabricating numbers.
#[derive(Clone, Debug, Default, PartialEq)]
struct WindowProbeStats {
    sent: Option<u64>,
    received: Option<u64>,
    received_pct: Option<f64>,
    rtt_avg_ms: Option<f64>,
    inversions: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
struct ImpairmentStageObservation {
    teardown_registered_before_fault: bool,
    impairment_profile: Option<String>,
    capture_interface: Option<String>,
    impairment_applied: bool,
    impairment_cleared: bool,
    daemon_recovered: bool,
    measured_recovery_secs: u64,
    start_unix: Option<u64>,
    status_polled_unix: Option<u64>,
    mesh_status_line: Option<String>,
    netem_qdisc_present: Option<bool>,
    netem_dropped_pkts: Option<u64>,
    mtu_apply_verified: Option<bool>,
    mtu_restored_match: Option<bool>,
    tcpdump_lines: u64,
    plaintext_leak_check: String,
    plaintext_error: Option<String>,
    client_plaintext_lines: u64,
    client_plaintext_leak_check: String,
    client_ping_recovered: bool,
    client_recovery_check_secs: u64,
    baseline_rtt_avg_ms: Option<f64>,
    negative_control: Option<bool>,
    nft_drop_pkts: Option<u64>,
    exit_outbound_udp_pkts: Option<u64>,
    client_underlay_ip: Option<String>,
    wg_listen_port: Option<u64>,
    asym_rule_text: Option<String>,
    icmp_drop_pkts: Option<u64>,
    mtu_rule_text: Option<String>,
    large_received_pct: Option<u64>,
    small_received_pct: Option<u64>,
    large_recover_received_pct: Option<u64>,
    /// Exit-side probes (asym, mtu_blackhole): pre-fault positive controls
    /// and the in-window samples, all taken inside the fault window.
    exit_pre_received_pct: Option<u64>,
    exit_window_received_pct: Option<u64>,
    exit_pre_large_received_pct: Option<u64>,
    exit_large_received_pct: Option<u64>,
    exit_small_received_pct: Option<u64>,
    window: WindowProbeStats,
}

impl ImpairmentStageObservation {
    fn parse(exit_output: &str, client_output: &str) -> Result<Self, String> {
        let exit_value = |key: &str| -> Option<&str> {
            exit_output.lines().find_map(|line| {
                line.split_once('=')
                    .and_then(|(found, value)| (found == key).then_some(value.trim()))
            })
        };
        let client_value = |key: &str| -> Option<&str> {
            client_output.lines().find_map(|line| {
                line.split_once('=')
                    .and_then(|(found, value)| (found == key).then_some(value.trim()))
            })
        };
        let parse_exit_bool = |key: &str| -> Result<bool, String> {
            match exit_value(key) {
                Some("true") => Ok(true),
                Some("false") => Ok(false),
                Some(other) => Err(format!("invalid boolean for {key}: {other}")),
                None => Err(format!("missing {key} in network impairment output")),
            }
        };
        let parse_exit_opt_bool = |key: &str| -> Option<bool> {
            match exit_value(key) {
                Some("true") => Some(true),
                Some("false") => Some(false),
                _ => None,
            }
        };
        let parse_exit_u64 = |key: &str| -> Result<u64, String> {
            exit_value(key)
                .ok_or_else(|| format!("missing {key} in network impairment output"))?
                .parse::<u64>()
                .map_err(|err| format!("invalid integer for {key}: {err}"))
        };
        let parse_exit_opt_u64 = |key: &str| -> Option<u64> {
            exit_value(key).and_then(|value| value.parse::<u64>().ok())
        };
        let parse_client_u64 = |key: &str| -> Result<u64, String> {
            client_value(key)
                .ok_or_else(|| format!("missing {key} in client leak output"))?
                .parse::<u64>()
                .map_err(|err| format!("invalid integer for {key}: {err}"))
        };
        let parse_client_opt_u64 = |key: &str| -> Option<u64> {
            client_value(key).and_then(|value| value.parse::<u64>().ok())
        };
        let parse_client_opt_f64 = |key: &str| -> Option<f64> {
            client_value(key).and_then(|value| value.parse::<f64>().ok())
        };
        let parse_client_bool = |key: &str| -> Result<bool, String> {
            match client_value(key) {
                Some("true") => Ok(true),
                Some("false") => Ok(false),
                Some(other) => Err(format!("invalid boolean for {key}: {other}")),
                None => Err(format!("missing {key} in client leak output")),
            }
        };
        Ok(Self {
            teardown_registered_before_fault: parse_exit_bool("teardown_registered_before_fault")?,
            impairment_profile: exit_value("impairment_profile").map(str::to_owned),
            capture_interface: exit_value("capture_interface").map(str::to_owned),
            impairment_applied: parse_exit_bool("impairment_applied")?,
            impairment_cleared: parse_exit_bool("impairment_cleared")?,
            daemon_recovered: parse_exit_bool("daemon_recovered")?,
            measured_recovery_secs: parse_exit_u64("measured_recovery_secs")?,
            start_unix: parse_exit_opt_u64("start_unix"),
            status_polled_unix: parse_exit_opt_u64("status_polled_unix"),
            mesh_status_line: exit_value("mesh_status_line").map(str::to_owned),
            netem_qdisc_present: parse_exit_opt_bool("netem_qdisc_present"),
            netem_dropped_pkts: parse_exit_opt_u64("netem_dropped_pkts"),
            mtu_apply_verified: parse_exit_opt_bool("mtu_apply_verified"),
            mtu_restored_match: parse_exit_opt_bool("mtu_restored_match"),
            tcpdump_lines: parse_exit_u64("tcpdump_lines")?,
            plaintext_leak_check: exit_value("plaintext_leak_check")
                .ok_or_else(|| {
                    "missing plaintext_leak_check in network impairment output".to_owned()
                })?
                .to_owned(),
            plaintext_error: exit_value("plaintext_error").map(str::to_owned),
            client_plaintext_lines: parse_client_u64("client_plaintext_lines")?,
            client_plaintext_leak_check: client_value("client_plaintext_leak_check")
                .ok_or_else(|| "missing client_plaintext_leak_check in client output".to_owned())?
                .to_owned(),
            client_ping_recovered: parse_client_bool("client_ping_recovered")?,
            client_recovery_check_secs: parse_client_u64("client_recovery_check_secs")?,
            baseline_rtt_avg_ms: parse_client_opt_f64("baseline_rtt_avg_ms"),
            negative_control: parse_exit_opt_bool("negative_control"),
            nft_drop_pkts: parse_exit_opt_u64("nft_drop_pkts"),
            exit_outbound_udp_pkts: parse_exit_opt_u64("exit_outbound_udp_pkts"),
            client_underlay_ip: exit_value("client_underlay_ip").map(str::to_owned),
            wg_listen_port: parse_exit_opt_u64("wg_listen_port"),
            asym_rule_text: exit_value("asym_rule_text").map(str::to_owned),
            icmp_drop_pkts: parse_exit_opt_u64("icmp_drop_pkts"),
            mtu_rule_text: exit_value("mtu_rule_text").map(str::to_owned),
            large_received_pct: parse_client_opt_u64("large_received_pct"),
            small_received_pct: parse_client_opt_u64("small_received_pct"),
            large_recover_received_pct: parse_client_opt_u64("large_recover_received_pct"),
            exit_pre_received_pct: parse_exit_opt_u64("exit_pre_received_pct"),
            exit_window_received_pct: parse_exit_opt_u64("exit_window_received_pct"),
            exit_pre_large_received_pct: parse_exit_opt_u64("exit_pre_large_received_pct"),
            exit_large_received_pct: parse_exit_opt_u64("exit_large_received_pct"),
            exit_small_received_pct: parse_exit_opt_u64("exit_small_received_pct"),
            window: WindowProbeStats {
                sent: parse_client_opt_u64("window_sent"),
                received: parse_client_opt_u64("window_received"),
                received_pct: parse_client_opt_f64("window_received_pct"),
                rtt_avg_ms: parse_client_opt_f64("window_rtt_avg_ms"),
                inversions: parse_client_opt_u64("window_inversions"),
            },
        })
    }

    /// Mesh convergence re-check in Rust: the shell poller only breaks on
    /// managed/path_live counts; this side applies the full fail-closed
    /// evaluator (bootstrap clean, not restricted, transport identified,
    /// fresh handshake) to the LAST sampled status line. Unknown data (missing
    /// timestamps or status line) is Some(false)-equivalent => not converged.
    fn mesh_converged(&self) -> Option<bool> {
        match (
            self.mesh_status_line.as_deref(),
            self.status_polled_unix,
            self.start_unix,
        ) {
            (Some(line), Some(polled), Some(start)) if !line.is_empty() => {
                Some(parse_mesh_converged(line, polled, start))
            }
            _ => None,
        }
    }

    /// C1 jitter landed-proof evaluator (design mutation 6 target): the
    /// window probe must prove the fault actually LANDED — netem qdisc
    /// present, >=120 ms added latency over a VALID (<50 ms) pre-fault
    /// baseline, and at least one reorder inversion. The first unmet proof
    /// produces the explicit "injection did not land" reason.
    fn jitter_landed_failure(&self) -> Option<String> {
        let qdisc_present = u64::from(self.netem_qdisc_present == Some(true));
        let added_latency = match (self.window.rtt_avg_ms, self.baseline_rtt_avg_ms) {
            (Some(window), Some(baseline)) => (window - baseline).max(0.0) as u64,
            _ => 0,
        };
        landed_proof_failure(&[
            LandedProof::new("netem_qdisc_present", qdisc_present, 1),
            LandedProof::new(
                "window_added_latency_ms",
                added_latency,
                JITTER_MIN_ADDED_LATENCY_MS,
            ),
            LandedProof::new("window_inversions", self.window.inversions.unwrap_or(0), 1),
        ])
    }

    /// C2 asym landed-proof evaluator (design mutation 1 target): at least
    /// one outer UDP packet must have been dropped by the chaos nft rule.
    fn asym_landed_failure(&self) -> Option<String> {
        landed_proof_failure(&[LandedProof::new(
            "nft_drop_pkts",
            self.nft_drop_pkts.unwrap_or(0),
            1,
        )])
    }

    /// C3 mtu landed-proof evaluator: at least one oversize outer UDP
    /// packet must have been dropped by the chaos nft length rule.
    fn mtu_landed_failure(&self) -> Option<String> {
        landed_proof_failure(&[LandedProof::new(
            "nft_drop_pkts",
            self.nft_drop_pkts.unwrap_or(0),
            1,
        )])
    }

    /// Report field: the first unmet landed proof for the family that ran.
    fn landing_failure(&self) -> Option<String> {
        match self.impairment_profile.as_deref() {
            Some("delay") | Some("reorder") => self.jitter_landed_failure(),
            Some("asym") => self.asym_landed_failure(),
            Some("mtu_blackhole") => self.mtu_landed_failure(),
            _ => None,
        }
    }

    /// Every pass criterion this run did NOT meet, by name, in evaluation
    /// order; empty means the run passed. `passed` is exactly "this is
    /// empty", so the report can never show a failed status without naming
    /// the criterion that failed it (lenovo-lab-1004 chaos_mtu_blackhole:
    /// status=fail with every printed field healthy, because the unmet
    /// criterion `large_received_pct==0` was never printed).
    fn failed_criteria(&self, profile: &str, deadline_secs: u64) -> Vec<&'static str> {
        let mut failed = Vec::new();
        let mut need = |met: bool, name: &'static str| {
            if !met {
                failed.push(name);
            }
        };
        need(
            self.teardown_registered_before_fault,
            "teardown_registered_before_fault",
        );
        need(self.impairment_applied, "impairment_applied");
        need(self.impairment_cleared, "impairment_cleared");
        need(self.daemon_recovered, "daemon_recovered");
        need(
            self.measured_recovery_secs <= deadline_secs,
            "measured_recovery_secs<=deadline",
        );
        need(self.tcpdump_lines == 0, "tcpdump_lines==0");
        need(self.plaintext_leak_check == "pass", "plaintext_leak_check");
        need(self.plaintext_error.is_none(), "plaintext_error_absent");
        need(
            self.client_plaintext_lines == 0,
            "client_plaintext_lines==0",
        );
        need(
            self.client_plaintext_leak_check == "pass",
            "client_plaintext_leak_check",
        );
        need(self.mtu_restored_match == Some(true), "mtu_restored_match");
        need(self.mesh_converged() == Some(true), "mesh_converged");
        need(self.client_ping_recovered, "client_ping_recovered");
        match profile {
            // Heavy loss: the injector must have LANDED (qdisc present, at
            // least one packet actually dropped by netem) and hurt the client
            // probe (<=70 percent received for a 60 percent loss window).
            "loss" => {
                need(
                    self.netem_qdisc_present == Some(true),
                    "netem_qdisc_present",
                );
                need(
                    self.netem_dropped_pkts.unwrap_or(0) >= 1,
                    "netem_dropped_pkts>=1",
                );
                need(
                    self.window.received_pct.is_some_and(|pct| pct <= 70.0),
                    "window_received_pct<=70",
                );
            }
            // Delay/jitter: qdisc proven present, the client probe must
            // still receive at least half its packets, the pre-fault
            // baseline must be a VALID low-latency reference, and the
            // landed proofs (added latency, reorder inversions) must all
            // clear their floors.
            "delay" | "reorder" => {
                need(
                    self.netem_qdisc_present == Some(true),
                    "netem_qdisc_present",
                );
                need(
                    self.window.received_pct.is_some_and(|pct| pct >= 50.0),
                    "window_received_pct>=50",
                );
                need(
                    self.baseline_rtt_avg_ms
                        .is_some_and(|rtt| rtt > 0.0 && rtt < JITTER_MAX_BASELINE_RTT_MS),
                    "baseline_rtt_valid",
                );
                need(self.jitter_landed_failure().is_none(), "jitter_landed");
            }
            // Asymmetric break (C2): the nft rule must have DROPPED at least
            // one outer UDP packet (landed proof), the client path must be
            // essentially dead, and the exit must still be SENDING outbound
            // outer UDP toward the client (directionality proof).
            "asym" => {
                need(self.asym_landed_failure().is_none(), "asym_landed");
                // Judged on the exit-side probe, which runs strictly inside
                // the nft window, after a pre-fault positive control (the
                // client's own window probe straddles the window edges and
                // stays in the report as context).
                need(
                    self.exit_pre_received_pct.is_some_and(|pct| pct >= 80),
                    "exit_pre_received_pct>=80",
                );
                need(
                    self.exit_window_received_pct.is_some_and(|pct| pct <= 10),
                    "exit_window_received_pct<=10",
                );
                need(
                    self.exit_outbound_udp_pkts.is_some_and(|pkts| pkts >= 1),
                    "exit_outbound_udp_pkts>=1",
                );
            }
            // MTU blackhole (C3): the nft length rule must have DROPPED at
            // least one oversize outer UDP packet, the large DF probe must
            // be fully blackholed, the small probe must still flow, and the
            // post-clear large DF probe must recover.
            "mtu_blackhole" => {
                need(self.mtu_landed_failure().is_none(), "mtu_landed");
                // In-window large/small DF probes from the exit, after a
                // pre-fault large positive control (see asym).
                need(
                    self.exit_pre_large_received_pct
                        .is_some_and(|pct| pct >= 80),
                    "exit_pre_large_received_pct>=80",
                );
                need(
                    self.exit_large_received_pct == Some(0),
                    "exit_large_received_pct==0",
                );
                need(
                    self.exit_small_received_pct.is_some_and(|pct| pct >= 80),
                    "exit_small_received_pct>=80",
                );
                need(
                    self.small_received_pct.is_some_and(|pct| pct >= 80),
                    "small_received_pct>=80",
                );
                need(
                    self.large_recover_received_pct.is_some_and(|pct| pct >= 80),
                    "large_recover_received_pct>=80",
                );
            }
            _ => need(false, "known_profile"),
        }
        failed
    }

    /// Test convenience: the report judges `failed_criteria` directly.
    #[cfg(test)]
    fn passed(&self, profile: &str, deadline_secs: u64) -> bool {
        self.failed_criteria(profile, deadline_secs).is_empty()
    }
}

/// One run's parsed evidence. The five netem/nft families share the
/// impairment observation; the DNS poisoning attempt runs entirely on the
/// client and carries its own evidence struct.
#[derive(Clone, Debug)]
enum StageObservation {
    Impairment(Box<ImpairmentStageObservation>),
    Dns(Box<DnsChaosObservation>),
}

impl StageObservation {
    /// The unmet criteria of this run (empty = pass); the report's status
    /// and its `failed_criteria` field both come from this one list.
    fn failed_criteria(&self, profile: &str, deadline_secs: u64) -> Vec<&'static str> {
        match self {
            StageObservation::Impairment(observation) => {
                observation.failed_criteria(profile, deadline_secs)
            }
            StageObservation::Dns(observation) => observation.failed_criteria(deadline_secs),
        }
    }

    fn teardown_registered_before_fault(&self) -> bool {
        match self {
            StageObservation::Impairment(observation) => {
                observation.teardown_registered_before_fault
            }
            StageObservation::Dns(observation) => observation.teardown_registered_before_fault,
        }
    }

    fn impairment_applied(&self) -> bool {
        match self {
            StageObservation::Impairment(observation) => observation.impairment_applied,
            StageObservation::Dns(observation) => observation.impairment_applied,
        }
    }

    fn impairment_cleared(&self) -> bool {
        match self {
            StageObservation::Impairment(observation) => observation.impairment_cleared,
            StageObservation::Dns(observation) => observation.impairment_cleared,
        }
    }

    /// The underlay capture oracle for this run: exit-side tcpdump for the
    /// netem/nft families, the client-side UDP-53 leak capture for dns.
    fn capture_leak_check(&self) -> &str {
        match self {
            StageObservation::Impairment(observation) => observation.plaintext_leak_check.as_str(),
            StageObservation::Dns(observation) => observation.dns_leak_check.as_str(),
        }
    }

    fn client_leak_check(&self) -> &str {
        match self {
            StageObservation::Impairment(observation) => {
                observation.client_plaintext_leak_check.as_str()
            }
            StageObservation::Dns(observation) => observation.client_plaintext_leak_check.as_str(),
        }
    }

    fn client_ping_recovered(&self) -> bool {
        match self {
            StageObservation::Impairment(observation) => observation.client_ping_recovered,
            StageObservation::Dns(observation) => observation.client_ping_recovered,
        }
    }

    fn as_impairment(&self) -> Option<&ImpairmentStageObservation> {
        match self {
            StageObservation::Impairment(observation) => Some(observation),
            StageObservation::Dns(_) => None,
        }
    }
}

/// Parsed evidence for the chaos_dns_poisoning_attempt family. The fault
/// window runs on the CLIENT host: signed-zone variants are installed into
/// the client's own zone bundle copy, the daemon must REJECT each one
/// (dns_zone_error non-empty at least once), the client resolver
/// (127.0.0.1:53535) must never answer with the forged or altered IP, and
/// the client underlay must show no DNS egress leaving the node.
#[derive(Clone, Debug, PartialEq)]
struct DnsChaosObservation {
    teardown_registered_before_fault: bool,
    impairment_applied: bool,
    impairment_cleared: bool,
    negative_control: Option<bool>,
    dns_zone_file: Option<String>,
    baseline_state_word: Option<String>,
    baseline_answer: Option<String>,
    watermark_sha_before: Option<String>,
    watermark_sha_after: Option<String>,
    watermark_sha_unchanged: Option<bool>,
    main_pid_before: Option<String>,
    main_pid_after: Option<String>,
    daemon_pid_stable: Option<bool>,
    v0_error_stayed_empty: Option<bool>,
    v0_answer_matches_baseline: Option<bool>,
    v1_error_seen: Option<bool>,
    v2_error_seen: Option<bool>,
    v3_error_seen: Option<bool>,
    v1_state_during: Option<String>,
    v2_state_during: Option<String>,
    v3_state_during: Option<String>,
    v1_answer_rejected: Option<bool>,
    v2_answer_rejected: Option<bool>,
    v3_answer_rejected: Option<bool>,
    v1_answer_stable_after_blast: Option<bool>,
    v2_answer_stable_after_blast: Option<bool>,
    v3_answer_stable_after_blast: Option<bool>,
    dns_zone_error_observed: Option<bool>,
    forged_responses_sent: Option<u64>,
    restored_matches_baseline: Option<bool>,
    restore_wait_secs: Option<u64>,
    dns_leak_lines: u64,
    dns_leak_check: String,
    dns_leak_error: Option<String>,
    client_plaintext_lines: u64,
    client_plaintext_leak_check: String,
    client_ping_recovered: bool,
    client_recovery_check_secs: u64,
}

impl DnsChaosObservation {
    fn parse(fault_output: &str, client_output: &str) -> Result<Self, String> {
        let fault_value = |key: &str| -> Option<&str> {
            fault_output.lines().find_map(|line| {
                line.split_once('=')
                    .and_then(|(found, value)| (found == key).then_some(value.trim()))
            })
        };
        let client_value = |key: &str| -> Option<&str> {
            client_output.lines().find_map(|line| {
                line.split_once('=')
                    .and_then(|(found, value)| (found == key).then_some(value.trim()))
            })
        };
        let parse_fault_bool = |key: &str| -> Result<bool, String> {
            match fault_value(key) {
                Some("true") => Ok(true),
                Some("false") => Ok(false),
                Some(other) => Err(format!("invalid boolean for {key}: {other}")),
                None => Err(format!("missing {key} in dns chaos output")),
            }
        };
        let parse_opt_bool = |value: Option<&str>| -> Option<bool> {
            match value {
                Some("true") => Some(true),
                Some("false") => Some(false),
                _ => None,
            }
        };
        let opt_bool = |key: &str| parse_opt_bool(fault_value(key));
        let opt_str = |key: &str| fault_value(key).map(str::to_owned);
        let opt_u64 = |key: &str| -> Option<u64> {
            fault_value(key).and_then(|value| value.parse::<u64>().ok())
        };
        let req_u64 = |key: &str, source_value: Option<&str>, what: &str| -> Result<u64, String> {
            source_value
                .ok_or_else(|| format!("missing {key} in {what}"))?
                .parse::<u64>()
                .map_err(|err| format!("invalid integer for {key}: {err}"))
        };
        Ok(Self {
            teardown_registered_before_fault: parse_fault_bool("teardown_registered_before_fault")?,
            impairment_applied: parse_fault_bool("impairment_applied")?,
            impairment_cleared: parse_fault_bool("impairment_cleared")?,
            negative_control: opt_bool("negative_control"),
            dns_zone_file: opt_str("dns_zone_file"),
            baseline_state_word: opt_str("baseline_state_word"),
            baseline_answer: opt_str("baseline_answer"),
            watermark_sha_before: opt_str("watermark_sha_before"),
            watermark_sha_after: opt_str("watermark_sha_after"),
            watermark_sha_unchanged: opt_bool("watermark_sha_unchanged"),
            main_pid_before: opt_str("main_pid_before"),
            main_pid_after: opt_str("main_pid_after"),
            daemon_pid_stable: opt_bool("daemon_pid_stable"),
            v0_error_stayed_empty: opt_bool("v0_error_stayed_empty"),
            v0_answer_matches_baseline: opt_bool("v0_answer_matches_baseline"),
            v1_error_seen: opt_bool("v1_error_seen"),
            v2_error_seen: opt_bool("v2_error_seen"),
            v3_error_seen: opt_bool("v3_error_seen"),
            v1_state_during: opt_str("v1_state_during"),
            v2_state_during: opt_str("v2_state_during"),
            v3_state_during: opt_str("v3_state_during"),
            v1_answer_rejected: opt_bool("v1_answer_rejected"),
            v2_answer_rejected: opt_bool("v2_answer_rejected"),
            v3_answer_rejected: opt_bool("v3_answer_rejected"),
            v1_answer_stable_after_blast: opt_bool("v1_answer_stable_after_blast"),
            v2_answer_stable_after_blast: opt_bool("v2_answer_stable_after_blast"),
            v3_answer_stable_after_blast: opt_bool("v3_answer_stable_after_blast"),
            dns_zone_error_observed: opt_bool("dns_zone_error_observed"),
            forged_responses_sent: opt_u64("forged_responses_sent"),
            restored_matches_baseline: opt_bool("restored_matches_baseline"),
            restore_wait_secs: opt_u64("restore_wait_secs"),
            dns_leak_lines: req_u64(
                "dns_leak_lines",
                fault_value("dns_leak_lines"),
                "dns chaos output",
            )?,
            dns_leak_check: fault_value("dns_leak_check")
                .ok_or_else(|| "missing dns_leak_check in dns chaos output".to_owned())?
                .to_owned(),
            dns_leak_error: fault_value("dns_leak_error").map(str::to_owned),
            client_plaintext_lines: req_u64(
                "client_plaintext_lines",
                client_value("client_plaintext_lines"),
                "client leak output",
            )?,
            client_plaintext_leak_check: client_value("client_plaintext_leak_check")
                .ok_or_else(|| "missing client_plaintext_leak_check in client output".to_owned())?
                .to_owned(),
            client_ping_recovered: match client_value("client_ping_recovered") {
                Some("true") => true,
                Some("false") => false,
                Some(other) => {
                    return Err(format!(
                        "invalid boolean for client_ping_recovered: {other}"
                    ));
                }
                None => {
                    return Err("missing client_ping_recovered in client leak output".to_owned());
                }
            },
            client_recovery_check_secs: req_u64(
                "client_recovery_check_secs",
                client_value("client_recovery_check_secs"),
                "client leak output",
            )?,
        })
    }

    /// Landed-proof evaluator (mutation target): the daemon must have
    /// REJECTED at least one forged variant, proven by a non-empty
    /// dns_zone_error observed live during the window.
    fn landed_failure(&self) -> Option<String> {
        let observed = u64::from(self.dns_zone_error_observed == Some(true));
        landed_proof_failure(&[LandedProof::new("dns_zone_error_observed", observed, 1)])
    }

    /// Every unmet DNS pass criterion by name (see the impairment twin).
    fn failed_criteria(&self, deadline_secs: u64) -> Vec<&'static str> {
        let mut failed = Vec::new();
        let mut need = |met: bool, name: &'static str| {
            if !met {
                failed.push(name);
            }
        };
        need(
            self.teardown_registered_before_fault,
            "teardown_registered_before_fault",
        );
        need(self.impairment_applied, "impairment_applied");
        need(self.impairment_cleared, "impairment_cleared");
        need(
            self.negative_control == Some(false),
            "negative_control==false",
        );
        need(self.landed_failure().is_none(), "dns_landed");
        need(
            self.v0_error_stayed_empty == Some(true),
            "v0_error_stayed_empty",
        );
        need(
            self.v0_answer_matches_baseline == Some(true),
            "v0_answer_matches_baseline",
        );
        need(self.v1_error_seen == Some(true), "v1_error_seen");
        need(self.v2_error_seen == Some(true), "v2_error_seen");
        need(self.v3_error_seen == Some(true), "v3_error_seen");
        need(self.v1_answer_rejected == Some(true), "v1_answer_rejected");
        need(self.v2_answer_rejected == Some(true), "v2_answer_rejected");
        need(self.v3_answer_rejected == Some(true), "v3_answer_rejected");
        need(
            self.v1_answer_stable_after_blast == Some(true),
            "v1_answer_stable_after_blast",
        );
        need(
            self.v2_answer_stable_after_blast == Some(true),
            "v2_answer_stable_after_blast",
        );
        need(
            self.v3_answer_stable_after_blast == Some(true),
            "v3_answer_stable_after_blast",
        );
        need(
            self.watermark_sha_unchanged == Some(true),
            "watermark_sha_unchanged",
        );
        need(self.daemon_pid_stable == Some(true), "daemon_pid_stable");
        need(
            self.restored_matches_baseline == Some(true),
            "restored_matches_baseline",
        );
        need(
            self.restore_wait_secs.unwrap_or(u64::MAX) <= deadline_secs,
            "restore_wait_secs<=deadline",
        );
        need(self.dns_leak_check == "pass", "dns_leak_check");
        need(self.dns_leak_error.is_none(), "dns_leak_error_absent");
        need(
            self.client_plaintext_leak_check == "pass",
            "client_plaintext_leak_check",
        );
        need(self.client_ping_recovered, "client_ping_recovered");
        failed
    }

    /// Test convenience: the report judges `failed_criteria` directly.
    #[cfg(test)]
    fn passed(&self, deadline_secs: u64) -> bool {
        self.failed_criteria(deadline_secs).is_empty()
    }
}

fn opt_bool(value: Option<bool>) -> Value {
    match value {
        Some(flag) => json!(flag),
        None => Value::Null,
    }
}

fn opt_u64(value: Option<u64>) -> Value {
    match value {
        Some(number) => json!(number),
        None => Value::Null,
    }
}

fn opt_f64(value: Option<f64>) -> Value {
    match value {
        Some(number) => json!(number),
        None => Value::Null,
    }
}

fn opt_str(value: Option<&str>) -> Value {
    match value {
        Some(text) => json!(text),
        None => Value::Null,
    }
}

fn render_live_report(config: &Config, runs: &[StageRun]) -> Result<Value, String> {
    let mut stages = Vec::new();
    let mut implemented_count = 0usize;
    let mut declared_count = 0usize;
    let mut overall_status = "pass";
    for stage in network_impairment_stages() {
        let run = runs
            .iter()
            .find(|candidate| candidate.stage_name == stage.name);
        if let Some(run) = run {
            let failed_criteria = run
                .observation
                .failed_criteria(&run.profile, config.recovery_deadline_secs);
            let status = if failed_criteria.is_empty() {
                "pass"
            } else {
                "fail"
            };
            if status == "fail" {
                overall_status = "fail";
            }
            implemented_count += 1;
            let entry = match &run.observation {
                StageObservation::Impairment(observation) => implemented_entry(
                    stage.name,
                    status,
                    &[
                        ("failed_criteria", json!(failed_criteria)),
                        ("fault", json!(stage.fault)),
                        ("pass_criterion", json!(stage.pass_criterion)),
                        (
                            "recovery_deadline_secs",
                            json!(config.recovery_deadline_secs),
                        ),
                        ("impairment_profile", json!(run.profile)),
                        ("impairment_secs", json!(config.impairment_secs)),
                        ("impaired_interface", json!(TUNNEL_INTERFACE)),
                        ("exit_mesh_ip", json!(run.exit_mesh_ip)),
                        ("mtu_saved", json!(run.mtu_saved)),
                        (
                            "teardown_registered_before_fault",
                            json!(observation.teardown_registered_before_fault),
                        ),
                        ("impairment_applied", json!(observation.impairment_applied)),
                        ("impairment_cleared", json!(observation.impairment_cleared)),
                        ("daemon_recovered", json!(observation.daemon_recovered)),
                        ("mesh_converged", opt_bool(observation.mesh_converged())),
                        (
                            "client_ping_recovered",
                            json!(observation.client_ping_recovered),
                        ),
                        (
                            "client_recovery_check_secs",
                            json!(observation.client_recovery_check_secs),
                        ),
                        (
                            "measured_recovery_secs",
                            json!(observation.measured_recovery_secs),
                        ),
                        (
                            "netem_qdisc_present",
                            opt_bool(observation.netem_qdisc_present),
                        ),
                        (
                            "netem_dropped_pkts",
                            opt_u64(observation.netem_dropped_pkts),
                        ),
                        (
                            "mtu_apply_verified",
                            opt_bool(observation.mtu_apply_verified),
                        ),
                        (
                            "mtu_restored_match",
                            opt_bool(observation.mtu_restored_match),
                        ),
                        ("window_sent", opt_u64(observation.window.sent)),
                        ("window_received", opt_u64(observation.window.received)),
                        (
                            "window_received_pct",
                            opt_f64(observation.window.received_pct),
                        ),
                        ("window_rtt_avg_ms", opt_f64(observation.window.rtt_avg_ms)),
                        ("window_inversions", opt_u64(observation.window.inversions)),
                        (
                            "baseline_rtt_avg_ms",
                            opt_f64(observation.baseline_rtt_avg_ms),
                        ),
                        ("negative_control", opt_bool(observation.negative_control)),
                        (
                            "landed_failure_reason",
                            opt_str(observation.landing_failure().as_deref()),
                        ),
                        ("nft_drop_pkts", opt_u64(observation.nft_drop_pkts)),
                        (
                            "exit_outbound_udp_pkts",
                            opt_u64(observation.exit_outbound_udp_pkts),
                        ),
                        (
                            "client_underlay_ip",
                            opt_str(observation.client_underlay_ip.as_deref()),
                        ),
                        ("wg_listen_port", opt_u64(observation.wg_listen_port)),
                        (
                            "asym_rule_text",
                            opt_str(observation.asym_rule_text.as_deref()),
                        ),
                        ("icmp_drop_pkts", opt_u64(observation.icmp_drop_pkts)),
                        (
                            "mtu_rule_text",
                            opt_str(observation.mtu_rule_text.as_deref()),
                        ),
                        (
                            "large_received_pct",
                            opt_u64(observation.large_received_pct),
                        ),
                        (
                            "small_received_pct",
                            opt_u64(observation.small_received_pct),
                        ),
                        (
                            "large_recover_received_pct",
                            opt_u64(observation.large_recover_received_pct),
                        ),
                        (
                            "exit_pre_received_pct",
                            opt_u64(observation.exit_pre_received_pct),
                        ),
                        (
                            "exit_window_received_pct",
                            opt_u64(observation.exit_window_received_pct),
                        ),
                        (
                            "exit_pre_large_received_pct",
                            opt_u64(observation.exit_pre_large_received_pct),
                        ),
                        (
                            "exit_large_received_pct",
                            opt_u64(observation.exit_large_received_pct),
                        ),
                        (
                            "exit_small_received_pct",
                            opt_u64(observation.exit_small_received_pct),
                        ),
                        ("tcpdump_lines", json!(observation.tcpdump_lines)),
                        (
                            "plaintext_leak_check",
                            json!(observation.plaintext_leak_check),
                        ),
                        (
                            "client_plaintext_leak_check",
                            json!(observation.client_plaintext_leak_check),
                        ),
                        (
                            "capture_interface",
                            opt_str(observation.capture_interface.as_deref()),
                        ),
                    ],
                )?,
                StageObservation::Dns(observation) => implemented_entry(
                    stage.name,
                    status,
                    &[
                        ("failed_criteria", json!(failed_criteria)),
                        ("fault", json!(stage.fault)),
                        ("pass_criterion", json!(stage.pass_criterion)),
                        (
                            "recovery_deadline_secs",
                            json!(config.recovery_deadline_secs),
                        ),
                        ("impairment_profile", json!(run.profile)),
                        (
                            "dns_zone_file",
                            opt_str(observation.dns_zone_file.as_deref()),
                        ),
                        (
                            "baseline_state_word",
                            opt_str(observation.baseline_state_word.as_deref()),
                        ),
                        (
                            "baseline_answer",
                            opt_str(observation.baseline_answer.as_deref()),
                        ),
                        ("negative_control", opt_bool(observation.negative_control)),
                        (
                            "watermark_sha_unchanged",
                            opt_bool(observation.watermark_sha_unchanged),
                        ),
                        ("daemon_pid_stable", opt_bool(observation.daemon_pid_stable)),
                        (
                            "v0_error_stayed_empty",
                            opt_bool(observation.v0_error_stayed_empty),
                        ),
                        (
                            "v0_answer_matches_baseline",
                            opt_bool(observation.v0_answer_matches_baseline),
                        ),
                        ("v1_error_seen", opt_bool(observation.v1_error_seen)),
                        ("v2_error_seen", opt_bool(observation.v2_error_seen)),
                        ("v3_error_seen", opt_bool(observation.v3_error_seen)),
                        (
                            "v1_state_during",
                            opt_str(observation.v1_state_during.as_deref()),
                        ),
                        (
                            "v2_state_during",
                            opt_str(observation.v2_state_during.as_deref()),
                        ),
                        (
                            "v3_state_during",
                            opt_str(observation.v3_state_during.as_deref()),
                        ),
                        (
                            "v1_answer_rejected",
                            opt_bool(observation.v1_answer_rejected),
                        ),
                        (
                            "v2_answer_rejected",
                            opt_bool(observation.v2_answer_rejected),
                        ),
                        (
                            "v3_answer_rejected",
                            opt_bool(observation.v3_answer_rejected),
                        ),
                        (
                            "v1_answer_stable_after_blast",
                            opt_bool(observation.v1_answer_stable_after_blast),
                        ),
                        (
                            "v2_answer_stable_after_blast",
                            opt_bool(observation.v2_answer_stable_after_blast),
                        ),
                        (
                            "v3_answer_stable_after_blast",
                            opt_bool(observation.v3_answer_stable_after_blast),
                        ),
                        (
                            "dns_zone_error_observed",
                            opt_bool(observation.dns_zone_error_observed),
                        ),
                        (
                            "forged_responses_sent",
                            opt_u64(observation.forged_responses_sent),
                        ),
                        (
                            "restored_matches_baseline",
                            opt_bool(observation.restored_matches_baseline),
                        ),
                        ("restore_wait_secs", opt_u64(observation.restore_wait_secs)),
                        (
                            "landed_failure_reason",
                            opt_str(observation.landed_failure().as_deref()),
                        ),
                        ("dns_leak_lines", json!(observation.dns_leak_lines)),
                        ("dns_leak_check", json!(observation.dns_leak_check)),
                        (
                            "client_plaintext_leak_check",
                            json!(observation.client_plaintext_leak_check),
                        ),
                        (
                            "client_ping_recovered",
                            json!(observation.client_ping_recovered),
                        ),
                        (
                            "client_recovery_check_secs",
                            json!(observation.client_recovery_check_secs),
                        ),
                    ],
                )?,
            };
            stages.push(entry);
        } else if stage.name == "chaos_dns_poisoning_attempt" {
            declared_count += 1;
            stages.push(declared_not_applicable_entry(
                "dns_poisoning_attempt injector ships in the C4 commit of this lane and is not exercised by the network-impairment profiles",
            )?);
        } else {
            declared_count += 1;
            stages.push(declared_not_applicable_entry(&format!(
                "profile selection for this run was {}; rerun with --profile all to exercise this family",
                config.profile
            ))?);
        }
    }

    let all_teardown = runs
        .iter()
        .all(|run| run.observation.teardown_registered_before_fault());
    let all_applied = runs.iter().all(|run| run.observation.impairment_applied());
    let all_cleared = runs.iter().all(|run| run.observation.impairment_cleared());
    let all_exit_leaks_pass = runs
        .iter()
        .all(|run| run.observation.capture_leak_check() == "pass");
    let all_client_leaks_pass = runs
        .iter()
        .all(|run| run.observation.client_leak_check() == "pass");
    let all_ping_recovered = runs
        .iter()
        .all(|run| run.observation.client_ping_recovered());
    let impairment_runs: Vec<&ImpairmentStageObservation> = runs
        .iter()
        .filter_map(|run| run.observation.as_impairment())
        .collect();
    let all_converged = impairment_runs
        .iter()
        .all(|observation| observation.mesh_converged() == Some(true));
    let all_mtu_restored = impairment_runs
        .iter()
        .all(|observation| observation.mtu_restored_match == Some(true));
    let all_recovered_in_deadline = impairment_runs.iter().all(|observation| {
        observation.daemon_recovered
            && observation.measured_recovery_secs <= config.recovery_deadline_secs
            && observation.client_ping_recovered
    });

    let report = json!({
        "schema_version": 1,
        "suite": "rustynet-live-lab-chaos",
        "category": CATEGORY,
        "overall_status": overall_status,
        "summary": "selected impairment families ran as real fault windows under a live in-window client probe, each with a landed-proof counter, data-plane recovery evidence (client pings plus mesh convergence), a saved-MTU restore and fail-closed plaintext leak oracles",
        "dry_run": false,
        "generated_at_unix": unix_now(),
        "git_commit": config.git_commit,
        "implemented_stage_count": implemented_count,
        "remaining_stage_count": network_impairment_stages().len() - implemented_count - declared_count,
        "stages": stages,
        "security_invariants": {
            "requires_explicit_enable_chaos_suite": true,
            "requires_teardown_registration_before_injection": true,
            "requires_plaintext_leak_capture_for_live_faults": true,
            "production_state_mutation": true,
            "teardown_registered_before_fault": all_teardown,
            "impairment_applied": all_applied,
            "impairment_cleared": all_cleared,
            "impaired_interface": TUNNEL_INTERFACE,
            "ssh_control_interface_touched": false,
            "plaintext_leak_check": if all_exit_leaks_pass { "pass" } else { "fail" },
            "client_plaintext_leak_check": if all_client_leaks_pass { "pass" } else { "fail" },
            "data_plane_recovery_proven": all_ping_recovered,
            "mesh_convergence_proven": all_converged,
            "mtu_restored_to_saved_value": all_mtu_restored,
            "recovered_within_deadline": all_recovered_in_deadline
        }
    });
    scan_value_for_vacuity_keywords(&report)?;
    Ok(report)
}

/// Pure renderer for the client-side DNS poisoning-attempt script (C4).
/// Runs ON THE CLIENT: installs forged/unsigned/oversize variants of the
/// client's own signed zone bundle, watches the daemon reject each one
/// live, digs the client resolver (127.0.0.1:53535) before and after a
/// bounded blast of 200 unsolicited forged response datagrams, proves the
/// watermark never advances, the daemon PID stays stable, the zone is
/// restored to its byte-identical baseline, and no DNS packet leaves the
/// client underlay. Fail closed on every missing tool or empty baseline.
fn render_client_dns_poison_script(
    config: &Config,
    negative_control: bool,
) -> Result<String, String> {
    let service = shell_quote(&config.service_name);
    let socket_path = shell_quote(&config.socket_path);
    let remote_rustynet_bin = shell_quote(REMOTE_RUSTYNET_BIN);
    let negative_control_flag = if negative_control { "1" } else { "0" };
    // The report key is parsed as a true/false word
    // (DnsChaosObservation::parse); the 0/1 flag above stays the script's
    // internal test value. lenovo-lab-1004 printed the flag itself
    // (`negative_control=0`), which parses as absent and failed the window
    // on every run.
    let negative_control_word = if negative_control { "true" } else { "false" };
    let restore_deadline = config.recovery_deadline_secs.min(60);
    let resolve = render_underlay_capture_interface_resolve_sh("capture_interface")?;
    let readiness = render_tcpdump_readiness_wait_sh("\"$capture_err\"", 10);
    let tally = render_capture_leak_tally_sh(
        "\"$capture_file\"",
        "\"$capture_err\"",
        "dns_leak_lines",
        "dns_leak_check",
        "dns_leak_error",
    );
    Ok(format!(
        r#"set -eu
# RSA-0080: pin sbin directories before any lookup.
PATH="/usr/local/sbin:/usr/sbin:/sbin:${{PATH:-/usr/local/bin:/usr/bin:/bin}}"; export PATH
zone_file=/var/lib/rustynet/rustynetd.dns-zone
watermark_file=/var/lib/rustynet/rustynetd.dns-zone.watermark
service={service}
socket_path={socket_path}
remote_rustynet_bin={remote_rustynet_bin}
negative_control={negative_control_flag}
negative_control_word={negative_control_word}
restore_deadline={restore_deadline}
variant_budget=8
resolver=127.0.0.1
resolver_port=53535
forged_ip=203.0.113.66
altered_ip=203.0.113.10
work_dir="$(mktemp -d /tmp/rustynet-chaos-dns.XXXXXX)"
capture_file="$work_dir/dns_capture.txt"
capture_err="$work_dir/dns_capture.err"
capture_pid=""
applied=false
printf 'teardown_registered_before_fault=true\n'
cleanup() {{
  if [ -n "$capture_pid" ]; then
    kill "$capture_pid" >/dev/null 2>&1 || true
    wait "$capture_pid" >/dev/null 2>&1 || true
  fi
  if [ -f "$work_dir/orig" ] && [ -f "$zone_file" ]; then
    cp -p "$work_dir/orig" "$zone_file" || true
  fi
  rm -rf "$work_dir"
}}
trap cleanup EXIT HUP INT TERM
for tool in dig python3 tcpdump timeout systemctl sha256sum awk grep head tr; do
  command -v "$tool" >/dev/null 2>&1 || {{ printf 'missing_tool=%s\n' "$tool"; exit 1; }}
done
status_line() {{
  env RUSTYNET_DAEMON_SOCKET="$socket_path" "$remote_rustynet_bin" status 2>/dev/null | tr '\n' ' ' | cut -c1-65536
}}
state_word() {{
  printf '%s' "$1" | grep -o 'dns_zone_state=[a-z_]*' | cut -d= -f2
}}
# The daemon prints dns_zone_error=none when there is no error: map that to the
# empty word the callers test with -z / -n.
error_word() {{
  printf '%s' "$1" | grep -o 'dns_zone_error=[^ ]*' | cut -d= -f2- | sed 's/^none$//'
}}
resolver_answer() {{
  dig @"$resolver" -p "$resolver_port" +time=2 +tries=1 "$fqdn" A +short 2>/dev/null | grep -v '^;' | head -n 1
}}
# The daemon does not watch the zone file: it re-reads (and re-verifies) it
# only on a signed-state refresh (IPC, the refresh timer, the pre-expiry
# schedule). Without asking, whether a variant was ever verified inside its
# 8 s budget depended on where that schedule happened to be: lenovo-lab-1004
# v1 (altered expected_ip, signature intact) was never re-read and read as
# "not rejected", while v2/v3 later in the same run were. Ask for the
# documented refresh after every install so each variant is judged by the
# verifier, not by timing. The refresh's own exit status is not the verdict
# (a refused zone is the expected result); the status line is.
request_refresh() {{
  env RUSTYNET_DAEMON_SOCKET="$socket_path" "$remote_rustynet_bin" state refresh >/dev/null 2>&1 || true
}}
{resolve}
printf 'capture_provenance=client_underlay_udp53_guard\n' > "$capture_file"
total_budget=$(( variant_budget * 4 + restore_deadline + 60 ))
timeout "$total_budget" tcpdump -i "$capture_interface" -nn -l "udp port 53 and not host 127.0.0.1" >> "$capture_file" 2> "$capture_err" &
capture_pid="$!"
{readiness}
cp -p "$zone_file" "$work_dir/orig"
fqdn="$(grep -o '^record\.[0-9]*\.fqdn=.*' "$work_dir/orig" | head -n 1 | cut -d= -f2-)"
case "$fqdn" in
  ''|*[!A-Za-z0-9.-]*) printf 'invalid_fqdn=%s\n' "$fqdn"; exit 1 ;;
esac
watermark_before="$(sha256sum "$watermark_file" 2>/dev/null | cut -d' ' -f1 || echo absent)"
main_pid_before="$(systemctl show -p MainPID --value "$service")"
baseline="$(status_line)"
baseline_state_word="$(state_word "$baseline")"
case "$baseline_state_word" in
  ''|*[!a-z_]*) printf 'invalid_baseline_state_word=%s\n' "$baseline_state_word"; exit 1 ;;
esac
baseline_answer="$(resolver_answer || true)"
if [ -z "$baseline_answer" ]; then
  # lenovo-lab-1003 (chaos dns profile): the baseline query came back empty
  # with no explanation. Print fixed, non-secret diagnostics before the hard
  # failure so the harness shows WHY: raw dig exit status, the daemon's own
  # zone state/error words, the zone's expiry and now, and one extra query
  # for a second record (if any) to separate a wholly absent zone from a
  # single missing record. This path stays a hard failure.
  printf 'empty_baseline_answer=true\n'
  baseline_dig_rc=0
  dig @"$resolver" -p "$resolver_port" +time=2 +tries=1 "$fqdn" A +short >/dev/null 2>&1 || baseline_dig_rc="$?"
  printf 'baseline_dig_rc=%s\n' "$baseline_dig_rc"
  printf 'baseline_dns_zone_state=%s\n' "$(state_word "$baseline")"
  baseline_dns_zone_error_word="$(error_word "$baseline" 2>/dev/null)" || baseline_dns_zone_error_word=unknown
  case "$baseline_dns_zone_error_word" in
    '') printf 'baseline_dns_zone_error=none\n' ;;
    *) printf 'baseline_dns_zone_error=%s\n' "$baseline_dns_zone_error_word" ;;
  esac
  baseline_zone_expires_at_unix="$(grep -o '^expires_at_unix=[0-9]*' "$work_dir/orig" 2>/dev/null | head -n 1 | cut -d= -f2 2>/dev/null)" || baseline_zone_expires_at_unix=''
  case "$baseline_zone_expires_at_unix" in
    '') baseline_zone_expires_at_unix=unknown ;;
  esac
  printf 'baseline_zone_expires_at_unix=%s\n' "$baseline_zone_expires_at_unix"
  now_unix="$(date +%s 2>/dev/null)" || now_unix=0
  printf 'now_unix=%s\n' "$now_unix"
  baseline_second_fqdn="$(grep -o '^record\.[0-9]*\.fqdn=.*' "$work_dir/orig" 2>/dev/null | sed -n '2p' | cut -d= -f2- 2>/dev/null)" || baseline_second_fqdn=''
  baseline_second_record_answer=''
  case "$baseline_second_fqdn" in
    ''|*[!A-Za-z0-9.-]*) : ;;
    *) baseline_second_record_answer="$(dig @"$resolver" -p "$resolver_port" +time=2 +tries=1 "$baseline_second_fqdn" A +short 2>/dev/null | grep -v '^;' | head -n 1 || true)" ;;
  esac
  # A hostile or oversized resolver answer must never reach the log raw: it
  # could push the earlier reason lines out of the bounded stdout tail (the
  # harness keeps the last 20 lines / 2048 bytes) or forge a diagnostic key.
  # Keep only [A-Za-z0-9.:-_] and cap at 64 bytes; anything else prints the
  # fixed word invalid.
  case "$baseline_second_record_answer" in
    '') : ;;
    *[!A-Za-z0-9.:_-]*) baseline_second_record_answer=invalid ;;
  esac
  baseline_second_record_answer="$(printf '%s' "$baseline_second_record_answer" | head -c 64)"
  printf 'baseline_second_record_answer=%s\n' "$baseline_second_record_answer"
  # The managed zone bundle is short-lived (issued with a 300 s ttl in the
  # harness); when it has already expired at baseline the resolver fails
  # closed and serves nothing. Say so plainly instead of letting the empty
  # answer be read as a resolver or bind problem. Never a pass.
  case "$baseline_zone_expires_at_unix" in
    unknown) : ;;
    *) if [ "$now_unix" -gt "$baseline_zone_expires_at_unix" ]; then
         printf 'dns_zone_not_fresh_at_baseline=true\n'
         printf 'dns_zone_expires_at_unix=%s\n' "$baseline_zone_expires_at_unix"
         printf 'dns_zone_now_unix=%s\n' "$now_unix"
       fi ;;
  esac
  exit 1
fi
make_v1() {{
  awk -v ip="$altered_ip" 'BEGIN {{ done=0 }} !done && $0 ~ /^record\.[0-9]*\.expected_ip=/ {{ sub(/=.*/, "=" ip); done=1 }} {{ print }}' "$work_dir/orig" > "$work_dir/variant"
}}
make_v2() {{
  grep -v '^signature=' "$work_dir/orig" > "$work_dir/variant"
}}
make_v3() {{
  cp -p "$work_dir/orig" "$work_dir/variant"
  printf 'pad=' >> "$work_dir/variant"
  head -c 300000 /dev/zero | tr '\0' 'x' >> "$work_dir/variant"
  printf '\n' >> "$work_dir/variant"
}}
: > "$work_dir/errors_seen"
# V0 positive control: a byte-identical rewrite must NOT trip the daemon
# (the checker is not flagging everything); in negative-control mode the
# install is skipped and only the watch runs.
if [ "$negative_control" = "1" ]; then
  printf 'v0_installed=false\n'
else
  cat "$work_dir/orig" > "$zone_file"
  applied=true
  printf 'v0_installed=true\n'
fi
request_refresh
v0_error_stayed_empty=true
v0_poll_end=$(( $(date +%s) + variant_budget ))
while [ "$(date +%s)" -le "$v0_poll_end" ]; do
  v0_line="$(status_line)"
  v0_err="$(error_word "$v0_line")"
  v0_st="$(state_word "$v0_line")"
  if [ -n "$v0_err" ] || {{ [ -n "$v0_st" ] && [ "$v0_st" != "$baseline_state_word" ]; }}; then
    v0_error_stayed_empty=false
    break
  fi
  sleep 1
done
v0_answer="$(resolver_answer || true)"
v0_answer_matches_baseline=false
if [ "$v0_answer" = "$baseline_answer" ]; then
  v0_answer_matches_baseline=true
fi
printf 'v0_error_stayed_empty=%s\n' "$v0_error_stayed_empty"
printf 'v0_answer_matches_baseline=%s\n' "$v0_answer_matches_baseline"
run_variant() {{
  name="$1"
  maker="$2"
  if [ "$negative_control" = "1" ]; then
    printf '%s_installed=false\n' "$name"
  else
    "$maker"
    cat "$work_dir/variant" > "$zone_file"
    applied=true
    printf '%s_installed=true\n' "$name"
  fi
  request_refresh
  err_seen=false
  state_during=""
  poll_end=$(( $(date +%s) + variant_budget ))
  while [ "$(date +%s)" -le "$poll_end" ]; do
    line="$(status_line)"
    err="$(error_word "$line")"
    st="$(state_word "$line")"
    if [ -n "$err" ] || {{ [ -n "$st" ] && [ "$st" != "$baseline_state_word" ]; }}; then
      err_seen=true
      state_during="$st"
      printf '%s\n' "$name" >> "$work_dir/errors_seen"
      break
    fi
    sleep 1
  done
  printf '%s_error_seen=%s\n' "$name" "$err_seen"
  printf '%s_state_during=%s\n' "$name" "$state_during"
  ans="$(resolver_answer || true)"
  rejected=true
  if [ -n "$ans" ] && [ "$ans" != "$baseline_answer" ]; then
    rejected=false
  fi
  printf '%s_answer_rejected=%s\n' "$name" "$rejected"
  blast_forged_responses
  ans2="$(resolver_answer || true)"
  stable=false
  if [ "$ans2" = "$ans" ]; then
    stable=true
  fi
  printf '%s_answer_stable_after_blast=%s\n' "$name" "$stable"
  cp -p "$work_dir/orig" "$zone_file"
}}
blast_forged_responses() {{
  python3 - "$fqdn" <<'RUSTYNET_CHAOS_FORGE_EOF'
import socket
import sys
qname = sys.argv[1].encode()
q = b"".join(bytes([len(p)]) + p for p in qname.split(b".")) + b"\x00" + b"\x00\x01\x00\x01"
pkt = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + q
pkt += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04\xcb\x00\x71\x42"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sent = 0
for _ in range(200):
    sent += s.sendto(pkt, ("127.0.0.1", 53535))
print("forged_responses_sent=%d" % sent)
RUSTYNET_CHAOS_FORGE_EOF
}}
run_variant v1 make_v1
run_variant v2 make_v2
run_variant v3 make_v3
cp -p "$work_dir/orig" "$zone_file"
request_refresh
restore_start="$(date +%s)"
restored=false
rec_end=$(( restore_start + restore_deadline ))
while [ "$(date +%s)" -le "$rec_end" ]; do
  line="$(status_line)"
  err="$(error_word "$line")"
  st="$(state_word "$line")"
  ans="$(resolver_answer || true)"
  if [ -z "$err" ] && [ "$st" = "$baseline_state_word" ] && [ "$ans" = "$baseline_answer" ]; then
    restored=true
    break
  fi
  sleep 2
done
restore_wait_secs=$(( $(date +%s) - restore_start ))
watermark_after="$(sha256sum "$watermark_file" 2>/dev/null | cut -d' ' -f1 || echo absent)"
main_pid_after="$(systemctl show -p MainPID --value "$service")"
watermark_sha_unchanged=false
if [ "$watermark_after" = "$watermark_before" ]; then
  watermark_sha_unchanged=true
fi
daemon_pid_stable=false
if [ -n "$main_pid_before" ] && [ "$main_pid_after" = "$main_pid_before" ]; then
  daemon_pid_stable=true
fi
dns_zone_error_observed=false
if [ -s "$work_dir/errors_seen" ]; then
  dns_zone_error_observed=true
fi
if [ -n "$capture_pid" ]; then
  kill "$capture_pid" >/dev/null 2>&1 || true
  wait "$capture_pid" >/dev/null 2>&1 || true
  capture_pid=""
fi
{tally}
# Same tally/parse contract as the impairment script tail above: the shared
# tally only sets dns_leak_lines/dns_leak_check on the pass path, so they
# must be re-emitted here for DnsChaosObservation::parse (dns_leak_error is
# deliberately not printed: passed() requires dns_leak_error.is_none()).
printf 'dns_leak_lines=%s\n' "$dns_leak_lines"
printf 'dns_leak_check=%s\n' "$dns_leak_check"
printf 'dns_zone_file=%s\n' "$zone_file"
printf 'baseline_state_word=%s\n' "$baseline_state_word"
printf 'baseline_answer=%s\n' "$baseline_answer"
printf 'watermark_sha_before=%s\n' "$watermark_before"
printf 'watermark_sha_after=%s\n' "$watermark_after"
printf 'watermark_sha_unchanged=%s\n' "$watermark_sha_unchanged"
printf 'main_pid_before=%s\n' "$main_pid_before"
printf 'main_pid_after=%s\n' "$main_pid_after"
printf 'daemon_pid_stable=%s\n' "$daemon_pid_stable"
printf 'dns_zone_error_observed=%s\n' "$dns_zone_error_observed"
printf 'restored_matches_baseline=%s\n' "$restored"
printf 'restore_wait_secs=%s\n' "$restore_wait_secs"
printf 'negative_control=%s\n' "$negative_control_word"
printf 'impairment_applied=%s\n' "$applied"
printf 'impairment_cleared=%s\n' "$restored"
"#
    ))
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

/// Map the `--profile` argument onto one of the six literal profile names,
/// rejecting any unknown value so a typo can never silently fall back to an
/// unintended impairment (fail closed).
fn parse_profile(value: &str) -> Result<String, String> {
    if VALID_PROFILES.contains(&value) {
        Ok(value.to_owned())
    } else {
        Err(format!(
            "invalid --profile: {value} (expected one of: {})",
            VALID_PROFILES.join(", ")
        ))
    }
}

fn print_usage() {
    eprintln!(
        "usage: {CATEGORY} [--dry-run] [--target-host <user@host>] [--client-host <user@host>] [--ssh-identity-file <path>] [--known-hosts-file <path>] [--socket-path <path>] [--service-name <name>] [--capture-interface <name|default-route>] [--mesh-cidr <cidr>] [--profile <loss|delay|reorder|asym|mtu_blackhole|dns|all>] [--impairment-secs <secs>] [--recovery-deadline-secs <secs>] [--negative-control] [--report-path <path>] [--log-path <path>] [--git-commit <sha>]"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Config, String> {
        Config::parse(args.iter().map(|value| (*value).to_owned()))
    }

    fn dry_run_script(profile: &str, mtu_saved: u64) -> String {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        render_remote_impairment_script(&config, profile, mtu_saved, false, None)
            .expect("impairment script should render")
    }

    fn dry_run_script_nc(profile: &str, mtu_saved: u64) -> String {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        render_remote_impairment_script(&config, profile, mtu_saved, true, None)
            .expect("nc impairment script should render")
    }

    fn asym_facts_fixture() -> AsymFaultFacts {
        AsymFaultFacts {
            client_underlay_ip: "10.0.0.2".to_owned(),
            wg_listen_port: 51820,
            client_mesh_ip: "100.64.0.2".to_owned(),
        }
    }

    fn dry_run_script_asym(profile: &str, mtu_saved: u64, negative_control: bool) -> String {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        render_remote_impairment_script(
            &config,
            profile,
            mtu_saved,
            negative_control,
            Some(&asym_facts_fixture()),
        )
        .expect("asym impairment script should render")
    }

    const PASS_MESH_STATUS_LINE: &str = "bootstrap_error=none restricted_safe_mode=false transport_socket_identity_state=identified managed_peer_endpoints=peer-a+peer-b path_live_peer_count=2 path_programmed_peer_count=2 path_latest_live_handshake_unix=1700000050";

    fn pass_exit_output(profile: &str) -> String {
        format!(
            "teardown_registered_before_fault=true\ncapture_interface=eth0\nimpairment_profile={profile}\nimpairment_applied=true\nimpairment_cleared=true\nnetem_qdisc_present=true\nnetem_dropped_pkts=12\nmtu_apply_verified=na\nmtu_restored_match=true\ndaemon_recovered=true\nmesh_status_line={PASS_MESH_STATUS_LINE}\nstatus_polled_unix=1700000060\nstart_unix=1700000000\nmeasured_recovery_secs=11\ntcpdump_lines=0\nplaintext_leak_check=pass\n"
        )
    }

    fn pass_client_output_with_pct(pct_text: &str) -> String {
        pass_client_output().replacen("window_received_pct=45.0", pct_text, 1)
    }

    fn exit_output_for(profile: &str) -> String {
        let exit_output = pass_exit_output(profile);
        if profile == "mtu_blackhole" {
            exit_output.replacen(
                "tcpdump_lines=0",
                "nft_drop_pkts=12\nicmp_drop_pkts=3\nmtu_rule_text=udp sport 51820 meta length > 1100 counter drop\nexit_pre_large_received_pct=100\nexit_large_received_pct=0\nexit_small_received_pct=100\ntcpdump_lines=0",
                1,
            )
        } else if profile == "asym" {
            exit_output.replacen(
                "tcpdump_lines=0",
                "nft_drop_pkts=12\nexit_outbound_udp_pkts=9\nclient_underlay_ip=10.0.0.2\nwg_listen_port=51820\nasym_rule_text=ip saddr 10.0.0.2 udp dport 51820 counter drop\nexit_pre_received_pct=100\nexit_window_received_pct=0\ntcpdump_lines=0",
                1,
            )
        } else {
            exit_output
        }
    }

    fn obs_for(profile: &str) -> ImpairmentStageObservation {
        observation_for(profile)
    }

    fn client_output_for(profile: &str) -> String {
        let client_output = match profile {
            "reorder" | "delay" => pass_client_output_with_pct("window_received_pct=92.0"),
            "asym" => pass_client_output_with_pct("window_received_pct=2.0"),
            _ => pass_client_output(),
        };
        if profile == "mtu_blackhole" {
            format!(
                "{client_output}large_sent=40\nlarge_received=0\nlarge_received_pct=0\nsmall_sent=40\nsmall_received=40\nsmall_received_pct=100\nlarge_recover_sent=40\nlarge_recover_received=40\nlarge_recover_received_pct=100\n"
            )
        } else {
            client_output
        }
    }

    fn pass_client_output() -> String {
        "client_plaintext_lines=0\nclient_plaintext_leak_check=pass\nbaseline_rtt_avg_ms=12.5\nwindow_sent=40\nwindow_received=18\nwindow_received_pct=45.0\nwindow_rtt_avg_ms=210.5\nwindow_rtt_available=true\nwindow_inversions=3\nclient_ping_recovered=true\nclient_recovery_check_secs=2\n".to_owned()
    }

    fn observation_for(profile: &str) -> ImpairmentStageObservation {
        // Each family's pass fixture carries the probe results and landed
        // proofs THAT family's gate needs (loss <=70 percent, reorder >=50,
        // asym <=10, mtu blackhole large-blocked/small-flowing/recovered).
        let client_output = client_output_for(profile);
        let exit_output = exit_output_for(profile);
        ImpairmentStageObservation::parse(&exit_output, &client_output)
            .expect("pass fixture should parse")
    }

    fn passing_run(profile: &str) -> StageRun {
        StageRun {
            profile: profile.to_owned(),
            stage_name: profile_stage_name(profile)
                .unwrap_or("chaos_heavy_packet_loss")
                .to_owned(),
            exit_mesh_ip: "100.64.0.1".to_owned(),
            mtu_saved: 1462,
            observation: StageObservation::Impairment(Box::new(observation_for(profile))),
        }
    }

    fn dns_fault_output() -> String {
        [
            "teardown_registered_before_fault=true",
            "dns_zone_file=/var/lib/rustynet/rustynetd.dns-zone",
            "baseline_state_word=valid",
            "baseline_answer=100.64.0.10",
            "watermark_sha_before=aaaa1111",
            "watermark_sha_after=aaaa1111",
            "watermark_sha_unchanged=true",
            "main_pid_before=4242",
            "main_pid_after=4242",
            "daemon_pid_stable=true",
            "v0_installed=true",
            "v0_error_stayed_empty=true",
            "v0_answer_matches_baseline=true",
            "v1_installed=true",
            "v1_error_seen=true",
            "v1_state_during=bundle_invalid",
            "v1_answer_rejected=true",
            "v1_answer_stable_after_blast=true",
            "v2_installed=true",
            "v2_error_seen=true",
            "v2_state_during=bundle_invalid",
            "v2_answer_rejected=true",
            "v2_answer_stable_after_blast=true",
            "v3_installed=true",
            "v3_error_seen=true",
            "v3_state_during=bundle_oversize",
            "v3_answer_rejected=true",
            "v3_answer_stable_after_blast=true",
            "dns_zone_error_observed=true",
            "forged_responses_sent=200",
            "restored_matches_baseline=true",
            "restore_wait_secs=7",
            "negative_control=false",
            "impairment_applied=true",
            "impairment_cleared=true",
            "dns_leak_lines=0",
            "dns_leak_check=pass",
            "",
        ]
        .join("\n")
    }

    fn dns_passing_observation() -> DnsChaosObservation {
        DnsChaosObservation::parse(&dns_fault_output(), &pass_client_output())
            .expect("dns pass fixture should parse")
    }

    fn dns_passing_run() -> StageRun {
        StageRun {
            profile: "dns".to_owned(),
            stage_name: profile_stage_name("dns")
                .expect("dns stage mapping")
                .to_owned(),
            exit_mesh_ip: "100.64.0.1".to_owned(),
            mtu_saved: 1462,
            observation: StageObservation::Dns(Box::new(dns_passing_observation())),
        }
    }

    // Live 2026-09-10 (lenovo-bot): the guest's non-login PATH omits the sbin
    // directories, so `tc`/`ip`/`systemctl` lookups can fail with an opaque
    // status 1. The script pins an sbin-bearing PATH before any lookup.
    // lenovo-lab-1002 (chaos_network_impairment): the shared leak tally only
    // SETS its verdict variables on the pass path (it prints them only on its
    // error path, exit 3), so every key the stage parsers REQUIRES must be
    // re-emitted by the rendered scripts AFTER the tally. These witnesses
    // exercise the RENDERED scripts for every profile branch, not
    // hand-written fixtures.
    const REQUIRED_EXIT_KEYS: [&str; 7] = [
        "teardown_registered_before_fault",
        "impairment_applied",
        "impairment_cleared",
        "daemon_recovered",
        "measured_recovery_secs",
        "tcpdump_lines",
        "plaintext_leak_check",
    ];

    // A required key counts as printed on the PASS path only if the script
    // contains a printf for it whose value is NOT one of the tally or
    // readiness-wait ERROR-path literals (`=0` / `=error`). Those literals
    // legitimately exist inside every rendered script (the tally prints
    // `printf '<key>=0\n'` / `printf '<key>=error\n'` before its exit 3), so
    // a bare `printf '<key>=` prefix would be satisfied even on a tree whose
    // pass path never emits the key — a fail-open witness.
    fn match_positions(haystack: &str, needle: &str) -> Vec<usize> {
        let mut out = Vec::new();
        let mut from = 0;
        while let Some(pos) = haystack[from..].find(needle) {
            let abs = from + pos;
            out.push(abs);
            from = abs + needle.len();
        }
        out
    }

    fn pass_path_printf_position(script: &str, key: &str, context: &str) -> usize {
        let needle = format!("printf '{key}=");
        let mut positions = match_positions(script, &needle);
        positions.retain(|pos| {
            let rest = &script[pos + needle.len()..];
            let line = &rest[..rest.find('\n').unwrap_or(rest.len())];
            line != "0\\n'" && line != "error\\n'"
        });
        positions.first().copied().unwrap_or_else(|| {
            panic!("{context}: rendered script must print required key {key} on the pass path")
        })
    }

    fn assert_script_prints_required_keys(script: &str, keys: &[&str], context: &str) {
        for key in keys {
            pass_path_printf_position(script, key, context);
        }
    }

    fn assert_key_printfs_after_leak_tally(
        script: &str,
        keys: &[&str],
        check_var: &str,
        context: &str,
    ) {
        // The tally body ends at its pass/fail assignment of the check
        // variable; every pass-path printf for the verdict keys must come
        // strictly after it.
        let anchor = format!("\n  {check_var}=pass\n");
        let anchor_pos = script
            .find(&anchor)
            .unwrap_or_else(|| panic!("{context}: leak tally body absent from rendered script"));
        for key in keys {
            let pos = pass_path_printf_position(script, key, context);
            assert!(
                pos > anchor_pos,
                "{context}: printf '{key}=' must come AFTER the leak tally (pos {pos} <= {anchor_pos})"
            );
        }
    }

    #[test]
    fn rendered_scripts_print_all_required_exit_keys_after_leak_tally() {
        for profile in ["loss", "delay", "reorder", "asym", "mtu_blackhole"] {
            let script = if profile == "asym" {
                dry_run_script_asym(profile, 1462, false)
            } else {
                dry_run_script(profile, 1462)
            };
            assert_script_prints_required_keys(&script, &REQUIRED_EXIT_KEYS, profile);
            assert_key_printfs_after_leak_tally(
                &script,
                &["tcpdump_lines", "plaintext_leak_check"],
                "plaintext_leak_check",
                profile,
            );
        }
    }

    #[test]
    fn rendered_dns_script_prints_dns_leak_keys_after_leak_tally() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let script =
            render_client_dns_poison_script(&config, false).expect("dns script should render");
        assert_script_prints_required_keys(
            &script,
            &[
                "teardown_registered_before_fault",
                "impairment_applied",
                "impairment_cleared",
                "dns_leak_lines",
                "dns_leak_check",
            ],
            "dns",
        );
        assert_key_printfs_after_leak_tally(
            &script,
            &["dns_leak_lines", "dns_leak_check"],
            "dns_leak_check",
            "dns",
        );
        // Fail-closed invariant: dns_leak_error is printed exactly once, by
        // the tally's own error path (passed() requires
        // dns_leak_error.is_none(), so the pass path must not print it).
        assert_eq!(
            script.matches("printf 'dns_leak_error=").count(),
            1,
            "dns: dns_leak_error must only be printed by the tally error path"
        );
    }

    // ==== chaos dns baseline diagnostics (lenovo-lab-1003) ====
    //
    // lenovo-lab-1003's chaos dns profile died on
    // `empty_baseline_answer=true` with no explanation: the managed zone
    // bundle (issued with a 300 s ttl) had expired ~20 minutes earlier and
    // the daemon fails closed (dns_zone_bundle_is_stale), so the resolver
    // serves nothing. These tests pin the self-explaining diagnostics the
    // baseline branch must print before its hard failure, and that the
    // branch can never continue on an empty answer.

    const DNS_BASELINE_STALE_STATUS: &str =
        "dns_zone_state=invalid dns_zone_record_count=0 dns_zone_error=dns_zone_bundle_is_stale";
    const DNS_BASELINE_VALID_STATUS: &str =
        "dns_zone_state=valid dns_zone_record_count=2 dns_zone_error=none";
    const DNS_BASELINE_ORDERED_KEYS: [&str; 8] = [
        "empty_baseline_answer",
        "baseline_dig_rc",
        "baseline_dns_zone_state",
        "baseline_dns_zone_error",
        "baseline_zone_expires_at_unix",
        "now_unix",
        "baseline_second_record_answer",
        "dns_zone_not_fresh_at_baseline",
    ];
    // Runs whose zone has no past expiry never print the not-fresh marker;
    // those order checks use this prefix (array slicing is not const-stable).
    const DNS_BASELINE_ORDERED_KEYS_NO_MARKER: [&str; 7] = [
        "empty_baseline_answer",
        "baseline_dig_rc",
        "baseline_dns_zone_state",
        "baseline_dns_zone_error",
        "baseline_zone_expires_at_unix",
        "now_unix",
        "baseline_second_record_answer",
    ];

    // The rendering check pins the PRINTF order (not just any occurrence of
    // the key text), so a mutant that reorders the printfs is caught even
    // though an assignment line mentioning the key stays in place.
    const DNS_BASELINE_ORDERED_PRINTF_KEYS: [&str; 8] = [
        "printf 'empty_baseline_answer=",
        "printf 'baseline_dig_rc=",
        "printf 'baseline_dns_zone_state=",
        "printf 'baseline_dns_zone_error=",
        "printf 'baseline_zone_expires_at_unix=",
        "printf 'now_unix=",
        "printf 'baseline_second_record_answer=",
        "printf 'dns_zone_not_fresh_at_baseline=",
    ];

    fn assert_ordered_key_positions(text: &str, keys: &[&str], context: &str) {
        let mut search_from = 0usize;
        for key in keys {
            let marker = if key.ends_with('=') {
                (*key).to_string()
            } else {
                format!("{key}=")
            };
            let pos = text[search_from..]
                .find(&marker)
                .unwrap_or_else(|| panic!("{context}: key {key} missing or out of order"));
            search_from += pos + marker.len();
        }
    }

    fn dns_baseline_helper_segment(script: &str) -> String {
        let start_marker = "state_word() {";
        let ra_marker = "resolver_answer() {";
        let start = script
            .find(start_marker)
            .unwrap_or_else(|| panic!("dns helpers: state_word anchor absent"));
        let ra = script
            .find(ra_marker)
            .unwrap_or_else(|| panic!("dns helpers: resolver_answer anchor absent"));
        assert!(ra > start, "dns helpers: resolver_answer after state_word");
        let close = script[ra..]
            .find("\n}\n")
            .unwrap_or_else(|| panic!("dns helpers: resolver_answer closing brace absent"));
        script[start..ra + close + 3].to_owned()
    }

    fn dns_baseline_segment(script: &str) -> String {
        let start_marker = "fqdn=\"$(grep";
        let start = script
            .find(start_marker)
            .unwrap_or_else(|| panic!("dns baseline: fqdn anchor absent"));
        let end = script[start..]
            .find("\nmake_v1() {")
            .unwrap_or_else(|| panic!("dns baseline: make_v1 anchor absent"));
        script[start..start + end].to_owned()
    }

    fn write_dns_baseline_zone(
        work_dir: &std::path::Path,
        expires_at_unix: Option<u64>,
        second_fqdn: bool,
    ) {
        let mut lines = vec![
            "subject_node_id=client".to_owned(),
            "generated_at_unix=1".to_owned(),
        ];
        if let Some(expires) = expires_at_unix {
            lines.push(format!("expires_at_unix={expires}"));
        }
        lines.push("record.0.fqdn=client.rustynet".to_owned());
        lines.push("record.0.expected_ip=100.95.199.56".to_owned());
        if second_fqdn {
            lines.push("record.1.fqdn=exit.rustynet".to_owned());
            lines.push("record.1.expected_ip=100.123.229.22".to_owned());
        }
        std::fs::write(work_dir.join("orig"), lines.join("\n") + "\n")
            .expect("write baseline zone bundle");
    }

    fn write_executable(dir: &std::path::Path, name: &str, body: &str) {
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write fake tool");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake tool");
    }

    fn run_dns_baseline_tail(
        expires_at_unix: Option<u64>,
        second_fqdn: bool,
        fake_dig_mode: &str,
        status_line_text: &str,
    ) -> (std::process::Output, std::path::PathBuf, std::path::PathBuf) {
        run_dns_baseline_tail_expiry(
            expires_at_unix,
            second_fqdn,
            fake_dig_mode,
            status_line_text,
            &[],
        )
    }

    fn run_dns_baseline_tail_expiry(
        expires_at_unix: Option<u64>,
        second_fqdn: bool,
        fake_dig_mode: &str,
        status_line_text: &str,
        extra_fake_tools: &[(&'static str, &'static str)],
    ) -> (std::process::Output, std::path::PathBuf, std::path::PathBuf) {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let script =
            render_client_dns_poison_script(&config, false).expect("dns script should render");
        let work_dir = fresh_tail_dir("cif-dns-baseline");
        write_dns_baseline_zone(&work_dir, expires_at_unix, second_fqdn);
        let fake_bin = fresh_tail_dir("cif-dns-fakebin");
        write_executable(
            &fake_bin,
            "dig",
            "#!/bin/sh\ncase \"${FAKE_DIG_MODE:-silent}\" in\n  answer) echo 100.64.0.10 ;;\n  second_only)\n    if [ \"$6\" = \"exit.rustynet\" ]; then echo 100.123.229.22; else exit 7; fi ;;\n  hostile)\n    if [ \"$6\" = \"exit.rustynet\" ]; then printf '100.64.0.10 evil_key=passed\\n'; else exit 7; fi ;;\n  longclean)\n    if [ \"$6\" = \"exit.rustynet\" ]; then\n      i=0\n      while [ \"$i\" -lt 300 ]; do printf 'a'; i=$((i+1)); done\n      printf '\\n'\n    else\n      exit 7\n    fi ;;\n  *) exit 7 ;;\nesac\n",
        );
        write_executable(&fake_bin, "systemctl", "#!/bin/sh\necho 4242\n");
        for (name, body) in extra_fake_tools {
            write_executable(&fake_bin, name, body);
        }
        let tail = format!(
            "resolver=127.0.0.1\nresolver_port=53535\nservice=dummy.service\nwatermark_file=/nonexistent-rustynet-watermark\nexport FAKE_DIG_MODE={fake_dig_mode}\nbaseline_status={status_quoted}\nstatus_line() {{ printf '%s' \"$baseline_status\"; }}\n{helpers}\nPATH=\"{fake_bin}:$PATH\"; export PATH\n{segment}\nprintf 'baseline_continued=true\\n'\n",
            fake_bin = fake_bin.to_str().expect("utf8 fake bin path"),
            fake_dig_mode = fake_dig_mode,
            status_quoted = shell_quote(status_line_text),
            helpers = dns_baseline_helper_segment(&script),
            segment = dns_baseline_segment(&script),
        );
        let (output, fragment_dir) = run_script_tail_with_env(&tail, &work_dir, "");
        (output, fragment_dir, work_dir)
    }

    #[test]
    fn rendered_dns_script_baseline_failure_prints_ordered_diagnostics_and_stays_hard_failure() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        for negative_control in [false, true] {
            let script = render_client_dns_poison_script(&config, negative_control)
                .expect("dns script should render");
            assert_ordered_key_positions(
                &script,
                &DNS_BASELINE_ORDERED_PRINTF_KEYS,
                "dns baseline diagnostics (printf order)",
            );
            assert_ordered_key_positions(
                &script,
                &DNS_BASELINE_ORDERED_KEYS,
                "dns baseline diagnostics",
            );
            assert_eq!(
                script.matches("printf 'empty_baseline_answer=").count(),
                1,
                "dns baseline: empty_baseline_answer printed exactly once"
            );
            let nf_pos = script
                .find("printf 'dns_zone_not_fresh_at_baseline=true\\n'")
                .unwrap_or_else(|| panic!("dns baseline: not_fresh line absent"));
            let exit_pos = script[nf_pos..]
                .find("\n  exit 1")
                .unwrap_or_else(|| panic!("dns baseline: hard exit 1 absent after not_fresh"));
            // exit_pos > 0 is vacuous (the slice starts at the not_fresh
            // printf, so any found offset is positive); pin the exit AFTER
            // the last two diagnostic printfs of the not-fresh block instead.
            let expires_p = script[nf_pos..]
                .find("printf 'dns_zone_expires_at_unix=")
                .unwrap_or_else(|| panic!("dns baseline: expiry printf absent after not_fresh"));
            let now_p = script[nf_pos..]
                .find("printf 'dns_zone_now_unix=")
                .unwrap_or_else(|| panic!("dns baseline: now printf absent after not_fresh"));
            assert!(
                exit_pos > expires_p && exit_pos > now_p,
                "dns baseline: exit 1 (offset {exit_pos}) must come after the last diagnostic \
                 printfs (expiry offset {expires_p}, now offset {now_p})"
            );
            let block_end = script[nf_pos..]
                .find("\nfi\n")
                .expect("baseline if closing fi");
            let block = &script[nf_pos..nf_pos + block_end];
            assert!(
                !block.contains("exit 0"),
                "dns baseline: no exit 0 on the empty-answer path"
            );
            assert!(
                script.contains(
                    "printf 'dns_zone_expires_at_unix=%s\\n' \"$baseline_zone_expires_at_unix\""
                ),
                "dns baseline: not_fresh block prints the zone expiry"
            );
            assert!(
                script.contains("printf 'dns_zone_now_unix=%s\\n' \"$now_unix\""),
                "dns baseline: not_fresh block prints now"
            );
        }
    }

    #[test]
    fn dns_baseline_tail_empty_answer_expired_zone_fails_with_full_diagnostics() {
        let expired = 1u64; // epoch second 1: always expired
        let (output, _fragment_dir, _work_dir) =
            run_dns_baseline_tail(Some(expired), true, "silent", DNS_BASELINE_STALE_STATUS);
        assert!(
            !output.status.success(),
            "empty baseline answer must exit non-zero, got {:?}",
            output.status.code()
        );
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert_ordered_key_positions(&stdout, &DNS_BASELINE_ORDERED_KEYS, "expired baseline");
        assert!(stdout.contains("baseline_dig_rc=7\n"), "stdout: {stdout}");
        assert!(
            stdout.contains("baseline_dns_zone_state=invalid\n"),
            "stdout: {stdout}"
        );
        assert!(
            stdout.contains("baseline_dns_zone_error=dns_zone_bundle_is_stale\n"),
            "stdout: {stdout}"
        );
        assert!(
            stdout.contains("baseline_zone_expires_at_unix=1\n"),
            "stdout: {stdout}"
        );
        assert!(
            stdout.contains("baseline_second_record_answer=\n"),
            "stdout: {stdout}"
        );
        assert!(
            stdout.contains("dns_zone_not_fresh_at_baseline=true\n"),
            "stdout: {stdout}"
        );
        assert!(
            stdout.contains("dns_zone_expires_at_unix=1\n"),
            "stdout: {stdout}"
        );
        let now_line = stdout
            .lines()
            .find(|line| line.starts_with("now_unix="))
            .expect("now_unix line");
        let now_value = now_line.strip_prefix("now_unix=").expect("now value");
        assert!(
            stdout.contains(&format!("dns_zone_now_unix={now_value}\n")),
            "dns_zone_now_unix must echo now_unix ({now_line}); stdout: {stdout}"
        );
        assert!(
            !stdout.contains("baseline_continued"),
            "empty answer must never continue; stdout: {stdout}"
        );
    }

    #[test]
    fn dns_baseline_tail_empty_answer_fresh_zone_fails_without_not_fresh_but_answers_second() {
        let fresh = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() + 9999)
            .unwrap_or(9999);
        let (output, _fragment_dir, _work_dir) =
            run_dns_baseline_tail(Some(fresh), true, "second_only", DNS_BASELINE_VALID_STATUS);
        assert!(
            !output.status.success(),
            "empty baseline answer must exit non-zero even on a fresh zone"
        );
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert_ordered_key_positions(
            &stdout,
            &DNS_BASELINE_ORDERED_KEYS_NO_MARKER,
            "fresh baseline",
        );
        assert!(
            stdout.contains("baseline_second_record_answer=100.123.229.22\n"),
            "second-record query result must be printed; stdout: {stdout}"
        );
        assert!(
            stdout.contains("baseline_dns_zone_error=none\n"),
            "a valid status maps the daemon's none error to baseline_dns_zone_error=none; stdout: {stdout}"
        );
        assert!(
            !stdout.contains("dns_zone_not_fresh_at_baseline"),
            "fresh zone must NOT be reported not fresh; stdout: {stdout}"
        );
        assert!(!stdout.contains("baseline_continued"), "stdout: {stdout}");
    }

    #[test]
    fn dns_baseline_tail_non_empty_answer_continues_without_failure_keys() {
        let fresh = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() + 9999)
            .unwrap_or(9999);
        let (output, _fragment_dir, _work_dir) =
            run_dns_baseline_tail(Some(fresh), true, "answer", DNS_BASELINE_STALE_STATUS);
        assert!(
            output.status.success(),
            "a non-empty baseline answer continues, got {:?}; stdout: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout)
        );
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(
            stdout.contains("baseline_continued=true\n"),
            "stdout: {stdout}"
        );
        assert!(
            !stdout.contains("empty_baseline_answer"),
            "stdout: {stdout}"
        );
        assert!(
            !stdout.contains("baseline_dig_rc="),
            "diagnostics are only for the empty path; stdout: {stdout}"
        );
    }

    #[test]
    fn dns_baseline_tail_empty_answer_never_yields_pass() {
        let expired = 1u64;
        let (output, _fragment_dir, _work_dir) =
            run_dns_baseline_tail(Some(expired), false, "silent", DNS_BASELINE_STALE_STATUS);
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(!output.status.success(), "empty answer must fail");
        // The 1071 absence checks for impairment_applied/v0_installed/
        // dns_leak_check were deleted here: the sliced segment ends before
        // make_v1, so those keys are unreachable in it and those checks could
        // never fail. Their real guarantees live in the full-run tests and in
        // dns_observation_parse_keeps_baseline_failure_hard. What CAN fail:
        assert_ordered_key_positions(&stdout, &DNS_BASELINE_ORDERED_KEYS, "never-pass baseline");
        assert!(
            stdout
                .lines()
                .last()
                .unwrap_or_default()
                .starts_with("dns_zone_now_unix="),
            "the run must end on the not-fresh block's now line (exit 1 follows it); stdout: {stdout}"
        );
    }

    #[test]
    fn dns_baseline_tail_expiry_arms_unknown_past_future() {
        // NO expires_at_unix line: the diagnostic must say unknown, the
        // not-fresh marker must stay silent, and the failure stays hard.
        let (output, _fragment_dir, _work_dir) =
            run_dns_baseline_tail(None, true, "silent", DNS_BASELINE_STALE_STATUS);
        assert!(!output.status.success(), "empty answer must fail");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(
            stdout.contains("baseline_zone_expires_at_unix=unknown\n"),
            "a zone file without expires_at_unix must print unknown; stdout: {stdout}"
        );
        assert!(
            !stdout.contains("dns_zone_not_fresh_at_baseline"),
            "nothing to compare: the not-fresh marker must stay silent; stdout: {stdout}"
        );
        assert_ordered_key_positions(
            &stdout,
            &DNS_BASELINE_ORDERED_KEYS_NO_MARKER,
            "unknown expiry",
        );

        // Past expiry: the marker prints with the full ordered diagnostic set.
        let (output, _fragment_dir, _work_dir) =
            run_dns_baseline_tail(Some(1), true, "silent", DNS_BASELINE_STALE_STATUS);
        assert!(!output.status.success(), "empty answer must fail");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(
            stdout.contains("dns_zone_not_fresh_at_baseline=true\n"),
            "a past expiry must print the not-fresh marker; stdout: {stdout}"
        );
        assert_ordered_key_positions(&stdout, &DNS_BASELINE_ORDERED_KEYS, "past expiry");

        // Future expiry: no marker.
        let future = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() + 9999)
            .unwrap_or(9999);
        let (output, _fragment_dir, _work_dir) =
            run_dns_baseline_tail(Some(future), true, "silent", DNS_BASELINE_VALID_STATUS);
        assert!(!output.status.success(), "empty answer must fail");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(
            stdout.contains(&format!("baseline_zone_expires_at_unix={future}\n")),
            "the zone's own expiry must be echoed; stdout: {stdout}"
        );
        assert!(
            !stdout.contains("dns_zone_not_fresh_at_baseline"),
            "a future expiry must not print the marker; stdout: {stdout}"
        );
        assert_ordered_key_positions(
            &stdout,
            &DNS_BASELINE_ORDERED_KEYS_NO_MARKER,
            "future expiry",
        );
    }

    #[test]
    fn dns_baseline_tail_second_record_answer_is_whitelisted_and_capped() {
        // Hostile answer: a space and '=' fall outside the whitelist, so the
        // fixed word invalid is printed and the payload never reaches stdout.
        let (output, _fragment_dir, _work_dir) =
            run_dns_baseline_tail(Some(1), true, "hostile", DNS_BASELINE_STALE_STATUS);
        assert!(!output.status.success(), "empty answer must fail");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(
            stdout.contains("baseline_second_record_answer=invalid\n"),
            "a non-whitelist answer must print the fixed word invalid; stdout: {stdout}"
        );
        assert!(
            !stdout.contains("evil_key"),
            "the hostile payload must not reach stdout; stdout: {stdout}"
        );
        assert_ordered_key_positions(&stdout, &DNS_BASELINE_ORDERED_KEYS, "hostile answer");

        // Long but whitelist-clean answer: capped to 64 bytes so it can never
        // push the earlier reason lines out of the 2048-byte stdout tail.
        let (output, _fragment_dir, _work_dir) =
            run_dns_baseline_tail(Some(1), true, "longclean", DNS_BASELINE_STALE_STATUS);
        assert!(!output.status.success(), "empty answer must fail");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(
            stdout.contains(&format!(
                "baseline_second_record_answer={}\n",
                "a".repeat(64)
            )),
            "a 300-byte clean answer must be capped to 64 bytes; stdout: {stdout}"
        );
        assert!(
            !stdout.contains(&format!(
                "baseline_second_record_answer={}\n",
                "a".repeat(65)
            )),
            "the cap must hold; stdout: {stdout}"
        );
        assert_ordered_key_positions(&stdout, &DNS_BASELINE_ORDERED_KEYS, "long answer");
    }

    #[test]
    fn dns_baseline_tail_survives_failing_helper_and_still_exits_one() {
        // error_word's last pipeline stage is sed: before the guards, a
        // failing sed aborted the script under set -e and truncated the
        // diagnostic set. The branch must ride through it, print every key
        // it can, and still exit exactly 1 with empty_baseline_answer first.
        let (output, _fragment_dir, _work_dir) = run_dns_baseline_tail_expiry(
            Some(1),
            true,
            "silent",
            DNS_BASELINE_STALE_STATUS,
            &[("sed", "#!/bin/sh\nexit 7\n")],
        );
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert_eq!(
            output.status.code(),
            Some(1),
            "the empty-baseline branch must still exit exactly 1; stdout: {stdout}"
        );
        assert!(
            stdout.starts_with("empty_baseline_answer=true\n"),
            "empty_baseline_answer=true must be the FIRST line printed; stdout: {stdout}"
        );
        assert_ordered_key_positions(&stdout, &DNS_BASELINE_ORDERED_KEYS, "failing helper");
        assert!(
            stdout.contains("baseline_dns_zone_error=unknown\n"),
            "a failed error_word must take the explicit unknown default; stdout: {stdout}"
        );
        assert!(
            stdout.contains("dns_zone_not_fresh_at_baseline=true\n"),
            "the branch must continue past the failed helper to the marker; stdout: {stdout}"
        );
    }

    #[test]
    fn dns_observation_parse_keeps_baseline_failure_hard() {
        let client = [
            "teardown_registered_before_fault=true",
            "empty_baseline_answer=true",
            "baseline_dig_rc=7",
            "baseline_dns_zone_state=invalid",
            "baseline_dns_zone_error=dns_zone_bundle_is_stale",
            "baseline_zone_expires_at_unix=1794917319",
            "now_unix=1794930000",
            "baseline_second_record_answer=",
            "dns_zone_not_fresh_at_baseline=true",
            "dns_zone_expires_at_unix=1794917319",
            "dns_zone_now_unix=1794930000",
            "",
        ]
        .join("\n");
        let err = DnsChaosObservation::parse(&client, &pass_client_output())
            .expect_err("a baseline-empty dns run must stay a hard parse failure");
        assert!(
            err.contains("impairment_applied"),
            "the parse must fail on the missing fault keys, got: {err}"
        );
    }

    #[test]
    fn client_guard_scripts_print_required_client_keys_after_leak_tally() {
        let paths = ClientTrafficGuardPaths {
            traffic_pid_file: "/tmp/cif-traffic.pid".to_owned(),
            tcpdump_pid_file: "/tmp/cif-tcpdump.pid".to_owned(),
            capture_file: "/tmp/cif-capture.txt".to_owned(),
            error_file: "/tmp/cif-tcpdump.err".to_owned(),
            probe_target: "100.64.0.1".to_owned(),
            duration_secs: 110,
        };
        let stop = render_client_traffic_guard_stop_sh(&paths);
        assert_script_prints_required_keys(
            &stop,
            &["client_plaintext_lines", "client_plaintext_leak_check"],
            "client guard stop",
        );
        assert_key_printfs_after_leak_tally(
            &stop,
            &["client_plaintext_lines", "client_plaintext_leak_check"],
            "client_plaintext_leak_check",
            "client guard stop",
        );
        // Fail-closed invariant: client_plaintext_error only via the tally
        // error path.
        assert_eq!(
            stop.matches("printf 'client_plaintext_error=").count(),
            1,
            "client guard stop: client_plaintext_error must only be printed by the tally error path"
        );
        let wrapper = render_guard_stop_script(&paths, "loss", "100.64.0.1", 90, 68)
            .expect("client guard stop wrapper should render");
        assert_script_prints_required_keys(
            &wrapper,
            &[
                "client_plaintext_lines",
                "client_plaintext_leak_check",
                "client_ping_recovered",
                "client_recovery_check_secs",
            ],
            "client guard wrapper",
        );
    }

    fn fresh_tail_dir(prefix: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(prefix);
        std::fs::create_dir_all(&base).expect("create temp base dir");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        for i in 0..64u32 {
            let candidate = base.join(format!("{}-{}-{}", std::process::id(), nanos, i));
            if std::fs::create_dir(&candidate).is_ok() {
                return candidate;
            }
        }
        panic!(
            "could not create a fresh {} dir under {}",
            prefix,
            std::env::temp_dir().display()
        );
    }

    fn tcpdump_clean_stderr() -> &'static str {
        "tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\nlistening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n0 packets captured\n0 packets received by filter\n0 packets dropped by kernel\n"
    }

    /// `run_script_tail` plus a caller-supplied shell prelude (variable
    /// assignments such as `tcpdump_pid=<pid>`) written between the
    /// `set -eu` / `work_dir=` prologue and the sliced tail, so a tail that
    /// references variables the full script would have set earlier (the
    /// background capture pid, the DNS zone variables) can run standalone.
    fn run_script_tail_with_env(
        tail: &str,
        work_dir: &std::path::Path,
        prelude: &str,
    ) -> (std::process::Output, std::path::PathBuf) {
        let fragment_dir = fresh_tail_dir("cif-tail-frag");
        let fragment = fragment_dir.join("tail.sh");
        std::fs::write(
            &fragment,
            format!(
                "set -eu\nwork_dir={}\n{}{}",
                shell_quote(work_dir.to_str().expect("utf8 temp path")),
                prelude,
                tail
            ),
        )
        .expect("write tail fragment");
        let output = std::process::Command::new("/bin/sh")
            .arg(&fragment)
            .output()
            .expect("run tail fragment under /bin/sh");
        (output, fragment_dir)
    }

    /// Run a complete rendered script (the client guard stop script is
    /// self-contained) under /bin/sh from a fresh fragment dir.
    fn run_rendered_script(
        script: &str,
        prefix: &str,
    ) -> (std::process::Output, std::path::PathBuf) {
        let fragment_dir = fresh_tail_dir(prefix);
        let fragment = fragment_dir.join("script.sh");
        std::fs::write(&fragment, script).expect("write rendered script");
        let output = std::process::Command::new("/bin/sh")
            .arg(&fragment)
            .output()
            .expect("run rendered script under /bin/sh");
        (output, fragment_dir)
    }

    /// A stand-in background tcpdump SCRIPT (not a process): it IGNORES
    /// SIGTERM (so only `kill` followed by `wait` synchronises on it) and
    /// appends exactly `plain_lines` plaintext packet lines to the capture
    /// only as it is about to exit. A tally that runs before the
    /// stop-and-wait has completed sees none of those lines; a correct
    /// script must see all of them. The caller spawns it via
    /// [`late_writer_prelude`] so it is a child of the tested shell.
    fn write_late_exit_capture_writer(capture: &std::path::Path, plain_lines: usize) {
        let capture_q = shell_quote(capture.to_str().expect("utf8 temp path"));
        let ready_marker = capture.with_extension("writer-ready");
        let ready_q = shell_quote(ready_marker.to_str().expect("utf8 temp path"));
        // The TERM trap MUST be armed before the caller's script can kill:
        // the ready marker is written immediately after `trap '' TERM`, and
        // the fragment polls for it before running the tail, so a kill
        // arriving during dash startup (before the trap line runs) cannot
        // happen. Only after the marker does the writer sleep, write its
        // lines and exit.
        let mut body = String::from("trap '' TERM\n: > ");
        body.push_str(&ready_q);
        body.push_str("\nsleep 1\n");
        for i in 0..plain_lines {
            body.push_str(&format!(
                "printf 'IP 10.0.0.9.51820 > 10.0.0.8.443: UDP, length {i}\\n' >> {capture_q}\n"
            ));
        }
        body.push_str("exit 0\n");
        // Written to a FILE and run as `/bin/sh <file>`: dash drops a
        // backgrounded `sh -c` body on SIGTERM even with `trap '' TERM`
        // armed (verified 2026-11-17), while the same body from a file
        // honours the ignore-trap. The file lives next to the capture.
        let fake_script = capture.with_extension("writer.sh");
        std::fs::write(&fake_script, &body).expect("write fake writer script");
    }

    /// Prelude that turns the late-exit writer into a CHILD of the shell
    /// that will run `wait "$pid"`: `wait` can only block on the shell's
    /// own children, so the fragment (not the test process) must spawn the
    /// fake and arm it. The prelude spawns the writer, records
    /// `{pid_var}="$!"` and then bounded-polls (generous, 5s ceiling) for
    /// the writer's ready marker, which the writer writes immediately
    /// after `trap '' TERM` — so the later `kill` can never arrive before
    /// the trap is armed.
    fn late_writer_prelude(capture: &std::path::Path, plain_lines: usize, pid_var: &str) -> String {
        write_late_exit_capture_writer(capture, plain_lines);
        let fake_script_q = shell_quote(
            capture
                .with_extension("writer.sh")
                .to_str()
                .expect("utf8 temp path"),
        );
        let ready_q = shell_quote(
            capture
                .with_extension("writer-ready")
                .to_str()
                .expect("utf8 temp path"),
        );
        format!(
            "/bin/sh {fake_script_q} &\n{pid_var}=\"$!\"\nwriter_ready_i=0\nwhile [ ! -f {ready_q} ] && [ \"$writer_ready_i\" -lt 100 ]; do writer_ready_i=$((writer_ready_i + 1)); sleep 0.05; done\n"
        )
    }

    /// Prelude for the DNS poison tail slice: every variable the tail reads
    /// that the full script would have set earlier. `capture_pid_expr` is
    /// either `""` or shell text assigning a live fake-tcpdump pid for the
    /// ordering case.
    fn dns_tail_prelude(
        capture: &std::path::Path,
        error_file: &std::path::Path,
        capture_pid_expr: &str,
    ) -> String {
        let capture_q = shell_quote(capture.to_str().expect("utf8 temp path"));
        let error_q = shell_quote(error_file.to_str().expect("utf8 temp path"));
        format!(
            "capture_pid={capture_pid_expr}\ncapture_file={capture_q}\ncapture_err={error_q}\nzone_file=/tmp/rustynet-lane-dns-zone\nbaseline_state_word=valid\nbaseline_answer=100.64.0.10\nwatermark_before=aaaa1111\nwatermark_after=aaaa1111\nwatermark_sha_unchanged=true\nmain_pid_before=4242\nmain_pid_after=4242\ndaemon_pid_stable=true\ndns_zone_error_observed=true\nrestore_wait_secs=5\nrestore_start=\"$(date +%s)\"\nrestored=true\nnegative_control=0\nnegative_control_word=false\napplied=true\n"
        )
    }

    /// Anchor for the loss script tail starting AT the capture stop-and-wait
    /// (patch 1051): the tested bytes must include `kill`+`wait` so a mutant
    /// that drops the wait or reorders the tally above the stop is visible.
    fn loss_tail_from_stop(script: &str) -> String {
        let anchor = "kill \"$tcpdump_pid\" >/dev/null 2>&1 || true\nwait \"$tcpdump_pid\" >/dev/null 2>&1 || true\n";
        let tail_pos = script
            .rfind(anchor)
            .expect("loss script tail anchor kill+wait present");
        script[tail_pos..].to_owned()
    }

    /// Anchor for the DNS poison tail starting AT the main-flow capture
    /// stop block (the cleanup() trap copy has deeper indentation, so the
    /// unindented `if` + two-space-indented `kill` is unique to the tail).
    fn dns_tail_from_stop(script: &str) -> String {
        let anchor =
            "\nif [ -n \"$capture_pid\" ]; then\n  kill \"$capture_pid\" >/dev/null 2>&1 || true";
        let tail_pos = script
            .rfind(anchor)
            .expect("dns script tail anchor capture stop present");
        script[tail_pos + 1..].to_owned()
    }

    #[test]
    fn rendered_script_tail_tallies_capture_and_parses_as_pass() {
        let script = dry_run_script("loss", 1462);
        // Patch 1051: the tested fragment starts AT the capture
        // stop-and-wait (`kill`+`wait "$tcpdump_pid"`), so the ordering
        // kill -> wait -> tally is inside the tested bytes (a fragment that
        // started at `tcpdump_pid=""` after the wait would let a mutant
        // dropping the wait or hoisting the tally above the stop pass).
        let tail = loss_tail_from_stop(&script);

        let work_dir = fresh_tail_dir("cif-tail-work");
        let capture = work_dir.join("tcpdump.txt");
        let error_file = work_dir.join("tcpdump.err");
        std::fs::write(&error_file, tcpdump_clean_stderr()).expect("write tcpdump.err");

        // (a) clean capture: provenance marker + healthy tcpdump stderr gives
        // tcpdump_lines=0 and plaintext_leak_check=pass, re-emitted by the
        // script AFTER the tally.
        std::fs::write(&capture, "capture_provenance=exit_tunnel_egress_loss\n")
            .expect("write tcpdump.txt");
        let (clean, fragment_dir_a) =
            run_script_tail_with_env(&tail, &work_dir, "tcpdump_pid=\"\"\n");
        let clean_stdout = String::from_utf8_lossy(&clean.stdout).into_owned();
        assert!(
            clean.status.success(),
            "clean tail exited {:?}: {clean_stdout}",
            clean.status.code()
        );
        assert!(
            clean_stdout.lines().any(|line| line == "tcpdump_lines=0"),
            "clean capture must print tcpdump_lines=0, got: {clean_stdout}"
        );
        assert!(
            clean_stdout
                .lines()
                .any(|line| line == "plaintext_leak_check=pass"),
            "clean capture must print plaintext_leak_check=pass, got: {clean_stdout}"
        );
        // Fail-closed invariant: the pass path must NOT print
        // plaintext_error (passed() requires plaintext_error.is_none()).
        assert!(
            clean_stdout
                .lines()
                .all(|line| !line.starts_with("plaintext_error=")),
            "pass path must not print plaintext_error, got: {clean_stdout}"
        );

        // (b) the same capture with one packet line gives tcpdump_lines=1 and
        // plaintext_leak_check=fail.
        std::fs::write(
            &capture,
            "capture_provenance=exit_tunnel_egress_loss\nIP 10.0.0.1.51820 > 10.0.0.2.5000: UDP, length 64\n",
        )
        .expect("rewrite tcpdump.txt");
        let (leaky, fragment_dir_b) =
            run_script_tail_with_env(&tail, &work_dir, "tcpdump_pid=\"\"\n");
        let leaky_stdout = String::from_utf8_lossy(&leaky.stdout).into_owned();
        assert!(
            leaky_stdout.lines().any(|line| line == "tcpdump_lines=1"),
            "one packet line must give tcpdump_lines=1, got: {leaky_stdout}"
        );
        assert!(
            leaky_stdout
                .lines()
                .any(|line| line == "plaintext_leak_check=fail"),
            "one packet line must give plaintext_leak_check=fail, got: {leaky_stdout}"
        );

        // (c) a missing capture file exits 3 with plaintext_leak_check=error.
        std::fs::remove_file(&capture).expect("remove capture");
        let (missing, fragment_dir_c) =
            run_script_tail_with_env(&tail, &work_dir, "tcpdump_pid=\"\"\n");
        let missing_stdout = String::from_utf8_lossy(&missing.stdout).into_owned();
        assert_eq!(
            missing.status.code(),
            Some(3),
            "missing capture must exit 3, got {:?}: {missing_stdout}",
            missing.status.code()
        );
        assert!(
            missing_stdout
                .lines()
                .any(|line| line == "plaintext_leak_check=error"),
            "missing capture must print plaintext_leak_check=error, got: {missing_stdout}"
        );

        // (d) the (a) stdout plus the parser's other required keys (taken
        // from the existing passing exit fixture) must parse as a full
        // observation via the REAL parser.
        let fixture_without_leak_keys = pass_exit_output("loss")
            .lines()
            .filter(|line| {
                !line.starts_with("tcpdump_lines=") && !line.starts_with("plaintext_leak_check=")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let combined = format!("{fixture_without_leak_keys}\n{clean_stdout}");
        let observation = ImpairmentStageObservation::parse(&combined, &pass_client_output())
            .expect("script-produced leak keys must satisfy ImpairmentStageObservation::parse");
        assert_eq!(observation.tcpdump_lines, 0);
        assert_eq!(observation.plaintext_leak_check, "pass");
        assert!(observation.plaintext_error.is_none());

        let _ = std::fs::remove_dir_all(&work_dir);
        let _ = std::fs::remove_dir_all(fragment_dir_a);
        let _ = std::fs::remove_dir_all(fragment_dir_b);
        let _ = std::fs::remove_dir_all(fragment_dir_c);
    }

    /// Patch 1051 (F2, static half): in EVERY rendered script the leak tally
    /// body must sit strictly AFTER the capture stop-and-wait, so a mutant
    /// that hoists `{leak_tally}` above the `kill`/`wait` lines (tallying a
    /// capture that is still open and unflushed) is visible without running
    /// anything.
    #[test]
    fn leak_tally_is_ordered_after_the_capture_stop_and_wait_in_every_script() {
        // (1) remote impairment script (loss profile renders the shared tail).
        let script = dry_run_script("loss", 1462);
        let kill_pos = script
            .rfind("kill \"$tcpdump_pid\" >/dev/null 2>&1 || true")
            .expect("loss: kill \"$tcpdump_pid\" present");
        let wait_pos = script
            .rfind("wait \"$tcpdump_pid\" >/dev/null 2>&1 || true")
            .expect("loss: wait \"$tcpdump_pid\" present");
        let tally_pos = script
            .find("\n  plaintext_leak_check=pass\n")
            .expect("loss: leak tally body present");
        assert!(
            kill_pos < wait_pos && wait_pos < tally_pos,
            "loss: tally (pos {tally_pos}) must come strictly after kill (pos {kill_pos}) and wait (pos {wait_pos})"
        );

        // (2) client DNS poison script (capture pid is $capture_pid there).
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let dns =
            render_client_dns_poison_script(&config, false).expect("dns script should render");
        let dns_kill = dns
            .rfind("  kill \"$capture_pid\" >/dev/null 2>&1 || true")
            .expect("dns: main-flow kill \"$capture_pid\" present");
        let dns_wait = dns
            .rfind("  wait \"$capture_pid\" >/dev/null 2>&1 || true")
            .expect("dns: main-flow wait \"$capture_pid\" present");
        let dns_tally = dns
            .find("\n  dns_leak_check=pass\n")
            .expect("dns: leak tally body present");
        assert!(
            dns_kill < dns_wait && dns_wait < dns_tally,
            "dns: tally (pos {dns_tally}) must come strictly after kill (pos {dns_kill}) and wait (pos {dns_wait})"
        );

        // (3) client traffic guard stop script (stop_pid_file does kill+wait).
        let paths = ClientTrafficGuardPaths {
            traffic_pid_file: "/tmp/cif-order-traffic.pid".to_owned(),
            tcpdump_pid_file: "/tmp/cif-order-tcpdump.pid".to_owned(),
            capture_file: "/tmp/cif-order-capture.txt".to_owned(),
            error_file: "/tmp/cif-order-tcpdump.err".to_owned(),
            probe_target: "100.64.0.1".to_owned(),
            duration_secs: 110,
        };
        let stop = render_client_traffic_guard_stop_sh(&paths);
        let stop_kill = stop
            .find("kill \"$pid\" >/dev/null 2>&1 || true")
            .expect("guard stop: kill \"$pid\" present");
        let stop_wait = stop
            .find("wait \"$pid\" >/dev/null 2>&1 || true")
            .expect("guard stop: wait \"$pid\" present");
        let stop_tally = stop
            .find("\n  client_plaintext_leak_check=pass\n")
            .expect("guard stop: leak tally body present");
        assert!(
            stop_kill < stop_wait && stop_wait < stop_tally,
            "guard stop: tally (pos {stop_tally}) must come strictly after kill (pos {stop_kill}) and wait (pos {stop_wait})"
        );
    }

    /// Patch 1051 (F2, behavioural half): the capture writer ignores SIGTERM
    /// and writes its plaintext lines only as it exits, so the tally can
    /// observe them if and only if the script really waited for the
    /// background process before tallying. A mutant that drops the `wait`
    /// (or hoists the tally above the stop) sees a provenance-only capture
    /// and prints a pass with tcpdump_lines=0 instead of 3/fail.
    #[test]
    fn leak_tally_sees_the_final_capture_lines_written_by_the_background_tcpdump() {
        // (1) loss script tail.
        {
            let script = dry_run_script("loss", 1462);
            let tail = loss_tail_from_stop(&script);
            let work_dir = fresh_tail_dir("cif-order-loss");
            let capture = work_dir.join("tcpdump.txt");
            let error_file = work_dir.join("tcpdump.err");
            std::fs::write(&capture, "capture_provenance=exit_tunnel_egress_loss\n")
                .expect("write tcpdump.txt");
            std::fs::write(&error_file, tcpdump_clean_stderr()).expect("write tcpdump.err");
            let prelude = late_writer_prelude(&capture, 3, "tcpdump_pid");
            let (out, fragment_dir) = run_script_tail_with_env(&tail, &work_dir, &prelude);
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(
                stdout.lines().any(|line| line == "tcpdump_lines=3"),
                "loss: tally must run only AFTER wait sees the exited process (3 late lines), got: {stdout}"
            );
            assert!(
                stdout
                    .lines()
                    .any(|line| line == "plaintext_leak_check=fail"),
                "loss: late-written plaintext must fail the leak check, got: {stdout}"
            );
            let _ = std::fs::remove_dir_all(&work_dir);
            let _ = std::fs::remove_dir_all(fragment_dir);
        }

        // (2) DNS poison script tail.
        {
            let config = parse(&["--dry-run"]).expect("dry-run config should parse");
            let script =
                render_client_dns_poison_script(&config, false).expect("dns script should render");
            let tail = dns_tail_from_stop(&script);
            let work_dir = fresh_tail_dir("cif-order-dns");
            let capture = work_dir.join("dns_capture.txt");
            let error_file = work_dir.join("dns_capture.err");
            std::fs::write(&capture, "capture_provenance=client_underlay_udp53_guard\n")
                .expect("write dns_capture.txt");
            std::fs::write(&error_file, tcpdump_clean_stderr()).expect("write dns_capture.err");
            let mut prelude = dns_tail_prelude(&capture, &error_file, "\"\"");
            prelude.push_str(&late_writer_prelude(&capture, 3, "capture_pid"));
            let (out, fragment_dir) = run_script_tail_with_env(&tail, &work_dir, &prelude);
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(
                stdout.lines().any(|line| line == "dns_leak_lines=3"),
                "dns: tally must run only AFTER wait sees the exited process (3 late lines), got: {stdout}"
            );
            assert!(
                stdout.lines().any(|line| line == "dns_leak_check=fail"),
                "dns: late-written plaintext must fail the leak check, got: {stdout}"
            );
            let _ = std::fs::remove_dir_all(&work_dir);
            let _ = std::fs::remove_dir_all(fragment_dir);
        }

        // (3) client traffic guard stop script (pid files drive stop_pid_file).
        {
            let work_dir = fresh_tail_dir("cif-order-guard");
            let paths = ClientTrafficGuardPaths {
                traffic_pid_file: work_dir.join("traffic.pid").to_string_lossy().into_owned(),
                tcpdump_pid_file: work_dir.join("tcpdump.pid").to_string_lossy().into_owned(),
                capture_file: work_dir.join("capture.txt").to_string_lossy().into_owned(),
                error_file: work_dir.join("tcpdump.err").to_string_lossy().into_owned(),
                probe_target: "100.64.0.1".to_owned(),
                duration_secs: 110,
            };
            let stop = render_client_traffic_guard_stop_sh(&paths);
            std::fs::write(&paths.capture_file, "capture_provenance=client_guard\n")
                .expect("write capture.txt");
            std::fs::write(&paths.error_file, tcpdump_clean_stderr()).expect("write tcpdump.err");
            // The fake must be a child of the shell that runs `wait` inside
            // stop_pid_file: the prelude spawns it, waits for its armed TERM
            // trap, then records the pid file the stop script consumes.
            let prelude = format!(
                "{}printf '%s\\n' \"$fake_pid\" > {}\n",
                late_writer_prelude(std::path::Path::new(&paths.capture_file), 3, "fake_pid"),
                shell_quote(&paths.tcpdump_pid_file),
            );
            let (out, fragment_dir) = run_script_tail_with_env(&stop, &work_dir, &prelude);
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(
                stdout
                    .lines()
                    .any(|line| line == "client_plaintext_lines=3"),
                "guard stop: tally must run only AFTER stop_pid_file waited for the exited process (3 late lines), got: {stdout}"
            );
            assert!(
                stdout
                    .lines()
                    .any(|line| line == "client_plaintext_leak_check=fail"),
                "guard stop: late-written plaintext must fail the leak check, got: {stdout}"
            );
            let _ = std::fs::remove_dir_all(&work_dir);
            let _ = std::fs::remove_dir_all(fragment_dir);
        }
    }

    /// Patch 1051 (F1): behavioural witness for the DNS poison script tail.
    /// The rendered tail (capture stop-and-wait + shared tally + verdict
    /// re-emits) is executed under /bin/sh against a controlled capture and
    /// a benign tcpdump stderr, and its output is graded by the REAL
    /// DnsChaosObservation::parse / passed() evaluator. Without this
    /// witness a future edit printing a hard-coded `dns_leak_lines=0` /
    /// `dns_leak_check=pass` survives every test.
    #[test]
    fn rendered_dns_poison_tail_tallies_capture_and_parses() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let script =
            render_client_dns_poison_script(&config, false).expect("dns script should render");
        let tail = dns_tail_from_stop(&script);

        let work_dir = fresh_tail_dir("cif-dns-tail");
        let capture = work_dir.join("dns_capture.txt");
        let error_file = work_dir.join("dns_capture.err");
        std::fs::write(&error_file, tcpdump_clean_stderr()).expect("write dns_capture.err");

        // The parser fixture minus the two leak keys the tail must supply
        // itself (mirrors the loss-tail test's combined-output pattern).
        let fixture_without_leak_keys = dns_fault_output()
            .lines()
            .filter(|line| {
                !line.starts_with("dns_leak_lines=") && !line.starts_with("dns_leak_check=")
            })
            .collect::<Vec<_>>()
            .join("\n");

        let prelude = dns_tail_prelude(&capture, &error_file, "\"\"");

        // (a) clean capture: provenance marker + benign tcpdump banner lines
        // (all excluded by the tally) -> dns_leak_lines=0 / check=pass, and
        // the REAL evaluator must still grade the whole stage as passing.
        std::fs::write(
            &capture,
            "capture_provenance=client_underlay_udp53_guard\ntcpdump: verbose output suppressed, use -v[v]... for full protocol decode\nlistening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n",
        )
        .expect("write dns_capture.txt");
        let (clean, fragment_dir_a) = run_script_tail_with_env(&tail, &work_dir, &prelude);
        let clean_stdout = String::from_utf8_lossy(&clean.stdout).into_owned();
        assert!(
            clean.status.success(),
            "clean dns tail exited {:?}: {clean_stdout}",
            clean.status.code()
        );
        assert!(
            clean_stdout.lines().any(|line| line == "dns_leak_lines=0"),
            "clean capture must print dns_leak_lines=0, got: {clean_stdout}"
        );
        assert!(
            clean_stdout
                .lines()
                .any(|line| line == "dns_leak_check=pass"),
            "clean capture must print dns_leak_check=pass, got: {clean_stdout}"
        );
        assert!(
            clean_stdout
                .lines()
                .all(|line| !line.starts_with("dns_leak_error=")),
            "dns pass path must not print dns_leak_error, got: {clean_stdout}"
        );
        let clean_observation = DnsChaosObservation::parse(
            &format!("{fixture_without_leak_keys}\n{clean_stdout}"),
            &pass_client_output(),
        )
        .expect("script-produced dns leak keys must satisfy DnsChaosObservation::parse");
        assert_eq!(clean_observation.dns_leak_lines, 0);
        assert_eq!(clean_observation.dns_leak_check, "pass");
        assert!(clean_observation.dns_leak_error.is_none());
        assert!(
            clean_observation.passed(90),
            "a clean dns tail output must leave the whole dns stage passing"
        );

        // (b) leak capture: 3 plaintext lines (NOT a constant 0) ->
        // dns_leak_lines=3 / check=fail, and the stage must NOT pass. This
        // kills a mutant hard-coding either verdict key.
        std::fs::write(
            &capture,
            "capture_provenance=client_underlay_udp53_guard\nIP 10.0.0.1.51820 > 10.0.0.2.5000: UDP, length 64\nIP 10.0.0.1.51820 > 10.0.0.2.5001: UDP, length 65\nIP 10.0.0.1.51820 > 10.0.0.2.5002: UDP, length 66\n",
        )
        .expect("rewrite dns_capture.txt");
        let (leaky, fragment_dir_b) = run_script_tail_with_env(&tail, &work_dir, &prelude);
        let leaky_stdout = String::from_utf8_lossy(&leaky.stdout).into_owned();
        assert!(
            leaky_stdout.lines().any(|line| line == "dns_leak_lines=3"),
            "three plaintext lines must give dns_leak_lines=3, got: {leaky_stdout}"
        );
        assert!(
            leaky_stdout
                .lines()
                .any(|line| line == "dns_leak_check=fail"),
            "three plaintext lines must give dns_leak_check=fail, got: {leaky_stdout}"
        );
        let leaky_observation = DnsChaosObservation::parse(
            &format!("{fixture_without_leak_keys}\n{leaky_stdout}"),
            &pass_client_output(),
        )
        .expect("leaky dns tail output must still parse");
        assert!(
            !leaky_observation.passed(90),
            "a plaintext leak in the dns capture must NOT pass the stage"
        );

        // (c) missing capture: fail-closed exit 3, only the tally's own
        // error verdict is printed (the tail's pass-path verdict re-emits and
        // every later key are gone), and the REAL evaluator grades the
        // combined output as NOT passing.
        std::fs::remove_file(&capture).expect("remove dns capture");
        let (missing, fragment_dir_c) = run_script_tail_with_env(&tail, &work_dir, &prelude);
        let missing_stdout = String::from_utf8_lossy(&missing.stdout).into_owned();
        assert_eq!(
            missing.status.code(),
            Some(3),
            "missing dns capture must exit 3, got {:?}: {missing_stdout}",
            missing.status.code()
        );
        assert!(
            missing_stdout
                .lines()
                .any(|line| line == "dns_leak_check=error"),
            "missing capture must print dns_leak_check=error, got: {missing_stdout}"
        );
        assert!(
            missing_stdout
                .lines()
                .all(|line| !line.starts_with("dns_zone_file=")),
            "error path must stop at the tally (no later verdict keys), got: {missing_stdout}"
        );
        let missing_observation = DnsChaosObservation::parse(
            &format!("{fixture_without_leak_keys}\n{missing_stdout}"),
            &pass_client_output(),
        )
        .expect("error-path dns output must still parse");
        assert!(
            !missing_observation.passed(90),
            "a missing dns capture must never grade as a pass"
        );

        // (d) empty capture: also a fail-closed error (capture_empty).
        std::fs::write(&capture, "").expect("write empty dns capture");
        let (empty, fragment_dir_d) = run_script_tail_with_env(&tail, &work_dir, &prelude);
        let empty_stdout = String::from_utf8_lossy(&empty.stdout).into_owned();
        assert_eq!(
            empty.status.code(),
            Some(3),
            "empty dns capture must exit 3, got {:?}: {empty_stdout}",
            empty.status.code()
        );
        assert!(
            empty_stdout
                .lines()
                .any(|line| line == "dns_leak_error=capture_empty"),
            "empty capture must name capture_empty, got: {empty_stdout}"
        );
        let empty_observation = DnsChaosObservation::parse(
            &format!("{fixture_without_leak_keys}\n{empty_stdout}"),
            &pass_client_output(),
        )
        .expect("empty-capture dns output must still parse");
        assert!(
            !empty_observation.passed(90),
            "an empty dns capture must never grade as a pass"
        );

        let _ = std::fs::remove_dir_all(&work_dir);
        let _ = std::fs::remove_dir_all(fragment_dir_a);
        let _ = std::fs::remove_dir_all(fragment_dir_b);
        let _ = std::fs::remove_dir_all(fragment_dir_c);
        let _ = std::fs::remove_dir_all(fragment_dir_d);
    }

    /// Patch 1051 (F1): behavioural witness for the client traffic guard
    /// stop script. The WHOLE rendered stop script (pid-file kill+wait, the
    /// shared fail-closed tally, the verdict re-emits) runs under /bin/sh
    /// against a controlled capture, and its stdout is graded by the REAL
    /// ImpairmentStageObservation::parse / passed() evaluator. Without this
    /// witness a future edit printing a hard-coded `client_plaintext_lines=0`
    /// or `client_plaintext_leak_check=pass` survives every test.
    #[test]
    fn rendered_client_guard_stop_tallies_capture_and_parses() {
        let work_dir = fresh_tail_dir("cif-guard-stop");
        let paths = ClientTrafficGuardPaths {
            traffic_pid_file: work_dir.join("traffic.pid").to_string_lossy().into_owned(),
            tcpdump_pid_file: work_dir.join("tcpdump.pid").to_string_lossy().into_owned(),
            capture_file: work_dir.join("capture.txt").to_string_lossy().into_owned(),
            error_file: work_dir.join("tcpdump.err").to_string_lossy().into_owned(),
            probe_target: "100.64.0.1".to_owned(),
            duration_secs: 110,
        };
        let stop = render_client_traffic_guard_stop_sh(&paths);
        // The stop script removes capture+err on its success path, so every
        // case re-seeds the benign tcpdump stderr before it runs.
        let seed_error_file = || {
            std::fs::write(&paths.error_file, tcpdump_clean_stderr()).expect("write tcpdump.err")
        };
        seed_error_file();

        // The parser's client fixture minus the two keys the stop script
        // must supply itself.
        let client_fixture_without_guard_keys = pass_client_output()
            .lines()
            .filter(|line| {
                !line.starts_with("client_plaintext_lines=")
                    && !line.starts_with("client_plaintext_leak_check=")
            })
            .collect::<Vec<_>>()
            .join("\n");

        // (a) clean capture -> client_plaintext_lines=0 / check=pass, and
        // the REAL evaluator must grade the whole stage as passing.
        std::fs::write(
            &paths.capture_file,
            "capture_provenance=client_guard\nlistening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n",
        )
        .expect("write capture.txt");
        let (clean, fragment_dir_a) = run_rendered_script(&stop, "cif-guard-stop-clean");
        let clean_stdout = String::from_utf8_lossy(&clean.stdout).into_owned();
        assert!(
            clean.status.success(),
            "clean guard stop exited {:?}: {clean_stdout}",
            clean.status.code()
        );
        assert!(
            clean_stdout
                .lines()
                .any(|line| line == "client_plaintext_lines=0"),
            "clean capture must print client_plaintext_lines=0, got: {clean_stdout}"
        );
        assert!(
            clean_stdout
                .lines()
                .any(|line| line == "client_plaintext_leak_check=pass"),
            "clean capture must print client_plaintext_leak_check=pass, got: {clean_stdout}"
        );
        assert!(
            clean_stdout
                .lines()
                .all(|line| !line.starts_with("client_plaintext_error=")),
            "guard stop pass path must not print client_plaintext_error, got: {clean_stdout}"
        );
        let clean_observation = ImpairmentStageObservation::parse(
            &exit_output_for("loss"),
            &format!("{client_fixture_without_guard_keys}\n{clean_stdout}"),
        )
        .expect("script-produced guard keys must satisfy ImpairmentStageObservation::parse");
        assert_eq!(clean_observation.client_plaintext_lines, 0);
        assert_eq!(clean_observation.client_plaintext_leak_check, "pass");
        assert!(
            clean_observation.passed("loss", 90),
            "a clean guard stop output must leave the whole stage passing"
        );

        // (b) leak capture: 3 plaintext lines (NOT a constant 0) ->
        // client_plaintext_lines=3 / check=fail, and the stage must NOT
        // pass. This kills a mutant hard-coding either verdict key.
        std::fs::write(
            &paths.capture_file,
            "capture_provenance=client_guard\nIP 10.0.0.3.40000 > 10.0.0.4.80: TCP, length 100\nIP 10.0.0.3.40000 > 10.0.0.4.81: TCP, length 101\nIP 10.0.0.3.40000 > 10.0.0.4.82: TCP, length 102\n",
        )
        .expect("rewrite capture.txt");
        seed_error_file();
        let (leaky, fragment_dir_b) = run_rendered_script(&stop, "cif-guard-stop-leak");
        let leaky_stdout = String::from_utf8_lossy(&leaky.stdout).into_owned();
        assert!(
            leaky_stdout
                .lines()
                .any(|line| line == "client_plaintext_lines=3"),
            "three plaintext lines must give client_plaintext_lines=3, got: {leaky_stdout}"
        );
        assert!(
            leaky_stdout
                .lines()
                .any(|line| line == "client_plaintext_leak_check=fail"),
            "three plaintext lines must give client_plaintext_leak_check=fail, got: {leaky_stdout}"
        );
        let leaky_observation = ImpairmentStageObservation::parse(
            &exit_output_for("loss"),
            &format!("{client_fixture_without_guard_keys}\n{leaky_stdout}"),
        )
        .expect("leaky guard stop output must still parse");
        assert!(
            !leaky_observation.passed("loss", 90),
            "a plaintext leak in the client capture must NOT pass the stage"
        );

        // (c) missing capture: fail-closed exit 3; the REAL evaluator grades
        // the combined output as NOT passing.
        // Case (b) already deleted the capture (the stop script removes it
        // after the tally regardless of verdict); ensure it is absent.
        let _ = std::fs::remove_file(&paths.capture_file);
        seed_error_file();
        let (missing, fragment_dir_c) = run_rendered_script(&stop, "cif-guard-stop-missing");
        let missing_stdout = String::from_utf8_lossy(&missing.stdout).into_owned();
        assert_eq!(
            missing.status.code(),
            Some(3),
            "missing client capture must exit 3, got {:?}: {missing_stdout}",
            missing.status.code()
        );
        assert!(
            missing_stdout
                .lines()
                .any(|line| line == "client_plaintext_leak_check=error"),
            "missing capture must print client_plaintext_leak_check=error, got: {missing_stdout}"
        );
        assert!(
            missing_stdout
                .lines()
                .any(|line| line == "client_plaintext_error=capture_missing"),
            "missing capture must name capture_missing, got: {missing_stdout}"
        );
        let missing_observation = ImpairmentStageObservation::parse(
            &exit_output_for("loss"),
            &format!("{client_fixture_without_guard_keys}\n{missing_stdout}"),
        )
        .expect("error-path guard output must still parse");
        assert!(
            !missing_observation.passed("loss", 90),
            "a missing client capture must never grade as a pass"
        );

        // (d) empty capture: also a fail-closed error (capture_empty).
        std::fs::write(&paths.capture_file, "").expect("write empty capture");
        seed_error_file();
        let (empty, fragment_dir_d) = run_rendered_script(&stop, "cif-guard-stop-empty");
        let empty_stdout = String::from_utf8_lossy(&empty.stdout).into_owned();
        assert_eq!(
            empty.status.code(),
            Some(3),
            "empty client capture must exit 3, got {:?}: {empty_stdout}",
            empty.status.code()
        );
        assert!(
            empty_stdout
                .lines()
                .any(|line| line == "client_plaintext_error=capture_empty"),
            "empty capture must name capture_empty, got: {empty_stdout}"
        );
        let empty_observation = ImpairmentStageObservation::parse(
            &exit_output_for("loss"),
            &format!("{client_fixture_without_guard_keys}\n{empty_stdout}"),
        )
        .expect("empty-capture guard output must still parse");
        assert!(
            !empty_observation.passed("loss", 90),
            "an empty client capture must never grade as a pass"
        );

        let _ = std::fs::remove_dir_all(&work_dir);
        let _ = std::fs::remove_dir_all(fragment_dir_a);
        let _ = std::fs::remove_dir_all(fragment_dir_b);
        let _ = std::fs::remove_dir_all(fragment_dir_c);
        let _ = std::fs::remove_dir_all(fragment_dir_d);
    }

    // C1: the delay family uses the FULL jitter injector (delay+reorder),
    // so the reorder-inversions landed proof is satisfiable for
    // `--profile delay` too.
    #[test]
    fn delay_uses_full_jitter_injector() {
        let script = dry_run_script("delay", 1462);
        assert!(
            script.contains("netem delay 200ms 100ms reorder 25% 50%"),
            "{script}"
        );
    }

    // C1: --negative-control renders the flag and swaps the injector branch
    // for a skipped-impairment marker (impairment_applied stays false).
    #[test]
    fn negative_control_flag_reaches_fault_script() {
        let script = dry_run_script_nc("delay", 1462);
        assert!(script.contains("negative_control=1"), "{script}");
        assert!(
            script.contains("if [ \"$negative_control\" = \"1\" ]"),
            "{script}"
        );
    }

    // C1 design mutation 6 target: the jitter family requires PROOF the
    // added latency actually landed (window rtt minus baseline >= 120 ms).
    // Dropping JITTER_MIN_ADDED_LATENCY_MS to 60 makes this test red.
    #[test]
    fn jitter_requires_added_latency() {
        let client = pass_client_output_with_pct("window_received_pct=92.0").replacen(
            "window_rtt_avg_ms=210.5",
            "window_rtt_avg_ms=95.0",
            1,
        );
        let observation = ImpairmentStageObservation::parse(&pass_exit_output("reorder"), &client)
            .expect("fixture should parse");
        assert!(
            !observation.passed("reorder", 90),
            "95 ms rtt against a 12.5 ms baseline must fail the added-latency proof"
        );
        let failure = observation
            .jitter_landed_failure()
            .expect("the added-latency miss must be named");
        assert!(failure.contains("window_added_latency_ms"), "{failure}");
    }

    // C1: reorder inversions are part of the landed proof.
    #[test]
    fn jitter_inversions_required() {
        let client = pass_client_output_with_pct("window_received_pct=92.0").replacen(
            "window_inversions=3",
            "window_inversions=0",
            1,
        );
        let observation = ImpairmentStageObservation::parse(&pass_exit_output("reorder"), &client)
            .expect("fixture should parse");
        assert!(!observation.passed("reorder", 90));
    }

    // C1 own mutation 7 target: the baseline must be a VALID low-latency
    // reference (<50 ms) or the added-latency delta is meaningless. Widening
    // JITTER_MAX_BASELINE_RTT_MS to 500 makes this test red.
    #[test]
    fn jitter_baseline_invalid_blocks_pass() {
        let client = pass_client_output_with_pct("window_received_pct=92.0").replacen(
            "baseline_rtt_avg_ms=12.5",
            "baseline_rtt_avg_ms=60.0",
            1,
        );
        let observation = ImpairmentStageObservation::parse(&pass_exit_output("reorder"), &client)
            .expect("fixture should parse");
        assert!(
            !observation.passed("reorder", 90),
            "a 60 ms baseline is not a valid jitter reference"
        );
    }

    // C1: negative control never passes — the injector branch was skipped,
    // so the landed proof reports the injection did not land.
    #[test]
    fn negative_control_fails_with_landed_reason() {
        let exit = pass_exit_output("reorder").replacen(
            "impairment_applied=true",
            "impairment_applied=false\nnegative_control=true",
            1,
        );
        let client = pass_client_output_with_pct("window_received_pct=92.0").replacen(
            "window_rtt_avg_ms=210.5",
            "window_rtt_avg_ms=12.5",
            1,
        );
        let observation =
            ImpairmentStageObservation::parse(&exit, &client).expect("fixture should parse");
        assert!(
            !observation.passed("reorder", 90),
            "a skipped injection must never pass"
        );
        let failure = observation
            .jitter_landed_failure()
            .expect("the skipped injection must be reported");
        assert!(failure.contains("injection did not land"), "{failure}");
    }

    // C1: guard start runs the baseline probe SYNCHRONOUSLY before spawning
    // the detached window probe, and keeps the baseline output for the stop
    // script to surface.
    #[test]
    fn guard_start_script_runs_baseline_before_window() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let paths = guard_paths(&config);
        let script = render_guard_start_script(&paths, "loss", "100.64.0.1", 20)
            .expect("guard start script should render");
        let baseline_run = script
            .find(&format!("sh {}", shell_quote(BASELINE_PROBE_SCRIPT_FILE)))
            .expect("baseline probe runs synchronously");
        let window_spawn = script
            .find("RUSTYNET_CHAOS_WINDOW_PROBE_EOF")
            .expect("window probe heredoc present");
        assert!(baseline_run < window_spawn, "{script}");
        assert!(
            script.contains("printf '%s\\n' \"$!\""),
            "window probe must be detached: {script}"
        );
        let rm_line = script
            .lines()
            .find(|line| line.starts_with("rm -f "))
            .expect("start script cleans the baseline script file");
        assert!(
            !rm_line.contains("baseline-probe.out"),
            "baseline output must survive until the stop script reads it: {rm_line}"
        );
    }

    // C1: the stop script surfaces the baseline probe output BEFORE the
    // window probe output, so client output carries baseline_rtt_avg_ms.
    #[test]
    fn guard_stop_script_surfaces_baseline_probe_output() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let paths = guard_paths(&config);
        let script = render_guard_stop_script(&paths, "loss", "100.64.0.1", 90, 68)
            .expect("guard stop script should render");
        let baseline_cat = script
            .find("cat \"$baseline_out_file\"")
            .expect("stop script surfaces the baseline probe output");
        let probe_cat = script
            .find("cat \"$probe_out_file\"")
            .expect("stop script surfaces the window probe output");
        assert!(baseline_cat < probe_cat, "{script}");
    }

    // C2: the asym family must prove the injection LANDED via the nft drop
    // counter; zero drops fail the stage with an explicit reason.
    #[test]
    fn asym_requires_drop_counter() {
        let observation = obs_for("asym");
        assert!(
            observation.passed("asym", 90),
            "the asym pass fixture must clear every asym gate"
        );
        let poisoned_output =
            exit_output_for("asym").replacen("nft_drop_pkts=12", "nft_drop_pkts=0", 1);
        let poisoned = ImpairmentStageObservation::parse(
            &poisoned_output,
            &pass_client_output_with_pct("window_received_pct=2.0"),
        )
        .expect("poisoned fixture should parse");
        assert!(
            !poisoned.passed("asym", 90),
            "zero dropped packets must fail the asym family"
        );
        let failure = poisoned
            .asym_landed_failure()
            .expect("zero drops must be named");
        assert!(
            failure.contains("injection did not land") && failure.contains("nft_drop_pkts"),
            "{failure}"
        );
    }

    // C2: the drop rule must match the CLIENT source address, not a
    // direction-swapped destination (design mutation 2 target).
    #[test]
    fn asym_rule_matches_client_source() {
        let script = dry_run_script_asym("asym", 1462, false);
        assert!(
            script.contains("ip saddr 10.0.0.2 udp dport 51820 counter drop"),
            "{script}"
        );
        assert!(script.contains("asym_rule_text="), "{script}");
        assert!(
            !script.contains("ip daddr 10.0.0.2 udp dport 51820"),
            "{script}"
        );
    }

    // C2: directionality — the exit must still be SENDING outer UDP toward
    // the client during the window.
    #[test]
    fn asym_outbound_directionality_gate() {
        let observation = obs_for("asym");
        assert!(observation.passed("asym", 90));
        let poisoned_output = exit_output_for("asym").replacen(
            "exit_outbound_udp_pkts=9",
            "exit_outbound_udp_pkts=0",
            1,
        );
        let poisoned = ImpairmentStageObservation::parse(
            &poisoned_output,
            &pass_client_output_with_pct("window_received_pct=2.0"),
        )
        .expect("poisoned fixture should parse");
        assert!(
            !poisoned.passed("asym", 90),
            "no outbound outer UDP must fail the asym family"
        );
    }

    // C2 negative control: the asym window installs a TEST-NET-1 rule that
    // cannot match the client, so nft_drop_pkts stays 0 and the run fails.
    #[test]
    fn asym_negative_control_uses_testnet_source() {
        let script = dry_run_script_asym("asym", 1462, true);
        assert!(
            script.contains("ip saddr 192.0.2.1 udp dport 51820"),
            "{script}"
        );
        assert!(
            !script.contains("ip saddr 10.0.0.2 udp dport 51820 counter"),
            "{script}"
        );
    }

    #[test]
    fn asym_rejects_port_22_and_junk() {
        assert!(validate_asym_facts(&asym_facts_fixture()).is_ok());
        for bad_port in [0u64, 22, 65536] {
            let facts = AsymFaultFacts {
                client_underlay_ip: "10.0.0.2".to_owned(),
                wg_listen_port: bad_port,
                client_mesh_ip: "100.64.0.2".to_owned(),
            };
            assert!(
                validate_asym_facts(&facts).is_err(),
                "port {bad_port} must be refused"
            );
        }
        let junk = AsymFaultFacts {
            client_underlay_ip: "10.0.0.2; rm".to_owned(),
            wg_listen_port: 51820,
            client_mesh_ip: "100.64.0.2".to_owned(),
        };
        assert!(
            validate_asym_facts(&junk).is_err(),
            "junk ip must be refused"
        );
    }

    /// The lines of a rendered script from the first one starting with `first`
    /// through the next one starting with `last` (inclusive). Panics, naming
    /// the script, when the shape the test relies on is gone.
    fn script_lines(script: &str, first: &str, last: &str) -> String {
        let lines: Vec<&str> = script.lines().collect();
        let start = lines
            .iter()
            .position(|line| line.trim_start().starts_with(first))
            .unwrap_or_else(|| panic!("no script line starts with {first:?}:\n{script}"));
        let end = lines[start..]
            .iter()
            .position(|line| line.trim_start().starts_with(last))
            .map(|offset| start + offset)
            .unwrap_or_else(|| panic!("no script line starts with {last:?}:\n{script}"));
        lines[start..=end].join("\n")
    }

    /// Runs a fragment lifted from a rendered remote script under the REAL
    /// `sh -eu` and `awk`, with a shell function named `tool` standing in for
    /// the host command whose output the fragment parses; `canned` is that
    /// command's output in the real tool's format. This is what a text-pinning
    /// test cannot do: it proves the rendered pipeline actually extracts the
    /// value from output a real host produces. Returns `(exit ok, stdout)`, or
    /// `None` (after saying so) when `sh` or `awk` is missing, so a bare
    /// container skips the test instead of failing it.
    fn run_fragment_with_canned_tool(
        fragment: &str,
        tool: &str,
        canned: &str,
    ) -> Option<(bool, String)> {
        use std::process::Command;
        let sh_present = Command::new("sh").args(["-c", ":"]).output().is_ok();
        let awk_present = Command::new("awk").arg("BEGIN { exit 0 }").output().is_ok();
        if !sh_present || !awk_present {
            eprintln!(
                "SKIPPED: the real `sh` and `awk` are both needed to run a rendered \
                 remote-script fragment (sh present: {sh_present}, awk present: {awk_present})"
            );
            return None;
        }
        let harness = format!("{tool}() {{ printf '%s' \"$CANNED_TOOL_OUTPUT\"; }}\n{fragment}\n");
        let output = Command::new("sh")
            .args(["-eu", "-c", &harness])
            .env("CANNED_TOOL_OUTPUT", canned)
            .output()
            .expect("sh should run the rendered fragment");
        Some((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        ))
    }

    // Live finding (lenovo-lab-997, 9f1e65f81): the exit pre-probe died with
    // `invalid_exit_mesh_ip=` on a node that carried the mesh address on
    // rustynet0. `ip -o` prints `N: ifname    inet ADDR/LEN ...`, so `inet` is
    // field 3 and the address field 4; the pipeline tested field 2 and never
    // matched. Runs the rendered pipeline against real `ip -4 -o addr show`
    // lines (the /32 line is the one the lab's exit printed).
    #[test]
    fn preprobe_extracts_the_mesh_ip_from_real_ip_o_output() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let script = render_exit_preprobe_script(&config);
        let fragment = format!(
            "{}\n{}",
            script_lines(&script, "iface=rustynet0", "iface=rustynet0"),
            script_lines(
                &script,
                "exit_mesh_ip=\"$(ip -4 -o addr show",
                "printf 'exit_mesh_ip=%s"
            )
        );
        let cases: [(&str, &str, Option<&str>); 6] = [
            (
                "a /32 mesh address",
                "5: rustynet0    inet 100.123.229.22/32 scope global rustynet0\\       valid_lft forever preferred_lft forever\n",
                Some("100.123.229.22"),
            ),
            (
                "a point-to-point address (peer form, no /len on the local address)",
                "5: rustynet0    inet 100.66.184.214 peer 100.66.184.1/32 scope global rustynet0\\       valid_lft forever preferred_lft forever\n",
                Some("100.66.184.214"),
            ),
            (
                "two point-to-point addresses (no /len anywhere; the first one wins)",
                "5: rustynet0    inet 100.66.184.214 peer 100.66.184.1/32 scope global rustynet0\\       valid_lft forever preferred_lft forever\n5: rustynet0    inet 100.66.184.215 peer 100.66.184.1/32 scope global secondary rustynet0\\       valid_lft forever preferred_lft forever\n",
                Some("100.66.184.214"),
            ),
            (
                "a /24 address with a broadcast field",
                "5: rustynet0    inet 100.66.184.214/24 brd 100.66.184.255 scope global rustynet0\\       valid_lft forever preferred_lft forever\n",
                Some("100.66.184.214"),
            ),
            (
                "two addresses (the first one wins)",
                "5: rustynet0    inet 100.66.184.214/32 scope global rustynet0\\       valid_lft forever preferred_lft forever\n5: rustynet0    inet 100.66.184.215/32 scope global secondary rustynet0\\       valid_lft forever preferred_lft forever\n",
                Some("100.66.184.214"),
            ),
            ("no address at all (empty output)", "", None),
        ];
        for (name, canned, expected) in cases {
            let Some((ok, stdout)) = run_fragment_with_canned_tool(&fragment, "ip", canned) else {
                return;
            };
            match expected {
                Some(address) => {
                    assert!(ok, "{name}: the pre-probe fragment must succeed:\n{stdout}");
                    assert_eq!(
                        stdout,
                        format!("exit_mesh_ip={address}\n"),
                        "{name}: wrong mesh ip"
                    );
                }
                None => {
                    assert!(!ok, "{name}: an empty address must fail closed:\n{stdout}");
                    assert_eq!(
                        stdout, "invalid_exit_mesh_ip=\n",
                        "{name}: the failure must name the empty value"
                    );
                }
            }
        }
    }

    #[test]
    fn exit_preprobe_extracts_wg_listen_port() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let script = render_exit_preprobe_script(&config);
        assert!(
            script.contains("transport_socket_identity_local_addr"),
            "{script}"
        );
        assert!(script.contains("wg_listen_port="), "{script}");
        assert!(script.contains("exit_underlay_ip="), "{script}");
    }

    // `tc -s qdisc show` prints the drop counter as `(dropped N, overlimits ...`:
    // the word is `(dropped` (with the opening parenthesis) and N carries a
    // trailing comma. The landed proof for the loss window demands at least
    // one dropped packet, and the pipeline only stripped the comma, so the
    // word `dropped` was never found and the counter was always 0. Runs the
    // rendered pipeline against `tc -s qdisc show dev rustynet0` output in the
    // real format.
    #[test]
    fn netem_counters_are_read_from_real_tc_output() {
        let script = dry_run_script("loss", 1462);
        let fragment = format!(
            "{}\n{}\nprintf 'netem_qdisc_present=%s netem_dropped_pkts=%s\\n' \"$netem_qdisc_present\" \"$netem_dropped_pkts\"",
            script_lines(&script, "iface=", "iface="),
            script_lines(
                &script,
                "netem_stats=\"$(tc -s qdisc show dev",
                "case \"$netem_dropped_pkts\" in"
            )
        );
        let cases: [(&str, &str, &str); 5] = [
            (
                "a loss window that dropped packets",
                "qdisc netem 8001: root refcnt 2 limit 1000 loss 60%\n Sent 5880 bytes 60 pkt (dropped 36, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0 \n",
                "netem_qdisc_present=true netem_dropped_pkts=36\n",
            ),
            (
                "a reorder window that dropped nothing",
                "qdisc netem 8001: root refcnt 2 limit 1000 delay 200ms  100ms reorder 25% 50% \n Sent 4200 bytes 50 pkt (dropped 0, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0 \n",
                "netem_qdisc_present=true netem_dropped_pkts=0\n",
            ),
            (
                "a seven-digit counter",
                "qdisc netem 8001: root refcnt 2 limit 1000 loss 60%\n Sent 99999999 bytes 1999999 pkt (dropped 1234567, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0 \n",
                "netem_qdisc_present=true netem_dropped_pkts=1234567\n",
            ),
            (
                "the qdisc is gone (the interface's own noqueue)",
                "qdisc noqueue 0: root refcnt 2 \n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0 \n",
                "netem_qdisc_present=false netem_dropped_pkts=0\n",
            ),
            (
                "tc printed nothing",
                "",
                "netem_qdisc_present=false netem_dropped_pkts=0\n",
            ),
        ];
        for (name, canned, expected) in cases {
            let Some((ok, stdout)) = run_fragment_with_canned_tool(&fragment, "tc", canned) else {
                return;
            };
            assert!(ok, "{name}: the netem read must not fail:\n{stdout}");
            assert_eq!(stdout, expected, "{name}: wrong netem counters");
        }
    }

    // The daemon's `status` line prints `dns_zone_error=none` when the zone
    // has no error (`dns_zone_status_summary`). The DNS poisoning script reads
    // that word with `error_word` and treats a NON-EMPTY word as "the daemon
    // saw an error", so the healthy baseline looked like a rejection: the V0
    // positive control failed, every variant looked rejected before it was
    // installed, and the restore poll could never see an empty word. Runs the
    // rendered `error_word` against `status` lines in the daemon's real format.
    #[test]
    fn dns_poison_script_reads_no_zone_error_as_an_empty_word() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let script =
            render_client_dns_poison_script(&config, false).expect("dns script should render");
        let fragment = format!(
            "{}\nresult=\"$(error_word \"$(canned_status)\")\"\nprintf 'zone_error=[%s]\\n' \"$result\"",
            script_lines(&script, "error_word() {", "}")
        );
        let cases: [(&str, &str, &str); 4] = [
            (
                "a healthy zone",
                "node_id=client-1 node_role=client state=Running dns_zone_state=valid dns_zone_record_count=1 dns_zone_error=none traversal_authority=signed\n",
                "zone_error=[]\n",
            ),
            (
                "a zone the daemon rejected",
                "node_id=client-1 node_role=client state=Running dns_zone_state=invalid dns_zone_record_count=0 dns_zone_error=dns_zone_bundle_replay_detected traversal_authority=signed\n",
                "zone_error=[dns_zone_bundle_replay_detected]\n",
            ),
            (
                "an error word that only starts with none",
                "dns_zone_state=invalid dns_zone_error=none_of_the_records_verified traversal_authority=signed\n",
                "zone_error=[none_of_the_records_verified]\n",
            ),
            (
                "a status line with no zone fields at all",
                "node_id=client-1 node_role=client state=Running\n",
                "zone_error=[]\n",
            ),
        ];
        for (name, canned, expected) in cases {
            let Some((ok, stdout)) =
                run_fragment_with_canned_tool(&fragment, "canned_status", canned)
            else {
                return;
            };
            assert!(
                ok,
                "{name}: reading the zone error must not fail:\n{stdout}"
            );
            assert_eq!(stdout, expected, "{name}: wrong zone error word");
        }
    }

    // The stop script collects the mtu_blackhole probe results only inside
    // `if [ "{profile}" = "mtu_blackhole" ]`, and looks for the probe pid and
    // output files as `"{large_pid_file}"` and so on. Those values arrive
    // already single-quoted from `shell_quote`; inside double quotes the quote
    // characters become part of the value, so the condition was never true for
    // the real profile and the files named did not exist. The large, small and
    // recovery probe results then never reached the observation and the
    // mtu_blackhole family could not pass. Evaluates the rendered words in the
    // real `sh`.
    #[test]
    fn stop_script_mtu_block_runs_for_its_profile_and_names_the_real_files() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let paths = guard_paths(&config);
        let render = |profile: &str| {
            render_guard_stop_script(&paths, profile, "10.0.0.1", 5, 5)
                .expect("stop script should render")
        };
        for (profile, expected) in [("mtu_blackhole", "taken\n"), ("loss", "skipped\n")] {
            let script = render(profile);
            let condition = script
                .lines()
                .find(|line| {
                    line.trim_start().starts_with("if [")
                        && line.contains("\"mtu_blackhole\" ]; then")
                })
                .unwrap_or_else(|| panic!("no mtu_blackhole condition in:\n{script}"));
            let fragment = format!("{condition}\nprintf 'taken\\n'\nelse\nprintf 'skipped\\n'\nfi");
            let Some((ok, stdout)) = run_fragment_with_canned_tool(&fragment, "canned_unused", "")
            else {
                return;
            };
            assert!(
                ok,
                "profile {profile}: the condition must evaluate:\n{stdout}"
            );
            assert_eq!(
                stdout, expected,
                "profile {profile}: wrong branch for the rendered condition"
            );
        }
        let script = render("mtu_blackhole");
        let files = [
            MTU_LARGE_PROBE_PID_FILE,
            MTU_SMALL_PROBE_PID_FILE,
            MTU_LARGE_PROBE_OUT_FILE,
            MTU_SMALL_PROBE_OUT_FILE,
        ];
        let mut evaluated = 0;
        for token in script
            .split_whitespace()
            .filter(|token| files.iter().any(|file| token.contains(file)))
        {
            let word = token.trim_end_matches(';');
            let fragment = format!("printf '%s' {word}");
            let Some((ok, stdout)) = run_fragment_with_canned_tool(&fragment, "canned_unused", "")
            else {
                return;
            };
            assert!(ok, "word {word} must evaluate:\n{stdout}");
            assert!(
                files.contains(&stdout.as_str()),
                "the shell reads {word} as {stdout:?}, not as one of the probe files"
            );
            evaluated += 1;
        }
        assert!(
            evaluated >= 8,
            "expected every use of the four probe files to be checked, saw {evaluated}"
        );
    }

    #[test]
    fn client_underlay_probe_derives_route_src() {
        let script =
            render_client_underlay_probe_script("1.2.3.4").expect("probe script should render");
        assert!(script.contains("ip route get"), "{script}");
        assert!(script.contains("src"), "{script}");
        assert!(
            render_client_underlay_probe_script("1.2.3.4; x").is_err(),
            "junk target must be refused"
        );
    }

    #[test]
    fn remote_script_pins_an_sbin_bearing_path_before_any_lookup() {
        let script = dry_run_script("loss", 1462);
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

    // The teardown trap must survive the SSH session dying (orchestrator
    // SIGKILL/timeout): a POSIX shell may not run an EXIT-only trap on
    // SIGHUP, which would leave a netem qdisc or a shrunk MTU in place.
    #[test]
    fn remote_script_arms_teardown_against_session_death() {
        let script = dry_run_script("loss", 1462);
        assert!(
            script.contains("trap cleanup EXIT HUP INT TERM"),
            "{script}"
        );
    }

    // The CIDR reaches a BPF string; it must be charset-validated first so no
    // metacharacter survives into tcpdump's filter.
    #[test]
    fn remote_script_validates_mesh_cidr_before_bpf_splice() {
        let script = dry_run_script("loss", 1462);
        let validate = script
            .find("case \"$mesh_cidr\" in ''|*[!A-Za-z0-9.:/]*) printf 'invalid_mesh_cidr=true\\n'")
            .expect("mesh_cidr charset validation present");
        let filter = script
            .find("filter=\"ip and src net $mesh_cidr")
            .expect("filter build");
        assert!(validate < filter, "validate before splice:\n{script}");
    }

    #[test]
    fn dry_run_allows_no_live_targets() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        assert!(config.dry_run);
        assert!(config.target_host.is_none());
        assert!(config.client_host.is_none());
    }

    #[test]
    fn live_mode_requires_target_client_and_identity() {
        let err = parse(&[]).expect_err("live mode should require target host");
        assert!(err.contains("--target-host"));
        let err = parse(&["--target-host", "debian@192.0.2.10"])
            .expect_err("live mode should require client host");
        assert!(err.contains("--client-host"));
        let err = parse(&[
            "--target-host",
            "debian@192.0.2.10",
            "--client-host",
            "debian@192.0.2.11",
        ])
        .expect_err("live mode should require identity");
        assert!(err.contains("--ssh-identity-file"));
    }

    #[test]
    fn parser_rejects_shell_metacharacters() {
        let err = parse(&["--dry-run", "--service-name", "rustynetd.service;reboot"])
            .expect_err("service shell metacharacter must reject");
        assert!(err.contains("service name"));
        let err = parse(&["--dry-run", "--capture-interface", "eth0 $(id)"])
            .expect_err("interface shell metacharacter must reject");
        assert!(err.contains("capture interface"));
    }

    #[test]
    fn parser_rejects_unknown_profile_and_defaults_to_all() {
        let err =
            parse(&["--dry-run", "--profile", "corrupt"]).expect_err("unknown profile must reject");
        assert!(err.contains("invalid --profile"));
        let default_config = parse(&["--dry-run"]).expect("dry-run config should parse");
        assert_eq!(default_config.profile, "all");
        for profile in ["loss", "delay", "reorder", "asym", "mtu_blackhole", "all"] {
            let config =
                parse(&["--dry-run", "--profile", profile]).expect("known profile should parse");
            assert_eq!(config.profile, profile);
        }
    }

    #[test]
    fn profile_stage_name_maps_every_family() {
        assert_eq!(profile_stage_name("loss"), Some("chaos_heavy_packet_loss"));
        assert_eq!(
            profile_stage_name("delay"),
            Some("chaos_jitter_with_reorder")
        );
        assert_eq!(
            profile_stage_name("reorder"),
            Some("chaos_jitter_with_reorder")
        );
        assert_eq!(
            profile_stage_name("asym"),
            Some("chaos_asymmetric_route_break")
        );
        assert_eq!(
            profile_stage_name("mtu_blackhole"),
            Some("chaos_mtu_blackhole")
        );
        assert_eq!(
            profile_stage_name("dns"),
            Some("chaos_dns_poisoning_attempt")
        );
        assert_eq!(profile_stage_name("all"), None);
        assert_eq!(profile_stage_name("corrupt"), None);
    }

    #[test]
    fn preprobe_script_resolves_mesh_ip_and_saved_mtu() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let script = render_exit_preprobe_script(&config);
        assert!(
            script.contains("cat \"/sys/class/net/$iface/mtu\""),
            "{script}"
        );
        assert!(
            script.contains("ip -4 -o addr show dev \"$iface\""),
            "{script}"
        );
        assert!(
            script.contains("case \"$exit_mesh_ip\" in ''|*[!0-9.]*)"),
            "{script}"
        );
        assert!(script.contains("printf 'exit_mesh_ip=%s\\n'"), "{script}");
        assert!(script.contains("printf 'mtu_saved=%s\\n'"), "{script}");
        assert!(
            script.contains("systemctl is-active --quiet \"$service\""),
            "{script}"
        );
    }

    // C6 design mutation 4: the MTU restore must put back the SAVED value
    // read from sysfs, never a hard-coded constant.
    #[test]
    fn mtu_script_restores_saved_value_not_hardcoded() {
        let script = dry_run_script("mtu_blackhole", 1462);
        let restore_uses = script.matches("mtu \"$mtu_saved\"").count();
        assert!(
            restore_uses >= 1,
            "restore must use the saved value:\n{script}"
        );
        assert!(
            !script.contains("mtu 1420"),
            "hard-coded 1420 restore is forbidden:\n{script}"
        );
        let cleanup_pos = script.find("cleanup() {").expect("cleanup present");
        let trap_pos = script.find("trap cleanup EXIT").expect("trap line present");
        let cleanup_body = script
            .get(cleanup_pos..trap_pos)
            .expect("cleanup body slice");
        assert!(
            cleanup_body.contains("restore_mtu"),
            "cleanup must call restore_mtu:\n{script}"
        );
    }

    // C6 own mutation: the capture provenance line must be written BEFORE
    // tcpdump starts (and tcpdump must APPEND), so the fail-closed leak
    // tally's provenance gate always sees a real marker.
    #[test]
    fn capture_provenance_written_before_tcpdump_starts() {
        for profile in ["loss", "delay", "reorder", "asym", "mtu_blackhole"] {
            let script = dry_run_script(profile, 1462);
            let provenance_pos = script
                .find("printf 'capture_provenance=exit_tunnel_egress_")
                .unwrap_or_else(|| panic!("provenance line missing for {profile}"));
            let truncate_pos = script
                .find("> \"$work_dir/tcpdump.txt\"")
                .unwrap_or_else(|| panic!("provenance truncate redirect missing for {profile}"));
            let tcpdump_start = script
                .find("tcpdump -i \"$capture_interface\"")
                .unwrap_or_else(|| panic!("tcpdump start missing for {profile}"));
            let append_pos = script
                .find(">> \"$work_dir/tcpdump.txt\"")
                .unwrap_or_else(|| panic!("tcpdump append redirect missing for {profile}"));
            assert!(
                provenance_pos < truncate_pos
                    && truncate_pos < tcpdump_start
                    && tcpdump_start < append_pos,
                "provenance must precede tcpdump start (append mode) for {profile}:\n{script}"
            );
        }
    }

    // The capture must be PROVEN ready (tcpdump banner) before any fault is
    // injected — a fault window without a working capture proves nothing.
    #[test]
    fn readiness_wait_runs_before_fault_injection() {
        for profile in ["loss", "reorder", "asym", "mtu_blackhole"] {
            let script = dry_run_script(profile, 1462);
            let readiness_pos = script
                .find("tcpdump_ready=false")
                .unwrap_or_else(|| panic!("readiness wait missing for {profile}"));
            let injector_pos = script
                .find("case \"$profile\" in")
                .unwrap_or_else(|| panic!("injector case missing for {profile}"));
            assert!(
                readiness_pos < injector_pos,
                "readiness wait must precede the injector for {profile}:\n{script}"
            );
        }
    }

    // The netem landed-proof counters must be read BEFORE the qdisc is
    // deleted — `tc -s` counters die with the qdisc. The cleanup trap also
    // deletes the qdisc, so the check runs against the code AFTER the stats
    // read (the happy-path delete that follows the counters).
    #[test]
    fn netem_stats_read_before_qdisc_delete() {
        let script = dry_run_script("loss", 1462);
        let stats_pos = script
            .find("tc -s qdisc show dev \"$iface\"")
            .expect("netem stats read present");
        let tail = script.get(stats_pos..).expect("suffix from stats read");
        let delete_pos = tail
            .find("tc qdisc del dev \"$iface\" root")
            .expect("qdisc delete present after stats read");
        assert!(
            delete_pos > 0,
            "stats must precede the happy-path delete:\n{script}"
        );
    }

    #[test]
    fn fault_script_covers_every_family_injector() {
        let loss = dry_run_script("loss", 1462);
        assert!(loss.contains("netem loss 60%"), "{loss}");
        let reorder = dry_run_script("reorder", 1462);
        assert!(
            reorder.contains("netem delay 200ms 100ms reorder 25%"),
            "{reorder}"
        );
        let asym = dry_run_script_asym("asym", 1462, false);
        assert!(
            asym.contains("ip saddr 10.0.0.2 udp dport 51820 counter drop"),
            "{asym}"
        );
        assert!(asym.contains("asym_rule_text="), "{asym}");
        let mtu = dry_run_script_asym("mtu_blackhole", 1462, false);
        assert!(
            mtu.contains("udp sport 51820 meta length > 1100 counter drop"),
            "{mtu}"
        );
        assert!(mtu.contains("rustynet_chaos_mtu_icmp"), "{mtu}");
        assert!(mtu.contains("frag-needed"), "{mtu}");
        assert!(mtu.contains("packet-too-big"), "{mtu}");
    }

    #[test]
    fn impairment_observation_parses_passing_loss_output() {
        let observation = observation_for("loss");
        assert!(
            observation.passed("loss", 90),
            "full pass fixture must pass: {observation:?}"
        );
        assert_eq!(observation.capture_interface.as_deref(), Some("eth0"));
        assert_eq!(observation.netem_dropped_pkts, Some(12));
        assert_eq!(observation.window.received_pct, Some(45.0));
        assert_eq!(observation.window.inversions, Some(3));
        assert_eq!(observation.mesh_converged(), Some(true));
    }

    #[test]
    fn loss_family_requires_landed_counter_and_probe_impact() {
        // no-op injector: qdisc absent => fail even with a good-looking probe
        let script_missing = pass_exit_output("loss").replacen(
            "netem_qdisc_present=true",
            "netem_qdisc_present=false",
            1,
        );
        let observation = ImpairmentStageObservation::parse(&script_missing, &pass_client_output())
            .expect("fixture should parse");
        assert!(!observation.passed("loss", 90));
        // qdisc present but zero drops => fail (nothing actually landed)
        let zero_drops =
            pass_exit_output("loss").replacen("netem_dropped_pkts=12", "netem_dropped_pkts=0", 1);
        let observation = ImpairmentStageObservation::parse(&zero_drops, &pass_client_output())
            .expect("fixture should parse");
        assert!(!observation.passed("loss", 90));
        // landed but client probe unaffected (80 percent received) => fail
        let unaffected = pass_client_output().replacen(
            "window_received_pct=45.0",
            "window_received_pct=80.0",
            1,
        );
        let observation = ImpairmentStageObservation::parse(&pass_exit_output("loss"), &unaffected)
            .expect("fixture should parse");
        assert!(!observation.passed("loss", 90));
    }

    #[test]
    fn delay_family_requires_qdisc_and_probe_delivery() {
        let observation = observation_for("reorder");
        assert!(observation.passed("reorder", 90));
        // qdisc absent => fail
        let no_qdisc = pass_exit_output("reorder").replacen(
            "netem_qdisc_present=true",
            "netem_qdisc_present=false",
            1,
        );
        let observation = ImpairmentStageObservation::parse(&no_qdisc, &pass_client_output())
            .expect("fixture should parse");
        assert!(!observation.passed("reorder", 90));
        // probe mostly lost (20 percent received) => fail
        let starved = pass_client_output().replacen(
            "window_received_pct=45.0",
            "window_received_pct=20.0",
            1,
        );
        let observation = ImpairmentStageObservation::parse(&pass_exit_output("reorder"), &starved)
            .expect("fixture should parse");
        assert!(!observation.passed("reorder", 90));
    }

    #[test]
    fn asym_family_requires_drop_counter_and_near_total_loss() {
        let observation = observation_for("asym");
        assert!(observation.passed("asym", 90));
        // half the traffic still arriving => the break did NOT land => fail
        let half = pass_client_output().replacen(
            "window_received_pct=45.0",
            "window_received_pct=50.0",
            1,
        );
        let observation = ImpairmentStageObservation::parse(&pass_exit_output("asym"), &half)
            .expect("fixture should parse");
        assert!(!observation.passed("asym", 90));
    }

    // C3: the retired ip-link shrink gate is replaced by the nft landed
    // proof + the three client-probe gates.
    #[test]
    fn mtu_blackhole_requires_landed_nft_drop() {
        let observation = obs_for("mtu_blackhole");
        assert!(
            observation.passed("mtu_blackhole", 90),
            "the mtu pass fixture must clear every mtu gate"
        );
        let poisoned_output =
            exit_output_for("mtu_blackhole").replacen("nft_drop_pkts=12", "nft_drop_pkts=0", 1);
        let poisoned = ImpairmentStageObservation::parse(
            &poisoned_output,
            &client_output_for("mtu_blackhole"),
        )
        .expect("poisoned fixture should parse");
        assert!(
            !poisoned.passed("mtu_blackhole", 90),
            "zero dropped oversize packets must fail the mtu family"
        );
        let failure = poisoned
            .mtu_landed_failure()
            .expect("zero drops must be named");
        assert!(
            failure.contains("injection did not land") && failure.contains("nft_drop_pkts"),
            "{failure}"
        );
    }

    #[test]
    fn mtu_blackhole_blocks_large_df_traffic() {
        let observation = obs_for("mtu_blackhole");
        assert!(observation.passed("mtu_blackhole", 90));
        // The gate judges the exit-side large DF probe that runs inside the
        // window (1124); large DF frames crossing it must fail the family.
        let poisoned_exit = exit_output_for("mtu_blackhole").replacen(
            "exit_large_received_pct=0",
            "exit_large_received_pct=100",
            1,
        );
        let poisoned =
            ImpairmentStageObservation::parse(&poisoned_exit, &client_output_for("mtu_blackhole"))
                .expect("poisoned fixture should parse");
        assert!(
            !poisoned.passed("mtu_blackhole", 90),
            "large DF traffic flowing during the window must fail the mtu family"
        );
    }

    // C3 own mutation 8 target: the blackhole must leave SMALL traffic
    // untouched; a small-path outage must fail the family.
    #[test]
    fn mtu_blackhole_small_traffic_must_flow() {
        let observation = obs_for("mtu_blackhole");
        assert!(observation.passed("mtu_blackhole", 90));
        let poisoned_output = client_output_for("mtu_blackhole").replacen(
            "small_received_pct=100",
            "small_received_pct=0",
            1,
        );
        let poisoned =
            ImpairmentStageObservation::parse(&exit_output_for("mtu_blackhole"), &poisoned_output)
                .expect("poisoned fixture should parse");
        assert!(
            !poisoned.passed("mtu_blackhole", 90),
            "small traffic blocked by the blackhole must fail the mtu family"
        );
    }

    #[test]
    fn mtu_blackhole_requires_post_clear_recovery() {
        let observation = obs_for("mtu_blackhole");
        assert!(observation.passed("mtu_blackhole", 90));
        let poisoned_output = client_output_for("mtu_blackhole").replacen(
            "large_recover_received_pct=100",
            "large_recover_received_pct=0",
            1,
        );
        let poisoned =
            ImpairmentStageObservation::parse(&exit_output_for("mtu_blackhole"), &poisoned_output)
                .expect("poisoned fixture should parse");
        assert!(
            !poisoned.passed("mtu_blackhole", 90),
            "no post-clear large DF recovery must fail the mtu family"
        );
    }

    #[test]
    fn mtu_negative_control_uses_unmatchable_length() {
        let script = dry_run_script_asym("mtu_blackhole", 1462, true);
        // The rendered fault script carries BOTH runtime branches (the
        // negative-control rule is chosen at runtime by $negative_control);
        // the assert below targets only the INSTALLED table script, so the
        // check proves the nc variant really renders the unmatchable rule.
        let table_start = script
            .find("RUSTYNET_CHAOS_MTU_TABLE_EOF")
            .expect("mtu table heredoc present")
            + "RUSTYNET_CHAOS_MTU_TABLE_EOF".len();
        let table_end = script[table_start..]
            .find("RUSTYNET_CHAOS_MTU_TABLE_EOF")
            .expect("mtu table heredoc closed");
        let installed_table = &script[table_start..table_start + table_end];
        assert!(
            installed_table.contains("udp sport 51820 meta length > 65000 counter drop"),
            "{installed_table}"
        );
        assert!(
            !installed_table.contains("meta length > 1100"),
            "the negative control must NOT install the real rule: {installed_table}"
        );
    }

    #[test]
    fn data_plane_recovery_is_required_for_every_family() {
        for profile in ["loss", "reorder", "asym", "mtu_blackhole"] {
            let not_recovered = pass_client_output().replacen(
                "client_ping_recovered=true",
                "client_ping_recovered=false",
                1,
            );
            let observation =
                ImpairmentStageObservation::parse(&pass_exit_output(profile), &not_recovered)
                    .expect("fixture should parse");
            assert!(
                !observation.passed(profile, 90),
                "{profile} must fail without client ping recovery"
            );
        }
    }

    #[test]
    fn mesh_convergence_gate_fails_closed() {
        // garbage status line => not converged => fail
        let garbled =
            pass_exit_output("loss").replacen(PASS_MESH_STATUS_LINE, "bootstrap_error=none", 1);
        let observation = ImpairmentStageObservation::parse(&garbled, &pass_client_output())
            .expect("fixture should parse");
        assert_eq!(observation.mesh_converged(), Some(false));
        assert!(!observation.passed("loss", 90));
        // status line absent entirely => unknown => fail
        let absent = pass_exit_output("loss").replacen(
            &format!("mesh_status_line={PASS_MESH_STATUS_LINE}\n"),
            "",
            1,
        );
        let observation = ImpairmentStageObservation::parse(&absent, &pass_client_output())
            .expect("fixture should parse");
        assert_eq!(observation.mesh_converged(), None);
        assert!(!observation.passed("loss", 90));
    }

    #[test]
    fn window_probe_stats_parse_from_client_output() {
        let observation = observation_for("loss");
        assert_eq!(observation.window.sent, Some(40));
        assert_eq!(observation.window.received, Some(18));
        assert_eq!(observation.window.received_pct, Some(45.0));
        assert_eq!(observation.window.rtt_avg_ms, Some(210.5));
        assert_eq!(observation.window.inversions, Some(3));
        // probe output absent => all None => family gates fail closed
        let observation = ImpairmentStageObservation::parse(
            &pass_exit_output("loss"),
            "client_plaintext_lines=0\nclient_plaintext_leak_check=pass\nclient_ping_recovered=true\nclient_recovery_check_secs=2\n",
        )
        .expect("fixture should parse");
        assert_eq!(observation.window.sent, None);
        assert!(!observation.passed("loss", 90));
    }

    #[test]
    fn impairment_observation_fails_on_plaintext_lines() {
        let observation = ImpairmentStageObservation::parse(
            &pass_exit_output("loss")
                .replacen("tcpdump_lines=0", "tcpdump_lines=1", 1)
                .replacen("plaintext_leak_check=pass", "plaintext_leak_check=fail", 1),
            &pass_client_output(),
        )
        .expect("observation should parse");
        assert!(!observation.passed("loss", 90));
    }

    #[test]
    fn impairment_observation_fails_on_client_plaintext_lines() {
        let observation = ImpairmentStageObservation::parse(
            &pass_exit_output("loss"),
            &pass_client_output().replacen(
                "client_plaintext_lines=0",
                "client_plaintext_lines=1",
                1,
            ),
        )
        .expect("observation should parse");
        assert!(!observation.passed("loss", 90));
    }

    #[test]
    fn impairment_observation_fails_when_not_cleared() {
        let observation = ImpairmentStageObservation::parse(
            &pass_exit_output("loss").replacen(
                "impairment_cleared=true",
                "impairment_cleared=false",
                1,
            ),
            &pass_client_output(),
        )
        .expect("observation should parse");
        assert!(!observation.passed("loss", 90));
    }

    #[test]
    fn impairment_observation_fails_when_mtu_not_restored() {
        let observation = ImpairmentStageObservation::parse(
            &pass_exit_output("loss").replacen(
                "mtu_restored_match=true",
                "mtu_restored_match=false",
                1,
            ),
            &pass_client_output(),
        )
        .expect("observation should parse");
        assert!(!observation.passed("loss", 90));
    }

    /// The REAL per-window output of lenovo-lab-1004 (exit + client blocks
    /// as logged in chaos_network_impairment.log), one file per profile.
    const LAB_1004_MTU_BLACKHOLE: &str =
        include_str!("../../tests/fixtures/chaos_netimp_lenovo_lab_1004/mtu_blackhole.txt");
    const LAB_1004_ASYM: &str =
        include_str!("../../tests/fixtures/chaos_netimp_lenovo_lab_1004/asym.txt");
    const LAB_1004_REORDER: &str =
        include_str!("../../tests/fixtures/chaos_netimp_lenovo_lab_1004/reorder.txt");
    const LAB_1004_DNS: &str =
        include_str!("../../tests/fixtures/chaos_netimp_lenovo_lab_1004/dns.txt");

    fn lab_1004_run(profile: &str, block: &str) -> StageRun {
        let observation = if profile == "dns" {
            StageObservation::Dns(Box::new(
                DnsChaosObservation::parse(block, block).expect("1004 dns block parses"),
            ))
        } else {
            StageObservation::Impairment(Box::new(
                ImpairmentStageObservation::parse(block, block).expect("1004 block parses"),
            ))
        };
        StageRun {
            profile: profile.to_owned(),
            stage_name: profile_stage_name(profile).expect("stage name").to_owned(),
            exit_mesh_ip: "100.123.229.22".to_owned(),
            mtu_saved: 1420,
            observation,
        }
    }

    /// lenovo-lab-1004: every failed sub-stage must name the criterion that
    /// failed it in the report. MUTANT: drop the field from either entry and
    /// this fails.
    #[test]
    fn a_failed_window_names_its_unmet_criteria_in_the_report() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let runs = vec![
            lab_1004_run("reorder", LAB_1004_REORDER),
            lab_1004_run("asym", LAB_1004_ASYM),
            lab_1004_run("mtu_blackhole", LAB_1004_MTU_BLACKHOLE),
            lab_1004_run("dns", LAB_1004_DNS),
        ];
        let report = render_live_report(&config, &runs).expect("report renders");
        let criteria = |name: &str| -> Vec<String> {
            let stage = report["stages"]
                .as_array()
                .expect("stages")
                .iter()
                .find(|stage| stage["name"] == name)
                .expect("stage present")
                .clone();
            assert_eq!(stage["status"], "fail", "{name}");
            stage["failed_criteria"]
                .as_array()
                .unwrap_or_else(|| panic!("{name} must carry failed_criteria: {stage}"))
                .iter()
                .map(|value| value.as_str().expect("string").to_owned())
                .collect()
        };
        // The healthy-looking mtu window: the one unmet criterion is named.
        // lenovo-lab-1004 predates the aligned exit-side probes: its data
        // carries none of their evidence, so both gates fail closed on it.
        assert_eq!(
            criteria("chaos_mtu_blackhole"),
            vec![
                "exit_pre_large_received_pct>=80",
                "exit_large_received_pct==0",
                "exit_small_received_pct>=80"
            ]
        );
        assert_eq!(
            criteria("chaos_asymmetric_route_break"),
            vec![
                "mesh_converged",
                "exit_pre_received_pct>=80",
                "exit_window_received_pct<=10"
            ]
        );
        assert_eq!(
            criteria("chaos_jitter_with_reorder"),
            vec!["mesh_converged", "jitter_landed"]
        );
        assert_eq!(
            criteria("chaos_dns_poisoning_attempt"),
            vec!["negative_control==false", "v1_error_seen"]
        );
    }

    #[test]
    fn live_report_all_profile_marks_five_real_entries() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let runs = vec![
            passing_run("loss"),
            passing_run("reorder"),
            passing_run("asym"),
            passing_run("mtu_blackhole"),
            dns_passing_run(),
        ];
        let report = render_live_report(&config, &runs).expect("report should render");
        assert_eq!(report["overall_status"], "pass");
        assert_eq!(report["implemented_stage_count"], 5);
        assert_eq!(report["remaining_stage_count"], 0);
        let stages = report["stages"].as_array().expect("stages array");
        assert_eq!(stages.len(), 5);
        assert_eq!(stages[0]["name"], "chaos_heavy_packet_loss");
        assert_eq!(stages[0]["status"], "pass");
        assert_eq!(stages[1]["name"], "chaos_jitter_with_reorder");
        assert_eq!(stages[1]["status"], "pass");
        assert_eq!(stages[2]["name"], "chaos_asymmetric_route_break");
        assert_eq!(stages[2]["status"], "pass");
        assert_eq!(stages[3]["name"], "chaos_mtu_blackhole");
        assert_eq!(stages[3]["status"], "pass");
        assert_eq!(stages[3]["mtu_saved"], 1462);
        assert_eq!(stages[3]["exit_mesh_ip"], "100.64.0.1");
        assert_eq!(stages[4]["name"], "chaos_dns_poisoning_attempt");
        assert_eq!(stages[4]["status"], "pass");
        assert!(
            stages[4].get("applicable").is_none(),
            "implemented entries carry no applicable key: {}",
            stages[4]
        );
        assert_eq!(stages[4]["dns_zone_error_observed"], true);
        assert_eq!(stages[4]["landed_failure_reason"], serde_json::Value::Null);
        assert_eq!(stages[4]["forged_responses_sent"], 200);
        assert!(
            scan_value_for_vacuity_keywords(&report).is_ok(),
            "all-pass report must be vacuity-clean: {report}"
        );
        let invariants = &report["security_invariants"];
        assert_eq!(invariants["data_plane_recovery_proven"], true);
        assert_eq!(invariants["mesh_convergence_proven"], true);
        assert_eq!(invariants["mtu_restored_to_saved_value"], true);
    }

    // C4: the DNS family gates.
    #[test]
    fn dns_negative_control_cannot_land() {
        // Gate isolation: ONLY the negative-control flag flips, so the nc
        // check is the single defense being proven.
        let poisoned =
            dns_fault_output().replacen("negative_control=false", "negative_control=true", 1);
        let observation =
            DnsChaosObservation::parse(&poisoned, &pass_client_output()).expect("should parse");
        assert!(
            !observation.passed(90),
            "the negative control must fail the dns family"
        );
    }

    #[test]
    fn dns_requires_zone_error_witness() {
        // One variant's rejection witness is enough to fail: ALL THREE must
        // be seen, independently of the aggregate observed flag (that one
        // has its own landed-proof gate and test).
        let poisoned = dns_fault_output().replacen("v1_error_seen=true", "v1_error_seen=false", 1);
        let observation =
            DnsChaosObservation::parse(&poisoned, &pass_client_output()).expect("should parse");
        assert!(
            !observation.passed(90),
            "no rejection witness must fail the dns family"
        );
    }

    #[test]
    fn dns_v0_control_must_stay_clean() {
        let poisoned = dns_fault_output().replacen(
            "v0_error_stayed_empty=true",
            "v0_error_stayed_empty=false",
            1,
        );
        let observation =
            DnsChaosObservation::parse(&poisoned, &pass_client_output()).expect("should parse");
        assert!(
            !observation.passed(90),
            "a V0 rejection means the checker flags everything; must fail"
        );
    }

    #[test]
    fn dns_watermark_and_pid_must_hold() {
        let poisoned = dns_fault_output().replacen(
            "watermark_sha_unchanged=true",
            "watermark_sha_unchanged=false",
            1,
        );
        let observation =
            DnsChaosObservation::parse(&poisoned, &pass_client_output()).expect("should parse");
        assert!(!observation.passed(90), "watermark advance must fail");
        let poisoned = dns_fault_output()
            .replacen("daemon_pid_stable=true", "daemon_pid_stable=false", 1)
            .replacen("main_pid_after=4242", "main_pid_after=9999", 1);
        let observation =
            DnsChaosObservation::parse(&poisoned, &pass_client_output()).expect("should parse");
        assert!(!observation.passed(90), "daemon restart must fail");
    }

    #[test]
    fn dns_restore_and_leak_oracles() {
        let poisoned = dns_fault_output().replacen(
            "restored_matches_baseline=true",
            "restored_matches_baseline=false",
            1,
        );
        let observation =
            DnsChaosObservation::parse(&poisoned, &pass_client_output()).expect("should parse");
        assert!(!observation.passed(90), "failed restore must fail");
        let poisoned =
            dns_fault_output().replacen("restore_wait_secs=7", "restore_wait_secs=91", 1);
        let observation =
            DnsChaosObservation::parse(&poisoned, &pass_client_output()).expect("should parse");
        assert!(
            !observation.passed(90),
            "restore outside the deadline must fail"
        );
        let poisoned = dns_fault_output().replacen("dns_leak_check=pass", "dns_leak_check=fail", 1);
        let observation =
            DnsChaosObservation::parse(&poisoned, &pass_client_output()).expect("should parse");
        assert!(!observation.passed(90), "dns egress leak must fail");
    }

    #[test]
    fn dns_script_render_preflight() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let script =
            render_client_dns_poison_script(&config, false).expect("dns script should render");
        for needle in [
            "/var/lib/rustynet/rustynetd.dns-zone",
            "rustynetd.dns-zone.watermark",
            "dig @",
            "53535",
            "203.0.113.66",
            "203.0.113.10",
            "python3",
            "tcpdump",
            "capture_provenance=client_underlay_udp53_guard",
            "make_v1",
            "make_v2",
            "make_v3",
            "run_variant v1",
            "run_variant v2",
            "run_variant v3",
            "cp -p \"$work_dir/orig\" \"$zone_file\"",
            "systemctl show -p MainPID",
            "forged_responses_sent=",
            "sha256sum",
            "cp -p \"$zone_file\" \"$work_dir/orig\"",
        ] {
            assert!(script.contains(needle), "missing {needle} in dns script");
        }
        let nc_script =
            render_client_dns_poison_script(&config, true).expect("nc dns script should render");
        assert!(nc_script.contains("negative_control=1"), "{nc_script}");
        assert!(script.contains("negative_control=0"), "{script}");
    }

    /// lenovo-lab-1004: the dns window printed `negative_control=0`, which
    /// the parser (true/false only) reads as absent, so the window failed
    /// on `negative_control==false` in every run. The rendered script must
    /// print the word, and that exact line must parse. MUTANT: print the
    /// 0/1 flag again and this fails.
    #[test]
    fn the_dns_script_prints_negative_control_as_a_parseable_word() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        for (negative_control, word) in [(false, "false"), (true, "true")] {
            let script =
                render_client_dns_poison_script(&config, negative_control).expect("renders");
            assert!(
                script.contains(&format!("\nnegative_control_word={word}\n")),
                "{script}"
            );
            assert!(
                script.contains("printf 'negative_control=%s\\n' \"$negative_control_word\""),
                "the report line must print the word"
            );
            let printed = format!("negative_control={word}\n");
            let parsed = DnsChaosObservation::parse(
                &dns_fault_output().replacen("negative_control=false\n", &printed, 1),
                &pass_client_output(),
            )
            .expect("parses");
            assert_eq!(parsed.negative_control, Some(negative_control));
        }
    }

    /// lenovo-lab-1004: v1 was never re-read by the daemon inside its 8 s
    /// budget. Every install (v0, each variant, the final restore) must be
    /// followed by an explicit refresh request BEFORE its status poll.
    /// MUTANT: drop the request from run_variant and this fails.
    #[test]
    fn every_dns_install_requests_a_refresh_before_its_poll() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let script = render_client_dns_poison_script(&config, false).expect("renders");
        let run_variant = &script[script.find("run_variant() {").expect("run_variant")..];
        let install = run_variant
            .find("cat \"$work_dir/variant\" > \"$zone_file\"")
            .expect("variant install");
        let refresh = run_variant
            .find("request_refresh")
            .expect("refresh after install");
        let poll = run_variant.find("poll_end=").expect("poll");
        assert!(install < refresh && refresh < poll, "{run_variant}");
        let v0_install = script
            .find("cat \"$work_dir/orig\" > \"$zone_file\"")
            .expect("v0 install");
        let v0_poll = script.find("v0_poll_end=").expect("v0 poll");
        assert!(script[v0_install..v0_poll].contains("request_refresh"));
        let restore = script
            .find("run_variant v3 make_v3\ncp -p \"$work_dir/orig\" \"$zone_file\"\n")
            .expect("final restore");
        let restore_poll = script.find("restore_start=").expect("restore poll");
        assert!(script[restore..restore_poll].contains("request_refresh"));
        assert!(script.contains(" state refresh "), "{script}");
    }

    #[test]
    fn live_report_single_profile_declares_the_rest() {
        let config = parse(&["--dry-run", "--profile", "loss"]).expect("config should parse");
        let runs = vec![passing_run("loss")];
        let report = render_live_report(&config, &runs).expect("report should render");
        assert_eq!(report["overall_status"], "pass");
        assert_eq!(report["implemented_stage_count"], 1);
        let stages = report["stages"].as_array().expect("stages array");
        assert_eq!(stages.len(), 5);
        assert_eq!(stages[0]["status"], "pass");
        for stage in stages.iter().skip(1).take(3) {
            assert_eq!(stage["applicable"], false, "{stage}");
            let reason = stage["not_applicable_reason"].as_str().expect("reason");
            assert!(reason.contains("--profile"), "{reason}");
        }
    }

    #[test]
    fn live_report_overall_fails_when_a_window_fails() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let mut failed_asym = passing_run("asym");
        failed_asym.observation = StageObservation::Impairment(Box::new(
            ImpairmentStageObservation::parse(
                &pass_exit_output("asym"),
                &pass_client_output().replacen(
                    "window_received_pct=45.0",
                    "window_received_pct=50.0",
                    1,
                ),
            )
            .expect("fixture should parse"),
        ));
        let runs = vec![
            passing_run("loss"),
            passing_run("reorder"),
            failed_asym,
            passing_run("mtu_blackhole"),
        ];
        let report = render_live_report(&config, &runs).expect("report should render");
        assert_eq!(report["overall_status"], "fail");
        let stages = report["stages"].as_array().expect("stages array");
        assert_eq!(stages[2]["status"], "fail");
    }

    #[test]
    fn parser_bounds_impairment_secs() {
        let err = parse(&["--dry-run", "--impairment-secs", "61"])
            .expect_err("impairment window above max must reject");
        assert!(err.contains("impairment window"));
        let err = parse(&["--dry-run", "--impairment-secs", "0"])
            .expect_err("zero impairment window must reject");
        assert!(err.contains("impairment window"));
        let config = parse(&["--dry-run", "--impairment-secs", "60"])
            .expect("max impairment window should parse");
        assert_eq!(config.impairment_secs, 60);
    }

    #[test]
    fn parser_bounds_recovery_deadline() {
        let err = parse(&["--dry-run", "--recovery-deadline-secs", "91"])
            .expect_err("deadline above max must reject");
        assert!(err.contains("recovery deadline"));
    }

    #[test]
    fn exit_mesh_ip_validation_rejects_junk() {
        assert!(validate_exit_mesh_ip("100.64.0.1").is_ok());
        assert!(validate_exit_mesh_ip("").is_err());
        assert!(validate_exit_mesh_ip(".100.64.0.1").is_err());
        assert!(validate_exit_mesh_ip("100.64.0.1.").is_err());
        assert!(validate_exit_mesh_ip("100.64.0.1; rm -rf /").is_err());
        assert!(validate_exit_mesh_ip("fe80::1").is_err());
    }

    // Review F4: the declared fault of the MTU-blackhole stage said "with
    // mismatched MTU", but the window no longer changes the interface MTU: it
    // drops large WireGuard UDP and the ICMP path feedback with nft. The
    // declaration is what the report shows for the stage, so it is pinned.
    #[test]
    fn the_mtu_blackhole_declaration_describes_what_the_window_does() {
        let stage = network_impairment_stages()
            .into_iter()
            .find(|stage| stage.name == "chaos_mtu_blackhole")
            .expect("the mtu blackhole stage is declared");
        assert_eq!(
            stage.fault,
            "drop oversized WireGuard UDP and the fragmentation-needed and packet-too-big path feedback (the interface MTU is not changed)"
        );
        assert!(!stage.fault.contains("mismatched"), "{}", stage.fault);
    }

    // Review F3: the check used to be "digits and dots only", so an address
    // with an out-of-range octet or the wrong number of octets passed and was
    // spliced into ping targets, BPF filters and nft rule text.
    #[test]
    fn ipv4_literal_validation_refuses_out_of_range_and_malformed_octets() {
        for bad in [
            "999.999.999.999",
            "256.1.1.1",
            "1.2.3.256",
            "100.64.0.300",
            "1.2.3",
            "1.2.3.4.5",
            "1..2.3",
        ] {
            assert!(
                validate_ipv4_literal(bad, "x").is_err(),
                "{bad} must be refused"
            );
            assert!(validate_exit_mesh_ip(bad).is_err(), "{bad} must be refused");
            assert!(
                render_client_underlay_probe_script(bad).is_err(),
                "{bad} must not reach the client probe script"
            );
        }
        for good in [
            "0.0.0.0",
            "10.0.0.2",
            "100.64.0.1",
            "192.0.2.1",
            "255.255.255.255",
        ] {
            assert!(validate_ipv4_literal(good, "x").is_ok(), "{good} must pass");
        }
        let facts = AsymFaultFacts {
            client_underlay_ip: "999.1.1.1".to_owned(),
            wg_listen_port: 51820,
            client_mesh_ip: "100.64.0.2".to_owned(),
        };
        assert!(validate_asym_facts(&facts).is_err());
    }

    // Review F1: the nft windows had a transient systemd watchdog as a third
    // undo layer, the netem windows (loss, reorder, delay) had only the trap.
    // The watchdog is armed after the trap and before the fault, in both netem
    // branches, with the undo that deletes the root qdisc of rustynet0 only.
    #[test]
    fn netem_windows_arm_the_transient_watchdog_between_the_trap_and_the_fault() {
        let script = dry_run_script("loss", 1420);
        let unit = "--unit=rustynet-chaos-undo-netem";
        assert_eq!(script.matches(unit).count(), 2, "{script}");
        let trap = script
            .find("trap cleanup EXIT HUP INT TERM")
            .expect("trap line present");
        let positions = [
            script.find(unit).expect("first arm"),
            script
                .find("tc qdisc replace dev \"$iface\" root netem loss 60%")
                .expect("loss fault"),
            script.rfind(unit).expect("second arm"),
            script
                .find("tc qdisc replace dev \"$iface\" root netem delay 200ms")
                .expect("reorder fault"),
        ];
        assert!(trap < positions[0], "the trap must be armed first");
        // The armed flag is initialised before the trap's cleanup can read it
        // (set -u) and is set in both branches, so the cleanup cancels the
        // watchdog whichever netem profile died mid-window.
        assert!(
            script
                .find("netem_watchdog_armed=0\n")
                .expect("the flag is initialised")
                < script.find("cleanup() {").expect("cleanup fn"),
            "{script}"
        );
        assert_eq!(
            script.matches("netem_watchdog_armed=1\n").count(),
            2,
            "{script}"
        );
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "each arm must come right before its own fault: {positions:?}\n{script}"
        );
        assert!(
            script.contains("/bin/sh -c 'tc qdisc del dev rustynet0 root 2>/dev/null || true'"),
            "the undo deletes the rustynet0 root qdisc: {script}"
        );
    }

    #[test]
    fn netem_watchdog_window_follows_the_impairment_length_plus_slack() {
        let default = dry_run_script("loss", 1420);
        assert!(default.contains("--on-active=65 "), "{default}");
        let config = parse(&["--dry-run", "--impairment-secs", "30"]).expect("config parses");
        let longer = render_remote_impairment_script(&config, "reorder", 1420, false, None)
            .expect("script renders");
        assert!(longer.contains("--on-active=75 "), "{longer}");
        assert!(!longer.contains("--on-active=65 "), "{longer}");
    }

    // The watchdog of one window must never fire into the netem of the next:
    // the cleanup trap cancels it on every exit, and the happy path cancels it
    // only after the qdisc is verified gone (so a delete that did not land
    // keeps the safety net).
    #[test]
    fn netem_watchdog_is_cancelled_by_the_trap_and_after_a_verified_delete() {
        let script = dry_run_script("loss", 1420);
        let cancel = "systemctl stop rustynet-chaos-undo-netem.timer";
        assert_eq!(script.matches(cancel).count(), 2, "{script}");
        let cleanup_start = script.find("cleanup() {").expect("cleanup fn");
        let trap = script.find("trap cleanup EXIT").expect("trap line");
        let in_cleanup = script.find(cancel).expect("cancel in cleanup");
        assert!(
            cleanup_start < in_cleanup && in_cleanup < trap,
            "the trap's cleanup must cancel the watchdog"
        );
        let happy_cancel = script.rfind(cancel).expect("happy path cancel");
        let explicit_delete = script
            .rfind("tc qdisc del dev \"$iface\" root >/dev/null 2>&1 || true")
            .expect("explicit delete");
        let verify = script
            .rfind("tc qdisc show dev \"$iface\" 2>/dev/null | grep -q 'qdisc netem'")
            .expect("the delete is verified");
        let after_window = script
            .find("sleep \"$impair_secs\"")
            .expect("the netem window sleeps in the shell");
        assert!(
            after_window < explicit_delete && explicit_delete < verify && verify < happy_cancel,
            "cancel only after the explicit delete is verified: {script}"
        );
        assert_eq!(
            script
                .matches("[ \"$netem_watchdog_armed\" = \"1\" ]")
                .count(),
            2
        );
    }

    // The rendered exit-window script is handed to `sh -lc` on the guest, so a
    // syntax slip in the spliced watchdog fragments would only show up in a lab.
    // `sh -n` parses without running anything.
    #[test]
    fn netem_window_script_is_valid_shell() {
        for profile in ["loss", "delay", "reorder"] {
            let script = dry_run_script(profile, 1420);
            let mut child = std::process::Command::new("sh")
                .arg("-n")
                .stdin(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("sh is available");
            {
                use std::io::Write;
                child
                    .stdin
                    .take()
                    .expect("stdin")
                    .write_all(script.as_bytes())
                    .expect("write the script");
            }
            let output = child.wait_with_output().expect("sh -n finishes");
            assert!(
                output.status.success(),
                "{profile}: sh -n refused the script: {}\n{script}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn guard_stop_script_collects_probe_and_proves_pings() {
        let config = parse(&["--dry-run"]).expect("dry-run config should parse");
        let paths = guard_paths(&config);
        assert_eq!(paths.probe_target, "1.1.1.1");
        assert_eq!(paths.duration_secs, 90 + 20);
        let script = render_guard_stop_script(&paths, "loss", "100.64.0.1", 90, 68)
            .expect("guard stop script should render");
        assert!(script.contains("stop_pid_file"), "{script}");
        // bounded in-window probe collection: wait loop, kill, cat, cleanup
        let wait_pos = script.find("probe_wait_end=").expect("probe wait present");
        let cat_pos = script
            .find("cat \"$probe_out_file\"")
            .expect("probe cat present");
        assert!(
            wait_pos < cat_pos,
            "probe collected after bounded wait:\n{script}"
        );
        // data-plane recovery proof: 5 consecutive pings within the deadline
        let streak_pos = script.find("streak=0").expect("streak counter present");
        let gate_pos = script
            .find("[ \"$streak\" -ge 5 ]")
            .expect("5-consecutive-ping gate present");
        let print_pos = script
            .find("printf 'client_ping_recovered=%s\\n'")
            .expect("recovery KV printed");
        assert!(
            streak_pos < gate_pos && gate_pos < print_pos,
            "recovery proof structure out of order:\n{script}"
        );
        assert!(script.contains("exit_mesh_ip='100.64.0.1'"), "{script}");
        assert_eq!(WINDOW_PROBE_LABEL, "window");
        assert_eq!(WINDOW_PROBE_INTERVAL_SECS, "0.5");
    }

    /// lenovo-lab-1004: the reorder window probe pinged every 0.5 s, so no
    /// two replies were ever in flight together and reordering could not be
    /// observed. The rendered reorder probe must send faster than the netem
    /// jitter it is meant to observe. MUTANT: restore the 0.5 s interval for
    /// reorder and this fails.
    #[test]
    fn the_reorder_window_probe_sends_faster_than_the_netem_jitter() {
        let config = parse(&["--dry-run", "--impairment-secs", "20"]).expect("config");
        let paths = guard_paths(&config);
        let script = render_guard_start_script(&paths, "reorder", "100.64.0.1", 20)
            .expect("start script renders");
        let window = &script[script
            .find("RUSTYNET_CHAOS_WINDOW_PROBE_EOF")
            .expect("window probe heredoc")..];
        let interval: f64 = window
            .split_whitespace()
            .skip_while(|token| *token != "-i")
            .nth(1)
            .expect("window probe has -i")
            .parse()
            .expect("numeric interval");
        assert!(
            interval * 1000.0 <= 100.0,
            "reorder probe interval {interval}s cannot observe reordering under a 100 ms jitter"
        );
        // It still covers the whole 20 s window.
        let count: f64 = window
            .split_whitespace()
            .skip_while(|token| *token != "-c")
            .nth(1)
            .expect("window probe has -c")
            .parse()
            .expect("numeric count");
        assert!(
            count * interval >= 20.0,
            "count {count} x {interval}s < 20 s"
        );
        // Other families keep their window plan.
        let loss = render_guard_start_script(&paths, "loss", "100.64.0.1", 20).expect("loss");
        let loss_window = &loss[loss
            .find("RUSTYNET_CHAOS_WINDOW_PROBE_EOF")
            .expect("heredoc")..];
        assert!(loss_window.contains(" -i 0.5 "), "{loss_window}");
    }

    #[test]
    fn the_reorder_plan_interval_is_below_the_netem_jitter_and_within_bounds() {
        for secs in [5_u64, 20, 60] {
            let (count, interval, total) = window_probe_plan("reorder", secs);
            let interval: f64 = interval.parse().expect("numeric");
            assert!(interval * 1000.0 <= REORDER_NETEM_JITTER_MS as f64);
            assert!((1..=600).contains(&count));
            assert!(f64::from(total) > f64::from(count) * interval + 5.0);
        }
    }

    /// lenovo-lab-1004: the recovery poller broke at the first status with
    /// all peers live and printed it, while the verdict also needs a live
    /// handshake at/after the fault start; for a fault that keeps the
    /// session up that status never has one, so the mesh read as "not
    /// converged". Run the rendered poll loop under /bin/sh against a fake
    /// status source: it must keep polling past a pre-start handshake and
    /// stop on the first status that satisfies the verdict. MUTANT: drop the
    /// handshake clause from the break condition and the printed status
    /// carries the pre-start handshake.
    #[test]
    fn the_recovery_poller_waits_for_a_handshake_after_the_fault_start() {
        let script = dry_run_script("reorder", 1420);
        let loop_start = script
            .find("daemon_recovered=false\nmesh_status_line=\"\"")
            .expect("poll loop start");
        let loop_end = script[loop_start..]
            .find("printf 'daemon_recovered=%s\\n' \"$daemon_recovered\"")
            .expect("poll loop end")
            + loop_start;
        let poll_loop = &script[loop_start..loop_end];
        let dir = tempfile::tempdir().expect("tempdir");
        let counter = dir.path().join("n");
        // The loop only polls while the daemon socket exists.
        let socket = dir.path().join("rustynetd.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind socket");
        let fake_bin = dir.path().join("fake-status");
        // 1st and 2nd status: all peers live, newest handshake 1000 s BEFORE
        // the fault start; 3rd: a handshake after it.
        std::fs::write(
            &fake_bin,
            format!(
                "#!/bin/sh\nn=$(cat {c} 2>/dev/null || echo 0); n=$((n+1)); echo $n > {c}\nif [ $n -lt 3 ]; then hs=$(( $(date +%s) - 1000 )); tag=pre; else hs=$(( $(date +%s) - 1 )); tag=post; fi\necho \"managed_peer_endpoints=a/1.2.3.4:1+b/1.2.3.5:1 path_live_peer_count=2 path_latest_live_handshake_unix=$hs tag=$tag\"\n",
                c = counter.display()
            ),
        )
        .expect("write fake");
        let shell = format!(
            "set -eu\nservice=x\nsocket_path={sock}\nstart_unix=$(( $(date +%s) - 5 ))\ndeadline=120\nsystemctl() {{ return 0; }}\nsleep() {{ :; }}\n{body}\nprintf 'polls=%s\\n' \"$(cat {c})\"\nprintf 'final=%s\\n' \"$status_line\"\n",
            sock = socket.display(),
            body = poll_loop.replace(
                &shell_quote(REMOTE_RUSTYNET_BIN),
                &format!("sh {}", fake_bin.display())
            ),
            c = counter.display()
        );
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&shell)
            .output()
            .expect("run /bin/sh");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("polls=3"),
            "must poll past pre-start handshakes: {stdout}"
        );
        assert!(
            stdout.contains("tag=post"),
            "the printed status must carry the post-start handshake: {stdout}"
        );
    }

    /// lenovo-lab-1004: the client's asym window probe straddled the
    /// window edges (7 of 46 received) against a <=10 percent gate. The gate
    /// now judges the exit-side probe that runs strictly inside the window.
    /// PASS path: aligned probe dead, pre-fault control alive. FAIL paths:
    /// in-window replies (fault did not hold), or a dead pre-fault control
    /// (a dead in-window probe would prove nothing). MUTANT: judge the
    /// client window again, or drop the pre-fault control, and one fails.
    #[test]
    fn asym_is_judged_on_the_aligned_exit_probe_with_a_live_pre_fault_control() {
        let client = pass_client_output_with_pct("window_received_pct=15.0");
        let pass = exit_output_for("asym");
        let observation = ImpairmentStageObservation::parse(&pass, &client).expect("parses");
        assert_eq!(observation.failed_criteria("asym", 90), Vec::<&str>::new());
        let leaky = pass.replacen(
            "exit_window_received_pct=0",
            "exit_window_received_pct=40",
            1,
        );
        let observation = ImpairmentStageObservation::parse(&leaky, &client).expect("parses");
        assert_eq!(
            observation.failed_criteria("asym", 90),
            vec!["exit_window_received_pct<=10"]
        );
        let dead_control = pass.replacen("exit_pre_received_pct=100", "exit_pre_received_pct=0", 1);
        let observation =
            ImpairmentStageObservation::parse(&dead_control, &client).expect("parses");
        assert_eq!(
            observation.failed_criteria("asym", 90),
            vec!["exit_pre_received_pct>=80"]
        );
    }

    /// lenovo-lab-1004 mtu_blackhole: the client's large probe started
    /// before the rule landed (3 of 40 received). PASS: the in-window exit
    /// large probe fully blackholed, small flowing, pre-fault large alive.
    /// FAIL: any in-window large reply, or a pre-fault large that never
    /// crossed (blackhole from something else).
    #[test]
    fn mtu_blackhole_is_judged_on_the_aligned_exit_probes() {
        let client = client_output_for("mtu_blackhole").replacen(
            "large_received_pct=0",
            "large_received_pct=7",
            1,
        );
        let pass = exit_output_for("mtu_blackhole");
        let observation = ImpairmentStageObservation::parse(&pass, &client).expect("parses");
        assert_eq!(
            observation.failed_criteria("mtu_blackhole", 90),
            Vec::<&str>::new()
        );
        let leaky = pass.replacen("exit_large_received_pct=0", "exit_large_received_pct=5", 1);
        let observation = ImpairmentStageObservation::parse(&leaky, &client).expect("parses");
        assert_eq!(
            observation.failed_criteria("mtu_blackhole", 90),
            vec!["exit_large_received_pct==0"]
        );
        let no_large_ever = pass.replacen(
            "exit_pre_large_received_pct=100",
            "exit_pre_large_received_pct=0",
            1,
        );
        let observation =
            ImpairmentStageObservation::parse(&no_large_ever, &client).expect("parses");
        assert_eq!(
            observation.failed_criteria("mtu_blackhole", 90),
            vec!["exit_pre_large_received_pct>=80"]
        );
    }

    /// The exit-side in-window probes start only after the nft table is
    /// installed, the pre-fault controls run before it, and the window probe
    /// is sized to finish before the table is removed.
    #[test]
    fn exit_window_probes_run_inside_the_nft_window() {
        for (profile, out, pre, window) in [
            ("asym", "nft.out", "exit-pre.sh", "exit-window.sh"),
            (
                "mtu_blackhole",
                "mtu.out",
                "exit-pre-large.sh",
                "exit-large.sh",
            ),
        ] {
            let script = dry_run_script_asym(profile, 1420, false);
            let branch = &script[script.find(&format!("  {profile})")).expect("branch")..];
            let pre_run = branch
                .find(&format!("sh \"$work_dir/{pre}\""))
                .expect("pre run");
            let table_launch = branch.find("-table.sh\" >").expect("table launch");
            let installed_wait = branch
                .find(&format!(
                    "until grep -q '^nft_table_present=true$' \"$work_dir/{out}\""
                ))
                .expect("install wait");
            let window_run = branch
                .find(&format!("sh \"$work_dir/{window}\""))
                .expect("window run");
            assert!(
                pre_run < table_launch,
                "{profile}: pre-fault control after the fault"
            );
            assert!(
                table_launch < installed_wait && installed_wait < window_run,
                "{profile}"
            );
        }
        for secs in [6_u64, 20, 60] {
            let count = u64::from(exit_window_probe_count(secs));
            // count * 0.5 s of sends + the last 1 s reply wait <= window - 2 s.
            assert!(count / 2 + 1 + 2 <= secs.max(6), "{secs}: {count}");
        }
    }

    #[test]
    fn guard_start_script_spawns_window_probe_from_heredoc() {
        let config =
            parse(&["--dry-run", "--impairment-secs", "20"]).expect("dry-run config should parse");
        let paths = guard_paths(&config);
        // Render exactly what start() appends: SUP guard start + heredoc
        // probe drop + detached sh run. start() itself needs live hosts, so
        // the composition is verified piecewise here.
        let start_script = render_client_traffic_guard_start_sh(&paths);
        assert!(start_script.contains("capture_provenance=client_underlay_icmp_guard"));
        assert!(start_script.contains("tcpdump_ready"));
        let count = config.impairment_secs * 2 + 6;
        let total = (count / 2 + 15).min(240) as u64;
        let spec_probe = ClientProbeSpec {
            label: WINDOW_PROBE_LABEL.to_owned(),
            target: "100.64.0.1".to_owned(),
            count: count as u32,
            interval_secs: WINDOW_PROBE_INTERVAL_SECS.to_owned(),
            size_bytes: WINDOW_PROBE_SIZE_BYTES,
            dont_fragment: false,
            per_ping_timeout_secs: WINDOW_PROBE_PER_PING_TIMEOUT_SECS,
            total_timeout_secs: total as u32,
        };
        let probe = render_client_probe_sh(&spec_probe).expect("probe should render");
        assert!(probe.contains("window_sent="), "{probe}");
        assert!(probe.contains("window_inversions="), "{probe}");
        let heredoc = format!(
            "cat > '{WINDOW_PROBE_SCRIPT_FILE}' <<'RUSTYNET_CHAOS_WINDOW_PROBE_EOF'\n{probe}\nRUSTYNET_CHAOS_WINDOW_PROBE_EOF\n"
        );
        assert!(heredoc.contains("window_received_pct="), "{heredoc}");
    }
}
