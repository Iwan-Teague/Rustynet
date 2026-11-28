#![allow(clippy::result_large_err)]

//! Live Linux `blind_exit` dataplane verifier.
//!
//! This check is intentionally narrower than a packet-path lab: it captures the
//! guest's live `nft list ruleset` via argv-only execution, then runs the same
//! hardened evaluator used by the daemon's Linux blind-exit dataplane module.
//! It must not pass from generated plans or dry-run text.

use crate::linux_blind_exit::{LinuxBlindExitConfig, evaluate_linux_blind_exit_ruleset};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::process::Command;

pub const DEFAULT_BLIND_EXIT_TUNNEL_IFACE: &str = "rustynet0";
pub const DEFAULT_BLIND_EXIT_MESH_CIDR: &str = "100.64.0.0/10";
/// RN-20 follow-up: the default is an absolute system path, never a bare
/// `PATH`-resolved name. Overrides must still pass the full validation
/// gauntlet at the spawn site (`capture_nft_ruleset`).
pub const DEFAULT_NFT_PATH: &str = "/usr/sbin/nft";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxBlindExitDataplaneOptions {
    pub tunnel_iface: String,
    pub egress_iface: Option<String>,
    pub mesh_cidr: String,
    pub nft_path: String,
}

impl Default for LinuxBlindExitDataplaneOptions {
    fn default() -> Self {
        Self {
            tunnel_iface: DEFAULT_BLIND_EXIT_TUNNEL_IFACE.to_owned(),
            egress_iface: None,
            mesh_cidr: DEFAULT_BLIND_EXIT_MESH_CIDR.to_owned(),
            nft_path: DEFAULT_NFT_PATH.to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxBlindExitDataplaneSubcheck {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxBlindExitDataplaneSnapshot {
    pub ruleset_source: String,
    pub host_observable: bool,
    pub tunnel_iface: String,
    pub egress_iface: String,
    pub mesh_cidr: String,
    pub ruleset_byte_len: usize,
    pub ruleset_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxBlindExitDataplaneReport {
    pub schema_version: u32,
    pub stage: String,
    pub overall_ok: bool,
    pub snapshot: LinuxBlindExitDataplaneSnapshot,
    pub subchecks: Vec<LinuxBlindExitDataplaneSubcheck>,
    pub drift_reasons: Vec<String>,
}

pub fn collect_linux_blind_exit_dataplane_report(
    options: LinuxBlindExitDataplaneOptions,
) -> LinuxBlindExitDataplaneReport {
    if std::env::consts::OS != "linux" {
        return build_unobservable_report(
            options,
            "",
            "linux-blind-exit-dataplane-check requires a Linux host",
        );
    }

    let egress_iface = match options.egress_iface.clone() {
        Some(iface) => iface,
        None => match detect_default_egress_iface() {
            Ok(iface) => iface,
            Err(err) => return build_unobservable_report(options, "", err.as_str()),
        },
    };
    let config = match LinuxBlindExitConfig::new(
        options.tunnel_iface.as_str(),
        egress_iface.as_str(),
        options.mesh_cidr.as_str(),
    ) {
        Ok(config) => config,
        Err(err) => {
            let snapshot = LinuxBlindExitDataplaneSnapshot {
                ruleset_source: "config validation".to_owned(),
                host_observable: false,
                tunnel_iface: options.tunnel_iface,
                egress_iface,
                mesh_cidr: options.mesh_cidr,
                ruleset_byte_len: 0,
                ruleset_sha256: String::new(),
            };
            return build_report(snapshot, vec![err]);
        }
    };

    let ruleset = match capture_nft_ruleset(options.nft_path.as_str()) {
        Ok(ruleset) => ruleset,
        Err(err) => {
            return build_unobservable_report(
                LinuxBlindExitDataplaneOptions {
                    tunnel_iface: config.tunnel_interface.clone(),
                    egress_iface: Some(config.egress_interface.clone()),
                    mesh_cidr: config.mesh_cidr.clone(),
                    nft_path: options.nft_path,
                },
                "",
                err.as_str(),
            );
        }
    };
    build_linux_blind_exit_dataplane_report_from_ruleset("nft list ruleset", &ruleset, &config)
}

pub fn build_linux_blind_exit_dataplane_report_from_ruleset(
    ruleset_source: &str,
    ruleset: &str,
    config: &LinuxBlindExitConfig,
) -> LinuxBlindExitDataplaneReport {
    let mut reasons = Vec::new();
    if ruleset.trim().is_empty() {
        reasons.push("live nft ruleset capture was empty".to_owned());
    }
    reasons.extend(evaluate_linux_blind_exit_ruleset(ruleset, config));
    let snapshot = LinuxBlindExitDataplaneSnapshot {
        ruleset_source: ruleset_source.to_owned(),
        host_observable: true,
        tunnel_iface: config.tunnel_interface.clone(),
        egress_iface: config.egress_interface.clone(),
        mesh_cidr: config.mesh_cidr.clone(),
        ruleset_byte_len: ruleset.len(),
        ruleset_sha256: sha256_hex(ruleset.as_bytes()),
    };
    build_report(snapshot, reasons)
}

fn build_unobservable_report(
    options: LinuxBlindExitDataplaneOptions,
    egress_iface: &str,
    reason: &str,
) -> LinuxBlindExitDataplaneReport {
    let snapshot = LinuxBlindExitDataplaneSnapshot {
        ruleset_source: "nft list ruleset".to_owned(),
        host_observable: false,
        tunnel_iface: options.tunnel_iface,
        egress_iface: options
            .egress_iface
            .unwrap_or_else(|| egress_iface.to_owned()),
        mesh_cidr: options.mesh_cidr,
        ruleset_byte_len: 0,
        ruleset_sha256: String::new(),
    };
    build_report(snapshot, vec![reason.to_owned()])
}

fn build_report(
    snapshot: LinuxBlindExitDataplaneSnapshot,
    drift_reasons: Vec<String>,
) -> LinuxBlindExitDataplaneReport {
    let subchecks = build_subchecks(&snapshot, &drift_reasons);
    LinuxBlindExitDataplaneReport {
        schema_version: 1,
        stage: "linux_blind_exit_dataplane".to_owned(),
        overall_ok: snapshot.host_observable && drift_reasons.is_empty(),
        snapshot,
        subchecks,
        drift_reasons,
    }
}

fn build_subchecks(
    snapshot: &LinuxBlindExitDataplaneSnapshot,
    drift_reasons: &[String],
) -> Vec<LinuxBlindExitDataplaneSubcheck> {
    let captured = snapshot.host_observable && snapshot.ruleset_byte_len > 0;
    let no_reason_contains = |needle: &str| {
        !drift_reasons
            .iter()
            .any(|reason| reason.to_ascii_lowercase().contains(needle))
    };
    vec![
        subcheck(
            "live_nft_ruleset_captured",
            captured,
            format!(
                "source={} bytes={} sha256={}",
                snapshot.ruleset_source, snapshot.ruleset_byte_len, snapshot.ruleset_sha256
            ),
        ),
        subcheck(
            "mesh_scoped_forward_allow",
            captured && no_reason_contains("missing mesh-scoped"),
            format!(
                "iifname={} oifname={} saddr={}",
                snapshot.tunnel_iface, snapshot.egress_iface, snapshot.mesh_cidr
            ),
        ),
        subcheck(
            "no_nat_translation",
            captured && no_reason_contains("must not contain nat"),
            "masquerade/snat/dnat absent from evaluated ruleset".to_owned(),
        ),
        subcheck(
            "no_unrestricted_forward",
            captured && no_reason_contains("unrestricted"),
            "regular-exit tunnel-to-egress allow absent".to_owned(),
        ),
        subcheck(
            "no_own_egress_allow",
            captured && no_reason_contains("own-egress"),
            "regular-exit local-origin egress allow absent".to_owned(),
        ),
    ]
}

fn subcheck(name: &str, passed: bool, detail: String) -> LinuxBlindExitDataplaneSubcheck {
    LinuxBlindExitDataplaneSubcheck {
        name: name.to_owned(),
        status: if passed { "pass" } else { "fail" }.to_owned(),
        detail,
    }
}

/// RN-20 follow-up (item 3): resolve the nft binary for the dataplane
/// capture. The shipped default is one fixed path, which a usr-merge distro
/// that keeps nft only under `/sbin` or `/usr/bin` never satisfies, so the
/// default resolves through the enum's validated nft candidate table. An
/// override is validated as the exact path given, never widened to the table.
#[cfg(target_os = "linux")]
fn resolve_dataplane_nft(nft_path: &str) -> Result<std::path::PathBuf, String> {
    resolve_dataplane_nft_with(nft_path, || {
        crate::privileged_helper::PrivilegedCommandProgram::Nft.resolve_binary()
    })
}

#[cfg(target_os = "linux")]
fn resolve_dataplane_nft_with(
    nft_path: &str,
    resolve_default: impl FnOnce() -> Result<std::path::PathBuf, String>,
) -> Result<std::path::PathBuf, String> {
    if nft_path == DEFAULT_NFT_PATH {
        return resolve_default();
    }
    crate::binary_validation::validate_privileged_program_binary(
        std::path::Path::new(nft_path),
        "nft",
    )
}

// RN-20 follow-up: the spawn site is Linux-only (the caller already returns
// an unobservable report on any other OS), so the validated resolver use is
// gated to Linux and a not(linux) stub keeps every target compiling.
#[cfg(target_os = "linux")]
fn capture_nft_ruleset(nft_path: &str) -> Result<String, String> {
    // RN-20 follow-up: `nft_path` used to be spawned raw (the shipped default
    // was even the bare name `nft`, a `PATH` lookup an unprivileged user can
    // shadow). Every path — the absolute default and any override — now runs
    // the shared validation gauntlet before anything spawns, so a relative
    // or tampered candidate fails closed here.
    let resolved = resolve_dataplane_nft(nft_path)
        .map_err(|err| format!("nft binary rejected for the dataplane check: {err}"))?;
    ensure_argv_token("nft path", nft_path)?;
    let output = Command::new(&resolved)
        .args(["list", "ruleset"])
        .output()
        .map_err(|err| format!("execute `{nft_path} list ruleset` failed: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let detail = if stderr.is_empty() {
            format!("status {}", output.status)
        } else {
            stderr
        };
        return Err(format!("`{nft_path} list ruleset` failed: {detail}"));
    }
    String::from_utf8(output.stdout)
        .map_err(|err| format!("`{nft_path} list ruleset` returned non-UTF-8 output: {err}"))
}

#[cfg(not(target_os = "linux"))]
fn capture_nft_ruleset(_nft_path: &str) -> Result<String, String> {
    Err("linux-blind-exit-dataplane-check requires a Linux host".to_owned())
}

#[cfg(target_os = "linux")]
fn detect_default_egress_iface() -> Result<String, String> {
    // RN-20 follow-up: `ip` was spawned by bare name (a `PATH` lookup an
    // unprivileged user can shadow); it now resolves through the shared
    // validated candidate table.
    let ip = crate::privileged_helper::PrivilegedCommandProgram::Ip
        .resolve_binary()
        .map_err(|err| format!("resolve ip for the blind-exit dataplane check failed: {err}"))?;
    let output = Command::new(&ip)
        .args(["-o", "-4", "route", "show", "default"])
        .output()
        .map_err(|err| format!("detect default egress interface failed: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "`{} -o -4 route show default` failed with status {}",
            ip.display(),
            output.status
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|err| format!("default-route output was non-UTF-8: {err}"))?;
    parse_default_route_iface(stdout.as_str())
}

#[cfg(not(target_os = "linux"))]
fn detect_default_egress_iface() -> Result<String, String> {
    Err("linux-blind-exit-dataplane-check requires a Linux host".to_owned())
}

/// Linux-only parser for `ip -o -4 route show default` output (the spawn
/// above is Linux-only; the stub keeps non-Linux targets compiling).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_default_route_iface(output: &str) -> Result<String, String> {
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        while let Some(part) = parts.next() {
            if part == "dev" {
                let iface = parts
                    .next()
                    .ok_or_else(|| "default route contains `dev` without interface".to_owned())?;
                ensure_argv_token("default egress interface", iface)?;
                return Ok(iface.to_owned());
            }
        }
    }
    Err("default egress interface not found in `ip route show default` output".to_owned())
}

fn ensure_argv_token(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("{label} contains a control character"));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    // RN-20 follow-up (qwen4 review MEDIUM-1): this module shipped bare-name
    // defaults (`nft_path: "nft"`, and `ip` spawned by bare name), invisible
    // to bare-literal greps because the names lived in constants and
    // variables. The production half must resolve/validate every spawn.
    #[test]
    fn dataplane_spawns_only_validated_absolute_binaries() {
        let source = include_str!("linux_blind_exit_dataplane.rs");
        let production = source
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or_default();
        assert!(
            DEFAULT_NFT_PATH.starts_with('/'),
            "the shipped nft default must be an absolute path, got {DEFAULT_NFT_PATH}"
        );
        let bare_nft = ["Command::new(", "\"nft\")"].concat();
        let bare_ip = ["Command::new(", "\"ip\")"].concat();
        assert!(
            !production.contains(bare_nft.as_str()),
            "the dataplane check must never spawn a PATH-resolved nft"
        );
        assert!(
            !production.contains(bare_ip.as_str()),
            "the dataplane check must never spawn a PATH-resolved ip"
        );
        assert!(
            !production.contains("Command::new(nft_path)"),
            "a raw nft_path must never reach a spawn; it must pass the \
             validation gauntlet first"
        );
        assert_eq!(
            production.matches("Command::new(&resolved)").count(),
            1,
            "nft must spawn the validated resolved variable exactly once"
        );
        assert_eq!(
            production.matches("Command::new(&ip)").count(),
            1,
            "ip must spawn the validated resolved variable exactly once"
        );
        assert!(
            production.contains("validate_privileged_program_binary"),
            "nft_path overrides must pass the shared validation gauntlet"
        );
        // X53(b) lesson: the resolver feeding the spawn must be the RIGHT
        // one — a cross-wired Nft resolver would still leave every count
        // above green because the spawn variable keeps its name. Compare on
        // whitespace-stripped text so line wrapping cannot hide a match.
        let compact: String = production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(str::split_whitespace)
            .collect();
        let ip_resolve = ["PrivilegedCommandProgram::Ip", ".resolve_binary()"].concat();
        assert!(
            compact.contains(ip_resolve.as_str()),
            "the egress probe must resolve ip through the validated Ip candidate table"
        );
        // RN-20 follow-up (item 3): the shipped default is one fixed path, so
        // it now resolves through the enum's nft candidate table (usr-merge
        // fallback); an override is still validated as the exact path given.
        let nft_resolve = ["PrivilegedCommandProgram::Nft", ".resolve_binary()"].concat();
        assert!(
            compact.contains(nft_resolve.as_str()),
            "the default nft path must resolve through the validated Nft candidate table"
        );
        let default_only = "if nft_path == DEFAULT_NFT_PATH {".replace(' ', "");
        assert!(
            compact.contains(default_only.as_str()),
            "only the shipped default may use the candidate table; an override \
             is validated as the exact path given"
        );
        assert_eq!(
            production.matches("Command::new(").count(),
            2,
            "the dataplane production half spawns exactly nft and ip"
        );
    }

    // RN-20 follow-up (item 3): the default nft path goes through the enum's
    // candidate table, so a table resolver's answer (or refusal) is the
    // dataplane's answer — the fixed default path is never used as a fallback.
    #[cfg(target_os = "linux")]
    #[test]
    fn default_nft_path_takes_the_candidate_table_answer_verbatim() {
        let system_sh = std::fs::canonicalize("/bin/sh").expect("/bin/sh exists");
        assert_eq!(
            resolve_dataplane_nft_with(DEFAULT_NFT_PATH, || Ok(system_sh.clone())),
            Ok(system_sh.clone()),
            "the shipped default must resolve through the candidate table"
        );
        assert_eq!(
            resolve_dataplane_nft_with(DEFAULT_NFT_PATH, || {
                Err("nft table exhausted".to_owned())
            }),
            Err("nft table exhausted".to_owned()),
            "a table refusal must propagate; the fixed default is no fallback"
        );
    }

    // RN-20 follow-up (item 3): an override is validated as the exact path
    // given. It never borrows the candidate table's answer, and the table is
    // never consulted for it.
    #[cfg(target_os = "linux")]
    #[test]
    fn nft_path_override_is_validated_as_given_and_never_widened() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let system_sh = std::fs::canonicalize("/bin/sh").expect("/bin/sh exists");
        assert_eq!(
            resolve_dataplane_nft_with("/bin/sh", || {
                Err("the candidate table must not be consulted for an override".to_owned())
            }),
            Ok(system_sh.clone()),
            "an override names the binary; it is not widened to the table"
        );
        for relative in ["./nft", "nft", "", "../usr/sbin/nft"] {
            let err = resolve_dataplane_nft_with(relative, || Ok(system_sh.clone()))
                .expect_err("a relative override must be refused");
            assert!(
                err.contains("must be absolute"),
                "relative override {relative:?} must hit the absolute-path rule, got: {err}"
            );
        }
        // A runner-planted executable offered as the override. The owner rule
        // is decided from the REAL uid of the created file: owned by a
        // non-root runner it must be refused as non-root-owned. A root-owned
        // fixture is legitimately valid for root (the file is clean), so
        // there the only possible refusal is the ancestor rule; accept
        // either and assert the reason when it does refuse.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after the unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rustynet-dataplane-nft-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let planted = dir.join("nft");
        std::fs::copy("/bin/sh", &planted).expect("plant a copy of /bin/sh");
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o755))
            .expect("make the planted copy executable");
        let override_path = planted.to_str().expect("utf-8 scratch path");
        let result = resolve_dataplane_nft_with(override_path, || Ok(system_sh.clone()));
        // A planted override WITHOUT an exec bit must be refused by the
        // exec-bit rule on EVERY runner, root included (that rule fires before
        // the owner and ancestor rules). This is the assertion a validator
        // stub that answers Ok cannot pass, whatever uid the runner has.
        let dormant = dir.join("nft-without-exec-bit");
        std::fs::copy("/bin/sh", &dormant).expect("plant a non-executable copy of /bin/sh");
        std::fs::set_permissions(&dormant, std::fs::Permissions::from_mode(0o600))
            .expect("make the planted copy non-executable");
        let dormant_path = dormant.to_str().expect("utf-8 scratch path");
        let dormant_err = resolve_dataplane_nft_with(dormant_path, || Ok(system_sh.clone()))
            .expect_err("an override without an exec bit must be refused on every runner");
        assert!(
            dormant_err.contains("not executable"),
            "the exec-bit rule must refuse a non-executable override, got: {dormant_err}"
        );
        assert!(
            !dormant_err.contains("root-owned") && !dormant_err.contains("ancestor"),
            "the exec-bit rule fires before the owner and ancestor rules, got: {dormant_err}"
        );
        let uid = std::fs::metadata(&planted).expect("planted metadata").uid();
        // The fixture is spent: remove it on EVERY path below, the root
        // branch's early return included, so repeated runs never leave
        // planted executables behind under TMPDIR (review finding F2).
        std::fs::remove_dir_all(&dir).expect("scratch dir removed");
        if uid == 0 {
            if let Err(err) = result {
                assert!(
                    err.contains("ancestor"),
                    "a root-owned clean fixture may only be refused by the ancestor rule, got: {err}"
                );
            }
            return;
        }
        let err = result.expect_err("a non-root-owned override must be refused");
        assert!(
            err.contains("must be root-owned"),
            "a non-root-owned override must be refused by the owner rule, got: {err}"
        );
    }

    // RN-20 follow-up (item 3): with the real resolver, the default resolves
    // to exactly what the shared nft table resolves to.
    #[cfg(target_os = "linux")]
    #[test]
    fn default_nft_path_resolves_exactly_like_the_shared_nft_table() {
        let via_enum = crate::privileged_helper::PrivilegedCommandProgram::Nft.resolve_binary();
        if let Err(err) = via_enum.as_ref() {
            eprintln!("skipping: no validated system nft on this host: {err}");
            return;
        }
        assert_eq!(
            resolve_dataplane_nft(DEFAULT_NFT_PATH),
            via_enum,
            "the shipped default must resolve exactly like the shared nft table"
        );
    }

    // RN-20 follow-up (item 3): end to end, the capture spawns the binary
    // the shared table resolved (differential against a direct spawn of it).
    #[cfg(target_os = "linux")]
    #[test]
    fn dataplane_nft_capture_runs_the_resolved_system_nft() {
        let nft = crate::privileged_helper::PrivilegedCommandProgram::Nft.resolve_binary();
        let nft = match nft {
            Ok(nft) => nft,
            Err(err) => {
                eprintln!("skipping: no validated system nft on this host: {err}");
                return;
            }
        };
        let direct = Command::new(&nft)
            .args(["list", "ruleset"])
            .output()
            .expect("spawn the resolved nft");
        let stdout = String::from_utf8(direct.stdout.clone()).expect("nft stdout is utf-8");
        let captured = capture_nft_ruleset(DEFAULT_NFT_PATH);
        if direct.status.success() {
            assert_eq!(
                captured,
                Ok(stdout),
                "the capture must return the resolved nft's output"
            );
        } else {
            let err = captured.expect_err("a failing nft must fail the capture");
            assert!(
                err.contains("list ruleset` failed"),
                "the capture must report the resolved nft's failure, got: {err}"
            );
        }
    }

    // RN-20 follow-up (item 5): the capture must report the VALIDATOR's
    // refusal, on every runner. A relative override is refused by the
    // absolute-path rule, and a planted override without an exec bit by the
    // exec-bit rule, both before any spawn; neither refusal may be replaced
    // by a fallback to the configured path.
    #[cfg(target_os = "linux")]
    #[test]
    fn dataplane_capture_reports_the_validator_refusal_for_an_override() {
        use std::os::unix::fs::PermissionsExt;

        let relative = capture_nft_ruleset("./nft")
            .expect_err("a relative override must be refused before any spawn");
        assert!(
            relative.starts_with(
                "nft binary rejected for the dataplane check: nft binary path must be absolute"
            ),
            "a relative override must hit the absolute-path rule, got: {relative}"
        );

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after the unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rustynet-dataplane-dormant-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let dormant = dir.join("nft");
        std::fs::copy("/bin/sh", &dormant).expect("plant a non-executable copy of /bin/sh");
        std::fs::set_permissions(&dormant, std::fs::Permissions::from_mode(0o600))
            .expect("make the planted copy non-executable");
        let dormant_path = dormant.to_str().expect("utf-8 scratch path").to_owned();
        let captured = capture_nft_ruleset(dormant_path.as_str());
        std::fs::remove_dir_all(&dir).expect("scratch dir removed");
        let err =
            captured.expect_err("an override without an exec bit must be refused before any spawn");
        assert!(
            err.starts_with("nft binary rejected for the dataplane check: ")
                && err.contains("not executable"),
            "the capture must report the validator's exec-bit refusal, got: {err}"
        );
    }

    /// RN-20 follow-up (item 5): source pin. No production statement of this
    /// file may turn a resolver answer into a fallback path, and the only
    /// absolute system path in production code is the reviewed default.
    #[test]
    fn dataplane_never_maps_a_resolver_answer_to_a_fallback_path() {
        let production = include_str!("linux_blind_exit_dataplane.rs")
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or_default();
        let code: Vec<&str> = production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        for fallback in [".or_else(", "PathBuf::from("] {
            assert!(
                !code.iter().any(|line| line.contains(fallback)),
                "the production half must not contain the fallback construct {fallback:?}"
            );
        }
        let usr_bin: Vec<&str> = code
            .iter()
            .copied()
            .filter(|line| line.contains("/usr/bin/"))
            .collect();
        assert!(
            usr_bin.is_empty(),
            "no /usr/bin path belongs in the dataplane production code: {usr_bin:?}"
        );
        for line in code.iter().filter(|line| line.contains("/sbin/")) {
            assert!(
                line.contains("DEFAULT_NFT_PATH"),
                "the only /sbin path in the dataplane production code is the reviewed default: {line}"
            );
        }
    }

    fn cfg() -> LinuxBlindExitConfig {
        LinuxBlindExitConfig::new("rustynet0", "enp0s1", "100.64.0.0/10").unwrap()
    }

    #[test]
    fn report_accepts_live_hardened_ruleset_shape() {
        let ruleset = r#"
table inet rustynet_g1 {
 chain forward {
  ct state established,related accept
  iifname "rustynet0" oifname "enp0s1" ip saddr 100.64.0.0/10 accept
 }
}
"#;
        let report =
            build_linux_blind_exit_dataplane_report_from_ruleset("test ruleset", ruleset, &cfg());
        assert!(report.overall_ok, "{report:?}");
        assert!(report.drift_reasons.is_empty());
        assert!(
            report
                .subchecks
                .iter()
                .all(|subcheck| subcheck.status == "pass")
        );
    }

    #[test]
    fn report_rejects_regular_exit_nat_and_unrestricted_forward() {
        let ruleset = r#"
table inet rustynet_g1 {
 chain forward {
  iifname "rustynet0" oifname "enp0s1" accept
  oifname "enp0s1" accept
 }
}
table ip rustynet_nat_g1 {
 chain postrouting {
  oifname "enp0s1" masquerade
 }
}
"#;
        let report =
            build_linux_blind_exit_dataplane_report_from_ruleset("test ruleset", ruleset, &cfg());
        assert!(!report.overall_ok);
        assert!(report.drift_reasons.iter().any(|r| r.contains("NAT")));
        assert!(
            report
                .drift_reasons
                .iter()
                .any(|r| r.contains("unrestricted"))
        );
        assert!(
            report
                .drift_reasons
                .iter()
                .any(|r| r.contains("own-egress"))
        );
    }

    #[test]
    fn parse_default_route_iface_extracts_dev_value() {
        let iface = parse_default_route_iface("default via 192.168.64.1 dev enp0s1 proto dhcp\n")
            .expect("iface");
        assert_eq!(iface, "enp0s1");
    }
}
