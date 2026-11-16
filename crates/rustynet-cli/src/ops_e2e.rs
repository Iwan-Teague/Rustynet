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

#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use std::time::Duration;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(not(windows))]
use nix::unistd::Uid;
use rand::{TryRngCore, rngs::OsRng};
use rustynet_control::roles::{RoleCapability, role_capability_csv};
use rustynet_control::{
    AutoTunnelBundleRequest, ControlPlaneCore, DnsRecordRequest, DnsRecordType, DnsTargetAddrKind,
    EndpointHintBundleRequest, EndpointHintCandidate, EndpointHintCandidateType,
    MAX_RELAY_SESSION_TOKEN_TTL_SECS, NodeMetadata, RelaySessionTokenRequest,
    SignedDnsZoneBundleRequest, SignedTraversalCoordinationRecord, TraversalCoordinationRecord,
    relay_session_token_to_wire,
};
use rustynet_policy::{PolicyRule, PolicySet, Protocol, RuleAction};
use zeroize::Zeroize;

use crate::{env_file::format_env_assignment, secret_material::unix_now};

const MEMBERSHIP_STATE_OWNER: &str = "rustynetd";
const MEMBERSHIP_STATE_GROUP: &str = "rustynetd";
const MEMBERSHIP_STATE_MODE: &str = "0600";
const MEMBERSHIP_STATE_OWNER_GROUP: &str = "rustynetd:rustynetd";

/// MAC-D9: the gid-0 group NAME differs by Unix platform — `wheel` on macOS,
/// `root` on Linux. BSD chown on macOS rejects `root:root` with
/// "chown: root: illegal group name", which failed `membership_init` on the
/// macOS exit cell. Every chown/install that targets the root GROUP on a
/// Unix guest must go through this helper instead of a literal `root:root`.
///
/// (Ownership of the membership snapshot/log/watermark remains root-owned
/// with the gid-0 group here: the CLI runs as root at mutation time and the
/// daemon takes the files back via the daemon-group fixture afterwards —
/// see `set_membership_state_permissions_for`.)
fn root_owner_group() -> String {
    if cfg!(target_os = "macos") {
        "root:wheel".to_owned()
    } else {
        "root:root".to_owned()
    }
}

fn fill_os_random_bytes(bytes: &mut [u8], label: &str) -> Result<(), String> {
    OsRng
        .try_fill_bytes(bytes)
        .map_err(|err| format!("os randomness unavailable for {label}: {err}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebianTwoNodeE2eConfig {
    pub exit_host: String,
    pub client_host: String,
    pub ssh_user: String,
    pub ssh_port: u16,
    pub ssh_identity: Option<PathBuf>,
    pub ssh_known_hosts_file: Option<PathBuf>,
    pub ssh_allow_cidrs: String,
    pub ssh_sudo_mode: SshSudoMode,
    pub sudo_password_file: Option<PathBuf>,
    pub exit_node_id: String,
    pub client_node_id: String,
    pub network_id: String,
    pub remote_root: PathBuf,
    pub repo_ref: String,
    pub skip_apt: bool,
    pub report_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshSudoMode {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eIssueAssignmentBundlesFromEnvConfig {
    pub env_file: PathBuf,
    pub issue_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eIssueTraversalBundlesFromEnvConfig {
    pub env_file: PathBuf,
    pub issue_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eIssueRelaySessionTokensFromEnvConfig {
    pub env_file: PathBuf,
    pub issue_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eIssueDnsZoneBundlesFromEnvConfig {
    pub env_file: PathBuf,
    pub issue_dir: PathBuf,
}

impl SshSudoMode {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            _ => Err(format!(
                "invalid --ssh-sudo value: {value} (expected auto|always|never)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    qualified: String,
    address: String,
}

struct Workspace {
    temp_dir: PathBuf,
    control_dir: PathBuf,
    known_hosts: PathBuf,
    local_archive: PathBuf,
    bootstrap_script_local: PathBuf,
    membership_snapshot_local: PathBuf,
    membership_log_local: PathBuf,
    assignment_pub_local: PathBuf,
    assignment_exit_local: PathBuf,
    assignment_client_local: PathBuf,
    traversal_pub_local: PathBuf,
    traversal_exit_local: PathBuf,
    traversal_client_local: PathBuf,
    assignment_refresh_exit_local: PathBuf,
    assignment_refresh_client_local: PathBuf,
}

const REMOTE_SUDO_PROMPT: &str = "rustynet-e2e-sudo:";

impl Workspace {
    fn new(seed_known_hosts: &Path) -> Result<Self, String> {
        let unique = unique_suffix();
        let temp_dir = PathBuf::from(format!("/tmp/rnre.{unique}"));
        fs::create_dir_all(&temp_dir).map_err(|err| {
            format!(
                "failed to create temporary workspace {}: {err}",
                temp_dir.display()
            )
        })?;
        set_unix_mode(temp_dir.as_path(), 0o700)?;
        let control_dir = temp_dir.join("c");
        fs::create_dir_all(&control_dir).map_err(|err| {
            format!(
                "failed to create ssh control dir {}: {err}",
                control_dir.display()
            )
        })?;
        set_unix_mode(control_dir.as_path(), 0o700)?;
        let known_hosts = temp_dir.join("known_hosts");
        fs::copy(seed_known_hosts, &known_hosts).map_err(|err| {
            format!(
                "failed to seed {} from {}: {err}",
                known_hosts.display(),
                seed_known_hosts.display()
            )
        })?;
        set_unix_mode(known_hosts.as_path(), 0o600)?;

        Ok(Self {
            temp_dir: temp_dir.clone(),
            control_dir,
            known_hosts,
            local_archive: temp_dir.join("repo.tar"),
            bootstrap_script_local: temp_dir.join("remote-bootstrap-host.sh"),
            membership_snapshot_local: temp_dir.join("membership.snapshot"),
            membership_log_local: temp_dir.join("membership.log"),
            assignment_pub_local: temp_dir.join("assignment.pub"),
            assignment_exit_local: temp_dir.join("exit.assignment"),
            assignment_client_local: temp_dir.join("client.assignment"),
            traversal_pub_local: temp_dir.join("traversal.pub"),
            traversal_exit_local: temp_dir.join("exit.traversal"),
            traversal_client_local: temp_dir.join("client.traversal"),
            assignment_refresh_exit_local: temp_dir.join("assignment-refresh-exit.env"),
            assignment_refresh_client_local: temp_dir.join("assignment-refresh-client.env"),
        })
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

#[derive(Default)]
struct CheckReport {
    checks: Vec<(String, String, String)>,
    fail_count: usize,
}

impl CheckReport {
    fn add(&mut self, name: &str, status: &str, detail: String) {
        self.checks
            .push((name.to_owned(), status.to_owned(), detail));
        if status != "PASS" {
            self.fail_count += 1;
        }
    }

    fn contains_or_fail(&mut self, name: &str, haystack: &str, needle: &str) {
        if haystack.contains(needle) {
            self.add(name, "PASS", format!("found '{needle}'"));
        } else {
            self.add(name, "FAIL", format!("missing '{needle}'"));
        }
    }
}

pub fn execute_ops_e2e_bootstrap_host(
    role: String,
    node_id: String,
    network_id: String,
    src_dir: PathBuf,
    ssh_allow_cidrs: String,
    skip_apt: bool,
) -> Result<String, String> {
    ensure_running_as_root()?;
    ensure_safe_token("role", role.as_str())?;
    ensure_safe_token("node-id", node_id.as_str())?;
    ensure_safe_token("network-id", network_id.as_str())?;
    ensure_safe_token("ssh-allow-cidrs", ssh_allow_cidrs.as_str())?;
    if !src_dir.is_absolute() {
        return Err(format!("--src-dir must be absolute: {}", src_dir.display()));
    }
    let src_dir_text = src_dir.display().to_string();
    ensure_safe_token("src-dir", src_dir_text.as_str())?;
    if !src_dir.is_dir() {
        return Err(format!("source dir is missing: {}", src_dir.display()));
    }
    let backend_mode = e2e_backend_mode_from_env()?;

    // Forward lab-pipeline freshness-window overrides if set in the process
    // environment, mirroring e2e_enforce_host. The lab bootstrap passes
    // RUSTYNET_AUTO_TUNNEL_MAX_AGE_SECS / RUSTYNET_TRAVERSAL_MAX_AGE_SECS /
    // RUSTYNET_DNS_ZONE_MAX_AGE_SECS = 86400 via sudo so install-systemd bakes
    // the relaxed age into the unit file at *bootstrap* time (parity with the
    // macOS Bootstrap-RustyNetMacos.sh and Windows installer paths). Without
    // this, a freshly bootstrapped Linux node runs the strict 300s/120s window
    // and can be stranded fail-closed if the later enforce pass is interrupted.
    // Production deployments leave these unset → install-systemd falls back to
    // its built-in 300s/120s defaults, so the production unit default is
    // unchanged; this only relaxes the LAB window.
    //
    // Declared here, above install_env, so the borrowed `as_str()` slices
    // outlive the run_status("ops install-systemd") call below.
    let auto_tunnel_max_age_secs = std::env::var("RUSTYNET_AUTO_TUNNEL_MAX_AGE_SECS").ok();
    let traversal_max_age_secs = std::env::var("RUSTYNET_TRAVERSAL_MAX_AGE_SECS").ok();
    let dns_zone_max_age_secs = std::env::var("RUSTYNET_DNS_ZONE_MAX_AGE_SECS").ok();

    let daemon_binary = format!("{}/target/release/rustynetd", src_dir.display());
    run_status(
        "install",
        &[
            "-m",
            "0755",
            daemon_binary.as_str(),
            "/usr/local/bin/rustynetd",
        ],
        &[],
        "installing rustynetd failed during e2e bootstrap",
    )?;
    let cli_binary = format!("{}/target/release/rustynet-cli", src_dir.display());
    run_status(
        "install",
        &["-m", "0755", cli_binary.as_str(), "/usr/local/bin/rustynet"],
        &[],
        "installing rustynet CLI failed during e2e bootstrap",
    )?;
    ensure_system_group("rustynetd")?;
    ensure_system_user("rustynetd", "rustynetd")?;
    ensure_executable_file(
        Path::new("/usr/local/bin/rustynetd"),
        "installed rustynetd binary",
    )?;
    ensure_executable_file(
        Path::new("/usr/local/bin/rustynet"),
        "installed rustynet CLI",
    )?;

    if !skip_apt {
        install_linux_e2e_prerequisites()?;
        let required_toolchain = ensure_pinned_rust_toolchain(src_dir.as_path())?;
        let cargo_proxy = rustup_proxy_path("cargo")?;
        let cargo_proxy_text = cargo_proxy.display().to_string();
        let manifest_path = format!("{}/Cargo.toml", src_dir.display());
        run_status(
            cargo_proxy_text.as_str(),
            &[
                "build",
                "--release",
                "-p",
                "rustynetd",
                "-p",
                "rustynet-cli",
                "--manifest-path",
                manifest_path.as_str(),
            ],
            &[],
            format!(
                "remote release build failed during e2e bootstrap with toolchain {required_toolchain}"
            )
            .as_str(),
        )?;
    }

    for service in [
        "rustynetd.service",
        "rustynetd-privileged-helper.service",
        "rustynetd-trust-refresh.service",
        "rustynetd-trust-refresh.timer",
        "rustynetd-assignment-refresh.service",
        "rustynetd-assignment-refresh.timer",
    ] {
        run_allow_failure("systemctl", &["disable", "--now", service], &[]);
    }
    run_allow_failure(
        "systemctl",
        &["disable", "rustynetd-managed-dns.service"],
        &[],
    );
    if run_status(
        "resolvectl",
        &["status"],
        &[],
        "managed DNS status probe failed",
    )
    .is_ok()
    {
        run_allow_failure(
            "timeout",
            &["30", "systemctl", "stop", "rustynetd-managed-dns.service"],
            &[],
        );
    } else {
        run_allow_failure("systemctl", &["kill", "rustynetd-managed-dns.service"], &[]);
    }
    run_allow_failure(
        "systemctl",
        &["reset-failed", "rustynetd-managed-dns.service"],
        &[],
    );
    run_allow_failure("pkill", &["-f", "rustynetd daemon"], &[]);
    run_allow_failure("pkill", &["-f", "rustynetd privileged-helper"], &[]);
    run_allow_failure("ip", &["link", "delete", "rustynet0"], &[]);
    clear_rustynet_nftables_state()?;

    let _ = fs::remove_dir_all("/etc/rustynet");
    let _ = fs::remove_dir_all("/var/lib/rustynet");
    let _ = fs::remove_dir_all("/run/rustynet");

    run_status(
        "install",
        &["-d", "-m", "0700", "/etc/rustynet/credentials"],
        &[],
        "creating credentials directory failed",
    )?;
    run_status(
        "install",
        &["-d", "-m", "0700", "/var/lib/rustynet/keys"],
        &[],
        "creating key directory failed",
    )?;
    run_status(
        "install",
        &["-d", "-m", "0700", "/run/rustynet"],
        &[],
        "creating runtime directory failed",
    )?;
    // Per-invocation credential workspace root. Root-owned 0700 so
    // membership-mutation verbs (`ops e2e-membership-...`) can stage
    // a plaintext-passphrase tempfile under an ACL-fenced parent
    // instead of `/tmp` (which is mode 1777 sticky-writable and
    // exposed to symlink-TOCTOU attacks; CWE-367).
    run_status(
        "install",
        &[
            "-d",
            "-m",
            "0700",
            "/var/lib/rustynet/credentials-workspace",
        ],
        &[],
        "creating credentials workspace directory failed",
    )?;

    // Phase 27 reviewer fold-in (HIGH 2 — CWE-367):
    // Migrate the bootstrap passphrase tempfile from `/tmp` (mode 1777)
    // to the reviewed credentials-workspace root under
    // `/var/lib/rustynet/credentials-workspace`. The workspace dir is
    // created by `install -d -m 0700` immediately above so an attacker
    // cannot race the parent. `create_membership_workspace_dir_atomic`
    // applies the 0700 mode at creation via mkdir(2) and rejects any
    // pre-existing leaf — eliminating the TOCTOU window that allowed a
    // symlink to be followed by the post-chmod.
    let bootstrap_work_dir = create_membership_workspace_dir_atomic(Path::new(
        "/var/lib/rustynet/credentials-workspace",
    ))?;
    let passphrase_pathbuf = bootstrap_work_dir.join("bootstrap.passphrase");
    let passphrase_path = passphrase_pathbuf.display().to_string();
    let bootstrap_result = (|| -> Result<(), String> {
        let mut passphrase_bytes = [0u8; 48];
        fill_os_random_bytes(&mut passphrase_bytes, "bootstrap passphrase")?;
        let mut passphrase_hex = String::with_capacity(passphrase_bytes.len() * 2 + 1);
        for byte in passphrase_bytes {
            write!(&mut passphrase_hex, "{byte:02x}")
                .map_err(|err| format!("formatting bootstrap passphrase failed: {err}"))?;
        }
        passphrase_hex.push('\n');
        // Atomic-create with O_EXCL + 0600 so the file inherits the
        // intended access fence at creation time. The workspace dir is
        // already 0700 root, so even the brief window before this
        // syscall returns is fenced against unprivileged readers.
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true).mode(0o600);
            let mut file = options.open(passphrase_pathbuf.as_path()).map_err(|err| {
                format!(
                    "create bootstrap passphrase tempfile failed ({}): {err}",
                    passphrase_pathbuf.display()
                )
            })?;
            file.write_all(passphrase_hex.as_bytes()).map_err(|err| {
                format!(
                    "write bootstrap passphrase tempfile failed ({}): {err}",
                    passphrase_pathbuf.display()
                )
            })?;
            file.sync_all().map_err(|err| {
                format!(
                    "sync bootstrap passphrase tempfile failed ({}): {err}",
                    passphrase_pathbuf.display()
                )
            })?;
        }
        passphrase_hex.zeroize();
        passphrase_bytes.zeroize();

        run_status(
            "rustynetd",
            &[
                "key",
                "init",
                "--runtime-private-key",
                "/run/rustynet/wireguard.key",
                "--encrypted-private-key",
                "/var/lib/rustynet/keys/wireguard.key.enc",
                "--public-key",
                "/var/lib/rustynet/keys/wireguard.pub",
                "--passphrase-file",
                passphrase_path.as_str(),
                "--force",
            ],
            &[],
            "rustynetd key init failed during e2e bootstrap",
        )?;

        // Gossip signing secret. This has to be minted HERE, not only in
        // `rustynet install`: lab guests bootstrap through this verb, pinned by
        // the orchestrator's own test ("bootstrap must install the daemon via
        // e2e-bootstrap-host"), so a mint that lives only in the product
        // installer never runs on any machine the project can prove gossip on —
        // `ops install-systemd` would find no secret, skip the env pair, and
        // leave `build_gossip_node` returning None on every lab node.
        //
        // Same passphrase file as the WireGuard key above, deliberately:
        // `resolve_passphrase_source` is process-global and refuses to fall back
        // to a per-secret path, so a secret sealed under a different passphrase
        // would be permanently unloadable.
        run_status(
            "rustynetd",
            &[
                "key",
                "init-gossip",
                "--gossip-signing-secret",
                "/var/lib/rustynet/keys/gossip.signing.secret",
                "--passphrase-file",
                passphrase_path.as_str(),
                "--force",
            ],
            &[],
            "rustynetd key init-gossip failed during e2e bootstrap",
        )?;

        // The anchor enrollment secret is deliberately NOT seeded here. The
        // production installer (`ops install-systemd`) seeds it for
        // `RUSTYNET_NODE_ROLE=admin` nodes only and leaves it absent on
        // non-admin nodes so the daemon's enrollment IPC stays fail-closed —
        // a security boundary, not an optimisation. The install-systemd run
        // below already receives this bootstrap's role, and
        // `EnforceBaselineRuntime` re-runs install-systemd with the assigned
        // role, so admin-role lab nodes are seeded through the SAME hardened
        // production path (mode 0600, rustynetd-owned). Seeding it
        // unconditionally here gave every lab node a plaintext enrollment
        // secret the production installer would never write, diverging the
        // lab's custody posture from production.

        run_status(
            "systemd-creds",
            &[
                "encrypt",
                "--name=wg_key_passphrase",
                passphrase_path.as_str(),
                "/etc/rustynet/credentials/wg_key_passphrase.cred",
            ],
            &[],
            "encrypting wg passphrase credential failed",
        )?;
        run_status(
            "chown",
            &[
                root_owner_group().as_str(),
                "/etc/rustynet/credentials/wg_key_passphrase.cred",
            ],
            &[],
            "chown wg credential failed",
        )?;
        run_status(
            "chmod",
            &["0600", "/etc/rustynet/credentials/wg_key_passphrase.cred"],
            &[],
            "chmod wg credential failed",
        )?;

        run_status(
            "systemd-creds",
            &[
                "encrypt",
                "--name=signing_key_passphrase",
                passphrase_path.as_str(),
                "/etc/rustynet/credentials/signing_key_passphrase.cred",
            ],
            &[],
            "encrypting signing passphrase credential failed",
        )?;
        run_status(
            "chown",
            &[
                root_owner_group().as_str(),
                "/etc/rustynet/credentials/signing_key_passphrase.cred",
            ],
            &[],
            "chown signing credential failed",
        )?;
        run_status(
            "chmod",
            &[
                "0600",
                "/etc/rustynet/credentials/signing_key_passphrase.cred",
            ],
            &[],
            "chmod signing credential failed",
        )?;
        run_allow_failure("rm", &["-f", "/run/rustynet/wireguard.key"], &[]);

        run_status(
            "rustynetd",
            &[
                "membership",
                "init",
                "--snapshot",
                "/var/lib/rustynet/membership.snapshot",
                "--log",
                "/var/lib/rustynet/membership.log",
                "--watermark",
                "/var/lib/rustynet/membership.watermark",
                "--owner-signing-key",
                "/etc/rustynet/membership.owner.key",
                "--owner-signing-key-passphrase-file",
                passphrase_path.as_str(),
                // Publish the node's REAL derived gossip verifying key rather
                // than the invented one. Safe here because the gossip mint runs
                // earlier in this same function, in the same process on the
                // same host, so the secret exists by the time genesis reads it.
                "--gossip-signing-secret",
                "/var/lib/rustynet/keys/gossip.signing.secret",
                "--gossip-signing-secret-passphrase-file",
                passphrase_path.as_str(),
                "--node-id",
                node_id.as_str(),
                "--network-id",
                network_id.as_str(),
                "--force",
            ],
            &[],
            "membership init failed during e2e bootstrap",
        )?;

        run_status(
            "rustynet",
            &[
                "trust",
                "keygen",
                "--signing-key-output",
                "/etc/rustynet/trust-evidence.key",
                "--signing-key-passphrase-file",
                passphrase_path.as_str(),
                "--verifier-key-output",
                "/etc/rustynet/trust-evidence.pub",
                "--force",
            ],
            &[],
            "trust keygen failed during e2e bootstrap",
        )?;
        run_status(
            "chmod",
            &["0644", "/etc/rustynet/trust-evidence.pub"],
            &[],
            "chmod trust verifier key failed",
        )?;

        // Seed trust evidence before install-systemd so rustynetd.service preflight
        // (`test -f ${RUSTYNET_TRUST_EVIDENCE}`) has a fail-closed artifact to validate.
        run_status(
            "rustynet",
            &[
                "trust",
                "issue",
                "--signing-key",
                "/etc/rustynet/trust-evidence.key",
                "--signing-key-passphrase-file",
                passphrase_path.as_str(),
                "--output",
                "/var/lib/rustynet/rustynetd.trust",
            ],
            &[],
            "trust issue failed during e2e bootstrap",
        )?;
        run_status(
            "chown",
            &[
                root_owner_group().as_str(),
                "/var/lib/rustynet/rustynetd.trust",
            ],
            &[],
            "chown trust evidence failed during e2e bootstrap",
        )?;
        run_status(
            "chmod",
            &["0600", "/var/lib/rustynet/rustynetd.trust"],
            &[],
            "chmod trust evidence failed during e2e bootstrap",
        )?;

        run_status(
            "rustynet",
            &[
                "assignment",
                "init-signing-secret",
                "--output",
                "/etc/rustynet/assignment.signing.secret",
                "--signing-secret-passphrase-file",
                passphrase_path.as_str(),
                "--force",
            ],
            &[],
            "assignment signing secret init failed during e2e bootstrap",
        )?;

        let mut install_env = vec![
            ("RUSTYNET_NODE_ID", node_id.as_str()),
            ("RUSTYNET_NODE_ROLE", role.as_str()),
            ("RUSTYNET_TRUST_AUTO_REFRESH", "true"),
            ("RUSTYNET_ASSIGNMENT_AUTO_REFRESH", "false"),
            ("RUSTYNET_AUTO_TUNNEL_ENFORCE", "false"),
            ("RUSTYNET_WG_LISTEN_PORT", "51820"),
            ("RUSTYNET_FAIL_CLOSED_SSH_ALLOW", "true"),
            (
                "RUSTYNET_FAIL_CLOSED_SSH_ALLOW_CIDRS",
                ssh_allow_cidrs.as_str(),
            ),
            ("RUSTYNET_INSTALL_SOURCE_ROOT", src_dir_text.as_str()),
        ];
        if let Some(value) = backend_mode.as_deref() {
            install_env.push(("RUSTYNET_BACKEND", value));
        }
        // Lab freshness-window passthrough (see the declarations above). Only
        // forwarded when present; install-systemd consumes all three and falls
        // back to its built-in 300s/120s defaults otherwise.
        if let Some(ref value) = auto_tunnel_max_age_secs {
            install_env.push(("RUSTYNET_AUTO_TUNNEL_MAX_AGE_SECS", value.as_str()));
        }
        if let Some(ref value) = traversal_max_age_secs {
            install_env.push(("RUSTYNET_TRAVERSAL_MAX_AGE_SECS", value.as_str()));
        }
        if let Some(ref value) = dns_zone_max_age_secs {
            install_env.push(("RUSTYNET_DNS_ZONE_MAX_AGE_SECS", value.as_str()));
        }
        run_status(
            "rustynet",
            &["ops", "install-systemd"],
            install_env.as_slice(),
            "install-systemd failed during e2e bootstrap",
        )?;

        run_status(
            "rustynet",
            &["ops", "refresh-trust"],
            &[
                (
                    "RUSTYNET_TRUST_EVIDENCE",
                    "/var/lib/rustynet/rustynetd.trust",
                ),
                (
                    "RUSTYNET_TRUST_SIGNER_KEY",
                    "/etc/rustynet/trust-evidence.key",
                ),
                (
                    "RUSTYNET_TRUST_SIGNING_KEY_PASSPHRASE_FILE",
                    passphrase_path.as_str(),
                ),
                ("RUSTYNET_DAEMON_GROUP", "rustynetd"),
                ("RUSTYNET_TRUST_AUTO_REFRESH", "true"),
            ],
            "refresh trust failed during e2e bootstrap",
        )?;
        Ok(())
    })();
    secure_remove_file(passphrase_pathbuf.as_path());
    let _ = fs::remove_dir_all(bootstrap_work_dir);
    bootstrap_result?;

    Ok(format!(
        "e2e bootstrap host complete: role={} node_id={} src_dir={}",
        role,
        node_id,
        src_dir.display()
    ))
}

/// Enforce baseline runtime configuration on the local host.
///
/// On Linux, delegates to `rustynet ops install-systemd`.
/// On Windows, delegates to `rustynet ops install-windows-service`.
#[cfg(not(windows))]
pub fn execute_ops_e2e_enforce_host(
    role: String,
    node_id: String,
    src_dir: PathBuf,
    ssh_allow_cidrs: String,
) -> Result<String, String> {
    ensure_running_as_root()?;
    ensure_safe_token("role", role.as_str())?;
    ensure_safe_token("node-id", node_id.as_str())?;
    ensure_safe_token("ssh-allow-cidrs", ssh_allow_cidrs.as_str())?;
    if !src_dir.is_absolute() {
        return Err(format!("--src-dir must be absolute: {}", src_dir.display()));
    }
    let src_dir_text = src_dir.display().to_string();
    ensure_safe_token("src-dir", src_dir_text.as_str())?;
    // macOS has no systemd; enforce the role via the launchd install script
    // (parity with the orchestrator's macos_install::enforce_daemon) instead
    // of `ops install-systemd`, which is Linux-only and fails closed here.
    if cfg!(target_os = "macos") {
        return enforce_host_macos(role.as_str(), node_id.as_str(), ssh_allow_cidrs.as_str());
    }
    let auto_refresh = Path::new("/etc/rustynet/trust-evidence.key").is_file();
    let assignment_auto_refresh = Path::new(ASSIGNMENT_SIGNING_SECRET_PATH).is_file()
        && Path::new("/etc/rustynet/assignment-refresh.env").is_file();
    let backend_mode = e2e_backend_mode_from_env()?;

    // Forward lab-pipeline TTL overrides if set in the process environment.
    // The lab orchestrator passes RUSTYNET_AUTO_TUNNEL_MAX_AGE_SECS=86400 and
    // RUSTYNET_TRAVERSAL_MAX_AGE_SECS=86400 via sudo so that install-systemd
    // bakes the extended age into the unit file.  Production deployments leave
    // these unset and install-systemd falls back to its built-in defaults.
    let auto_tunnel_max_age_secs = std::env::var("RUSTYNET_AUTO_TUNNEL_MAX_AGE_SECS").ok();
    let traversal_max_age_secs = std::env::var("RUSTYNET_TRAVERSAL_MAX_AGE_SECS").ok();

    let mut install_env = vec![
        ("RUSTYNET_NODE_ID", node_id.as_str()),
        ("RUSTYNET_NODE_ROLE", role.as_str()),
        (
            "RUSTYNET_TRUST_AUTO_REFRESH",
            if auto_refresh { "true" } else { "false" },
        ),
        (
            "RUSTYNET_ASSIGNMENT_AUTO_REFRESH",
            if assignment_auto_refresh {
                "true"
            } else {
                "false"
            },
        ),
        ("RUSTYNET_AUTO_TUNNEL_ENFORCE", "true"),
        ("RUSTYNET_WG_LISTEN_PORT", "51820"),
        ("RUSTYNET_FAIL_CLOSED_SSH_ALLOW", "true"),
        (
            "RUSTYNET_FAIL_CLOSED_SSH_ALLOW_CIDRS",
            ssh_allow_cidrs.as_str(),
        ),
        ("RUSTYNET_INSTALL_SOURCE_ROOT", src_dir_text.as_str()),
    ];
    if let Some(value) = backend_mode.as_deref() {
        install_env.push(("RUSTYNET_BACKEND", value));
    }
    if let Some(ref value) = auto_tunnel_max_age_secs {
        install_env.push(("RUSTYNET_AUTO_TUNNEL_MAX_AGE_SECS", value.as_str()));
    }
    if let Some(ref value) = traversal_max_age_secs {
        install_env.push(("RUSTYNET_TRAVERSAL_MAX_AGE_SECS", value.as_str()));
    }
    run_status(
        "rustynet",
        &["ops", "install-systemd"],
        install_env.as_slice(),
        "install-systemd enforce pass failed",
    )?;

    // Gap A (MacosEnforceRefreshParityPlan_2026-09-02 §3.1): install-systemd
    // restarted the daemon; wait for its control socket to re-bind, then issue
    // the same IPC signed-state refresh the systemd trust-refresh unit issues
    // (`rustynetd-trust-refresh.service` ExecStartPost
    // `ops state-refresh-if-socket-present`). A non-ok refresh response FAILS
    // the enforce — one attempt, no retry loop that could mask a failing
    // daemon. The restart → socket wait → refresh order is pinned by
    // `enforce_refresh_sequences_socket_wait_before_refresh`.
    let refresh_message = drive_post_restart_state_refresh(
        &mut || wait_for_daemon_socket_locally(ENFORCE_DAEMON_SOCKET, 20, 2),
        &mut || refresh_signed_state_via_ipc(ENFORCE_DAEMON_SOCKET),
    )?;
    println!("[enforce-host] {refresh_message}");

    Ok(format!(
        "e2e enforce host complete: role={role} node_id={node_id}",
    ))
}

/// The daemon control socket the Linux enforce path waits on and refreshes
/// against (the lab install unit's `RUSTYNET_DAEMON_SOCKET`).
#[cfg(not(windows))]
const ENFORCE_DAEMON_SOCKET: &str = "/run/rustynet/rustynetd.sock";

/// Issue the IPC signed-state refresh against the daemon control socket and
/// map a non-zero result to an `Err`. One attempt only.
///
/// The IPC client (`send_command_with_socket`) is bin-local (main.rs), so —
/// exactly like the existing in-guest worker
/// `execute_ops_e2e_worker_refresh_signed_state` — this drives the same IPC
/// command (`state refresh` → `IpcCommand::StateRefresh` on the daemon
/// control socket) by re-invoking this binary in-process-context with
/// `RUSTYNET_DAEMON_SOCKET` pinned to the lab socket, the same command the
/// systemd trust-refresh unit's ExecStartPost issues.
#[cfg(not(windows))]
fn refresh_signed_state_via_ipc(socket_path: &str) -> Result<String, String> {
    run_status(
        "rustynet",
        &["state", "refresh"],
        &[("RUSTYNET_DAEMON_SOCKET", socket_path)],
        "signed state refresh failed",
    )?;
    Ok(format!(
        "signed state refresh ok: IpcCommand::StateRefresh accepted by {socket_path}"
    ))
}

/// The enforce-path refresh sequencing driver (Gap A, ordering pin): the
/// post-restart signed-state refresh is issued ONLY after the daemon socket
/// wait has succeeded, and a refresh `Err` propagates as the enforce error.
/// Closure-driven so a unit test pins the order and the error propagation
/// without touching a live socket.
#[cfg(not(windows))]
fn drive_post_restart_state_refresh(
    wait_socket: &mut dyn FnMut() -> Result<(), String>,
    refresh: &mut dyn FnMut() -> Result<String, String>,
) -> Result<String, String> {
    wait_socket()?;
    refresh()
}

/// Embedded macOS launchd install/enforce script. Same file the orchestrator
/// carries to the node for `macos_install::enforce_daemon`; here it is run
/// locally so `e2e-enforce-host` can enforce a role on a macOS node.
#[cfg(not(windows))]
const MACOS_INSTALL_SERVICE_SCRIPT: &str =
    include_str!("../../../scripts/bootstrap/macos/Install-RustyNetMacosService.sh");

/// Enforce a role on the local macOS node via the launchd install script.
///
/// Mirrors `vm_lab::orchestrator::adapter::macos_install::enforce_daemon`:
/// re-renders the daemon launchd plist with the requested role,
/// `--auto-tunnel-enforce true`, and extended max-age windows, then reloads
/// it. The node's existing `--wg-interface` and `RUSTYNET_NETWORK_ID` are
/// read back from the installed plist and preserved, so enforcing a role
/// never resets the tunnel device or blanks the network id. Fail-closed: a
/// missing/unparseable plist, an invalid interface, or a failed reload all
/// return `Err` rather than silently producing a weaker configuration.
#[cfg(not(windows))]
fn enforce_host_macos(role: &str, node_id: &str, ssh_allow_cidrs: &str) -> Result<String, String> {
    const PLIST_PATH: &str = "/Library/LaunchDaemons/com.rustynet.daemon.plist";
    const SOCKET_PATH: &str = "/private/var/run/rustynet/rustynetd.sock";
    const RUSTYNETD_BIN: &str = "/usr/local/bin/rustynetd";
    const STATE_ROOT: &str = "/usr/local/var/rustynet";

    // The launchd install script only accepts these daemon roles; reject
    // anything else up front rather than letting the script fail opaquely.
    if !matches!(role, "admin" | "client" | "blind_exit") {
        return Err(format!(
            "e2e-enforce-host on macOS: unsupported --node-role {role:?} (expected admin, client, or blind_exit)"
        ));
    }

    // Preserve the interface and network id the node was bootstrapped with.
    let plist = std::fs::read_to_string(PLIST_PATH).map_err(|err| {
        format!(
            "e2e-enforce-host on macOS: read {PLIST_PATH} failed (daemon not bootstrapped?): {err}"
        )
    })?;
    let wg_interface = plist_program_arg_value(&plist, "--wg-interface").ok_or_else(|| {
        "e2e-enforce-host on macOS: --wg-interface not found in installed plist".to_owned()
    })?;
    if !is_valid_utun(&wg_interface) {
        return Err(format!(
            "e2e-enforce-host on macOS: existing --wg-interface {wg_interface:?} is not utun<digits>"
        ));
    }
    let network_id = plist_env_value(&plist, "RUSTYNET_NETWORK_ID").unwrap_or_default();

    // C-STUN (BashOrchestratorRetirementProgram): preserve the bootstrap-time
    // STUN endpoint across the enforce re-render — the re-render otherwise
    // silently drops it, the same trap this function already avoids for
    // --wg-interface and RUSTYNET_NETWORK_ID. An explicit env var wins; with
    // neither present the flag is omitted and STUN gathering stays disabled.
    let traversal_stun_servers = env::var("RUSTYNET_TRAVERSAL_STUN_SERVERS")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| plist_program_arg_value(&plist, "--traversal-stun-servers"));

    // Extended freshness windows (lab passes 86400 via env; default to the
    // same so an omitted env var does not fall back to the 300 s default).
    let auto_tunnel_max_age =
        env::var("RUSTYNET_AUTO_TUNNEL_MAX_AGE_SECS").unwrap_or_else(|_| "86400".to_owned());
    let traversal_max_age =
        env::var("RUSTYNET_TRAVERSAL_MAX_AGE_SECS").unwrap_or_else(|_| "86400".to_owned());
    let ssh_allow_flag = if ssh_allow_cidrs.is_empty() {
        "false"
    } else {
        "true"
    };

    let script_path = write_secure_macos_install_script()?;
    let mut args: Vec<&str> = vec![
        script_path
            .to_str()
            .ok_or("e2e-enforce-host on macOS: temp script path is not UTF-8")?,
        "--rustynetd-bin",
        RUSTYNETD_BIN,
        "--state-root",
        STATE_ROOT,
        "--node-id",
        node_id,
        "--node-role",
        role,
        "--network-id",
        network_id.as_str(),
        "--wg-interface",
        wg_interface.as_str(),
        "--auto-tunnel-enforce",
        "true",
        "--trust-max-age-secs",
        "86400",
        "--auto-tunnel-max-age-secs",
        auto_tunnel_max_age.as_str(),
        "--traversal-max-age-secs",
        traversal_max_age.as_str(),
        "--dns-zone-max-age-secs",
        "86400",
        "--fail-closed-ssh-allow",
        ssh_allow_flag,
        "--fail-closed-ssh-allow-cidrs",
        ssh_allow_cidrs,
    ];
    if let Some(stun) = traversal_stun_servers.as_deref() {
        args.push("--traversal-stun-servers");
        args.push(stun);
    }
    let run = run_status(
        "/bin/bash",
        &args,
        &[],
        "install-launchd enforce pass failed",
    );
    let _ = std::fs::remove_file(&script_path);
    run?;

    // The install script reloads the launchd plist, which bounces the daemon;
    // launchctl returns before the control socket re-binds. Wait for it so a
    // caller that immediately probes the socket does not see a transient gap.
    wait_for_macos_daemon_socket(SOCKET_PATH)?;

    Ok(format!(
        "e2e enforce host complete: role={role} node_id={node_id}"
    ))
}

/// Extract the value `<string>` that immediately follows the `<string>{flag}`
/// entry in a launchd plist's `ProgramArguments` array.
#[cfg(not(windows))]
fn plist_program_arg_value(plist: &str, flag: &str) -> Option<String> {
    let needle = format!("<string>{flag}</string>");
    let mut lines = plist.lines();
    for line in lines.by_ref() {
        if line.contains(needle.as_str()) {
            for next in lines.by_ref() {
                if let Some(value) = extract_string_tag(next) {
                    return Some(value);
                }
            }
            return None;
        }
    }
    None
}

/// Extract the `<string>` value that follows a `<key>{key}</key>` entry in a
/// launchd plist's `EnvironmentVariables` dict.
#[cfg(not(windows))]
fn plist_env_value(plist: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let mut lines = plist.lines();
    for line in lines.by_ref() {
        if line.contains(needle.as_str()) {
            for next in lines.by_ref() {
                if let Some(value) = extract_string_tag(next) {
                    return Some(value);
                }
            }
            return None;
        }
    }
    None
}

#[cfg(not(windows))]
fn extract_string_tag(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let start = trimmed.find("<string>")? + "<string>".len();
    let end = trimmed[start..].find("</string>")? + start;
    Some(trimmed[start..end].to_owned())
}

#[cfg(not(windows))]
fn is_valid_utun(value: &str) -> bool {
    value
        .strip_prefix("utun")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// Write the embedded launchd install script to a root-only temp file
/// (`O_EXCL`, mode 0700) under the daemon runtime dir so it cannot be
/// pre-created or swapped by a non-root user before we exec it.
#[cfg(not(windows))]
fn write_secure_macos_install_script() -> Result<PathBuf, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut rnd = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut rnd)
        .map_err(|err| format!("e2e-enforce-host on macOS: rng failed: {err}"))?;
    let suffix: String = rnd.iter().map(|byte| format!("{byte:02x}")).collect();
    let path = PathBuf::from(format!(
        "/private/var/run/rustynet/.rn-enforce-install-{suffix}.sh"
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&path)
        .map_err(|err| {
            format!(
                "e2e-enforce-host on macOS: create temp install script {} failed: {err}",
                path.display()
            )
        })?;
    file.write_all(MACOS_INSTALL_SERVICE_SCRIPT.as_bytes())
        .map_err(|err| {
            format!("e2e-enforce-host on macOS: write temp install script failed: {err}")
        })?;
    Ok(path)
}

/// Poll until the macOS daemon control socket re-binds after a launchd reload,
/// or fail closed after 45 s.
#[cfg(not(windows))]
fn wait_for_macos_daemon_socket(socket: &str) -> Result<(), String> {
    let path = Path::new(socket);
    let deadline = std::time::Instant::now() + Duration::from_secs(45);
    loop {
        if let Ok(meta) = std::fs::metadata(path)
            && meta.file_type().is_socket()
        {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "e2e-enforce-host on macOS: daemon socket {socket} did not reappear within 45s after enforce"
            ));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Enforce baseline runtime configuration on the local Windows host.
///
/// Delegates to `rustynet ops install-windows-service`, which runs the
/// `Install-RustyNetWindowsService.ps1` PowerShell helper from `src_dir`.
#[cfg(windows)]
pub fn execute_ops_e2e_enforce_host(
    role: String,
    node_id: String,
    src_dir: PathBuf,
    ssh_allow_cidrs: String,
) -> Result<String, String> {
    ensure_running_as_root()?;
    ensure_safe_token("role", role.as_str())?;
    ensure_safe_token("node-id", node_id.as_str())?;
    ensure_safe_token("ssh-allow-cidrs", ssh_allow_cidrs.as_str())?;
    if !src_dir.is_absolute() {
        return Err(format!("--src-dir must be absolute: {}", src_dir.display()));
    }
    let src_dir_text = src_dir.display().to_string();
    // Windows paths contain backslashes; skip safe-token check and rely on is_absolute guard.
    let config_dir = Path::new(r"C:\ProgramData\RustyNet\config");
    let auto_refresh = config_dir.join("trust-evidence.key").is_file();
    let assignment_auto_refresh = config_dir.join("assignment.signing.secret").is_file()
        && config_dir.join("assignment-refresh.env").is_file();
    let backend_mode = e2e_backend_mode_from_env()?;

    let mut install_env = vec![
        ("RUSTYNET_NODE_ID", node_id.as_str()),
        ("RUSTYNET_NODE_ROLE", role.as_str()),
        (
            "RUSTYNET_TRUST_AUTO_REFRESH",
            if auto_refresh { "true" } else { "false" },
        ),
        (
            "RUSTYNET_ASSIGNMENT_AUTO_REFRESH",
            if assignment_auto_refresh {
                "true"
            } else {
                "false"
            },
        ),
        ("RUSTYNET_AUTO_TUNNEL_ENFORCE", "true"),
        ("RUSTYNET_WG_LISTEN_PORT", "51820"),
        ("RUSTYNET_INSTALL_SOURCE_ROOT", src_dir_text.as_str()),
    ];
    if let Some(value) = backend_mode.as_deref() {
        install_env.push(("RUSTYNET_BACKEND", value));
    }
    run_status(
        "rustynet",
        &["ops", "install-windows-service"],
        install_env.as_slice(),
        "install-windows-service enforce pass failed",
    )?;

    Ok(format!(
        "e2e enforce host complete: role={role} node_id={node_id}",
    ))
}

/// Install the `rustynetd` Windows service.
///
/// Runs `Install-RustyNetWindowsService.ps1` from the source root resolved via
/// `RUSTYNET_INSTALL_SOURCE_ROOT` or the current working directory.
/// Requires Administrator privileges.
///
/// On non-Windows hosts this always returns an error.
#[cfg(not(windows))]
pub fn execute_ops_install_windows_service() -> Result<String, String> {
    Err("ops install-windows-service is only supported on Windows hosts".to_owned())
}

/// Install the `rustynet-relay` Windows service.
///
/// Runs `Install-RustyNetWindowsRelayService.ps1` from the source root resolved
/// via `RUSTYNET_INSTALL_SOURCE_ROOT` or the current working directory.
/// Requires Administrator privileges.
///
/// On non-Windows hosts this always returns an error.
#[cfg(not(windows))]
pub fn execute_ops_install_windows_relay_service(
    _self_signed: RelaySelfSignedCodeSigning,
) -> Result<String, String> {
    Err("ops install-windows-relay-service is only supported on Windows hosts".to_owned())
}

/// Uninstall the `rustynet-relay` Windows service.
///
/// Runs `Uninstall-RustyNetWindowsRelayService.ps1` from the source root resolved
/// via `RUSTYNET_INSTALL_SOURCE_ROOT` or the current working directory.
/// Requires Administrator privileges.
///
/// On non-Windows hosts this always returns an error.
#[cfg(not(windows))]
pub fn execute_ops_uninstall_windows_relay_service() -> Result<String, String> {
    Err("ops uninstall-windows-relay-service is only supported on Windows hosts".to_owned())
}

/// Track B Step 3 (B1.4) — install the Windows exit-mode preflight.
///
/// Runs `Install-RustyNetWindowsExitService.ps1` from the source root resolved
/// via `RUSTYNET_INSTALL_SOURCE_ROOT` or the current working directory.
/// Requires Administrator privileges. Enables IPv4 forwarding via
/// `Set-NetIPInterface -Forwarding Enabled` and writes a reviewed install
/// evidence report to
/// `C:\ProgramData\RustyNet\install-evidence\rustynet-exit-install.json`.
///
/// On non-Windows hosts this always returns an error.
#[cfg(not(windows))]
pub fn execute_ops_install_windows_exit_service() -> Result<String, String> {
    Err("ops install-windows-exit-service is only supported on Windows hosts".to_owned())
}

/// Track B Step 3 (B1.4) — uninstall the Windows exit-mode preflight.
///
/// Runs `Uninstall-RustyNetWindowsExitService.ps1` from the source root resolved
/// via `RUSTYNET_INSTALL_SOURCE_ROOT` or the current working directory.
/// Requires Administrator privileges. Disables IPv4 forwarding via
/// `Set-NetIPInterface -Forwarding Disabled`.
///
/// On non-Windows hosts this always returns an error.
#[cfg(not(windows))]
pub fn execute_ops_uninstall_windows_exit_service() -> Result<String, String> {
    Err("ops uninstall-windows-exit-service is only supported on Windows hosts".to_owned())
}

// ─── Track B Step 7 (B1.2): non-Linux genesis helpers ──────────────────
//
// Mirror `ops e2e-bootstrap-host` on the non-Linux platforms by running
// `rustynetd membership init` against the platform's canonical state
// roots, so an operator-driven genesis run on a macOS or Windows host
// produces the same signed-membership starting point the Linux path
// does. The orchestrator only invokes these when `--topology-profile`
// elects a non-Linux exit, preserving the default Linux-exit run.

/// macOS state root used by the daemon (matches
/// `crates/rustynetd/src/macos_runtime_acls.rs`).
#[cfg(target_os = "macos")]
pub(crate) const MACOS_STATE_ROOT: &str = "/usr/local/var/rustynet";

/// macOS membership state subdir under the state root.
#[cfg(target_os = "macos")]
const MACOS_MEMBERSHIP_DIR: &str = "/usr/local/var/rustynet/membership";

/// macOS owner signing key path. Plaintext custody is rejected by the
/// daemon's macOS preflight; the operator stages the key via Keychain
/// or via this file with 0600/root permissions only.
///
/// `pub(crate)` so the vm_lab macOS adapter can pin its owner-PUBKEY read
/// path to this genesis write path (`{self}.pub`) — MAC-D2.
#[cfg(target_os = "macos")]
pub(crate) const MACOS_OWNER_SIGNING_KEY_PATH: &str =
    "/usr/local/etc/rustynet/membership.owner.key";

/// Canonical encrypted assignment-signing-secret path, per platform.
///
/// MAC-D13 (MacCellsHarvest_2026-08-28 §18.3): every bundle-issuance verb
/// (assignment, traversal) and the two-node auto-init hardcoded the Linux
/// `/etc/rustynet/assignment.signing.secret`, which nothing mints on macOS —
/// `distribute_assignments` failed closed with
/// "assignment signing secret missing (/etc/rustynet/assignment.signing.secret)"
/// on exit run #9. The macOS genesis (`execute_ops_e2e_bootstrap_macos`) now
/// seeds the secret at the macOS canonical config root, so the issuers must
/// resolve the same platform path. The macOS root matches
/// `crates/rustynetd/src/macos_runtime_acls.rs` and
/// `secret_material::encrypted_secret_permission_policy`, which arm
/// `/usr/local/etc/rustynet` at 0750; the Windows path matches the config
/// dir the Windows enforce-host check already probes
/// (`execute_ops_e2e_enforce_host`, `C:\ProgramData\RustyNet\config`).
/// Linux is byte-for-byte unchanged.
#[cfg(target_os = "linux")]
pub(crate) const ASSIGNMENT_SIGNING_SECRET_PATH: &str = "/etc/rustynet/assignment.signing.secret";
#[cfg(target_os = "macos")]
pub(crate) const ASSIGNMENT_SIGNING_SECRET_PATH: &str =
    "/usr/local/etc/rustynet/assignment.signing.secret";
#[cfg(target_os = "windows")]
pub(crate) const ASSIGNMENT_SIGNING_SECRET_PATH: &str =
    r"C:\ProgramData\RustyNet\config\assignment.signing.secret";

/// Canonical encrypted membership owner-signing-key path, per platform.
///
/// The dns-zone issuer signs with this key (not the assignment signing
/// secret) and previously hardcoded the Linux literal — the same MAC-D13
/// gap class that would have failed `distribute_dns_zone` on macOS next.
/// On macOS the genesis `membership init` mints the key at
/// [`MACOS_OWNER_SIGNING_KEY_PATH`], so the issuer resolves that same
/// path; the Windows arm mirrors the Windows genesis write path. Linux is
/// unchanged.
#[cfg(target_os = "linux")]
pub(crate) const MEMBERSHIP_OWNER_SIGNING_KEY_PATH: &str = "/etc/rustynet/membership.owner.key";
#[cfg(target_os = "macos")]
pub(crate) const MEMBERSHIP_OWNER_SIGNING_KEY_PATH: &str = MACOS_OWNER_SIGNING_KEY_PATH;
#[cfg(target_os = "windows")]
pub(crate) const MEMBERSHIP_OWNER_SIGNING_KEY_PATH: &str =
    rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_OWNER_SIGNING_KEY_PATH;

/// macOS anchor bundle-pull token path. The anchor profile's loopback
/// bundle-pull listener authenticates pulling peers against this token
/// (>=32 printable-ASCII bytes). Matches the
/// `com.rustynet.anchor.plist` `RUSTYNET_ANCHOR_BUNDLE_PULL_TOKEN_PATH`
/// and the live-test bin's macOS default. Seeded here at genesis so the
/// anchor listener can fail closed (no token => no listener) until the
/// token exists.
#[cfg(target_os = "macos")]
const MACOS_ANCHOR_BUNDLE_PULL_TOKEN_PATH: &str =
    "/usr/local/var/rustynet/anchor-bundle-pull.token";

/// Track B Step 7 (B1.2) — macOS genesis driver.
///
/// Mirrors the Linux `e2e-bootstrap-host` membership-init step on
/// macOS: ensures the canonical state directory tree exists with
/// 0700 permissions, then invokes `rustynetd membership init` with
/// macOS state paths to mint the genesis snapshot. Binary install +
/// service start are owned by
/// `scripts/bootstrap/macos/Bootstrap-RustyNetMacos.sh` (the operator
/// runs that first); this verb is the genesis follow-up.
///
/// `passphrase_file` is an absolute path to a 0600 owner-signing-key
/// passphrase file the operator has already staged. The daemon
/// reads it via the same `--owner-signing-key-passphrase-file` flag
/// the Linux path uses.
///
/// On non-macOS hosts this always returns an error.
#[cfg(not(target_os = "macos"))]
pub fn execute_ops_e2e_bootstrap_macos(
    _node_id: String,
    _network_id: String,
    _passphrase_file: PathBuf,
) -> Result<String, String> {
    Err("ops e2e-bootstrap-macos is only supported on macOS hosts".to_owned())
}

#[cfg(target_os = "macos")]
pub fn execute_ops_e2e_bootstrap_macos(
    node_id: String,
    network_id: String,
    passphrase_file: PathBuf,
) -> Result<String, String> {
    ensure_running_as_root()?;
    ensure_safe_token("node-id", node_id.as_str())?;
    ensure_safe_token("network-id", network_id.as_str())?;
    if !passphrase_file.is_absolute() {
        return Err(format!(
            "--passphrase-file must be absolute: {}",
            passphrase_file.display()
        ));
    }
    if !passphrase_file.is_file() {
        return Err(format!(
            "passphrase file not found: {}",
            passphrase_file.display()
        ));
    }
    let passphrase_text = passphrase_file.display().to_string();
    ensure_safe_token("passphrase-file", passphrase_text.as_str())?;

    // Ensure the canonical macOS state tree exists with 0700
    // permissions before the daemon tries to write membership state.
    // The daemon's macos_runtime_acls verifier rejects looser modes
    // at startup, so this preflight matches that contract.
    run_status(
        "install",
        &["-d", "-m", "0700", MACOS_STATE_ROOT],
        &[],
        "creating macOS state root failed",
    )?;
    run_status(
        "install",
        &["-d", "-m", "0700", MACOS_MEMBERSHIP_DIR],
        &[],
        "creating macOS membership directory failed",
    )?;
    run_status(
        "install",
        &["-d", "-m", "0700", "/usr/local/etc/rustynet"],
        &[],
        "creating macOS config directory failed",
    )?;
    // Per-invocation credential workspace root (see Linux comment
    // above). Eliminates the `/tmp` TOCTOU window on macOS by
    // hosting the plaintext-passphrase tempfile under the same 0700
    // root that already fences the membership snapshot.
    run_status(
        "install",
        &["-d", "-m", "0700", MACOS_CREDENTIALS_WORKSPACE_DIR],
        &[],
        "creating macOS credentials workspace directory failed",
    )?;

    let snapshot = format!("{MACOS_MEMBERSHIP_DIR}/membership.snapshot");
    let log = format!("{MACOS_MEMBERSHIP_DIR}/membership.log");
    let watermark = format!("{MACOS_MEMBERSHIP_DIR}/membership.watermark");

    run_status(
        "rustynetd",
        &[
            "membership",
            "init",
            "--snapshot",
            snapshot.as_str(),
            "--log",
            log.as_str(),
            "--watermark",
            watermark.as_str(),
            "--owner-signing-key",
            MACOS_OWNER_SIGNING_KEY_PATH,
            "--owner-signing-key-passphrase-file",
            passphrase_text.as_str(),
            "--node-id",
            node_id.as_str(),
            "--network-id",
            network_id.as_str(),
            "--force",
        ],
        &[],
        "rustynetd membership init failed during macOS e2e bootstrap",
    )?;

    // Phase 27 reviewer fold-in (MED 1): provision the
    // `signing_key_passphrase` System.keychain item so the
    // membership-mutation ops verbs (`set_capabilities`, `add`,
    // ...) can unwrap the owner-signing-key passphrase via
    // `MacosKeychainBackend`. Without this step the unwrap path
    // would fail at runtime — the production descriptor (account=
    // `membership-owner-signing-key`, service=`signing_key_passphrase`)
    // had no provisioning code path until now.
    //
    // Read the passphrase plaintext from the caller-staged file, then
    // hand it to `/usr/bin/security add-generic-password` via argv.
    // The plaintext is held in a `Zeroizing<Vec<u8>>` while the helper
    // runs and is wiped on drop. argv-only exec keeps the helper-exec
    // contract; the brief `-w` argv exposure window is bounded by the
    // single security(8) invocation and visible only to other root
    // processes on the host (the macOS process namespace restricts
    // argv readability to same-uid callers). System.keychain is
    // selected explicitly so the item survives across user sessions
    // and is reachable by the launchd-managed daemon at startup.
    provision_macos_membership_signing_keychain_item(passphrase_file.as_path())?;

    // MAC-D13 (MacCellsHarvest_2026-08-28 §18.3): seed the encrypted
    // assignment-signing secret at the macOS canonical config root so the
    // signed-bundle issuance verbs (`e2e-issue-assignment-bundles-from-env`
    // and the traversal issuer) find it at genesis. Mirrors the Linux host
    // bootstrap's `assignment init-signing-secret` step (ops_e2e bootstrap
    // host): the secret is minted from OS randomness and encrypted AT REST
    // under the same operator-staged passphrase this genesis just
    // provisioned into System.keychain as the canonical
    // `membership_signing_key_passphrase_descriptor` item — exactly the
    // credential the issuers unwrap via `MacosKeychainBackend` (MAC-D12,
    // live-proven on exit run #9). Custody is unchanged from the reviewed
    // contract: `persist_encrypted_secret_material` ->
    // `write_encrypted_key_file` writes the file 0600 root-owned, sets the
    // config root to its reviewed 0750 mode, and validates ownership and
    // modes before returning; no plaintext secret is ever at rest.
    // Fail-closed on both halves: if this init fails, genesis aborts — and
    // an issuer run on a node where genesis never seeded the secret still
    // errors loudly (`ensure_regular_file` "assignment signing secret
    // missing"), it never silently skips signing.
    run_status(
        "rustynet",
        &[
            "assignment",
            "init-signing-secret",
            "--output",
            ASSIGNMENT_SIGNING_SECRET_PATH,
            "--signing-secret-passphrase-file",
            passphrase_text.as_str(),
            "--force",
        ],
        &[],
        "assignment signing secret init failed during macOS e2e bootstrap",
    )?;

    // Track B Cross-Platform Role Parity — seed the anchor bundle-pull
    // token so the macOS anchor profile's loopback bundle-pull listener
    // can serve the signed membership snapshot (the bundle is the same
    // `membership.snapshot` just minted above). Mirrors the Linux
    // systemd installer's admin-node token seeding
    // (`ops_install_systemd.rs`): 32 bytes of OS randomness hex-encoded
    // to a 64-char printable-ASCII token, written 0600 root-only, and
    // preserved across re-runs so already-authorised peers stay valid.
    // The daemon fails closed (no listener) when this token is absent or
    // shorter than 32 printable-ASCII bytes — a security boundary, not
    // an optimisation.
    let anchor_token_path = seed_macos_anchor_bundle_pull_token()?;

    Ok(format!(
        "macOS membership genesis initialized: node_id={node_id}, network_id={network_id}, snapshot={snapshot}, anchor_bundle_pull_token={anchor_token_path}"
    ))
}

/// Seed (idempotently) the macOS anchor bundle-pull token at
/// `MACOS_ANCHOR_BUNDLE_PULL_TOKEN_PATH`.
///
/// If the token already exists, leave its content untouched (so peers
/// already holding the token stay authorised) and only re-assert the
/// 0600 mode. Otherwise mint a fresh 32-byte hex token and write it
/// atomically via a 0600 tempfile + rename in the same 0700-fenced
/// state root, then return the path.
#[cfg(target_os = "macos")]
fn seed_macos_anchor_bundle_pull_token() -> Result<String, String> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let token_path = std::path::Path::new(MACOS_ANCHOR_BUNDLE_PULL_TOKEN_PATH);
    match fs::symlink_metadata(token_path) {
        Ok(_) => {
            // Token exists — re-assert 0600 and keep the content.
            fs::set_permissions(token_path, std::fs::Permissions::from_mode(0o600)).map_err(
                |err| {
                    format!(
                        "set anchor bundle-pull token mode at {} failed: {err}",
                        token_path.display()
                    )
                },
            )?;
            return Ok(token_path.display().to_string());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "inspect anchor bundle-pull token at {} failed: {err}",
                token_path.display()
            ));
        }
    }

    let mut random_bytes = [0u8; 32];
    fill_os_random_bytes(&mut random_bytes, "anchor bundle-pull token")?;
    let mut token = String::with_capacity(random_bytes.len() * 2);
    for byte in random_bytes {
        use std::fmt::Write as _;
        let _ = write!(token, "{byte:02x}");
    }

    let parent = token_path
        .parent()
        .ok_or_else(|| "anchor bundle-pull token path has no parent".to_owned())?;
    let tmp = parent.join(".rustynetd.anchor-bundle-pull.token.tmp");
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(tmp.as_path())
            .map_err(|err| {
                format!(
                    "open anchor bundle-pull token tmp {} failed: {err}",
                    tmp.display()
                )
            })?;
        file.write_all(token.as_bytes())
            .map_err(|err| format!("write anchor bundle-pull token content failed: {err}"))?;
    }
    // Defend against a pre-existing tmp with a looser mode.
    fs::set_permissions(tmp.as_path(), std::fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("set anchor bundle-pull token tmp mode failed: {err}"))?;
    fs::rename(tmp.as_path(), token_path).map_err(|err| {
        format!(
            "publish anchor bundle-pull token {} -> {} failed: {err}",
            tmp.display(),
            token_path.display()
        )
    })?;
    Ok(token_path.display().to_string())
}

/// Standalone macOS anchor bundle-pull token seed, decoupled from genesis.
///
/// The full genesis verb (`ops e2e-bootstrap-macos`) cannot be reused to seed
/// the token on a lab macOS *client*: it requires an owner signing key +
/// passphrase that are never staged on a joined node, and it re-mints
/// membership with `--force`, which would clobber the mesh-wide snapshot the
/// node received when it joined. This verb seeds ONLY the bundle-pull token
/// (>=32 printable-ASCII bytes, 0600, idempotent) under the 0700-fenced state
/// root — no membership mutation, no keys — so the anchor profile's loopback
/// bundle-pull listener can authenticate pulling peers. Fails closed: the token
/// is the sole authority the listener checks (`daemon` rejects empty/short).
#[cfg(not(target_os = "macos"))]
pub fn execute_ops_seed_macos_anchor_token() -> Result<String, String> {
    Err("ops seed-macos-anchor-token is only supported on macOS hosts".to_owned())
}

#[cfg(target_os = "macos")]
pub fn execute_ops_seed_macos_anchor_token() -> Result<String, String> {
    ensure_running_as_root()?;
    // The token lives under the 0700-fenced macOS state root; ensure it exists
    // with the mode the daemon's macos_runtime_acls verifier requires before
    // the seed writes into it.
    run_status(
        "install",
        &["-d", "-m", "0700", MACOS_STATE_ROOT],
        &[],
        "creating macOS state root failed",
    )?;
    let path = seed_macos_anchor_bundle_pull_token()?;
    // The anchor daemon runs as the `rustynetd` service user and opens the
    // token 0600 owner-only; the seed writes it root-owned, so chown it to the
    // daemon user — the same custody the WG keys and membership snapshot the
    // daemon already reads have. Without this the daemon fails closed with
    // "anchor bundle-pull token open failed: Permission denied".
    run_status(
        "chown",
        &["rustynetd:rustynetd", path.as_str()],
        &[],
        "chown anchor bundle-pull token to the daemon user failed",
    )?;
    Ok(format!("macOS anchor bundle-pull token seeded at {path}"))
}

/// Phase 27 reviewer fold-in (MED 1) — provision the canonical
/// macOS System.keychain item for the membership-owner signing-key
/// passphrase.
///
/// Idempotent: deletes any pre-existing item with the same
/// account/service tuple (ignoring "item not found" errors), then
/// adds the fresh secret. The service/account pair MUST match the
/// canonical descriptor in
/// `rustynet_control::credential_unwrap::membership_signing_key_passphrase_descriptor`:
///   - service = "signing_key_passphrase"
///   - account = "membership-owner-signing-key"
#[cfg(target_os = "macos")]
fn provision_macos_membership_signing_keychain_item(passphrase_file: &Path) -> Result<(), String> {
    use zeroize::Zeroizing;

    const SECURITY_BIN: &str = "/usr/bin/security";
    const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";
    const KEYCHAIN_SERVICE: &str = "signing_key_passphrase";
    const KEYCHAIN_ACCOUNT: &str = "membership-owner-signing-key";

    let mut raw =
        fs::read(passphrase_file).map_err(|err| format!("read passphrase file failed: {err}"))?;
    if raw.len() > 4096 {
        raw.zeroize();
        return Err("membership signing passphrase exceeds 4 KiB cap".to_owned());
    }
    // Strip a trailing newline if present; the keychain item must
    // round-trip exactly the bytes the daemon expects.
    if raw.last() == Some(&b'\n') {
        raw.pop();
    }
    let plaintext = Zeroizing::new(raw);
    if plaintext.is_empty() {
        return Err("membership signing passphrase file is empty".to_owned());
    }
    let plaintext_str = std::str::from_utf8(plaintext.as_slice())
        .map_err(|err| format!("membership signing passphrase is not valid utf-8: {err}"))?;
    if plaintext_str.contains('\0') {
        return Err("membership signing passphrase contains NUL byte".to_owned());
    }

    // Idempotent delete-then-add. `delete-generic-password` returns
    // non-zero when the item is absent; ignore that failure mode
    // explicitly. argv-only exec — no shell construction.
    run_allow_failure(
        SECURITY_BIN,
        &[
            "delete-generic-password",
            "-a",
            KEYCHAIN_ACCOUNT,
            "-s",
            KEYCHAIN_SERVICE,
            SYSTEM_KEYCHAIN,
        ],
        &[],
    );

    run_status(
        SECURITY_BIN,
        &[
            "add-generic-password",
            "-a",
            KEYCHAIN_ACCOUNT,
            "-s",
            KEYCHAIN_SERVICE,
            "-w",
            plaintext_str,
            SYSTEM_KEYCHAIN,
        ],
        &[],
        "provisioning macOS System.keychain signing_key_passphrase item failed",
    )?;

    Ok(())
}

/// Track B Step 7 (B1.2) — Windows genesis driver.
///
/// Mirrors the Linux `e2e-bootstrap-host` membership-init step on
/// Windows: ensures the canonical
/// `C:\ProgramData\RustyNet\membership` tree exists, then invokes
/// `rustynetd membership init` with Windows state paths to mint the
/// genesis snapshot. Service install is owned by
/// `Install-RustyNetWindowsService.ps1`; this verb is the genesis
/// follow-up.
///
/// On non-Windows hosts this always returns an error.
#[cfg(not(windows))]
pub fn execute_ops_e2e_bootstrap_windows(
    _node_id: String,
    _network_id: String,
    _passphrase_file: PathBuf,
) -> Result<String, String> {
    Err("ops e2e-bootstrap-windows is only supported on Windows hosts".to_owned())
}

#[cfg(windows)]
pub fn execute_ops_e2e_bootstrap_windows(
    node_id: String,
    network_id: String,
    passphrase_file: PathBuf,
) -> Result<String, String> {
    ensure_running_as_root()?;
    ensure_safe_token("node-id", node_id.as_str())?;
    ensure_safe_token("network-id", network_id.as_str())?;
    if !passphrase_file.is_absolute() {
        return Err(format!(
            "--passphrase-file must be absolute: {}",
            passphrase_file.display()
        ));
    }
    if !passphrase_file.is_file() {
        return Err(format!(
            "passphrase file not found: {}",
            passphrase_file.display()
        ));
    }
    let passphrase_text = passphrase_file.display().to_string();
    ensure_safe_token("passphrase-file", passphrase_text.as_str())?;

    // The membership directory is already created by
    // `Install-RustyNetWindowsService.ps1` with SYSTEM/Administrators
    // ACLs; reuse it directly. If somehow absent, fail-closed — the
    // operator must run the service install first.
    let membership_dir =
        std::path::Path::new(rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_ROOT);
    if !membership_dir.is_dir() {
        return Err(format!(
            "Windows membership directory not found at {}; run Install-RustyNetWindowsService.ps1 first",
            membership_dir.display()
        ));
    }

    run_status(
        "rustynetd",
        &[
            "membership",
            "init",
            "--snapshot",
            rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_SNAPSHOT_PATH,
            "--log",
            rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_LOG_PATH,
            "--watermark",
            rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_WATERMARK_PATH,
            "--owner-signing-key",
            rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_OWNER_SIGNING_KEY_PATH,
            "--owner-signing-key-passphrase-file",
            passphrase_text.as_str(),
            "--node-id",
            node_id.as_str(),
            "--network-id",
            network_id.as_str(),
            "--force",
        ],
        &[],
        "rustynetd membership init failed during Windows e2e bootstrap",
    )?;

    Ok(format!(
        "Windows membership genesis initialized: node_id={node_id}, network_id={network_id}"
    ))
}

/// Install the `rustynetd` Windows service.
///
/// Runs `Install-RustyNetWindowsService.ps1` from the source root resolved via
/// `RUSTYNET_INSTALL_SOURCE_ROOT` or the current working directory.
/// Requires Administrator privileges.
#[cfg(windows)]
pub fn execute_ops_install_windows_service() -> Result<String, String> {
    ensure_running_as_root()?;
    let source_root = resolve_windows_install_source_root()?;
    let script_path = source_root
        .join("scripts")
        .join("bootstrap")
        .join("windows")
        .join("Install-RustyNetWindowsService.ps1");
    if !script_path.is_file() {
        return Err(format!(
            "Windows service install script not found at {}; \
             ensure RUSTYNET_INSTALL_SOURCE_ROOT points to the repo root",
            script_path.display()
        ));
    }
    let script_str = script_path.to_string_lossy().to_string();
    let source_root_str = source_root.to_string_lossy().to_string();
    run_status(
        "powershell.exe",
        &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            script_str.as_str(),
            "-RustyNetRoot",
            source_root_str.as_str(),
            "-InstallRoot",
            r"C:\Program Files\RustyNet",
            "-StateRoot",
            r"C:\ProgramData\RustyNet",
            "-ServiceName",
            "RustyNet",
        ],
        &[],
        "Windows service install script failed",
    )?;
    Ok("RustyNet Windows service installed and started".to_string())
}

/// Whether a relay install may mint a self-signed code-signing certificate and
/// add it to the machine-wide `LocalMachine\Root` store.
///
/// The relay installer signs the relay binary so Windows will accept it. In the
/// lab the binary is built from source and unsigned, so the script mints a
/// throwaway certificate and trusts it machine-wide — acceptable on a
/// disposable guest, and the only reason the mint exists.
///
/// On an operator's real host it is not acceptable: writing to `LocalMachine\Root`
/// makes anything signed by that key trusted for every purpose, for every user,
/// until someone removes it by hand. `role set` is a shipped, ungated path onto
/// a real machine, so it passes `Disallow`. Callers must state which case they
/// are, because the two differ only in consequence, not in mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaySelfSignedCodeSigning {
    /// Lab bring-up on a disposable guest: mint and trust.
    ///
    /// Gated on `vm-lab` so a release build cannot name it. The relay's whole
    /// protection otherwise rests on one enum argument at one call site, and
    /// flipping that argument is a one-line change no test can see; this makes
    /// it a compile error in the builds that reach real operator hosts.
    #[cfg(feature = "vm-lab")]
    Allow,
    /// A real host: never write to the machine root store.
    Disallow,
}

/// Install the `rustynet-relay` Windows service.
///
/// Runs `Install-RustyNetWindowsRelayService.ps1` from the source root resolved
/// via `RUSTYNET_INSTALL_SOURCE_ROOT` or the current working directory.
/// Requires Administrator privileges.
#[cfg(windows)]
pub fn execute_ops_install_windows_relay_service(
    self_signed: RelaySelfSignedCodeSigning,
) -> Result<String, String> {
    ensure_running_as_root()?;
    let source_root = resolve_windows_install_source_root()?;
    let script_path = source_root
        .join("scripts")
        .join("bootstrap")
        .join("windows")
        .join("Install-RustyNetWindowsRelayService.ps1");
    if !script_path.is_file() {
        return Err(format!(
            "Windows relay service install script not found at {}; \
             ensure RUSTYNET_INSTALL_SOURCE_ROOT points to the repo root",
            script_path.display()
        ));
    }
    let script_str = script_path.to_string_lossy().to_string();
    let source_root_str = source_root.to_string_lossy().to_string();
    let mut args = vec![
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        script_str.as_str(),
        "-RustyNetRoot",
        source_root_str.as_str(),
        "-InstallRoot",
        r"C:\Program Files\RustyNet",
        "-RelayRoot",
        r"C:\ProgramData\RustyNet\relay",
        "-ServiceName",
        "RustyNetRelay",
    ];
    if self_signed == RelaySelfSignedCodeSigning::Disallow {
        args.push("-NoSelfSignedCodeSigning");
    }
    run_status(
        "powershell.exe",
        &args,
        &[],
        "Windows relay service install script failed",
    )?;
    Ok("RustyNet Windows relay service installed and hardening-verified".to_string())
}

/// Uninstall the `rustynet-relay` Windows service.
///
/// Runs `Uninstall-RustyNetWindowsRelayService.ps1` from the source root resolved
/// via `RUSTYNET_INSTALL_SOURCE_ROOT` or the current working directory.
/// Requires Administrator privileges.
#[cfg(windows)]
pub fn execute_ops_uninstall_windows_relay_service() -> Result<String, String> {
    ensure_running_as_root()?;
    let source_root = resolve_windows_install_source_root()?;
    let script_path = source_root
        .join("scripts")
        .join("bootstrap")
        .join("windows")
        .join("Uninstall-RustyNetWindowsRelayService.ps1");
    if !script_path.is_file() {
        return Err(format!(
            "Windows relay service uninstall script not found at {}; \
             ensure RUSTYNET_INSTALL_SOURCE_ROOT points to the repo root",
            script_path.display()
        ));
    }
    let script_str = script_path.to_string_lossy().to_string();
    run_status(
        "powershell.exe",
        &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            script_str.as_str(),
            "-InstallRoot",
            r"C:\Program Files\RustyNet",
            "-RelayRoot",
            r"C:\ProgramData\RustyNet\relay",
            "-ServiceName",
            "RustyNetRelay",
        ],
        &[],
        "Windows relay service uninstall script failed",
    )?;
    Ok(
        "RustyNet Windows relay service uninstalled; verifier key and replay store preserved"
            .to_string(),
    )
}

/// Track B Step 3 (B1.4) — install the Windows exit-mode preflight.
///
/// Runs `Install-RustyNetWindowsExitService.ps1` from the source root resolved
/// via `RUSTYNET_INSTALL_SOURCE_ROOT` or the current working directory.
/// Requires Administrator privileges.
#[cfg(windows)]
pub fn execute_ops_install_windows_exit_service() -> Result<String, String> {
    ensure_running_as_root()?;
    let source_root = resolve_windows_install_source_root()?;
    let script_path = source_root
        .join("scripts")
        .join("bootstrap")
        .join("windows")
        .join("Install-RustyNetWindowsExitService.ps1");
    if !script_path.is_file() {
        return Err(format!(
            "Windows exit preflight install script not found at {}; \
             ensure RUSTYNET_INSTALL_SOURCE_ROOT points to the repo root",
            script_path.display()
        ));
    }
    let script_str = script_path.to_string_lossy().to_string();
    run_status(
        "powershell.exe",
        &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            script_str.as_str(),
            "-InstallRoot",
            r"C:\Program Files\RustyNet",
            "-StateRoot",
            r"C:\ProgramData\RustyNet",
        ],
        &[],
        "Windows exit preflight install script failed",
    )?;
    Ok("RustyNet Windows exit preflight installed; IPv4 forwarding enabled".to_string())
}

/// Track B Step 3 (B1.4) — uninstall the Windows exit-mode preflight.
///
/// Runs `Uninstall-RustyNetWindowsExitService.ps1` from the source root resolved
/// via `RUSTYNET_INSTALL_SOURCE_ROOT` or the current working directory.
/// Requires Administrator privileges.
#[cfg(windows)]
pub fn execute_ops_uninstall_windows_exit_service() -> Result<String, String> {
    ensure_running_as_root()?;
    let source_root = resolve_windows_install_source_root()?;
    let script_path = source_root
        .join("scripts")
        .join("bootstrap")
        .join("windows")
        .join("Uninstall-RustyNetWindowsExitService.ps1");
    if !script_path.is_file() {
        return Err(format!(
            "Windows exit preflight uninstall script not found at {}; \
             ensure RUSTYNET_INSTALL_SOURCE_ROOT points to the repo root",
            script_path.display()
        ));
    }
    let script_str = script_path.to_string_lossy().to_string();
    run_status(
        "powershell.exe",
        &[
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            script_str.as_str(),
            "-InstallRoot",
            r"C:\Program Files\RustyNet",
            "-StateRoot",
            r"C:\ProgramData\RustyNet",
        ],
        &[],
        "Windows exit preflight uninstall script failed",
    )?;
    Ok("RustyNet Windows exit preflight uninstalled; IPv4 forwarding disabled".to_string())
}

#[cfg(windows)]
fn resolve_windows_install_source_root() -> Result<PathBuf, String> {
    if let Ok(candidate) = std::env::var("RUSTYNET_INSTALL_SOURCE_ROOT") {
        let path = PathBuf::from(candidate);
        if !path.is_absolute() {
            return Err(format!(
                "RUSTYNET_INSTALL_SOURCE_ROOT must be an absolute path: {}",
                path.display()
            ));
        }
        return Ok(path);
    }
    std::env::current_dir().map_err(|err| format!("failed to resolve working directory: {err}"))
}

/// Which kind of key a membership-add is publishing into `node_pubkey_hex`.
///
/// That field is contractually the node's derived GOSSIP verifying key. Every
/// non-genesis producer historically published the node's WireGuard public key
/// instead, so those nodes' gossip was rejected as an unknown source by every
/// peer. The two variants are spelled out at each call site rather than inferred,
/// so the remaining unaligned producers stay greppable instead of blending in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MembershipGossipIdentity {
    /// The node's derived gossip verifying key — the contractual value.
    Gossip(String),
    /// The node's WireGuard public key, published because this platform cannot
    /// yet produce a gossip identity (Windows has no gossip transport; the lab
    /// macOS path never mints a secret).
    UnalignedWireguard(String),
}

/// Validate a gossip verifying key as exported by `rustynetd key show-gossip-key`.
///
/// Lives here rather than beside its lab caller because `ops_e2e` compiles in
/// every build while `vm_lab` is feature-gated, and one definition is what stops
/// the two drifting.
///
/// NOTE the `VerifyingKey::from_bytes` check is NOT a control that distinguishes a
/// gossip key from a WireGuard key: it decompresses with no canonicity and no
/// low-order check, and accepts roughly half of arbitrary 32-byte strings. It is a
/// well-formedness filter that happens to reject the measured real-world wrong
/// value. What actually separates aligned from unaligned is which flag the caller
/// used.
pub fn parse_gossip_verifying_key_hex(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "gossip verifying key must be 64 hex chars, got {}",
            trimmed.len()
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return Err("gossip verifying key must be lowercase hex".to_owned());
    }
    let mut bytes = [0u8; 32];
    for (index, slot) in bytes.iter_mut().enumerate() {
        let pair = trimmed
            .get(index * 2..index * 2 + 2)
            .ok_or_else(|| "gossip verifying key truncated".to_owned())?;
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|err| format!("gossip verifying key hex decode failed: {err}"))?;
    }
    ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .map_err(|err| format!("gossip verifying key is not a valid Ed25519 point: {err}"))?;
    Ok(trimmed.to_owned())
}

/// X102: argv for the internal `rustynet membership propose-add` call. The
/// human-facing verb refuses a blind_exit capability without
/// `--confirm-irreversible`; this internal, operator-driven lab path appends
/// the flag ONLY when the (already parsed and canonicalised) capability CSV
/// really contains blind_exit -- never as a blanket flag.
fn membership_propose_add_args(
    client_node_id: &str,
    client_pubkey_hex: &str,
    record_path: &str,
    capabilities_csv: &str,
    snapshot: &str,
    log: &str,
) -> Vec<String> {
    let mut args: Vec<String> = [
        "membership",
        "propose-add",
        "--node-id",
        client_node_id,
        "--node-pubkey",
        client_pubkey_hex,
        "--owner",
        client_node_id,
        "--output",
        record_path,
        "--capabilities",
        capabilities_csv,
        "--snapshot",
        snapshot,
        "--log",
        log,
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect();
    args.extend(
        rustynet_control::roles::confirm_irreversible_args_for_capability_csv(capabilities_csv)
            .into_iter()
            .map(str::to_owned),
    );
    args
}

/// X102: argv for the internal `rustynet membership propose-set-capabilities`
/// call (see [`membership_propose_add_args`] for the flag rule).
fn membership_propose_set_capabilities_args(
    node_id: &str,
    capabilities_csv: &str,
    record_path: &str,
    snapshot: &str,
    log: &str,
) -> Vec<String> {
    let mut args: Vec<String> = [
        "membership",
        "propose-set-capabilities",
        "--node-id",
        node_id,
        "--capabilities",
        capabilities_csv,
        "--output",
        record_path,
        "--snapshot",
        snapshot,
        "--log",
        log,
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect();
    args.extend(
        rustynet_control::roles::confirm_irreversible_args_for_capability_csv(capabilities_csv)
            .into_iter()
            .map(str::to_owned),
    );
    args
}

pub fn execute_ops_e2e_membership_add(
    client_node_id: String,
    identity: MembershipGossipIdentity,
    capabilities: String,
    owner_approver_id: String,
) -> Result<String, String> {
    ensure_running_as_root()?;
    ensure_safe_token("client-node-id", client_node_id.as_str())?;
    ensure_safe_token("owner-approver-id", owner_approver_id.as_str())?;
    let capabilities = role_capability_csv(
        &rustynet_control::roles::parse_role_capability_csv(&capabilities)
            .map_err(|err| err.to_string())?,
    );
    // The aligned branch gets the stricter check; the unaligned branch keeps the
    // historical one, because a WireGuard key is not an Ed25519 point and would
    // fail the aligned validation by construction.
    let client_pubkey_hex = match &identity {
        MembershipGossipIdentity::Gossip(hex) => parse_gossip_verifying_key_hex(hex)
            .map_err(|err| format!("client-gossip-pubkey-hex rejected: {err}"))?,
        MembershipGossipIdentity::UnalignedWireguard(hex) => {
            ensure_hex_32("client-pubkey-hex-unaligned-wireguard", hex.as_str())?;
            hex.clone()
        }
    };

    // Phase 27 reviewer fold-in (BLOCKER 2 — CWE-367):
    // The previous implementation staged the signing passphrase tempfile
    // and the per-invocation record/signed workspace under `/tmp` (mode
    // 1777 sticky-writable) with a `fs::create_dir_all` + post-chmod
    // pattern. That left a symlink-TOCTOU window where a hostile local
    // user could pre-create the workspace path as a symlink and have
    // the post-chmod follow it. Mirror the `set_capabilities` hardened
    // path so:
    //   - The per-invocation workspace lives under the reviewed
    //     `credentials-workspace` root (root:rustynetd 0700 on Linux,
    //     SY/BA-only DACL on Windows).
    //   - The workspace dir is created atomically via mkdir(2) with
    //     mode 0700 (rejects any pre-existing leaf, symlink or not).
    //   - The passphrase tempfile is unwrapped via the platform
    //     credential backend (systemd-creds / Keychain / DPAPI) and
    //     written with O_EXCL + 0o600.
    let paths = MembershipMutationPaths::for_current_platform();
    let (work_dir, passphrase_path) = stage_membership_signing_passphrase(&paths)?;
    let record_path = work_dir.join("add.record");
    let signed_path = work_dir.join("add.signed");

    let snapshot_str = paths.snapshot.display().to_string();
    let log_str = paths.log.display().to_string();
    let owner_key_str = paths.owner_signing_key.display().to_string();
    let passphrase_str = passphrase_path.display().to_string();
    let state_paths = paths.state_paths_for_chown();
    let state_path_refs = state_paths.iter().map(String::as_str).collect::<Vec<_>>();

    let result = (|| -> Result<(), String> {
        set_membership_state_permissions_for(state_path_refs.as_slice(), &root_owner_group())?;

        let propose_add_args = membership_propose_add_args(
            client_node_id.as_str(),
            client_pubkey_hex.as_str(),
            record_path.to_string_lossy().as_ref(),
            capabilities.as_str(),
            snapshot_str.as_str(),
            log_str.as_str(),
        );
        run_status(
            "rustynet",
            &propose_add_args
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            &[],
            "membership propose-add failed",
        )?;
        run_status(
            "rustynet",
            &[
                "membership",
                "sign-update",
                "--record",
                record_path.to_string_lossy().as_ref(),
                "--approver-id",
                owner_approver_id.as_str(),
                "--signing-key",
                owner_key_str.as_str(),
                "--signing-key-passphrase-file",
                passphrase_str.as_str(),
                "--output",
                signed_path.to_string_lossy().as_ref(),
            ],
            &[],
            "membership sign-update failed",
        )?;
        run_status(
            "rustynet",
            &[
                "membership",
                "apply-update",
                "--signed-update",
                signed_path.to_string_lossy().as_ref(),
                "--snapshot",
                snapshot_str.as_str(),
                "--log",
                log_str.as_str(),
            ],
            &[],
            "membership apply-update failed",
        )?;
        Ok(())
    })();
    let restore_result = set_membership_state_permissions_for(
        state_path_refs.as_slice(),
        MEMBERSHIP_STATE_OWNER_GROUP,
    );
    secure_remove_file(passphrase_path.as_path());
    let _ = fs::remove_dir_all(work_dir);
    match (result, restore_result) {
        (Ok(()), Ok(())) => {}
        (Err(err), Ok(())) => return Err(err),
        (Ok(()), Err(restore_err)) => return Err(restore_err),
        (Err(err), Err(restore_err)) => {
            return Err(format!(
                "{err}; membership ownership restore failed: {restore_err}"
            ));
        }
    }

    Ok(format!(
        "e2e membership add complete: client_node_id={client_node_id}",
    ))
}

/// Track B Phase 22 — cross-platform paths the
/// `ops e2e-membership-set-capabilities` verb consumes.
///
/// Resolves to the canonical install layout per host OS:
/// - Linux: `/var/lib/rustynet/membership.{snapshot,log,watermark}` +
///   `/etc/rustynet/membership.owner.key`
/// - macOS: `/usr/local/var/rustynet/membership/membership.{snapshot,
///   log,watermark}` + `/usr/local/etc/rustynet/membership.owner.key`
/// - Windows: `C:\ProgramData\RustyNet\membership\membership.{snapshot,
///   log,watermark}` + `\membership.owner.key`
#[derive(Debug, Clone)]
struct MembershipMutationPaths {
    snapshot: PathBuf,
    log: PathBuf,
    watermark: PathBuf,
    owner_signing_key: PathBuf,
    /// Secure parent for the per-invocation passphrase workspace.
    ///
    /// MUST be a root-owned 0700 (Unix) / SYSTEM-Administrators-only
    /// (Windows) directory created at install time so that:
    /// - `/tmp` (mode 1777 sticky-writable) cannot be a parent on any
    ///   reviewed platform (closes the symlink/TOCTOU window where an
    ///   attacker pre-creates the workspace as a symlink and the
    ///   chmod-after-create follows it; CWE-367).
    /// - The eventual passphrase tempfile inherits a reviewed access
    ///   fence even before our own 0600 chmod runs.
    ///
    /// On Linux this is `/var/lib/rustynet/credentials-workspace`
    /// (sibling to the existing state roots). On macOS it is
    /// `/usr/local/var/rustynet/credentials-workspace`. On Windows it
    /// is `C:\ProgramData\RustyNet\credentials-workspace`, which the
    /// W4 verifier validates as SYSTEM/Administrators-only.
    secure_workspace_parent: PathBuf,
}

/// Linux per-invocation credential workspace parent. Root-owned 0700
/// directory pre-created by the install adapter. Eliminates the
/// `/tmp` (mode 1777) TOCTOU window (CWE-367) the previous
/// implementation was exposed to.
#[cfg(target_os = "linux")]
const LINUX_CREDENTIALS_WORKSPACE_DIR: &str = "/var/lib/rustynet/credentials-workspace";

/// macOS per-invocation credential workspace parent. Lives under the
/// reviewed state root (`/usr/local/var/rustynet`) which the macOS
/// install adapter already maintains as 0700 root:rustynetd.
#[cfg(target_os = "macos")]
const MACOS_CREDENTIALS_WORKSPACE_DIR: &str = "/usr/local/var/rustynet/credentials-workspace";

/// Windows per-invocation credential workspace parent. SYSTEM/
/// Administrators-only DACL inherited from
/// `C:\ProgramData\RustyNet\`, validated post-creation by the W4
/// runtime ACL gate.
#[cfg(target_os = "windows")]
const WINDOWS_CREDENTIALS_WORKSPACE_DIR: &str =
    rustynetd::windows_paths::DEFAULT_WINDOWS_CREDENTIALS_WORKSPACE_ROOT;

impl MembershipMutationPaths {
    fn for_current_platform() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                snapshot: PathBuf::from("/var/lib/rustynet/membership.snapshot"),
                log: PathBuf::from("/var/lib/rustynet/membership.log"),
                watermark: PathBuf::from("/var/lib/rustynet/membership.watermark"),
                owner_signing_key: PathBuf::from("/etc/rustynet/membership.owner.key"),
                secure_workspace_parent: PathBuf::from(LINUX_CREDENTIALS_WORKSPACE_DIR),
            }
        }
        #[cfg(target_os = "macos")]
        {
            Self {
                snapshot: PathBuf::from("/usr/local/var/rustynet/membership/membership.snapshot"),
                log: PathBuf::from("/usr/local/var/rustynet/membership/membership.log"),
                watermark: PathBuf::from("/usr/local/var/rustynet/membership/membership.watermark"),
                owner_signing_key: PathBuf::from(MACOS_OWNER_SIGNING_KEY_PATH),
                // /usr/local/var/rustynet is already 0700 root:rustynetd via
                // the macOS install adapter; placing the workspace inside
                // the reviewed state root keeps the plaintext-passphrase
                // tempfile under the same access fence as the snapshot.
                secure_workspace_parent: PathBuf::from(MACOS_CREDENTIALS_WORKSPACE_DIR),
            }
        }
        #[cfg(target_os = "windows")]
        {
            Self {
                snapshot: PathBuf::from(
                    rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_SNAPSHOT_PATH,
                ),
                log: PathBuf::from(rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_LOG_PATH),
                watermark: PathBuf::from(
                    rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_WATERMARK_PATH,
                ),
                owner_signing_key: PathBuf::from(
                    rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_OWNER_SIGNING_KEY_PATH,
                ),
                // C:\ProgramData\RustyNet\credentials-workspace carries
                // the canonical SYSTEM/Administrators-only ACL inherited
                // from \ProgramData\RustyNet\. The per-invocation
                // workspace lives under here and is validated post-
                // creation by the W4 runtime ACL gate so even a future
                // non-inheriting `D:P` ACL on `\secrets\` cannot leave a
                // child workspace with a default DACL.
                secure_workspace_parent: PathBuf::from(WINDOWS_CREDENTIALS_WORKSPACE_DIR),
            }
        }
    }

    fn state_paths_for_chown(&self) -> Vec<String> {
        vec![
            self.snapshot.display().to_string(),
            self.log.display().to_string(),
            self.watermark.display().to_string(),
        ]
    }
}

/// Track B Phase 22 — create a per-invocation 0700 workspace, unwrap the
/// membership signing-key passphrase via the platform credential
/// backend, and write the plaintext to a 0600 tempfile inside the
/// workspace.
///
/// Returns the populated workspace + passphrase file path. The caller
/// must call `secure_remove_file` on the passphrase path and
/// `fs::remove_dir_all` on the workspace once the mutation completes
/// (success or failure). The workspace is created atomically with
/// 0700 mode (Unix) — see `create_membership_workspace_dir_atomic`
/// for the reviewed TOCTOU-safe creation contract — or under the
/// SYSTEM/Administrators-ACLed credentials-workspace root (Windows,
/// then re-validated by the W4 runtime ACL gate) so plaintext
/// material cannot be read by other local identities during the
/// brief window between unwrap and shred.
fn stage_membership_signing_passphrase(
    paths: &MembershipMutationPaths,
) -> Result<(PathBuf, PathBuf), String> {
    stage_signing_passphrase_leaf(paths, "signing-key.passphrase")
}

/// MAC-D12 — the shared, platform-correct credential materialization core.
///
/// `stage_membership_signing_passphrase` (membership mutations) and
/// `materialize_signing_passphrase_workspace` (assignment/traversal/dns-zone
/// bundle issuance) previously used DIFFERENT credential backends: the
/// membership path dispatched through
/// `rustynet_control::credential_unwrap` (systemd-creds on Linux,
/// System.keychain on macOS, DPAPI on Windows), while the bundle-issuance
/// path unconditionally spawned Linux-only `systemd-creds decrypt` — which
/// made `distribute_assignments` structurally impossible on macOS (blocker
/// MAC-D12, MacCellsHarvest_2026-08-28 §17.3). Both callers now go through
/// THIS core, so every signing-passphrase materialization site dispatches
/// through the per-platform `CredentialUnwrapBackend` and the macOS exit
/// cell unwraps from System.keychain exactly like the membership path it
/// already proved live.
///
/// The contract is unchanged from the reviewed membership staging path:
///
/// Returns the populated workspace + passphrase file path. The caller
/// must call `secure_remove_file` on the passphrase path and
/// `fs::remove_dir_all` on the workspace once the mutation completes
/// (success or failure). The workspace is created atomically with
/// 0700 mode (Unix) — see `create_membership_workspace_dir_atomic`
/// for the reviewed TOCTOU-safe creation contract — or under the
/// SYSTEM/Administrators-ACLed credentials-workspace root (Windows,
/// then re-validated by the W4 runtime ACL gate) so plaintext
/// material cannot be read by other local identities during the
/// brief window between unwrap and shred.
fn stage_signing_passphrase_leaf(
    paths: &MembershipMutationPaths,
    leaf: &str,
) -> Result<(PathBuf, PathBuf), String> {
    use rustynet_control::credential_unwrap::{
        CredentialUnwrapBackend, membership_signing_key_passphrase_descriptor,
    };

    // The parent workspace root MUST exist (pre-created by the
    // platform install adapter) and be a real directory — refuse to
    // mutate state if the install path is wrong. Refusing here is a
    // fail-closed default that matches the daemon's startup ACL gates.
    let parent_metadata = fs::symlink_metadata(&paths.secure_workspace_parent).map_err(|err| {
        format!(
            "credential workspace parent missing or unreadable ({}): {err}; \
             run `rustynet ops install-systemd` (Linux) or the platform install adapter \
             so the parent is provisioned with the reviewed ACL",
            paths.secure_workspace_parent.display()
        )
    })?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        return Err(format!(
            "credential workspace parent must be a real directory, not a symlink or file: {}",
            paths.secure_workspace_parent.display()
        ));
    }

    let work_dir = create_membership_workspace_dir_atomic(paths.secure_workspace_parent.as_path())?;

    let passphrase_path = work_dir.join(leaf);
    let descriptor = membership_signing_key_passphrase_descriptor();

    #[cfg(target_os = "linux")]
    let backend: Box<dyn CredentialUnwrapBackend> =
        Box::new(rustynet_control::credential_unwrap::LinuxSystemdCredsBackend::new());
    #[cfg(target_os = "macos")]
    let backend: Box<dyn CredentialUnwrapBackend> =
        Box::new(rustynet_control::credential_unwrap::MacosKeychainBackend::new());
    #[cfg(target_os = "windows")]
    let backend: Box<dyn CredentialUnwrapBackend> =
        Box::new(rustynet_control::credential_unwrap::WindowsDpapiBackend::new());

    let unwrap_result = backend
        .unwrap_credential(&descriptor, Duration::from_secs(30))
        .map_err(|err| {
            format!(
                "membership signing-key passphrase unwrap via {} failed: {err}",
                backend.name()
            )
        });
    let plaintext = match unwrap_result {
        Ok(value) => value,
        Err(err) => {
            // Clean up the empty workspace so we never leave stale dirs
            // behind on a failed unwrap.
            let _ = fs::remove_dir_all(&work_dir);
            return Err(err);
        }
    };
    if plaintext.is_empty() {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!(
            "membership signing-key passphrase unwrap via {} produced empty plaintext",
            backend.name()
        ));
    }

    // Write plaintext to a fresh 0600 file inside the 0700 workspace.
    // create_new + O_EXCL ensures an attacker cannot pre-create the path
    // with a symlink. On Windows create_new still atomically fails if
    // the target already exists.
    let write_result = (|| -> Result<(), String> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&passphrase_path).map_err(|err| {
            format!(
                "create passphrase tempfile failed ({}): {err}",
                passphrase_path.display()
            )
        })?;
        file.write_all(plaintext.as_slice()).map_err(|err| {
            format!(
                "write passphrase tempfile failed ({}): {err}",
                passphrase_path.display()
            )
        })?;
        if !plaintext.ends_with(b"\n") {
            file.write_all(b"\n").map_err(|err| {
                format!(
                    "append trailing newline to passphrase tempfile failed ({}): {err}",
                    passphrase_path.display()
                )
            })?;
        }
        file.sync_all().map_err(|err| {
            format!(
                "sync passphrase tempfile failed ({}): {err}",
                passphrase_path.display()
            )
        })?;
        Ok(())
    })();
    if let Err(err) = write_result {
        secure_remove_file(passphrase_path.as_path());
        let _ = fs::remove_dir_all(&work_dir);
        return Err(err);
    }
    set_unix_mode(passphrase_path.as_path(), 0o600)?;

    Ok((work_dir, passphrase_path))
}

/// Track B Phase 22 follow-up — atomically create the per-invocation
/// credential workspace directory under `parent` with 0700 mode (Unix)
/// or default SYSTEM/Administrators inheritance (Windows), then
/// validate the resulting ACL fail-closed on Windows.
///
/// The created directory always wins the create-vs-replace race because:
/// - Unix path uses `DirBuilder::mode(0o700).create(...)` — backed by
///   `mkdir(2)` with the 0700 mode applied at creation time. If the
///   leaf path already exists (regular file, directory, OR symlink
///   pointing anywhere), `create` returns `AlreadyExists` and we
///   retry with a fresh random suffix. This eliminates the previous
///   `create_dir_all` + post-chmod TOCTOU window (CWE-367) where an
///   attacker could pre-create the target as a symlink to a
///   directory they wanted to chmod 0700.
/// - Windows path uses `fs::create_dir` (`CreateDirectoryW`) which is
///   also atomic-create-or-fail. The new directory inherits its DACL
///   from `parent` (always SYSTEM/Administrators-only under the
///   reviewed install layout), and we re-validate with the W4 runtime
///   ACL gate after creation so any drift in the parent's
///   non-inheriting `D:P` ACL is caught fail-closed.
fn create_membership_workspace_dir_atomic(parent: &Path) -> Result<PathBuf, String> {
    const MAX_ATTEMPTS: u32 = 32;
    for _attempt in 0..MAX_ATTEMPTS {
        let candidate = parent.join(format!(
            "rustynet-membership-update.{}.{}",
            std::process::id(),
            unique_suffix()
        ));
        let create_result = create_owner_only_dir_atomic(candidate.as_path());
        match create_result {
            Ok(()) => {
                // On Windows the directory inherits its DACL from the
                // reviewed credentials-workspace root, but a future
                // non-inheriting `D:P` ACL on the parent could leave
                // the child with a default DACL that includes
                // WRITE_DAC for non-SYSTEM users. Re-validate the W4
                // runtime ACL contract before returning so a drifted
                // parent fails closed at use time.
                #[cfg(target_os = "windows")]
                {
                    if let Err(err) = rustynetd::windows_paths::validate_windows_runtime_acl(
                        candidate.as_path(),
                        "membership credentials workspace",
                    ) {
                        let _ = fs::remove_dir_all(candidate.as_path());
                        return Err(format!(
                            "membership credentials workspace ACL validation failed; \
                             the parent {} may have lost the reviewed \
                             SYSTEM/Administrators-only DACL: {err}",
                            parent.display()
                        ));
                    }
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "creating membership credentials workspace {} failed: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "unable to allocate a free membership credentials workspace under {} after {MAX_ATTEMPTS} attempts",
        parent.display()
    ))
}

/// Atomic, owner-only directory creation that fails on collision.
///
/// On Unix this calls `mkdir(2)` via `DirBuilder` with mode 0o700
/// applied at creation. Because the kernel rejects `mkdir` on any
/// existing leaf (regular file, directory, or dangling symlink), a
/// successful return guarantees the new inode is the one we just
/// created with the desired mode — no separate chmod is needed.
///
/// On Windows this calls `CreateDirectoryW` via `fs::create_dir`,
/// which is also atomic-create-or-fail and inherits the parent ACL.
fn create_owner_only_dir_atomic(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.recursive(false);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        // Windows: CreateDirectoryW is atomic-create-or-fail and
        // inherits the parent's DACL by default. Post-creation
        // validation runs in the caller.
        fs::create_dir(path)
    }
}

pub fn execute_ops_e2e_membership_set_capabilities(
    node_id: String,
    capabilities: String,
    owner_approver_id: String,
) -> Result<String, String> {
    ensure_running_as_root()?;
    ensure_safe_token("node-id", node_id.as_str())?;
    ensure_safe_token("owner-approver-id", owner_approver_id.as_str())?;
    let capabilities = role_capability_csv(
        &rustynet_control::roles::parse_role_capability_csv(&capabilities)
            .map_err(|err| err.to_string())?,
    );

    let paths = MembershipMutationPaths::for_current_platform();
    let (work_dir, passphrase_path) = stage_membership_signing_passphrase(&paths)?;
    let record_path = work_dir.join("set-capabilities.record");
    let signed_path = work_dir.join("set-capabilities.signed");

    let snapshot_str = paths.snapshot.display().to_string();
    let log_str = paths.log.display().to_string();
    let owner_key_str = paths.owner_signing_key.display().to_string();
    let passphrase_str = passphrase_path.display().to_string();
    let state_paths = paths.state_paths_for_chown();
    let state_path_refs = state_paths.iter().map(String::as_str).collect::<Vec<_>>();

    let result = (|| -> Result<(), String> {
        set_membership_state_permissions_for(state_path_refs.as_slice(), &root_owner_group())?;

        let propose_set_args = membership_propose_set_capabilities_args(
            node_id.as_str(),
            capabilities.as_str(),
            record_path.to_string_lossy().as_ref(),
            snapshot_str.as_str(),
            log_str.as_str(),
        );
        run_status(
            "rustynet",
            &propose_set_args
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            &[],
            "membership propose-set-capabilities failed",
        )?;
        run_status(
            "rustynet",
            &[
                "membership",
                "sign-update",
                "--record",
                record_path.to_string_lossy().as_ref(),
                "--approver-id",
                owner_approver_id.as_str(),
                "--signing-key",
                owner_key_str.as_str(),
                "--signing-key-passphrase-file",
                passphrase_str.as_str(),
                "--output",
                signed_path.to_string_lossy().as_ref(),
            ],
            &[],
            "membership sign-update failed",
        )?;
        run_status(
            "rustynet",
            &[
                "membership",
                "apply-update",
                "--signed-update",
                signed_path.to_string_lossy().as_ref(),
                "--snapshot",
                snapshot_str.as_str(),
                "--log",
                log_str.as_str(),
            ],
            &[],
            "membership apply-update failed",
        )?;
        emit_anchor_bundle_pull_capability_audit(capabilities.as_str())?;
        Ok(())
    })();
    let restore_result = set_membership_state_permissions_for(
        state_path_refs.as_slice(),
        MEMBERSHIP_STATE_OWNER_GROUP,
    );
    secure_remove_file(passphrase_path.as_path());
    let _ = fs::remove_dir_all(work_dir);
    match (result, restore_result) {
        (Ok(()), Ok(())) => {}
        (Err(err), Ok(())) => return Err(err),
        (Ok(()), Err(restore_err)) => return Err(restore_err),
        (Err(err), Err(restore_err)) => {
            return Err(format!(
                "{err}; membership ownership restore failed: {restore_err}"
            ));
        }
    }

    Ok(format!(
        "e2e membership set-capabilities complete: node_id={node_id} capabilities={capabilities}",
    ))
}

fn emit_anchor_bundle_pull_capability_audit(capabilities: &str) -> Result<(), String> {
    use rustynet_control::role_audit::{
        CapabilityMutationKind, RoleTransitionEvent, RoleTransitionOutcome,
    };
    use rustynet_control::role_presets::Capability;

    let mutation = if capabilities
        .split(',')
        .any(|capability| capability.trim() == "anchor.bundle_pull")
    {
        CapabilityMutationKind::Add
    } else {
        CapabilityMutationKind::Remove
    };
    let path = crate::role_cli::resolve_audit_log_path();
    rustynet_control::role_audit::append_role_audit_entry(
        &path,
        unix_now(),
        &RoleTransitionEvent::CapabilityMutation {
            capability: Capability::AnchorBundlePull,
            mutation,
            outcome: RoleTransitionOutcome::Succeeded,
            error_category: None,
        },
    )
    .map(|_| ())
    .map_err(|err| format!("role-transition audit append failed: {err}"))
}

pub fn execute_ops_e2e_issue_assignments(
    exit_node_id: String,
    client_node_id: String,
    exit_endpoint: String,
    client_endpoint: String,
    exit_pubkey_hex: String,
    client_pubkey_hex: String,
    artifact_dir: Option<PathBuf>,
) -> Result<String, String> {
    ensure_running_as_root()?;
    for (label, value) in [
        ("exit-node-id", exit_node_id.as_str()),
        ("client-node-id", client_node_id.as_str()),
        ("exit-endpoint", exit_endpoint.as_str()),
        ("client-endpoint", client_endpoint.as_str()),
    ] {
        ensure_safe_token(label, value)?;
    }
    ensure_hex_32("exit-pubkey-hex", exit_pubkey_hex.as_str())?;
    ensure_hex_32("client-pubkey-hex", client_pubkey_hex.as_str())?;

    let artifact_dir = artifact_dir.unwrap_or_else(|| {
        PathBuf::from(format!(
            "/run/rustynet/e2e-issue-artifacts.{}.{}",
            std::process::id(),
            unique_suffix()
        ))
    });
    if !artifact_dir.is_absolute() {
        return Err(format!(
            "--artifact-dir must be an absolute path: {}",
            artifact_dir.display()
        ));
    }
    let artifact_dir_text = artifact_dir.display().to_string();
    ensure_safe_remote_path(artifact_dir_text.as_str())?;
    match fs::symlink_metadata(&artifact_dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "--artifact-dir must not be a symlink: {}",
                    artifact_dir.display()
                ));
            }
            if !metadata.is_dir() {
                return Err(format!(
                    "--artifact-dir must be a directory: {}",
                    artifact_dir.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(&artifact_dir).map_err(|create_err| {
                format!(
                    "failed to create artifact directory {}: {create_err}",
                    artifact_dir.display()
                )
            })?;
        }
        Err(err) => {
            return Err(format!(
                "failed to inspect artifact directory {}: {err}",
                artifact_dir.display()
            ));
        }
    }
    set_unix_mode(artifact_dir.as_path(), 0o700)?;

    let assignment_pub_path = artifact_dir.join("rustynet-assignment.pub");
    let assignment_exit_path = artifact_dir.join("rustynet-exit.assignment");
    let assignment_client_path = artifact_dir.join("rustynet-client.assignment");
    let traversal_pub_path = artifact_dir.join("rustynet-traversal.pub");
    let traversal_exit_path = artifact_dir.join("rustynet-exit.traversal");
    let traversal_client_path = artifact_dir.join("rustynet-client.traversal");
    for output_path in [
        assignment_pub_path.as_path(),
        assignment_exit_path.as_path(),
        assignment_client_path.as_path(),
        traversal_pub_path.as_path(),
        traversal_exit_path.as_path(),
        traversal_client_path.as_path(),
    ] {
        if output_path.exists() {
            return Err(format!(
                "artifact output path already exists: {}",
                output_path.display()
            ));
        }
    }

    let assignment_pub_path_text = assignment_pub_path.display().to_string();
    let assignment_exit_path_text = assignment_exit_path.display().to_string();
    let assignment_client_path_text = assignment_client_path.display().to_string();

    // Phase 27 reviewer fold-in (HIGH 2 — CWE-367):
    // Migrate this code path from `/tmp` to the reviewed
    // `credentials-workspace` root. `materialize_signing_passphrase_workspace`
    // wraps `create_membership_workspace_dir_atomic` (TOCTOU-safe mkdir(2)
    // with mode 0700 applied at creation) plus an O_EXCL+0o600 plaintext
    // tempfile inside the workspace.
    let (work_dir, passphrase_pathbuf) =
        materialize_signing_passphrase_workspace("two-node-assignment")?;
    let passphrase_path = passphrase_pathbuf.display().to_string();
    let result = (|| -> Result<(), String> {
        if !Path::new(ASSIGNMENT_SIGNING_SECRET_PATH).is_file() {
            run_status(
                "rustynet",
                &[
                    "assignment",
                    "init-signing-secret",
                    "--output",
                    ASSIGNMENT_SIGNING_SECRET_PATH,
                    "--signing-secret-passphrase-file",
                    passphrase_path.as_str(),
                    "--force",
                ],
                &[],
                "initializing assignment signing secret failed",
            )?;
        }

        let exit_capabilities =
            role_capability_csv(&[RoleCapability::Anchor, RoleCapability::ExitServer]);
        let client_capabilities = role_capability_csv(&[RoleCapability::Client]);
        let nodes_spec = format!(
            "{exit_node_id}|{exit_endpoint}|{exit_pubkey_hex}|{exit_node_id}|{exit_node_id}|linux||{exit_capabilities};{client_node_id}|{client_endpoint}|{client_pubkey_hex}|{client_node_id}|{client_node_id}|linux||{client_capabilities}",
        );
        let allow_spec =
            format!("{client_node_id}|{exit_node_id};{exit_node_id}|{client_node_id}",);

        run_status(
            "rustynet",
            &[
                "assignment",
                "issue",
                "--target-node-id",
                exit_node_id.as_str(),
                "--nodes",
                nodes_spec.as_str(),
                "--allow",
                allow_spec.as_str(),
                "--signing-secret",
                ASSIGNMENT_SIGNING_SECRET_PATH,
                "--signing-secret-passphrase-file",
                passphrase_path.as_str(),
                "--output",
                assignment_exit_path_text.as_str(),
                "--verifier-key-output",
                assignment_pub_path_text.as_str(),
                "--ttl-secs",
                "300",
            ],
            &[],
            "issuing exit assignment failed",
        )?;
        run_status(
            "rustynet",
            &[
                "assignment",
                "issue",
                "--target-node-id",
                client_node_id.as_str(),
                "--nodes",
                nodes_spec.as_str(),
                "--allow",
                allow_spec.as_str(),
                "--signing-secret",
                ASSIGNMENT_SIGNING_SECRET_PATH,
                "--signing-secret-passphrase-file",
                passphrase_path.as_str(),
                "--output",
                assignment_client_path_text.as_str(),
                "--verifier-key-output",
                assignment_pub_path_text.as_str(),
                "--exit-node-id",
                exit_node_id.as_str(),
                "--ttl-secs",
                "300",
            ],
            &[],
            "issuing client assignment failed",
        )?;

        let signing_secret = crate::secret_material::load_assignment_signing_secret(
            Path::new(ASSIGNMENT_SIGNING_SECRET_PATH),
            passphrase_pathbuf.as_path(),
        )?;
        let traversal_artifacts = issue_two_node_traversal_artifacts(
            signing_secret.as_slice(),
            exit_node_id.as_str(),
            client_node_id.as_str(),
            exit_endpoint.as_str(),
            client_endpoint.as_str(),
            exit_pubkey_hex.as_str(),
            client_pubkey_hex.as_str(),
        )?;
        fs::write(
            traversal_pub_path.as_path(),
            format!("{}\n", traversal_artifacts.verifier_key_hex),
        )
        .map_err(|err| format!("write traversal verifier key failed: {err}"))?;
        fs::write(
            traversal_exit_path.as_path(),
            traversal_artifacts.exit_bundle_wire,
        )
        .map_err(|err| format!("write exit traversal bundle failed: {err}"))?;
        fs::write(
            traversal_client_path.as_path(),
            traversal_artifacts.client_bundle_wire,
        )
        .map_err(|err| format!("write client traversal bundle failed: {err}"))?;
        for output_path in [
            assignment_pub_path.as_path(),
            assignment_exit_path.as_path(),
            assignment_client_path.as_path(),
            traversal_pub_path.as_path(),
            traversal_exit_path.as_path(),
            traversal_client_path.as_path(),
        ] {
            set_unix_mode(output_path, 0o600)?;
        }
        Ok(())
    })();
    secure_remove_file(passphrase_pathbuf.as_path());
    let _ = fs::remove_dir_all(work_dir);
    result?;

    Ok(format!(
        "e2e assignment issuance complete: exit_node_id={exit_node_id} client_node_id={client_node_id} artifact_dir={}",
        artifact_dir.display(),
    ))
}

struct GenericAssignmentSpec {
    target_node_id: String,
    exit_node_id: Option<String>,
}

struct GenericTraversalNodeSpec {
    node_id: String,
    endpoint: String,
    public_key: [u8; 32],
    /// Optional capabilities override; defaults to `[Client]` when absent.
    capabilities: Option<Vec<RoleCapability>>,
}

struct GenericTraversalAllowSpec {
    source_node_id: String,
    target_node_id: String,
}

#[derive(Debug)]
struct IssuedAssignmentBundle {
    target_node_id: String,
    wire: String,
}

#[derive(Debug)]
struct IssuedTraversalPairBundle {
    source_node_id: String,
    target_node_id: String,
    wire: String,
}

#[derive(Debug)]
struct IssuedTraversalArtifacts {
    verifier_key_hex: String,
    pair_bundles: Vec<IssuedTraversalPairBundle>,
    aggregate_bundles: BTreeMap<String, String>,
}

#[derive(Debug)]
struct IssuedDnsZoneBundle {
    subject_node_id: String,
    wire: String,
}

pub fn execute_ops_e2e_issue_assignment_bundles_from_env(
    config: E2eIssueAssignmentBundlesFromEnvConfig,
) -> Result<String, String> {
    ensure_running_as_root()?;
    let env_values = load_simple_env_file(config.env_file.as_path(), "assignment env file")?;
    let nodes_spec = env_required_value(&env_values, "NODES_SPEC", "assignment env file")?;
    let allow_spec = env_required_value(&env_values, "ALLOW_SPEC", "assignment env file")?;
    let assignments_spec =
        env_required_value(&env_values, "ASSIGNMENTS_SPEC", "assignment env file")?;
    ensure_safe_spec("nodes-spec", nodes_spec.as_str())?;
    ensure_safe_spec("allow-spec", allow_spec.as_str())?;
    ensure_safe_spec("assignments-spec", assignments_spec.as_str())?;

    // Fail loud on a present-but-malformed BUNDLE_TTL_SECS instead of silently
    // swallowing it into the default — the TTL bounds the bundle's freshness /
    // replay window, so a typo'd value must surface, not quietly become 300.
    // Absent stays the explicit default. The signed-bundle builder still
    // enforces its per-bundle upper cap.
    let bundle_ttl_secs: u64 = match env_values.get("BUNDLE_TTL_SECS") {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|err| format!("invalid BUNDLE_TTL_SECS in assignment env: {err}"))?,
        None => 300,
    };
    let nodes = parse_generic_nodes(nodes_spec.as_str())?;
    let known_node_ids = nodes
        .iter()
        .map(|node| node.node_id.clone())
        .collect::<BTreeSet<_>>();
    let allow_pairs = parse_generic_allow_specs(allow_spec.as_str())?;
    let assignment_specs = parse_generic_assignment_specs(assignments_spec.as_str())?;
    prepare_clean_issue_dir(config.issue_dir.as_path(), "assignment issue dir")?;

    for pair in &allow_pairs {
        if !known_node_ids.contains(pair.target_node_id.as_str()) {
            return Err(format!(
                "target node {} from ALLOW_SPEC is missing in NODES_SPEC",
                pair.target_node_id
            ));
        }
        if !known_node_ids.contains(pair.source_node_id.as_str()) {
            return Err(format!(
                "source node {} from ALLOW_SPEC is missing in NODES_SPEC",
                pair.source_node_id
            ));
        }
    }

    for assignment in &assignment_specs {
        if !known_node_ids.contains(assignment.target_node_id.as_str()) {
            return Err(format!(
                "assignment target node is missing from NODES_SPEC: {}",
                assignment.target_node_id
            ));
        }
        if let Some(exit_node_id) = assignment.exit_node_id.as_ref()
            && !known_node_ids.contains(exit_node_id.as_str())
        {
            return Err(format!(
                "assignment exit node is missing from NODES_SPEC: {exit_node_id}"
            ));
        }
    }

    let verifier_key_output = config.issue_dir.join("rn-assignment.pub");
    let (work_dir, passphrase_path) = materialize_signing_passphrase_workspace("assignment")?;
    let result = (|| -> Result<(), String> {
        ensure_regular_file(
            Path::new(ASSIGNMENT_SIGNING_SECRET_PATH),
            "assignment signing secret",
        )?;
        let signing_secret = crate::secret_material::load_assignment_signing_secret(
            Path::new(ASSIGNMENT_SIGNING_SECRET_PATH),
            passphrase_path.as_path(),
        )?;
        let (verifier_key_hex, bundles) = issue_assignment_bundle_artifacts(
            signing_secret.as_slice(),
            nodes.as_slice(),
            allow_pairs.as_slice(),
            assignment_specs.as_slice(),
            bundle_ttl_secs,
        )?;
        for bundle in &bundles {
            let output_path = config.issue_dir.join(format!(
                "rn-assignment-{}.assignment",
                bundle.target_node_id
            ));
            fs::write(output_path.as_path(), bundle.wire.as_bytes()).map_err(|err| {
                format!(
                    "write assignment bundle failed ({}): {err}",
                    output_path.display()
                )
            })?;
        }
        fs::write(
            verifier_key_output.as_path(),
            format!("{verifier_key_hex}\n").as_bytes(),
        )
        .map_err(|err| {
            format!(
                "write assignment verifier key failed ({}): {err}",
                verifier_key_output.display()
            )
        })?;
        set_unix_mode(verifier_key_output.as_path(), 0o600)?;
        for assignment in &assignment_specs {
            let output_path = config.issue_dir.join(format!(
                "rn-assignment-{}.assignment",
                assignment.target_node_id
            ));
            set_unix_mode(output_path.as_path(), 0o600)?;
        }
        Ok(())
    })();
    secure_remove_file(passphrase_path.as_path());
    let _ = fs::remove_dir_all(work_dir);
    result?;

    Ok(format!(
        "e2e assignment bundle issuance complete: env_file={} issue_dir={}",
        config.env_file.display(),
        config.issue_dir.display()
    ))
}

/// File extension of a preissued relay session token. MUST equal the extension
/// the daemon's spool reader accepts (`PREISSUED_RELAY_TOKEN_EXTENSION` in
/// `rustynetd/src/relay_client.rs`); the pin test below asserts the literal.
pub(crate) const RELAY_TOKEN_FILE_EXTENSION: &str = "relay-token";
/// Verifier-key witness the relay-token issuer writes next to the tokens: the
/// hex endpoint-hint PUBLIC key the tokens verify under.
pub(crate) const RELAY_TOKEN_VERIFIER_FILE: &str = "rn-relay-token.pub";
/// Hard bounds on one issuance run. The daemon's spool holds at most 128 files
/// (`PREISSUED_RELAY_TOKEN_MAX_FILES`); one run stays far below that so a few
/// generations can coexist before the expired ones are purged.
const RELAY_TOKEN_ISSUE_MAX_PAIRS: usize = 8;
const RELAY_TOKEN_ISSUE_MAX_PER_PAIR: u64 = 8;

/// One parsed relay-token issuance request (the env file's decoded content).
#[derive(Debug, PartialEq, Eq)]
struct RelayTokenIssueRequest {
    nodes_spec: String,
    allow_spec: String,
    relay_label: String,
    /// Directed `(node_id, peer_node_id)` pairs: the node that will PRESENT the
    /// token, and the peer the relay session is for.
    pairs: Vec<(String, String)>,
    tokens_per_pair: u64,
    ttl_secs: u64,
}

#[derive(Debug)]
struct IssuedRelayTokenFile {
    file_name: String,
    wire: String,
}

#[derive(Debug)]
struct IssuedRelayTokenArtifacts {
    verifier_key_hex: String,
    tokens: Vec<IssuedRelayTokenFile>,
}

/// Decodes and bounds the relay-token env file. Every key is REQUIRED -- no
/// defaults, so a writer cannot silently mint tokens with a lifetime or count
/// it did not choose (the same rule `TRAVERSAL_TTL_SECS` learned the hard way).
///
/// ```text
/// NODES_SPEC / ALLOW_SPEC      as for the traversal issuer
/// RELAY_ID                     relay label, <= 16 ASCII bytes (e.g. relay-local)
/// RELAY_TOKEN_PAIRS            node_id|peer_node_id;...  (directed, <= 8)
/// RELAY_TOKENS_PER_PAIR        1..=8
/// RELAY_TOKEN_TTL_SECS         1..=120 (the product maximum)
/// ```
fn parse_relay_token_issue_request(
    values: &BTreeMap<String, String>,
) -> Result<RelayTokenIssueRequest, String> {
    let label = "relay token env file";
    let nodes_spec = env_required_value(values, "NODES_SPEC", label)?;
    let allow_spec = env_required_value(values, "ALLOW_SPEC", label)?;
    ensure_safe_spec("nodes-spec", nodes_spec.as_str())?;
    ensure_safe_spec("allow-spec", allow_spec.as_str())?;
    let relay_label = env_required_value(values, "RELAY_ID", label)?;
    ensure_safe_token("relay-id", relay_label.as_str())?;
    rustynet_control::canonical_relay_id_from_label(relay_label.as_str())
        .map_err(|err| format!("RELAY_ID invalid: {err}"))?;

    let pairs_spec = env_required_value(values, "RELAY_TOKEN_PAIRS", label)?;
    ensure_safe_spec("relay-token-pairs", pairs_spec.as_str())?;
    let mut pairs: Vec<(String, String)> = Vec::new();
    for entry in pairs_spec.split(';') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((node_id, peer_node_id)) = trimmed.split_once('|') else {
            return Err(format!(
                "invalid RELAY_TOKEN_PAIRS entry {trimmed:?}; expected node_id|peer_node_id"
            ));
        };
        ensure_safe_token("relay-token node-id", node_id)?;
        ensure_safe_token("relay-token peer-node-id", peer_node_id)?;
        if node_id == peer_node_id {
            return Err(format!(
                "RELAY_TOKEN_PAIRS entry {trimmed:?} names the same node twice"
            ));
        }
        let pair = (node_id.to_owned(), peer_node_id.to_owned());
        if pairs.contains(&pair) {
            return Err(format!(
                "RELAY_TOKEN_PAIRS lists {trimmed:?} more than once"
            ));
        }
        pairs.push(pair);
    }
    if pairs.is_empty() || pairs.len() > RELAY_TOKEN_ISSUE_MAX_PAIRS {
        return Err(format!(
            "RELAY_TOKEN_PAIRS must list 1..={RELAY_TOKEN_ISSUE_MAX_PAIRS} directed pairs (got {})",
            pairs.len()
        ));
    }

    let tokens_per_pair = env_required_value(values, "RELAY_TOKENS_PER_PAIR", label)?
        .parse::<u64>()
        .map_err(|err| format!("invalid RELAY_TOKENS_PER_PAIR: {err}"))?;
    if tokens_per_pair == 0 || tokens_per_pair > RELAY_TOKEN_ISSUE_MAX_PER_PAIR {
        return Err(format!(
            "RELAY_TOKENS_PER_PAIR must be 1..={RELAY_TOKEN_ISSUE_MAX_PER_PAIR} (got {tokens_per_pair})"
        ));
    }
    let ttl_secs = env_required_value(values, "RELAY_TOKEN_TTL_SECS", label)?
        .parse::<u64>()
        .map_err(|err| format!("invalid RELAY_TOKEN_TTL_SECS: {err}"))?;
    if ttl_secs == 0 || ttl_secs > MAX_RELAY_SESSION_TOKEN_TTL_SECS {
        return Err(format!(
            "RELAY_TOKEN_TTL_SECS must be 1..={MAX_RELAY_SESSION_TOKEN_TTL_SECS} (got {ttl_secs})"
        ));
    }
    Ok(RelayTokenIssueRequest {
        nodes_spec,
        allow_spec,
        relay_label,
        pairs,
        tokens_per_pair,
        ttl_secs,
    })
}

/// Mints the requested tokens through `ControlPlaneCore::issue_relay_session_token`
/// (the one in-tree issuer: it enforces the 120 s cap, distinct node/peer and the
/// ALLOW policy) and self-verifies every token under the endpoint-hint verifier
/// before returning it. Each token is bound to exactly one
/// `(node, peer, relay id)` triple. File names sort chronologically
/// (`{issued:010}-{pair:02}-{seq:02}`; deliberately no nonce bytes, which are
/// the relay's anti-replay key and would otherwise show up in argv and `ls`),
/// so the daemon's sorted spool scan consumes the oldest token first.
fn issue_relay_session_token_artifacts(
    signing_secret: &[u8],
    nodes: &[GenericTraversalNodeSpec],
    allow_pairs: &[GenericTraversalAllowSpec],
    request: &RelayTokenIssueRequest,
    issued_at_unix: u64,
) -> Result<IssuedRelayTokenArtifacts, String> {
    let core = control_plane_core_from_generic_specs(signing_secret, nodes, allow_pairs)?;
    let verifier_key_hex = core.endpoint_hint_verifier_key_hex();
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&core.endpoint_hint_verifying_key)
        .map_err(|err| format!("endpoint-hint verifier key invalid: {err}"))?;
    let mut tokens = Vec::new();
    for (pair_index, (node_id, peer_node_id)) in request.pairs.iter().enumerate() {
        for seq in 0..request.tokens_per_pair {
            let token = core
                .issue_relay_session_token(RelaySessionTokenRequest {
                    node_id: node_id.clone(),
                    peer_node_id: peer_node_id.clone(),
                    relay_id: request.relay_label.clone(),
                    requested_at_unix: issued_at_unix,
                    ttl_secs: request.ttl_secs,
                })
                .map_err(|err| {
                    format!("issue relay token {node_id} -> {peer_node_id} failed: {err}")
                })?;
            token
                .verify_signature(&verifying_key)
                .map_err(|err| format!("self-verify of relay token failed: {err}"))?;
            tokens.push(IssuedRelayTokenFile {
                file_name: format!(
                    "{issued_at_unix:010}-{pair_index:02}-{seq:02}.{RELAY_TOKEN_FILE_EXTENSION}"
                ),
                wire: relay_session_token_to_wire(&token),
            });
        }
    }
    Ok(IssuedRelayTokenArtifacts {
        verifier_key_hex,
        tokens,
    })
}

/// Test seam for the lab harness: run the REAL env-file parser, request
/// parser and token mint on an env-file body the harness rendered, and return
/// each minted file name with the (node, peer) pair it was minted for. A
/// harness that writes a pair the control plane refuses fails here, instead of
/// on the first lab run that reaches the relay stage.
#[cfg(test)]
pub(crate) fn mint_relay_tokens_from_env_text_for_test(
    env_text: &str,
    issued_at_unix: u64,
) -> Result<Vec<(String, String, String)>, String> {
    let values = parse_simple_env_content(env_text, "relay token env file")?;
    let request = parse_relay_token_issue_request(&values)?;
    let nodes = parse_generic_nodes(request.nodes_spec.as_str())?;
    let allow = parse_generic_allow_specs(request.allow_spec.as_str())?;
    let artifacts =
        issue_relay_session_token_artifacts(&[7u8; 32], &nodes, &allow, &request, issued_at_unix)?;
    let per_pair = usize::try_from(request.tokens_per_pair)
        .map_err(|err| format!("tokens per pair does not fit usize: {err}"))?;
    Ok(artifacts
        .tokens
        .iter()
        .enumerate()
        .map(|(index, token)| {
            let (node, peer) = request.pairs[index / per_pair].clone();
            (token.file_name.clone(), node, peer)
        })
        .collect())
}

/// `ops e2e-issue-relay-session-tokens-from-env`: mint short-lived, one-use
/// relay session tokens for the preissued token spool
/// (`RUSTYNET_RELAY_SESSION_TOKEN_SPOOL_DIR`) of the named nodes. Runs where the
/// assignment signing secret already lives (the exit guest, through the same
/// adapter path as the bundle issuers) and needs the same decrypted passphrase
/// workspace. Writes token files (0600) and the public verifier key into
/// `--issue-dir`; token contents are bearer credentials for at most 120 s and
/// are never logged or put in argv.
pub fn execute_ops_e2e_issue_relay_session_tokens_from_env(
    config: E2eIssueRelaySessionTokensFromEnvConfig,
) -> Result<String, String> {
    ensure_running_as_root()?;
    let env_values = load_simple_env_file(config.env_file.as_path(), "relay token env file")?;
    let request = parse_relay_token_issue_request(&env_values)?;
    let nodes = parse_generic_nodes(request.nodes_spec.as_str())?;
    if nodes.len() < 2 {
        return Err("relay token issue requires at least two nodes in NODES_SPEC".to_owned());
    }
    let allow_pairs = parse_generic_allow_specs(request.allow_spec.as_str())?;
    prepare_clean_issue_dir(config.issue_dir.as_path(), "relay token issue dir")?;

    let (work_dir, passphrase_path) = materialize_signing_passphrase_workspace("relay-token")?;
    let result = (|| -> Result<usize, String> {
        ensure_regular_file(
            Path::new(ASSIGNMENT_SIGNING_SECRET_PATH),
            "assignment signing secret",
        )?;
        let signing_secret = crate::secret_material::load_assignment_signing_secret(
            Path::new(ASSIGNMENT_SIGNING_SECRET_PATH),
            passphrase_path.as_path(),
        )?;
        let artifacts = issue_relay_session_token_artifacts(
            signing_secret.as_slice(),
            nodes.as_slice(),
            allow_pairs.as_slice(),
            &request,
            unix_now(),
        )?;
        for token in &artifacts.tokens {
            let path = config.issue_dir.join(&token.file_name);
            fs::write(path.as_path(), token.wire.as_bytes())
                .map_err(|err| format!("write relay token failed ({}): {err}", path.display()))?;
            set_unix_mode(path.as_path(), 0o600)?;
        }
        let verifier_path = config.issue_dir.join(RELAY_TOKEN_VERIFIER_FILE);
        fs::write(
            verifier_path.as_path(),
            format!("{}\n", artifacts.verifier_key_hex).as_bytes(),
        )
        .map_err(|err| {
            format!(
                "write relay token verifier key failed ({}): {err}",
                verifier_path.display()
            )
        })?;
        set_unix_mode(verifier_path.as_path(), 0o600)?;
        Ok(artifacts.tokens.len())
    })();
    secure_remove_file(passphrase_path.as_path());
    let _ = fs::remove_dir_all(work_dir);
    let count = result?;

    // Counts and the directory only: never a token, nonce or signature.
    Ok(format!(
        "e2e relay session token issuance complete: tokens={count} ttl_secs={} issue_dir={}",
        request.ttl_secs,
        config.issue_dir.display()
    ))
}

/// The traversal env file's TTL, REQUIRED and bounded. No default: the former
/// silent 120 s fallback let a mid-run re-issue (`live_linux_managed_dns_test`)
/// replace the lab's 24-hour traversal bundles with two-minute ones, so every
/// daemon restart afterwards found a stale bundle and went permanently
/// restricted (lenovo-bot chaos runs, 2026-09-10). The writer must say what it
/// means.
fn parse_required_traversal_ttl_secs(raw: Option<&String>) -> Result<u64, String> {
    let raw = raw.ok_or_else(|| {
        "TRAVERSAL_TTL_SECS is required in the traversal env file (no default: a silent short \
         TTL expires the fleet's traversal state mid-run)"
            .to_owned()
    })?;
    let ttl_secs = raw
        .parse::<u64>()
        .map_err(|err| format!("invalid TRAVERSAL_TTL_SECS in traversal env file: {err}"))?;
    if ttl_secs == 0 || ttl_secs > 86400 {
        return Err(format!(
            "TRAVERSAL_TTL_SECS must be a positive integer <= 86400 (got: {ttl_secs})"
        ));
    }
    Ok(ttl_secs)
}

pub fn execute_ops_e2e_issue_traversal_bundles_from_env(
    config: E2eIssueTraversalBundlesFromEnvConfig,
) -> Result<String, String> {
    ensure_running_as_root()?;
    let env_values = load_simple_env_file(config.env_file.as_path(), "traversal env file")?;
    let nodes_spec = env_required_value(&env_values, "NODES_SPEC", "traversal env file")?;
    let allow_spec = env_required_value(&env_values, "ALLOW_SPEC", "traversal env file")?;
    ensure_safe_spec("nodes-spec", nodes_spec.as_str())?;
    ensure_safe_spec("allow-spec", allow_spec.as_str())?;
    // Fail closed on a missing TTL: the former silent 120 s default let a
    // mid-run re-issue (live_linux_managed_dns_test) replace the lab's
    // 24-hour traversal bundles with two-minute ones, so every daemon restart
    // afterwards found a stale bundle and went permanently restricted
    // (lenovo-bot chaos runs, 2026-09-10). The writer must say what it means.
    let ttl_secs = parse_required_traversal_ttl_secs(env_values.get("TRAVERSAL_TTL_SECS"))?;

    let nodes = parse_generic_nodes(nodes_spec.as_str())?;
    if nodes.len() < 2 {
        return Err("traversal issue requires at least two nodes in NODES_SPEC".to_owned());
    }
    let endpoints_by_node = nodes
        .iter()
        .map(|node| (node.node_id.clone(), node.endpoint.clone()))
        .collect::<BTreeMap<_, _>>();
    let allow_pairs = parse_generic_allow_specs(allow_spec.as_str())?;
    for pair in &allow_pairs {
        if !endpoints_by_node.contains_key(pair.target_node_id.as_str()) {
            return Err(format!(
                "target node {} from ALLOW_SPEC is missing in NODES_SPEC",
                pair.target_node_id
            ));
        }
        if !endpoints_by_node.contains_key(pair.source_node_id.as_str()) {
            return Err(format!(
                "source node {} from ALLOW_SPEC is missing in NODES_SPEC",
                pair.source_node_id
            ));
        }
    }
    prepare_clean_issue_dir(config.issue_dir.as_path(), "traversal issue dir")?;

    // Optional server-reflexive candidates, one per node:
    //   SRFLX_SPEC="node-a|203.0.113.7:41338;node-b|198.51.100.3:15782"
    // Absent means "host candidates only", which is exactly the previous
    // behaviour, so an existing env file is unaffected.
    let srflx_by_node = match env_values.get("SRFLX_SPEC") {
        Some(spec) => parse_srflx_spec(spec.as_str(), &endpoints_by_node)?,
        None => BTreeMap::new(),
    };

    // Optional relay candidate (DESIGN-XNET-RELAY S2), one entry for the
    // scenario's relay node:
    //   RELAY_SPEC="relay|relay-local|198.18.64.5:4500"
    // Absent means "no relay candidate", which is exactly the previous
    // behaviour, so an existing env file is unaffected.
    let relay_emission = match env_values.get("RELAY_SPEC") {
        Some(spec) => parse_relay_spec(spec.as_str(), &endpoints_by_node)?,
        None => None,
    };

    let verifier_key_output = config.issue_dir.join("rn-traversal.pub");
    let (work_dir, passphrase_path) = materialize_signing_passphrase_workspace("traversal")?;
    let result = (|| -> Result<(), String> {
        ensure_regular_file(
            Path::new(ASSIGNMENT_SIGNING_SECRET_PATH),
            "assignment signing secret",
        )?;
        let signing_secret = crate::secret_material::load_assignment_signing_secret(
            Path::new(ASSIGNMENT_SIGNING_SECRET_PATH),
            passphrase_path.as_path(),
        )?;
        let traversal_artifacts = issue_traversal_bundle_artifacts(
            signing_secret.as_slice(),
            nodes.as_slice(),
            allow_pairs.as_slice(),
            ttl_secs,
            &srflx_by_node,
            relay_emission.as_ref(),
        )?;
        for pair_bundle in &traversal_artifacts.pair_bundles {
            let pair_path = config.issue_dir.join(format!(
                "rn-traversal-{}-{}.bundle",
                pair_bundle.source_node_id, pair_bundle.target_node_id
            ));
            fs::write(pair_path.as_path(), pair_bundle.wire.as_bytes()).map_err(|err| {
                format!(
                    "write traversal pair bundle failed ({}): {err}",
                    pair_path.display()
                )
            })?;
        }

        let mut aggregate_paths = Vec::new();
        for node in &nodes {
            let aggregate_path = config
                .issue_dir
                .join(format!("rn-traversal-{}.traversal", node.node_id));
            let aggregate = traversal_artifacts
                .aggregate_bundles
                .get(node.node_id.as_str())
                .cloned()
                .unwrap_or_default();
            fs::write(aggregate_path.as_path(), aggregate.as_bytes()).map_err(|err| {
                format!(
                    "write aggregated traversal bundle failed ({}): {err}",
                    aggregate_path.display()
                )
            })?;
            aggregate_paths.push(aggregate_path);
        }

        fs::write(
            verifier_key_output.as_path(),
            format!("{}\n", traversal_artifacts.verifier_key_hex).as_bytes(),
        )
        .map_err(|err| {
            format!(
                "write traversal verifier key failed ({}): {err}",
                verifier_key_output.display()
            )
        })?;
        set_unix_mode(verifier_key_output.as_path(), 0o600)?;
        for pair_bundle in &traversal_artifacts.pair_bundles {
            let pair_path = config.issue_dir.join(format!(
                "rn-traversal-{}-{}.bundle",
                pair_bundle.source_node_id, pair_bundle.target_node_id
            ));
            set_unix_mode(pair_path.as_path(), 0o600)?;
        }
        for aggregate_path in &aggregate_paths {
            set_unix_mode(aggregate_path.as_path(), 0o600)?;
        }
        Ok(())
    })();
    secure_remove_file(passphrase_path.as_path());
    let _ = fs::remove_dir_all(work_dir);
    result?;

    Ok(format!(
        "e2e traversal bundle issuance complete: env_file={} issue_dir={}",
        config.env_file.display(),
        config.issue_dir.display()
    ))
}

pub fn execute_ops_e2e_issue_dns_zone_bundles_from_env(
    config: E2eIssueDnsZoneBundlesFromEnvConfig,
) -> Result<String, String> {
    ensure_running_as_root()?;
    let env_values = load_simple_env_file(config.env_file.as_path(), "dns zone env file")?;
    let nodes_spec = env_required_value(&env_values, "NODES_SPEC", "dns zone env file")?;
    let allow_spec = env_required_value(&env_values, "ALLOW_SPEC", "dns zone env file")?;
    ensure_safe_spec("nodes-spec", nodes_spec.as_str())?;
    ensure_safe_spec("allow-spec", allow_spec.as_str())?;
    let zone_name = env_values
        .get("DNS_ZONE_NAME")
        .cloned()
        .unwrap_or_else(|| "rustynet".to_owned());
    ensure_safe_token("dns-zone-name", zone_name.as_str())?;
    let ttl_secs = env_values
        .get("DNS_ZONE_TTL_SECS")
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|err| format!("invalid DNS_ZONE_TTL_SECS in dns zone env file: {err}"))
        })
        .transpose()?
        .unwrap_or(300);
    // The signed-zone builder hard-caps record TTL at 1..=300 s (rustynet-dns-zone
    // rejects ttl_secs > 300 at build, parse, AND validate). Enforce that same
    // bound HERE, at the env input boundary, so an over-large value fails with a
    // clear, actionable message instead of passing this check and then failing
    // deep inside `issue_dns_zone_bundle_artifacts` with the opaque
    // "dns zone ttl must be in range 1..=300" builder error.
    if ttl_secs == 0 || ttl_secs > 300 {
        return Err(format!(
            "DNS_ZONE_TTL_SECS must be a positive integer <= 300 \
             (the signed dns-zone builder caps record TTL at 1..=300; got: {ttl_secs})"
        ));
    }

    let nodes = parse_generic_nodes(nodes_spec.as_str())?;
    if nodes.is_empty() {
        return Err("dns zone issue requires at least one node in NODES_SPEC".to_owned());
    }
    let known_node_ids = nodes
        .iter()
        .map(|node| node.node_id.clone())
        .collect::<BTreeSet<_>>();
    let allow_pairs = parse_generic_allow_specs(allow_spec.as_str())?;
    for pair in &allow_pairs {
        if !known_node_ids.contains(pair.target_node_id.as_str()) {
            return Err(format!(
                "target node {} from ALLOW_SPEC is missing in NODES_SPEC",
                pair.target_node_id
            ));
        }
        if !known_node_ids.contains(pair.source_node_id.as_str()) {
            return Err(format!(
                "source node {} from ALLOW_SPEC is missing in NODES_SPEC",
                pair.source_node_id
            ));
        }
    }
    prepare_clean_issue_dir(config.issue_dir.as_path(), "dns zone issue dir")?;

    let verifier_key_output = config.issue_dir.join("rn-dns-zone.pub");
    let (work_dir, passphrase_path) = materialize_signing_passphrase_workspace("dns-zone")?;
    let result = (|| -> Result<(), String> {
        ensure_regular_file(
            Path::new(MEMBERSHIP_OWNER_SIGNING_KEY_PATH),
            "membership owner signing key",
        )?;
        let signing_secret = crate::secret_material::load_assignment_signing_secret(
            Path::new(MEMBERSHIP_OWNER_SIGNING_KEY_PATH),
            passphrase_path.as_path(),
        )?;
        let (verifier_key_hex, bundles) = issue_dns_zone_bundle_artifacts(
            signing_secret.as_slice(),
            nodes.as_slice(),
            allow_pairs.as_slice(),
            zone_name.as_str(),
            ttl_secs,
        )?;
        for bundle in &bundles {
            let output_path = config
                .issue_dir
                .join(format!("rn-dns-zone-{}.dns-zone", bundle.subject_node_id));
            fs::write(output_path.as_path(), bundle.wire.as_bytes()).map_err(|err| {
                format!(
                    "write dns zone bundle failed ({}): {err}",
                    output_path.display()
                )
            })?;
            set_unix_mode(output_path.as_path(), 0o600)?;
        }
        fs::write(
            verifier_key_output.as_path(),
            format!("{verifier_key_hex}\n").as_bytes(),
        )
        .map_err(|err| {
            format!(
                "write dns zone verifier key failed ({}): {err}",
                verifier_key_output.display()
            )
        })?;
        set_unix_mode(verifier_key_output.as_path(), 0o600)?;
        Ok(())
    })();
    secure_remove_file(passphrase_path.as_path());
    let _ = fs::remove_dir_all(work_dir);
    result?;

    Ok(format!(
        "e2e dns zone bundle issuance complete: env_file={} issue_dir={} zone_name={} ttl_secs={}",
        config.env_file.display(),
        config.issue_dir.display(),
        zone_name,
        ttl_secs
    ))
}

// ── Local bundle issuance (vm_lab Windows exit adapter) ───────────────────────

/// Parse a `KEY=VALUE` env content string without touching the filesystem.
fn parse_simple_env_content(
    content: &str,
    label: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut values = BTreeMap::new();
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, raw_value)) = trimmed.split_once('=') else {
            return Err(format!(
                "{label} line {} is missing '=': {trimmed}",
                index + 1
            ));
        };
        if !validate_env_key_like(key) {
            return Err(format!("{label} line {} has invalid key: {key}", index + 1));
        }
        let value = crate::env_file::parse_env_value(raw_value).map_err(|err| {
            format!(
                "{label} line {} has invalid value for {key}: {err}",
                index + 1
            )
        })?;
        if values.insert(key.to_owned(), value).is_some() {
            return Err(format!("{label} contains duplicate key: {key}"));
        }
    }
    Ok(values)
}

/// Generate a 32-byte ephemeral signing secret from the OS CSPRNG.
fn generate_ephemeral_signing_secret() -> Result<Vec<u8>, String> {
    let mut secret = vec![0u8; 32];
    OsRng
        .try_fill_bytes(&mut secret)
        .map_err(|err| format!("generate ephemeral signing secret failed: {err}"))?;
    Ok(secret)
}

/// Issue assignment bundles locally on the orchestrator process.
///
/// Used by the `vm_lab` Windows exit adapter in place of SSH-ing to the remote
/// node and invoking `rustynet.exe ops e2e-issue-assignment-bundles-from-env`,
/// which fails because the Windows trust CLI does not support `ops` subcommands.
/// An ephemeral signing key is generated for each invocation.
pub(crate) fn issue_assignment_bundles_locally(
    env_content: &str,
    issue_dir: &Path,
) -> Result<(), String> {
    let env_values = parse_simple_env_content(env_content, "assignment env")?;
    let nodes_spec = env_required_value(&env_values, "NODES_SPEC", "assignment env")?;
    let allow_spec = env_required_value(&env_values, "ALLOW_SPEC", "assignment env")?;
    let assignments_spec = env_required_value(&env_values, "ASSIGNMENTS_SPEC", "assignment env")?;
    ensure_safe_spec("nodes-spec", nodes_spec.as_str())?;
    ensure_safe_spec("allow-spec", allow_spec.as_str())?;
    ensure_safe_spec("assignments-spec", assignments_spec.as_str())?;
    // Fail loud on a present-but-malformed BUNDLE_TTL_SECS instead of silently
    // swallowing it into the default — the TTL bounds the bundle's freshness /
    // replay window, so a typo'd value must surface, not quietly become 300.
    // Absent stays the explicit default. The signed-bundle builder still
    // enforces its per-bundle upper cap.
    let bundle_ttl_secs: u64 = match env_values.get("BUNDLE_TTL_SECS") {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|err| format!("invalid BUNDLE_TTL_SECS in assignment env: {err}"))?,
        None => 300,
    };
    let nodes = parse_generic_nodes(nodes_spec.as_str())?;
    let allow_pairs = parse_generic_allow_specs(allow_spec.as_str())?;
    let assignment_specs = parse_generic_assignment_specs(assignments_spec.as_str())?;
    let mut signing_secret = generate_ephemeral_signing_secret()?;
    let result = (|| -> Result<(), String> {
        let (verifier_hex, bundles) = issue_assignment_bundle_artifacts(
            signing_secret.as_slice(),
            nodes.as_slice(),
            allow_pairs.as_slice(),
            assignment_specs.as_slice(),
            bundle_ttl_secs,
        )?;
        for bundle in &bundles {
            let output_path = issue_dir.join(format!(
                "rn-assignment-{}.assignment",
                bundle.target_node_id
            ));
            fs::write(&output_path, bundle.wire.as_bytes()).map_err(|err| {
                format!("write assignment bundle ({}): {err}", output_path.display())
            })?;
        }
        // Write verifier public key so distribute stage can deliver it to all nodes.
        let pub_path = issue_dir.join("rn-assignment.pub");
        fs::write(&pub_path, format!("{verifier_hex}\n").as_bytes()).map_err(|err| {
            format!(
                "write assignment verifier key ({}): {err}",
                pub_path.display()
            )
        })?;
        Ok(())
    })();
    signing_secret.zeroize();
    result
}

/// Issue traversal bundles locally on the orchestrator process.
///
/// Writes one aggregate `rn-traversal-{node_id}.traversal` file per node to
/// `issue_dir`; these are the files the distribute stage looks for.
pub(crate) fn issue_traversal_bundles_locally(
    env_content: &str,
    issue_dir: &Path,
) -> Result<(), String> {
    let env_values = parse_simple_env_content(env_content, "traversal env")?;
    let nodes_spec = env_required_value(&env_values, "NODES_SPEC", "traversal env")?;
    let allow_spec = env_required_value(&env_values, "ALLOW_SPEC", "traversal env")?;
    ensure_safe_spec("nodes-spec", nodes_spec.as_str())?;
    ensure_safe_spec("allow-spec", allow_spec.as_str())?;
    // Fail loud on a missing or malformed TRAVERSAL_TTL_SECS instead of
    // silently swallowing it into a default (see BUNDLE_TTL_SECS rationale).
    // The orchestrator's build_bundle_env always sets it explicitly; a bare
    // 120 default here would silently mint short-lived bundles that expire
    // mid-run (TraversalBundleFreshnessPlan_2026-09-07.md), so absence is a
    // hard error naming the env var.
    let bundle_ttl_secs: u64 = match env_values.get("TRAVERSAL_TTL_SECS") {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|err| format!("invalid TRAVERSAL_TTL_SECS in traversal env: {err}"))?,
        None => {
            return Err(concat!(
                "TRAVERSAL_TTL_SECS missing from traversal env: the bundle TTL must be ",
                "configured explicitly (never defaulted); the orchestrator's ",
                "build_bundle_env sets it for every traversal mint"
            )
            .to_owned());
        }
    };
    let nodes = parse_generic_nodes(nodes_spec.as_str())?;
    let allow_pairs = parse_generic_allow_specs(allow_spec.as_str())?;
    let mut signing_secret = generate_ephemeral_signing_secret()?;
    let result = (|| -> Result<(), String> {
        let artifacts = issue_traversal_bundle_artifacts(
            signing_secret.as_slice(),
            nodes.as_slice(),
            allow_pairs.as_slice(),
            bundle_ttl_secs,
            &BTreeMap::new(),
            None,
        )?;
        for node in &nodes {
            let aggregate = artifacts
                .aggregate_bundles
                .get(node.node_id.as_str())
                .cloned()
                .unwrap_or_default();
            let output_path = issue_dir.join(format!("rn-traversal-{}.traversal", node.node_id));
            fs::write(&output_path, aggregate.as_bytes()).map_err(|err| {
                format!(
                    "write traversal aggregate bundle ({}): {err}",
                    output_path.display()
                )
            })?;
        }
        // Write verifier public key so distribute stage can deliver it to all nodes.
        let pub_path = issue_dir.join("rn-traversal.pub");
        fs::write(
            &pub_path,
            format!("{}\n", artifacts.verifier_key_hex).as_bytes(),
        )
        .map_err(|err| {
            format!(
                "write traversal verifier key ({}): {err}",
                pub_path.display()
            )
        })?;
        Ok(())
    })();
    signing_secret.zeroize();
    result
}

/// Issue DNS-zone bundles locally on the orchestrator process.
///
/// Writes one `rn-dns-zone-{node_id}.dns-zone` file per node to `issue_dir`.
pub(crate) fn issue_dns_zone_bundles_locally(
    env_content: &str,
    issue_dir: &Path,
) -> Result<(), String> {
    let env_values = parse_simple_env_content(env_content, "dns-zone env")?;
    let nodes_spec = env_required_value(&env_values, "NODES_SPEC", "dns-zone env")?;
    let allow_spec = env_required_value(&env_values, "ALLOW_SPEC", "dns-zone env")?;
    ensure_safe_spec("nodes-spec", nodes_spec.as_str())?;
    ensure_safe_spec("allow-spec", allow_spec.as_str())?;
    let zone_name = env_values
        .get("DNS_ZONE_NAME")
        .cloned()
        .unwrap_or_else(|| "rustynet".to_owned());
    ensure_safe_token("dns-zone-name", zone_name.as_str())?;
    let nodes = parse_generic_nodes(nodes_spec.as_str())?;
    let allow_pairs = parse_generic_allow_specs(allow_spec.as_str())?;
    let mut signing_secret = generate_ephemeral_signing_secret()?;
    let result = (|| -> Result<(), String> {
        let (verifier_hex, bundles) = issue_dns_zone_bundle_artifacts(
            signing_secret.as_slice(),
            nodes.as_slice(),
            allow_pairs.as_slice(),
            zone_name.as_str(),
            300,
        )?;
        for bundle in &bundles {
            let output_path =
                issue_dir.join(format!("rn-dns-zone-{}.dns-zone", bundle.subject_node_id));
            fs::write(&output_path, bundle.wire.as_bytes()).map_err(|err| {
                format!("write dns zone bundle ({}): {err}", output_path.display())
            })?;
        }
        // Write verifier public key so distribute stage can deliver it to all nodes.
        let pub_path = issue_dir.join("rn-dns-zone.pub");
        fs::write(&pub_path, format!("{verifier_hex}\n").as_bytes()).map_err(|err| {
            format!(
                "write dns-zone verifier key ({}): {err}",
                pub_path.display()
            )
        })?;
        Ok(())
    })();
    signing_secret.zeroize();
    result
}

struct TwoNodeTraversalArtifacts {
    verifier_key_hex: String,
    exit_bundle_wire: String,
    client_bundle_wire: String,
}

pub(crate) fn assignment_verifier_key_hex(signing_secret: &[u8]) -> Result<String, String> {
    Ok(verifier_key_core(signing_secret)?.assignment_verifier_key_hex())
}

fn traversal_verifier_key_hex(signing_secret: &[u8]) -> Result<String, String> {
    Ok(verifier_key_core(signing_secret)?.endpoint_hint_verifier_key_hex())
}

/// The core the two verifier-key readers ask. Its policy is empty and never
/// refused, but it is built through [`validated_control_plane_core`] like every
/// other core of this module, so there is no raw constructor left to drift
/// from the gate (RN-28 review LOW-1).
fn verifier_key_core(signing_secret: &[u8]) -> Result<ControlPlaneCore, String> {
    validated_control_plane_core(
        signing_secret.to_vec(),
        PolicySet::default(),
        "verifier key policy refused: ",
    )
}

/// RN-28 (X48 first half): every CLI path that builds a `ControlPlaneCore`
/// around a candidate policy passes it through the allow-all guard first. A
/// refused policy returns `Err` here and no core is built. It lives in this
/// module because `ops_e2e` is compiled into both the library and the binary
/// (main.rs calls it as `ops_e2e::validated_control_plane_core`).
pub(crate) fn validated_control_plane_core(
    signing_secret: Vec<u8>,
    policy: PolicySet,
    refusal_prefix: &str,
) -> Result<ControlPlaneCore, String> {
    policy
        .validate_safety()
        .map_err(|error| format!("{refusal_prefix}{error}"))?;
    Ok(ControlPlaneCore::new(signing_secret, policy))
}

fn issue_two_node_traversal_artifacts(
    signing_secret: &[u8],
    exit_node_id: &str,
    client_node_id: &str,
    exit_endpoint: &str,
    client_endpoint: &str,
    exit_pubkey_hex: &str,
    client_pubkey_hex: &str,
) -> Result<TwoNodeTraversalArtifacts, String> {
    ensure_hex_32("exit-pubkey-hex", exit_pubkey_hex)?;
    ensure_hex_32("client-pubkey-hex", client_pubkey_hex)?;
    let now_unix = unix_now();
    let policy = PolicySet {
        rules: vec![
            PolicyRule {
                src: format!("node:{exit_node_id}"),
                dst: format!("node:{client_node_id}"),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            },
            PolicyRule {
                src: format!("node:{client_node_id}"),
                dst: format!("node:{exit_node_id}"),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            },
        ],
    };
    let core = validated_control_plane_core(
        signing_secret.to_vec(),
        policy,
        "traversal policy refused: ",
    )?;
    core.nodes
        .upsert(NodeMetadata {
            node_id: exit_node_id.to_owned(),
            hostname: exit_node_id.to_owned(),
            os: "linux".to_owned(),
            tags: Vec::new(),
            // Canonical admin-owner capability set (client,relay_host,
            // exit_server,anchor). This helper feeds traversal-artifact
            // issuance only, but any future path that issues an exit
            // ASSIGNMENT from this metadata would fail the daemon's
            // client-role auto-tunnel alignment without `Client` — the same
            // fail-closed check live_managed_dns hit (LiveLabFindings
            // 2026-07-12 Finding C).
            capabilities: vec![
                RoleCapability::Client,
                RoleCapability::RelayHost,
                RoleCapability::ExitServer,
                RoleCapability::Anchor,
            ],
            owner: exit_node_id.to_owned(),
            endpoint: exit_endpoint.to_owned(),
            last_seen_unix: now_unix,
            public_key: decode_hex_32(exit_pubkey_hex)?,
        })
        .map_err(|err| format!("register exit node failed: {err}"))?;
    core.nodes
        .upsert(NodeMetadata {
            node_id: client_node_id.to_owned(),
            hostname: client_node_id.to_owned(),
            os: "linux".to_owned(),
            tags: Vec::new(),
            capabilities: vec![RoleCapability::Client],
            owner: client_node_id.to_owned(),
            endpoint: client_endpoint.to_owned(),
            last_seen_unix: now_unix,
            public_key: decode_hex_32(client_pubkey_hex)?,
        })
        .map_err(|err| format!("register client node failed: {err}"))?;

    let exit_bundle = core
        .signed_endpoint_hint_bundle(EndpointHintBundleRequest {
            source_node_id: exit_node_id.to_owned(),
            target_node_id: client_node_id.to_owned(),
            generated_at_unix: now_unix,
            ttl_secs: 120,
            nonce: traversal_nonce(now_unix, 0),
            candidates: vec![EndpointHintCandidate {
                candidate_type: EndpointHintCandidateType::Host,
                endpoint: client_endpoint.to_owned(),
                relay_id: None,
                priority: 900,
            }],
        })
        .map_err(|err| format!("issue exit traversal bundle failed: {err}"))?;
    if !core.verify_signed_endpoint_hint_bundle(&exit_bundle) {
        return Err("self-verify failed for exit traversal bundle".to_owned());
    }

    let client_bundle = core
        .signed_endpoint_hint_bundle(EndpointHintBundleRequest {
            source_node_id: client_node_id.to_owned(),
            target_node_id: exit_node_id.to_owned(),
            generated_at_unix: now_unix,
            ttl_secs: 120,
            nonce: traversal_nonce(now_unix, 1),
            candidates: vec![EndpointHintCandidate {
                candidate_type: EndpointHintCandidateType::Host,
                endpoint: exit_endpoint.to_owned(),
                relay_id: None,
                priority: 900,
            }],
        })
        .map_err(|err| format!("issue client traversal bundle failed: {err}"))?;
    if !core.verify_signed_endpoint_hint_bundle(&client_bundle) {
        return Err("self-verify failed for client traversal bundle".to_owned());
    }

    Ok(TwoNodeTraversalArtifacts {
        verifier_key_hex: core.endpoint_hint_verifier_key_hex(),
        exit_bundle_wire: ControlPlaneCore::signed_endpoint_hint_bundle_to_wire(&exit_bundle),
        client_bundle_wire: ControlPlaneCore::signed_endpoint_hint_bundle_to_wire(&client_bundle),
    })
}

fn control_plane_core_from_generic_specs(
    signing_secret: &[u8],
    nodes: &[GenericTraversalNodeSpec],
    allow_pairs: &[GenericTraversalAllowSpec],
) -> Result<ControlPlaneCore, String> {
    let policy = PolicySet {
        rules: allow_pairs
            .iter()
            .map(|pair| PolicyRule {
                src: format!("node:{}", pair.source_node_id),
                dst: format!("node:{}", pair.target_node_id),
                protocol: Protocol::Any,
                action: RuleAction::Allow,
            })
            .collect::<Vec<_>>(),
    };
    let core = validated_control_plane_core(signing_secret.to_vec(), policy, "policy refused: ")?;
    let now_unix = unix_now();
    for node in nodes {
        core.nodes
            .upsert(NodeMetadata {
                node_id: node.node_id.clone(),
                hostname: node.node_id.clone(),
                os: "linux".to_owned(),
                tags: Vec::new(),
                capabilities: node
                    .capabilities
                    .clone()
                    .unwrap_or_else(|| vec![RoleCapability::Client]),
                owner: node.node_id.clone(),
                endpoint: node.endpoint.clone(),
                last_seen_unix: now_unix,
                public_key: node.public_key,
            })
            .map_err(|err| format!("register node failed: {err}"))?;
    }
    Ok(core)
}

fn issue_assignment_bundle_artifacts(
    signing_secret: &[u8],
    nodes: &[GenericTraversalNodeSpec],
    allow_pairs: &[GenericTraversalAllowSpec],
    assignment_specs: &[GenericAssignmentSpec],
    ttl_secs: u64,
) -> Result<(String, Vec<IssuedAssignmentBundle>), String> {
    let core = control_plane_core_from_generic_specs(signing_secret, nodes, allow_pairs)?;
    let generated_at_unix = unix_now();
    let bundles = assignment_specs
        .iter()
        .enumerate()
        .map(|(index, assignment)| {
            let bundle = core
                .signed_auto_tunnel_bundle(AutoTunnelBundleRequest {
                    node_id: assignment.target_node_id.clone(),
                    generated_at_unix,
                    ttl_secs,
                    nonce: crate::secret_material::generate_assignment_nonce()
                        .saturating_add(index as u64),
                    mesh_cidr: "100.64.0.0/10".to_owned(),
                    exit_node_id: assignment.exit_node_id.clone(),
                    lan_routes: Vec::new(),
                })
                .map_err(|err| format!("issue assignment bundle failed: {err}"))?;
            if !core.verify_signed_auto_tunnel_bundle(&bundle) {
                return Err(format!(
                    "self-verify failed for assignment bundle target {}",
                    assignment.target_node_id
                ));
            }
            Ok(IssuedAssignmentBundle {
                target_node_id: assignment.target_node_id.clone(),
                wire: ControlPlaneCore::signed_auto_tunnel_bundle_to_wire(&bundle),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((assignment_verifier_key_hex(signing_secret)?, bundles))
}

/// Parse `SRFLX_SPEC` -- `node_id|ip:port` entries joined by `;`.
///
/// Every node named must exist in `NODES_SPEC`, and every endpoint must be a
/// numeric `ip:port`: a server-reflexive candidate is by definition an address
/// observed by a STUN server, so a hostname here would mean the caller supplied
/// something else. Both are hard errors rather than skips, because silently
/// dropping a reflexive candidate produces a bundle that looks complete while
/// leaving remote peers unable to connect.
fn parse_srflx_spec(
    spec: &str,
    endpoints_by_node: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for entry in spec.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        let (node_id, endpoint) = entry
            .split_once('|')
            .ok_or_else(|| format!("SRFLX_SPEC entry must be `node_id|ip:port` (got: {entry})"))?;
        let node_id = node_id.trim();
        let endpoint = endpoint.trim();
        if !endpoints_by_node.contains_key(node_id) {
            return Err(format!(
                "node {node_id} from SRFLX_SPEC is missing in NODES_SPEC"
            ));
        }
        if endpoint.parse::<std::net::SocketAddr>().is_err() {
            return Err(format!(
                "SRFLX_SPEC endpoint for {node_id} must be a numeric ip:port (got: {endpoint})"
            ));
        }
        if out
            .insert(node_id.to_owned(), endpoint.to_owned())
            .is_some()
        {
            return Err(format!("SRFLX_SPEC lists node {node_id} more than once"));
        }
    }
    Ok(out)
}

/// The single relay emission parsed from `RELAY_SPEC`.
///
/// `node_id` is the relay's name in `NODES_SPEC` (kept for validation and for
/// error messages); `relay_label` becomes every relay candidate's `relay_id`
/// (the daemon re-derives the canonical 16-byte relay id from the label); and
/// `endpoint` is the relay's transport address, emitted verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayCandidateEmission {
    pub node_id: String,
    pub relay_label: String,
    pub endpoint: String,
}

/// Parse `RELAY_SPEC` -- exactly one `node_id|relay_label|ip:port` entry.
///
/// Mirrors `parse_srflx_spec`'s failure discipline: the named node must exist
/// in `NODES_SPEC`, the endpoint must be a numeric `ip:port`, and every
/// violation is a hard error rather than a skip, because a bundle that looks
/// complete while missing the relay candidate leaves cross-site pairs unable
/// to connect at all. The label must itself be a valid relay label (the same
/// grammar the daemon enforces via `canonical_relay_id_from_label`), so an
/// invalid label fails at mint time instead of at every peer afterwards.
/// `pub(crate)` so the `--node` orchestrator's bundle-env tests can pin the
/// exact `RELAY_SPEC` this minter will receive.
pub(crate) fn parse_relay_spec(
    spec: &str,
    endpoints_by_node: &BTreeMap<String, String>,
) -> Result<Option<RelayCandidateEmission>, String> {
    let mut emission = None;
    for entry in spec.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        let (node_id, rest) = entry.split_once('|').ok_or_else(|| {
            format!("RELAY_SPEC entry must be `node_id|relay_label|ip:port` (got: {entry})")
        })?;
        let (relay_label, endpoint) = rest.split_once('|').ok_or_else(|| {
            format!("RELAY_SPEC entry must be `node_id|relay_label|ip:port` (got: {entry})")
        })?;
        let node_id = node_id.trim();
        let relay_label = relay_label.trim();
        let endpoint = endpoint.trim();
        if !endpoints_by_node.contains_key(node_id) {
            return Err(format!(
                "node {node_id} from RELAY_SPEC is missing in NODES_SPEC"
            ));
        }
        if endpoint.parse::<std::net::SocketAddr>().is_err() {
            return Err(format!(
                "RELAY_SPEC endpoint for {node_id} must be a numeric ip:port (got: {endpoint})"
            ));
        }
        if let Err(err) = rustynet_control::canonical_relay_id_from_label(relay_label) {
            return Err(format!(
                "RELAY_SPEC relay label for {node_id} is invalid: {err}"
            ));
        }
        // Review note L5: name the actual problem. The same node twice is a
        // "more than once" error; a DIFFERENT node after one already named is
        // a "must name exactly one relay" error — the old message claimed the
        // second node was listed more than once, which it never was.
        if let Some(previous) = emission.replace(RelayCandidateEmission {
            node_id: node_id.to_owned(),
            relay_label: relay_label.to_owned(),
            endpoint: endpoint.to_owned(),
        }) {
            if previous.node_id == node_id {
                return Err(format!("RELAY_SPEC lists node {node_id} more than once"));
            }
            return Err(format!(
                "RELAY_SPEC must name exactly one relay; it names {node_id} after {}",
                previous.node_id
            ));
        }
    }
    Ok(emission)
}

/// Candidate list a peer receives for one target.
///
/// The host candidate outranks the server-reflexive one, which is what ICE
/// expects and what makes a same-site pair work: two nodes behind the same NAT
/// must reach each other on the LAN address, because reaching their own shared
/// public address requires NAT hairpinning that many NATs do not implement. A
/// bundle carrying only the reflexive address leaves such a pair unable to
/// connect at all. Remote peers, for whom the host address is unroutable, fall
/// through to the reflexive candidate.
///
/// A reflexive candidate identical to the host address is dropped rather than
/// duplicated -- the control plane rejects duplicate endpoints in one bundle,
/// and on a publicly-addressed node the two legitimately coincide.
///
/// When a relay emission is supplied (DESIGN-XNET-RELAY S2), every bundle
/// SOURCED at another node also carries a relay candidate at the lowest
/// priority: the relay is the last resort a pair tries, after host and
/// server-reflexive paths. The relay endpoint belongs to a different node
/// than the bundle's source, so it is emitted verbatim without a
/// host-coincidence drop; if a misconfiguration makes it equal the target's
/// host address, the control plane's duplicate-endpoint rejection is the
/// fail-closed backstop. Bundles SOURCED at the relay node itself omit the
/// relay candidate entirely (the caller filters the emission by source node):
/// the daemon prefers a relay candidate over host candidates for the static
/// peer endpoint, so a self-named candidate would pin the relay host's bypass
/// route to its own address -- a kernel `local` route, which the daemon
/// rejects fail-closed -- and take the whole node FailClosed
/// (katana-xnet-1280). Absent emission means exactly the previous candidate
/// list -- byte-identical bundles (pinned by the golden test).
fn traversal_candidates_for_target(
    host_endpoint: &str,
    srflx_endpoint: Option<&String>,
    relay: Option<&RelayCandidateEmission>,
) -> Vec<EndpointHintCandidate> {
    let mut candidates = vec![EndpointHintCandidate {
        candidate_type: EndpointHintCandidateType::Host,
        endpoint: host_endpoint.to_owned(),
        relay_id: None,
        priority: 900,
    }];
    if let Some(srflx) = srflx_endpoint.filter(|value| value.as_str() != host_endpoint) {
        candidates.push(EndpointHintCandidate {
            candidate_type: EndpointHintCandidateType::ServerReflexive,
            endpoint: srflx.clone(),
            relay_id: None,
            priority: 800,
        });
    }
    if let Some(relay) = relay {
        candidates.push(EndpointHintCandidate {
            candidate_type: EndpointHintCandidateType::Relay,
            endpoint: relay.endpoint.clone(),
            relay_id: Some(relay.relay_label.clone()),
            priority: 700,
        });
    }
    candidates
}

fn issue_traversal_bundle_artifacts(
    signing_secret: &[u8],
    nodes: &[GenericTraversalNodeSpec],
    allow_pairs: &[GenericTraversalAllowSpec],
    ttl_secs: u64,
    srflx_by_node: &BTreeMap<String, String>,
    relay: Option<&RelayCandidateEmission>,
) -> Result<IssuedTraversalArtifacts, String> {
    let endpoints_by_node = nodes
        .iter()
        .map(|node| (node.node_id.clone(), node.endpoint.clone()))
        .collect::<BTreeMap<_, _>>();
    let core = control_plane_core_from_generic_specs(signing_secret, nodes, allow_pairs)?;
    let generated_at_unix = unix_now();
    let snapshot_nonce = traversal_nonce(generated_at_unix, 0);
    // Use the same TTL as the traversal bundle so coordination records remain
    // valid for the same window.  The lab pipeline distributes once; production
    // nodes receive fresh traversal bundles (and new coordination records) from
    // the assignment-refresh timer and never need an extended window.
    let coordination_ttl_secs = ttl_secs;
    let mut aggregate_bundles = BTreeMap::<String, String>::new();
    let mut pair_bundles = Vec::new();
    let mut emitted_coordination_pairs = BTreeSet::new();

    for pair in allow_pairs {
        let target_endpoint = endpoints_by_node
            .get(pair.target_node_id.as_str())
            .ok_or_else(|| {
                format!(
                    "target node {} from ALLOW_SPEC is missing in NODES_SPEC",
                    pair.target_node_id
                )
            })?;
        // The relay never relays to itself: a bundle SOURCED at the relay node
        // must not name the relay's own transport address as a peer candidate.
        // The daemon prefers a relay candidate over host candidates for the
        // static peer endpoint, so the relay host would pin a bypass route to
        // its own address (kernel route type `local`, rejected fail-closed)
        // and go FailClosed.
        let relay_for_pair = relay.filter(|emission| emission.node_id != pair.source_node_id);
        let bundle = core
            .signed_endpoint_hint_bundle(EndpointHintBundleRequest {
                source_node_id: pair.source_node_id.clone(),
                target_node_id: pair.target_node_id.clone(),
                generated_at_unix,
                ttl_secs,
                nonce: snapshot_nonce,
                candidates: traversal_candidates_for_target(
                    target_endpoint,
                    srflx_by_node.get(pair.target_node_id.as_str()),
                    relay_for_pair,
                ),
            })
            .map_err(|err| format!("issue traversal bundle failed: {err}"))?;
        if !core.verify_signed_endpoint_hint_bundle(&bundle) {
            return Err(format!(
                "self-verify failed for traversal bundle {} -> {}",
                pair.source_node_id, pair.target_node_id
            ));
        }
        let wire = ControlPlaneCore::signed_endpoint_hint_bundle_to_wire(&bundle);
        aggregate_bundles
            .entry(pair.source_node_id.clone())
            .or_default()
            .push_str(format!("{wire}\n").as_str());
        pair_bundles.push(IssuedTraversalPairBundle {
            source_node_id: pair.source_node_id.clone(),
            target_node_id: pair.target_node_id.clone(),
            wire,
        });

        let coordination_key = traversal_coordination_pair_key(
            pair.source_node_id.as_str(),
            pair.target_node_id.as_str(),
        );
        if !emitted_coordination_pairs.insert(coordination_key) {
            continue;
        }

        let signed_coordination = core
            .signed_traversal_coordination_record(TraversalCoordinationRecord {
                session_id: random_nonzero_coordination_bytes()?,
                probe_start_unix: generated_at_unix,
                node_a: pair.source_node_id.clone(),
                node_b: pair.target_node_id.clone(),
                issued_at_unix: generated_at_unix,
                expires_at_unix: generated_at_unix.saturating_add(coordination_ttl_secs),
                nonce: random_nonzero_coordination_bytes()?,
            })
            .map_err(|err| format!("issue traversal coordination failed: {err}"))?;
        if !core.verify_signed_traversal_coordination_record(&signed_coordination) {
            return Err(format!(
                "self-verify failed for traversal coordination {} <-> {}",
                pair.source_node_id, pair.target_node_id
            ));
        }

        let coordination_wire = signed_traversal_coordination_record_to_wire(&signed_coordination);
        aggregate_bundles
            .entry(pair.source_node_id.clone())
            .or_default()
            .push_str(format!("{coordination_wire}\n").as_str());
        aggregate_bundles
            .entry(pair.target_node_id.clone())
            .or_default()
            .push_str(format!("{coordination_wire}\n").as_str());
    }

    Ok(IssuedTraversalArtifacts {
        verifier_key_hex: traversal_verifier_key_hex(signing_secret)?,
        pair_bundles,
        aggregate_bundles,
    })
}

fn issue_dns_zone_bundle_artifacts(
    signing_secret: &[u8],
    nodes: &[GenericTraversalNodeSpec],
    allow_pairs: &[GenericTraversalAllowSpec],
    zone_name: &str,
    ttl_secs: u64,
) -> Result<(String, Vec<IssuedDnsZoneBundle>), String> {
    let core = control_plane_core_from_generic_specs(signing_secret, nodes, allow_pairs)?;
    let generated_at_unix = unix_now();
    let nodes_by_id = nodes
        .iter()
        .map(|node| (node.node_id.clone(), node))
        .collect::<BTreeMap<_, _>>();
    let mut visible_targets_by_subject = BTreeMap::<String, BTreeSet<String>>::new();
    for node in nodes {
        visible_targets_by_subject
            .entry(node.node_id.clone())
            .or_default()
            .insert(node.node_id.clone());
    }
    for pair in allow_pairs {
        visible_targets_by_subject
            .entry(pair.source_node_id.clone())
            .or_default()
            .insert(pair.target_node_id.clone());
    }

    let bundles = nodes
        .iter()
        .enumerate()
        .map(|(index, subject)| {
            let visible_targets = visible_targets_by_subject
                .get(subject.node_id.as_str())
                .cloned()
                .unwrap_or_else(|| {
                    let mut only_self = BTreeSet::new();
                    only_self.insert(subject.node_id.clone());
                    only_self
                });
            let records = visible_targets
                .into_iter()
                .map(|target_node_id| {
                    let target = nodes_by_id.get(&target_node_id).ok_or_else(|| {
                        format!("dns zone target {target_node_id} is missing from NODES_SPEC")
                    })?;
                    Ok(DnsRecordRequest {
                        label: target.node_id.clone(),
                        target_node_id,
                        ttl_secs,
                        rr_type: DnsRecordType::A,
                        target_addr_kind: DnsTargetAddrKind::MeshIpv4,
                        aliases: Vec::new(),
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let bundle = core
                .signed_dns_zone_bundle(SignedDnsZoneBundleRequest {
                    zone_name: zone_name.to_owned(),
                    subject_node_id: subject.node_id.clone(),
                    generated_at_unix,
                    ttl_secs,
                    nonce: crate::secret_material::generate_assignment_nonce()
                        .saturating_add(index as u64),
                    records,
                })
                .map_err(|err| format!("issue dns zone bundle failed: {err}"))?;
            if !core.verify_signed_dns_zone_bundle(&bundle) {
                return Err(format!(
                    "self-verify failed for dns zone bundle subject {}",
                    subject.node_id
                ));
            }
            Ok(IssuedDnsZoneBundle {
                subject_node_id: subject.node_id.clone(),
                wire: ControlPlaneCore::signed_dns_zone_bundle_to_wire(&bundle),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    Ok((core.dns_zone_verifier_key_hex(), bundles))
}

fn traversal_nonce(now_unix: u64, offset: u64) -> u64 {
    now_unix
        .saturating_mul(1_000)
        .saturating_add(u64::from(std::process::id()))
        .saturating_add(offset)
}

fn traversal_coordination_pair_key(left: &str, right: &str) -> (String, String) {
    if left <= right {
        (left.to_owned(), right.to_owned())
    } else {
        (right.to_owned(), left.to_owned())
    }
}

fn random_nonzero_coordination_bytes() -> Result<[u8; 16], String> {
    let mut bytes = [0u8; 16];
    while bytes.iter().all(|value| *value == 0) {
        OsRng.try_fill_bytes(&mut bytes).map_err(|err| {
            format!("os randomness unavailable for traversal coordination bytes: {err}")
        })?;
    }
    Ok(bytes)
}

fn signed_traversal_coordination_record_to_wire(
    record: &SignedTraversalCoordinationRecord,
) -> String {
    format!("{}signature={}\n", record.payload, record.signature_hex)
}

pub fn execute_ops_run_debian_two_node_e2e(
    config: DebianTwoNodeE2eConfig,
) -> Result<String, String> {
    validate_config(&config)?;

    let repo_root = resolve_repo_root()?;
    let report_path = if config.report_path.is_absolute() {
        config.report_path.clone()
    } else {
        repo_root.join(&config.report_path)
    };
    ensure_command_exists("git")?;
    ensure_command_exists("ssh")?;
    ensure_command_exists("ssh-keygen")?;
    ensure_command_exists("tar")?;
    let known_hosts_source = resolve_ssh_known_hosts_file(config.ssh_known_hosts_file.as_deref())?;

    let commit_sha = rev_parse_short(repo_root.as_path(), config.repo_ref.as_str())?;
    let workspace = Workspace::new(known_hosts_source.as_path())?;

    let exit_target = qualify_target(config.exit_host.as_str(), config.ssh_user.as_str());
    let client_target = qualify_target(config.client_host.as_str(), config.ssh_user.as_str());
    ensure_known_hosts_has_entry(
        known_hosts_source.as_path(),
        exit_target.address.as_str(),
        config.ssh_port,
    )?;
    ensure_known_hosts_has_entry(
        known_hosts_source.as_path(),
        client_target.address.as_str(),
        config.ssh_port,
    )?;
    let ssh_opts =
        build_ssh_base_options(&workspace, config.ssh_port, config.ssh_identity.as_ref());

    let needs_exit_sudo = target_needs_sudo(exit_target.qualified.as_str(), config.ssh_sudo_mode);
    let needs_client_sudo =
        target_needs_sudo(client_target.qualified.as_str(), config.ssh_sudo_mode);
    let sudo_password = load_sudo_password(
        config.sudo_password_file.as_deref(),
        needs_exit_sudo || needs_client_sudo,
    )?;

    let mut open_targets = Vec::new();
    open_master(ssh_opts.as_slice(), exit_target.qualified.as_str())?;
    open_targets.push(exit_target.qualified.clone());
    open_master(ssh_opts.as_slice(), client_target.qualified.as_str())?;
    open_targets.push(client_target.qualified.clone());

    if needs_exit_sudo {
        run_remote_program_checked(
            ssh_opts.as_slice(),
            exit_target.qualified.as_str(),
            Some(sudo_password.as_str()),
            "true",
            &[],
            &[],
        )?;
    }
    if needs_client_sudo {
        run_remote_program_checked(
            ssh_opts.as_slice(),
            client_target.qualified.as_str(),
            Some(sudo_password.as_str()),
            "true",
            &[],
            &[],
        )?;
    }

    create_git_archive(
        repo_root.as_path(),
        config.repo_ref.as_str(),
        workspace.local_archive.as_path(),
    )?;
    write_debian_remote_bootstrap_script(workspace.bootstrap_script_local.as_path())?;

    let remote_src_dir = format!("{}/src", config.remote_root.display());
    let remote_bootstrap_script = format!("{}/bootstrap-host.sh", config.remote_root.display());

    copy_local_archive_to_host(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
        workspace.local_archive.as_path(),
        remote_src_dir.as_str(),
    )?;
    copy_local_archive_to_host(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
        workspace.local_archive.as_path(),
        remote_src_dir.as_str(),
    )?;

    run_remote_debian_bootstrap_host(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
        workspace.bootstrap_script_local.as_path(),
        remote_bootstrap_script.as_str(),
        "admin",
        config.exit_node_id.as_str(),
        config.network_id.as_str(),
        remote_src_dir.as_str(),
        config.ssh_allow_cidrs.as_str(),
        config.skip_apt,
    )?;
    run_remote_debian_bootstrap_host(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
        workspace.bootstrap_script_local.as_path(),
        remote_bootstrap_script.as_str(),
        "client",
        config.client_node_id.as_str(),
        config.network_id.as_str(),
        remote_src_dir.as_str(),
        config.ssh_allow_cidrs.as_str(),
        config.skip_apt,
    )?;

    normalize_membership_permissions(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
    )?;
    normalize_membership_permissions(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
    )?;

    let exit_wg_pub = capture_remote_program_output(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "cat",
        &["/var/lib/rustynet/keys/wireguard.pub"],
        &[],
        false,
    )?
    .trim()
    .to_owned();
    let client_wg_pub = capture_remote_program_output(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "cat",
        &["/var/lib/rustynet/keys/wireguard.pub"],
        &[],
        false,
    )?
    .trim()
    .to_owned();
    if exit_wg_pub.is_empty() || client_wg_pub.is_empty() {
        close_open_masters(ssh_opts.as_slice(), &open_targets);
        return Err("failed to collect wireguard public keys".to_owned());
    }
    let exit_wg_pub_hex = base64_to_hex(exit_wg_pub.as_str())?;
    let client_wg_pub_hex = base64_to_hex(client_wg_pub.as_str())?;

    // The joiner's GOSSIP verifying key. This is a SECOND value, not a
    // replacement: `client_wg_pub_hex` still feeds the real WireGuard peer
    // configuration through `e2e-issue-assignments` below, while membership must
    // publish this one.
    //
    // `program = "sudo"` with an explicit `-u` is required because the shared
    // remote helper emits `sudo -S` with no uid switch, and key custody compares
    // the key directory and file owner against the EFFECTIVE uid with no root
    // exemption — so the plain root form fails with an error that reads like a
    // file-mode problem. Fails closed: no fallback to the WireGuard key.
    let client_gossip_pubkey_hex = parse_gossip_verifying_key_hex(
        capture_remote_program_output(
            ssh_opts.as_slice(),
            client_target.qualified.as_str(),
            None,
            "sudo",
            &[
                "-n",
                "-u",
                "rustynetd",
                "/usr/local/bin/rustynetd",
                "key",
                "show-gossip-key",
                "--gossip-signing-secret",
                "/var/lib/rustynet/keys/gossip.signing.secret",
                "--passphrase-file",
                "/run/credentials/rustynetd.service/wg_key_passphrase",
            ],
            &[],
            false,
        )?
        .as_str(),
    )
    .map_err(|err| format!("collect client gossip verifying key: {err}"))?;

    let owner_approver_id = format!("{}-owner", config.exit_node_id);
    run_remote_rustynet_ops_command(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
        &[
            "e2e-membership-add",
            "--client-node-id",
            config.client_node_id.as_str(),
            "--client-gossip-pubkey-hex",
            client_gossip_pubkey_hex.as_str(),
            "--capabilities",
            "client",
            "--owner-approver-id",
            owner_approver_id.as_str(),
        ],
    )?;

    copy_remote_file_to_local(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "/var/lib/rustynet/membership.snapshot",
        workspace.membership_snapshot_local.as_path(),
    )?;
    copy_remote_file_to_local(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "/var/lib/rustynet/membership.log",
        workspace.membership_log_local.as_path(),
    )?;

    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
        workspace.membership_snapshot_local.as_path(),
        "/var/lib/rustynet/membership.snapshot",
        MEMBERSHIP_STATE_OWNER,
        MEMBERSHIP_STATE_GROUP,
        MEMBERSHIP_STATE_MODE,
    )?;
    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
        workspace.membership_log_local.as_path(),
        "/var/lib/rustynet/membership.log",
        MEMBERSHIP_STATE_OWNER,
        MEMBERSHIP_STATE_GROUP,
        MEMBERSHIP_STATE_MODE,
    )?;
    run_remote_program_checked(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "rm",
        &["-f", "/var/lib/rustynet/membership.watermark"],
        &[],
    )?;
    normalize_membership_permissions(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
    )?;

    let exit_endpoint = format!("{}:51820", exit_target.address);
    let client_endpoint = format!("{}:51820", client_target.address);
    let remote_artifact_dir = format!(
        "/run/rustynet/e2e-issue-artifacts.{}.{}",
        std::process::id(),
        unique_suffix()
    );
    ensure_safe_remote_path(remote_artifact_dir.as_str())?;
    let remote_assignment_pub = format!("{remote_artifact_dir}/rustynet-assignment.pub");
    let remote_assignment_exit = format!("{remote_artifact_dir}/rustynet-exit.assignment");
    let remote_assignment_client = format!("{remote_artifact_dir}/rustynet-client.assignment");
    let remote_traversal_pub = format!("{remote_artifact_dir}/rustynet-traversal.pub");
    let remote_traversal_exit = format!("{remote_artifact_dir}/rustynet-exit.traversal");
    let remote_traversal_client = format!("{remote_artifact_dir}/rustynet-client.traversal");
    run_remote_rustynet_ops_command(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
        &[
            "e2e-issue-assignments",
            "--exit-node-id",
            config.exit_node_id.as_str(),
            "--client-node-id",
            config.client_node_id.as_str(),
            "--exit-endpoint",
            exit_endpoint.as_str(),
            "--client-endpoint",
            client_endpoint.as_str(),
            "--exit-pubkey-hex",
            exit_wg_pub_hex.as_str(),
            "--client-pubkey-hex",
            client_wg_pub_hex.as_str(),
            "--artifact-dir",
            remote_artifact_dir.as_str(),
        ],
    )?;

    copy_remote_file_to_local(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        remote_assignment_pub.as_str(),
        workspace.assignment_pub_local.as_path(),
    )?;
    copy_remote_file_to_local(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        remote_assignment_exit.as_str(),
        workspace.assignment_exit_local.as_path(),
    )?;
    copy_remote_file_to_local(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        remote_assignment_client.as_str(),
        workspace.assignment_client_local.as_path(),
    )?;
    copy_remote_file_to_local(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        remote_traversal_pub.as_str(),
        workspace.traversal_pub_local.as_path(),
    )?;
    copy_remote_file_to_local(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        remote_traversal_exit.as_str(),
        workspace.traversal_exit_local.as_path(),
    )?;
    copy_remote_file_to_local(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        remote_traversal_client.as_str(),
        workspace.traversal_client_local.as_path(),
    )?;

    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
        workspace.assignment_pub_local.as_path(),
        "/etc/rustynet/assignment.pub",
        "root",
        "root",
        "0644",
    )?;
    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
        workspace.assignment_exit_local.as_path(),
        "/var/lib/rustynet/rustynetd.assignment",
        "root",
        "rustynetd",
        "0640",
    )?;
    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
        workspace.traversal_pub_local.as_path(),
        "/etc/rustynet/traversal.pub",
        "root",
        "root",
        "0644",
    )?;
    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
        workspace.traversal_exit_local.as_path(),
        "/var/lib/rustynet/rustynetd.traversal",
        "root",
        "rustynetd",
        "0640",
    )?;
    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
        workspace.assignment_pub_local.as_path(),
        "/etc/rustynet/assignment.pub",
        "root",
        "root",
        "0644",
    )?;
    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
        workspace.assignment_client_local.as_path(),
        "/var/lib/rustynet/rustynetd.assignment",
        "root",
        "rustynetd",
        "0640",
    )?;
    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
        workspace.traversal_pub_local.as_path(),
        "/etc/rustynet/traversal.pub",
        "root",
        "root",
        "0644",
    )?;
    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
        workspace.traversal_client_local.as_path(),
        "/var/lib/rustynet/rustynetd.traversal",
        "root",
        "rustynetd",
        "0640",
    )?;

    run_remote_program_checked(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "rm",
        &[
            "-f",
            "/var/lib/rustynet/rustynetd.assignment.watermark",
            "/var/lib/rustynet/rustynetd.traversal.watermark",
        ],
        &[],
    )?;
    run_remote_program_checked(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "rm",
        &["-rf", remote_artifact_dir.as_str()],
        &[],
    )?;
    run_remote_program_checked(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "rm",
        &[
            "-f",
            "/var/lib/rustynet/rustynetd.assignment.watermark",
            "/var/lib/rustynet/rustynetd.traversal.watermark",
        ],
        &[],
    )?;

    let assignment_nodes_spec = format!(
        "{}|{}:51820|{}|{}|{}|linux||anchor,exit_server;{}|{}:51820|{}|{}|{}|linux||client",
        config.exit_node_id,
        exit_target.address,
        exit_wg_pub_hex,
        config.exit_node_id,
        config.exit_node_id,
        config.client_node_id,
        client_target.address,
        client_wg_pub_hex,
        config.client_node_id,
        config.client_node_id
    );
    let assignment_allow_spec = format!(
        "{}|{};{}|{}",
        config.client_node_id, config.exit_node_id, config.exit_node_id, config.client_node_id
    );

    write_assignment_refresh_env(
        workspace.assignment_refresh_exit_local.as_path(),
        AssignmentRefreshEnv {
            target_node_id: config.exit_node_id.clone(),
            nodes_spec: assignment_nodes_spec.clone(),
            allow_spec: assignment_allow_spec.clone(),
            exit_node_id: None,
        },
    )?;
    write_assignment_refresh_env(
        workspace.assignment_refresh_client_local.as_path(),
        AssignmentRefreshEnv {
            target_node_id: config.client_node_id.clone(),
            nodes_spec: assignment_nodes_spec,
            allow_spec: assignment_allow_spec,
            exit_node_id: Some(config.exit_node_id.clone()),
        },
    )?;

    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
        workspace.assignment_refresh_exit_local.as_path(),
        "/etc/rustynet/assignment-refresh.env",
        "root",
        "root",
        "0600",
    )?;
    copy_local_file_to_remote(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
        workspace.assignment_refresh_client_local.as_path(),
        "/etc/rustynet/assignment-refresh.env",
        "root",
        "root",
        "0600",
    )?;

    run_remote_rustynet_ops_command(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo,
        sudo_password.as_str(),
        &[
            "e2e-enforce-host",
            "--role",
            "admin",
            "--node-id",
            config.exit_node_id.as_str(),
            "--src-dir",
            remote_src_dir.as_str(),
            "--ssh-allow-cidrs",
            config.ssh_allow_cidrs.as_str(),
        ],
    )?;
    run_remote_rustynet_ops_command(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo,
        sudo_password.as_str(),
        &[
            "e2e-enforce-host",
            "--role",
            "client",
            "--node-id",
            config.client_node_id.as_str(),
            "--src-dir",
            remote_src_dir.as_str(),
            "--ssh-allow-cidrs",
            config.ssh_allow_cidrs.as_str(),
        ],
    )?;

    retry_remote_program(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        RemoteRetryProgram {
            attempts: 20,
            sleep_secs: 2,
            program: "test",
            args: &["-S", "/run/rustynet/rustynetd.sock"],
            envs: &[],
        },
    )?;
    retry_remote_program(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        RemoteRetryProgram {
            attempts: 20,
            sleep_secs: 2,
            program: "test",
            args: &["-S", "/run/rustynet/rustynetd.sock"],
            envs: &[],
        },
    )?;
    retry_remote_program(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        RemoteRetryProgram {
            attempts: 10,
            sleep_secs: 2,
            program: "rustynet",
            args: &["route", "advertise", "0.0.0.0/0"],
            envs: &[("RUSTYNET_DAEMON_SOCKET", "/run/rustynet/rustynetd.sock")],
        },
    )?;

    std::thread::sleep(std::time::Duration::from_secs(3));

    let exit_status = capture_remote_program_output(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "rustynet",
        &["status"],
        &[("RUSTYNET_DAEMON_SOCKET", "/run/rustynet/rustynetd.sock")],
        false,
    )?;
    let client_status = capture_remote_program_output(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "rustynet",
        &["status"],
        &[("RUSTYNET_DAEMON_SOCKET", "/run/rustynet/rustynetd.sock")],
        false,
    )?;
    let client_route = capture_remote_program_output(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "ip",
        &["-4", "route", "get", "1.1.1.1"],
        &[],
        true,
    )?;
    let exit_wg_show = capture_remote_program_output(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "wg",
        &["show", "rustynet0"],
        &[],
        true,
    )?;
    let exit_nft_ruleset = capture_remote_program_output(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "nft",
        &["list", "ruleset"],
        &[],
        true,
    )?;
    let exit_tunnel_addr_output = capture_remote_program_output(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "ip",
        &["-4", "-o", "addr", "show", "dev", "rustynet0"],
        &[],
        true,
    )?;
    let exit_tunnel_ip = extract_first_ipv4(exit_tunnel_addr_output.as_str())
        .unwrap_or_default()
        .to_owned();
    let exit_assignment_timer_state = capture_remote_program_output(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "systemctl",
        &["is-active", "rustynetd-assignment-refresh.timer"],
        &[],
        true,
    )?
    .trim()
    .to_owned();
    let client_assignment_timer_state = capture_remote_program_output(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "systemctl",
        &["is-active", "rustynetd-assignment-refresh.timer"],
        &[],
        true,
    )?
    .trim()
    .to_owned();

    if !exit_tunnel_ip.is_empty() {
        run_remote_program_checked(
            ssh_opts.as_slice(),
            client_target.qualified.as_str(),
            needs_client_sudo.then_some(sudo_password.as_str()),
            "ping",
            &["-c", "2", "-W", "2", exit_tunnel_ip.as_str()],
            &[],
        )?;
    }

    let exit_handshakes = capture_remote_program_output(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "wg",
        &["show", "rustynet0", "latest-handshakes"],
        &[],
        false,
    )?;

    let client_plaintext_keys = capture_remote_program_output(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "ls",
        &[
            "-1",
            "/var/lib/rustynet/keys/wireguard.passphrase",
            "/etc/rustynet/wireguard.passphrase",
        ],
        &[],
        true,
    )?;
    let exit_plaintext_keys = capture_remote_program_output(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "ls",
        &[
            "-1",
            "/var/lib/rustynet/keys/wireguard.passphrase",
            "/etc/rustynet/wireguard.passphrase",
        ],
        &[],
        true,
    )?;
    let client_cred_mode = remote_stat_mode(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "/etc/rustynet/credentials/wg_key_passphrase.cred",
    )?;
    let exit_cred_mode = remote_stat_mode(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "/etc/rustynet/credentials/wg_key_passphrase.cred",
    )?;
    let client_signing_cred_mode = remote_stat_mode(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "/etc/rustynet/credentials/signing_key_passphrase.cred",
    )?;
    let exit_signing_cred_mode = remote_stat_mode(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "/etc/rustynet/credentials/signing_key_passphrase.cred",
    )?;
    let client_key_mode = remote_stat_mode(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "/var/lib/rustynet/keys/wireguard.key.enc",
    )?;
    let exit_key_mode = remote_stat_mode(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "/var/lib/rustynet/keys/wireguard.key.enc",
    )?;
    let client_assignment_secret_mode = remote_stat_mode(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "/etc/rustynet/assignment.signing.secret",
    )?;
    let exit_assignment_secret_mode = remote_stat_mode(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "/etc/rustynet/assignment.signing.secret",
    )?;
    let client_trust_signer_mode = remote_stat_mode(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "/etc/rustynet/trust-evidence.key",
    )?;
    let exit_trust_signer_mode = remote_stat_mode(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "/etc/rustynet/trust-evidence.key",
    )?;

    let exit_assignment_generated_before = extract_last_assignment_generated(exit_status.as_str());
    let client_assignment_generated_before =
        extract_last_assignment_generated(client_status.as_str());

    std::thread::sleep(std::time::Duration::from_secs(230));

    let exit_status_after_refresh = capture_remote_program_output(
        ssh_opts.as_slice(),
        exit_target.qualified.as_str(),
        needs_exit_sudo.then_some(sudo_password.as_str()),
        "rustynet",
        &["status"],
        &[("RUSTYNET_DAEMON_SOCKET", "/run/rustynet/rustynetd.sock")],
        false,
    )?;
    let client_status_after_refresh = capture_remote_program_output(
        ssh_opts.as_slice(),
        client_target.qualified.as_str(),
        needs_client_sudo.then_some(sudo_password.as_str()),
        "rustynet",
        &["status"],
        &[("RUSTYNET_DAEMON_SOCKET", "/run/rustynet/rustynetd.sock")],
        false,
    )?;
    let exit_assignment_generated_after =
        extract_last_assignment_generated(exit_status_after_refresh.as_str());
    let client_assignment_generated_after =
        extract_last_assignment_generated(client_status_after_refresh.as_str());

    let mut report = CheckReport::default();
    report.contains_or_fail(
        "exit-status-active",
        exit_status.as_str(),
        "state=ExitActive",
    );
    report.contains_or_fail(
        "exit-serving-enabled",
        exit_status.as_str(),
        "serving_exit_node=true",
    );
    report.contains_or_fail(
        "exit-not-restricted",
        exit_status.as_str(),
        "restricted_safe_mode=false",
    );
    report.contains_or_fail(
        "client-status-active",
        client_status.as_str(),
        "state=ExitActive",
    );
    report.contains_or_fail(
        "client-exit-selected",
        client_status.as_str(),
        format!("exit_node={}", config.exit_node_id).as_str(),
    );
    report.contains_or_fail(
        "client-not-restricted",
        client_status.as_str(),
        "restricted_safe_mode=false",
    );
    report.contains_or_fail(
        "client-route-via-tunnel",
        client_route.as_str(),
        "dev rustynet0",
    );
    report.contains_or_fail(
        "exit-nat-masquerade",
        exit_nft_ruleset.as_str(),
        "masquerade",
    );
    report.contains_or_fail(
        "exit-forward-from-tunnel",
        exit_nft_ruleset.as_str(),
        "iifname \"rustynet0\"",
    );
    if exit_assignment_timer_state == "active" {
        report.add(
            "exit-assignment-refresh-timer",
            "PASS",
            "rustynetd-assignment-refresh.timer is active".to_owned(),
        );
    } else {
        report.add(
            "exit-assignment-refresh-timer",
            "FAIL",
            format!(
                "timer state={}",
                if exit_assignment_timer_state.is_empty() {
                    "unknown"
                } else {
                    exit_assignment_timer_state.as_str()
                }
            ),
        );
    }
    if client_assignment_timer_state == "active" {
        report.add(
            "client-assignment-refresh-timer",
            "PASS",
            "rustynetd-assignment-refresh.timer is active".to_owned(),
        );
    } else {
        report.add(
            "client-assignment-refresh-timer",
            "FAIL",
            format!(
                "timer state={}",
                if client_assignment_timer_state.is_empty() {
                    "unknown"
                } else {
                    client_assignment_timer_state.as_str()
                }
            ),
        );
    }
    if exit_tunnel_ip.is_empty() {
        report.add(
            "exit-tunnel-ip",
            "FAIL",
            "unable to detect tunnel IP".to_owned(),
        );
    } else {
        report.add("exit-tunnel-ip", "PASS", exit_tunnel_ip.clone());
    }

    let handshake_ok = exit_handshakes.lines().any(|line| {
        line.split_whitespace()
            .last()
            .unwrap_or_default()
            .trim()
            .parse::<u64>()
            .map(|value| value > 0)
            .unwrap_or(false)
    });
    if handshake_ok {
        report.add(
            "wg-latest-handshake",
            "PASS",
            "latest-handshakes includes non-zero timestamp".to_owned(),
        );
    } else {
        report.add(
            "wg-latest-handshake",
            "FAIL",
            "no non-zero handshake timestamp observed".to_owned(),
        );
    }

    if client_plaintext_keys.trim().is_empty() && exit_plaintext_keys.trim().is_empty() {
        report.add(
            "no-plaintext-passphrase-files",
            "PASS",
            "legacy plaintext passphrase files absent".to_owned(),
        );
    } else {
        report.add(
            "no-plaintext-passphrase-files",
            "FAIL",
            "found plaintext passphrase file(s)".to_owned(),
        );
    }

    if client_cred_mode == "root:root 600" && exit_cred_mode == "root:root 600" {
        report.add(
            "credential-blob-permissions",
            "PASS",
            "wg credential blob mode is 0600 root:root on both hosts".to_owned(),
        );
    } else {
        report.add(
            "credential-blob-permissions",
            "FAIL",
            format!("client={client_cred_mode}; exit={exit_cred_mode}"),
        );
    }

    if client_signing_cred_mode == "root:root 600" && exit_signing_cred_mode == "root:root 600" {
        report.add(
            "signing-credential-blob-permissions",
            "PASS",
            "signing credential blob mode is 0600 root:root on both hosts".to_owned(),
        );
    } else {
        report.add(
            "signing-credential-blob-permissions",
            "FAIL",
            format!("client={client_signing_cred_mode}; exit={exit_signing_cred_mode}"),
        );
    }

    if client_key_mode == "rustynetd:rustynetd 600" && exit_key_mode == "rustynetd:rustynetd 600" {
        report.add(
            "encrypted-key-permissions",
            "PASS",
            "encrypted key mode is 0600 rustynetd:rustynetd on both hosts".to_owned(),
        );
    } else {
        report.add(
            "encrypted-key-permissions",
            "FAIL",
            format!("client={client_key_mode}; exit={exit_key_mode}"),
        );
    }

    if client_assignment_secret_mode == "root:root 600"
        && exit_assignment_secret_mode == "root:root 600"
    {
        report.add(
            "assignment-signing-secret-permissions",
            "PASS",
            "encrypted assignment signing secret mode is 0600 root:root on both hosts".to_owned(),
        );
    } else {
        report.add(
            "assignment-signing-secret-permissions",
            "FAIL",
            format!("client={client_assignment_secret_mode}; exit={exit_assignment_secret_mode}"),
        );
    }

    if client_trust_signer_mode == "root:root 600" && exit_trust_signer_mode == "root:root 600" {
        report.add(
            "trust-signer-key-permissions",
            "PASS",
            "encrypted trust signer key mode is 0600 root:root on both hosts".to_owned(),
        );
    } else {
        report.add(
            "trust-signer-key-permissions",
            "FAIL",
            format!("client={client_trust_signer_mode}; exit={exit_trust_signer_mode}"),
        );
    }

    if exit_assignment_generated_before
        .zip(exit_assignment_generated_after)
        .is_some_and(|(before, after)| after > before)
    {
        report.add(
            "exit-assignment-refresh-rotation",
            "PASS",
            format!(
                "generated_at advanced from {} to {}",
                exit_assignment_generated_before.unwrap_or(0),
                exit_assignment_generated_after.unwrap_or(0)
            ),
        );
    } else {
        report.add(
            "exit-assignment-refresh-rotation",
            "FAIL",
            format!(
                "generated_at before={} after={}",
                exit_assignment_generated_before
                    .map_or_else(|| "none".to_owned(), |value| value.to_string()),
                exit_assignment_generated_after
                    .map_or_else(|| "none".to_owned(), |value| value.to_string())
            ),
        );
    }

    if client_assignment_generated_before
        .zip(client_assignment_generated_after)
        .is_some_and(|(before, after)| after > before)
    {
        report.add(
            "client-assignment-refresh-rotation",
            "PASS",
            format!(
                "generated_at advanced from {} to {}",
                client_assignment_generated_before.unwrap_or(0),
                client_assignment_generated_after.unwrap_or(0)
            ),
        );
    } else {
        report.add(
            "client-assignment-refresh-rotation",
            "FAIL",
            format!(
                "generated_at before={} after={}",
                client_assignment_generated_before
                    .map_or_else(|| "none".to_owned(), |value| value.to_string()),
                client_assignment_generated_after
                    .map_or_else(|| "none".to_owned(), |value| value.to_string())
            ),
        );
    }

    let fail_count = report.fail_count;
    write_report(
        report_path.as_path(),
        ReportInputs {
            generated_at_utc: utc_timestamp(),
            commit_sha,
            exit_target: exit_target.qualified,
            client_target: client_target.qualified,
            exit_node_id: config.exit_node_id,
            client_node_id: config.client_node_id,
            network_id: config.network_id,
            ssh_allow_cidrs: config.ssh_allow_cidrs,
            report,
            exit_status,
            exit_status_after_refresh,
            client_status,
            client_status_after_refresh,
            client_route,
            exit_wg_show,
        },
    )?;

    close_open_masters(ssh_opts.as_slice(), &open_targets);

    if fail_count > 0 {
        return Err(format!(
            "validation failed with failing checks; see report: {}",
            report_path.display()
        ));
    }

    Ok(format!(
        "validation passed; report written to {}",
        report_path.display()
    ))
}

fn validate_config(config: &DebianTwoNodeE2eConfig) -> Result<(), String> {
    if config.exit_host.trim().is_empty()
        || config.client_host.trim().is_empty()
        || config.ssh_allow_cidrs.trim().is_empty()
    {
        return Err("--exit-host, --client-host, and --ssh-allow-cidrs are required".to_owned());
    }
    if !config.remote_root.is_absolute() {
        return Err(format!(
            "--remote-root must be absolute: {}",
            config.remote_root.display()
        ));
    }
    if let Some(identity) = config.ssh_identity.as_ref()
        && !identity.is_file()
    {
        return Err(format!(
            "--ssh-identity does not exist: {}",
            identity.display()
        ));
    }
    for (label, value) in [
        ("exit-node-id", config.exit_node_id.as_str()),
        ("client-node-id", config.client_node_id.as_str()),
        ("network-id", config.network_id.as_str()),
        ("remote-root", &config.remote_root.display().to_string()),
        ("ssh-allow-cidrs", config.ssh_allow_cidrs.as_str()),
    ] {
        ensure_safe_token(label, value)?;
    }
    Ok(())
}

fn ensure_safe_token(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    let allowed = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(c, '.' | '_' | ':' | '/' | ',' | '@' | '+' | '=' | '-')
    };
    if !value.chars().all(allowed) {
        return Err(format!("{label} contains unsupported characters: {value}"));
    }
    Ok(())
}

fn ensure_safe_spec(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    let allowed = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '.' | '_' | ':' | '/' | ',' | '@' | '+' | '=' | '-' | '|' | ';'
            )
    };
    if !value.chars().all(allowed) {
        return Err(format!("{label} contains unsupported characters: {value}"));
    }
    Ok(())
}

fn ensure_safe_remote_path(path: &str) -> Result<(), String> {
    ensure_safe_token("remote-path", path)
}

fn ensure_regular_file(path: &Path, label: &str) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| format!("{label} missing ({}): {err}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("{label} must not be a symlink: {}", path.display()));
    }
    if !metadata.is_file() {
        return Err(format!("{label} must be a file: {}", path.display()));
    }
    Ok(())
}

fn validate_env_key_like(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
}

fn load_simple_env_file(path: &Path, label: &str) -> Result<BTreeMap<String, String>, String> {
    if !path.is_absolute() {
        return Err(format!("{label} path must be absolute: {}", path.display()));
    }
    ensure_regular_file(path, label)?;
    let body = fs::read_to_string(path)
        .map_err(|err| format!("read {label} failed ({}): {err}", path.display()))?;
    let mut values = BTreeMap::new();
    for (index, line) in body.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, raw_value)) = trimmed.split_once('=') else {
            return Err(format!(
                "{label} line {} is missing '=': {trimmed}",
                index + 1
            ));
        };
        if !validate_env_key_like(key) {
            return Err(format!("{label} line {} has invalid key: {key}", index + 1));
        }
        let value = crate::env_file::parse_env_value(raw_value).map_err(|err| {
            format!(
                "{label} line {} has invalid value for {key}: {err}",
                index + 1
            )
        })?;
        if values.insert(key.to_owned(), value).is_some() {
            return Err(format!("{label} contains duplicate key: {key}"));
        }
    }
    Ok(values)
}

fn env_required_value(
    values: &BTreeMap<String, String>,
    key: &str,
    label: &str,
) -> Result<String, String> {
    let value = values
        .get(key)
        .cloned()
        .ok_or_else(|| format!("{label} is missing required key {key}"))?;
    if value.trim().is_empty() {
        return Err(format!("{label} key {key} must not be empty"));
    }
    Ok(value)
}

fn parse_generic_nodes(encoded: &str) -> Result<Vec<GenericTraversalNodeSpec>, String> {
    let mut nodes = Vec::new();
    for entry in encoded.split(';') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts = trimmed.split('|').collect::<Vec<_>>();
        // AQ-08: the `parts.len() < 3` guard made the old `parts[0..=2]`
        // accesses panic-free; the refutable let-else returns the identical
        // error without indexing.
        let [node_id, endpoint, public_key_hex, rest @ ..] = parts.as_slice() else {
            return Err(format!(
                "invalid NODES_SPEC entry {trimmed:?}; expected node_id|endpoint|public_key_hex[|...]"
            ));
        };
        // The old code trimmed each of the three fields before validating them;
        // keep that (an independent review caught the dropped trim).
        let node_id = node_id.trim();
        let endpoint = endpoint.trim();
        let public_key_hex = public_key_hex.trim();
        ensure_safe_token("node-id", node_id)?;
        ensure_safe_token("endpoint", endpoint)?;
        ensure_hex_32("node-public-key-hex", public_key_hex)?;
        // Optional 4th field: comma-separated capabilities (e.g. "anchor,exit_server").
        // When absent the caller defaults to [Client].
        let capabilities = match rest.first() {
            Some(csv) if !csv.trim().is_empty() => Some(
                rustynet_control::roles::parse_role_capability_csv(csv.trim()).map_err(|err| {
                    format!("invalid capabilities in NODES_SPEC entry {trimmed:?}: {err}")
                })?,
            ),
            _ => None,
        };
        nodes.push(GenericTraversalNodeSpec {
            node_id: node_id.to_owned(),
            endpoint: endpoint.to_owned(),
            public_key: decode_hex_32(public_key_hex)?,
            capabilities,
        });
    }
    if nodes.is_empty() {
        return Err("NODES_SPEC must include at least one node".to_owned());
    }
    Ok(nodes)
}

/// `(node_id, endpoint, public_key, capabilities)` of one parsed issuer-grammar node.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) type ParsedGenericNodeForTests = (String, String, [u8; 32], Option<Vec<RoleCapability>>);

/// Test seam for the cross-consumer refresh-spec test in `main.rs`: the issuer
/// grammar parser's result as plain values.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn parse_generic_nodes_for_tests(
    encoded: &str,
) -> Result<Vec<ParsedGenericNodeForTests>, String> {
    Ok(parse_generic_nodes(encoded)?
        .into_iter()
        .map(|node| {
            (
                node.node_id,
                node.endpoint,
                node.public_key,
                node.capabilities,
            )
        })
        .collect())
}

/// `(source_node_id, target_node_id, wire)` of one issued traversal pair
/// bundle, as plain values for cross-module tests.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) type IssuedTraversalPairForTests = (String, String, String);

/// Test seam for the `--node` orchestrator's RELAY_SPEC self-relay test in
/// `distribute_assignments.rs`: parse issuer-grammar NODES/ALLOW specs and
/// issue the traversal pair bundles with no server-reflexive endpoints and no
/// coordination persistence, exactly as the traversal env minter does.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn issue_traversal_pairs_from_specs_for_tests(
    signing_secret: &[u8],
    nodes_spec: &str,
    allow_spec: &str,
    ttl_secs: u64,
    relay: Option<&RelayCandidateEmission>,
) -> Result<Vec<IssuedTraversalPairForTests>, String> {
    let nodes = parse_generic_nodes(nodes_spec)?;
    let allow_pairs = parse_generic_allow_specs(allow_spec)?;
    Ok(issue_traversal_bundle_artifacts(
        signing_secret,
        nodes.as_slice(),
        allow_pairs.as_slice(),
        ttl_secs,
        &BTreeMap::new(),
        relay,
    )?
    .pair_bundles
    .into_iter()
    .map(|bundle| (bundle.source_node_id, bundle.target_node_id, bundle.wire))
    .collect())
}

fn parse_generic_allow_specs(encoded: &str) -> Result<Vec<GenericTraversalAllowSpec>, String> {
    let mut pairs = Vec::new();
    for entry in encoded.split(';') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((source_node_id, target_node_id)) = trimmed.split_once('|') else {
            return Err(format!(
                "invalid ALLOW_SPEC entry {trimmed:?}; expected source|target"
            ));
        };
        ensure_safe_token("source-node-id", source_node_id)?;
        ensure_safe_token("target-node-id", target_node_id)?;
        pairs.push(GenericTraversalAllowSpec {
            source_node_id: source_node_id.to_owned(),
            target_node_id: target_node_id.to_owned(),
        });
    }
    if pairs.is_empty() {
        return Err("ALLOW_SPEC must include at least one allow pair".to_owned());
    }
    Ok(pairs)
}

fn parse_generic_assignment_specs(encoded: &str) -> Result<Vec<GenericAssignmentSpec>, String> {
    let mut assignments = Vec::new();
    for entry in encoded.split(';') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((target_node_id, raw_exit_node_id)) = trimmed.split_once('|') else {
            return Err(format!(
                "invalid ASSIGNMENTS_SPEC entry {trimmed:?}; expected target|exit_or_dash"
            ));
        };
        ensure_safe_token("target-node-id", target_node_id)?;
        let exit_node_id = match raw_exit_node_id.trim() {
            "" | "-" => None,
            value => {
                ensure_safe_token("exit-node-id", value)?;
                Some(value.to_owned())
            }
        };
        assignments.push(GenericAssignmentSpec {
            target_node_id: target_node_id.to_owned(),
            exit_node_id,
        });
    }
    if assignments.is_empty() {
        return Err("ASSIGNMENTS_SPEC must include at least one target".to_owned());
    }
    Ok(assignments)
}

fn prepare_clean_issue_dir(path: &Path, label: &str) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("{label} path must be absolute: {}", path.display()));
    }
    ensure_safe_remote_path(path.display().to_string().as_str())?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!("{label} must not be a symlink: {}", path.display()));
            }
            if !metadata.is_dir() {
                return Err(format!("{label} must be a directory: {}", path.display()));
            }
            fs::remove_dir_all(path)
                .map_err(|err| format!("remove {label} failed ({}): {err}", path.display()))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "inspect {label} failed ({}): {err}",
                path.display()
            ));
        }
    }
    fs::create_dir_all(path)
        .map_err(|err| format!("create {label} failed ({}): {err}", path.display()))?;
    set_unix_mode(path, 0o700)?;
    Ok(())
}

/// Phase 27 reviewer fold-in (HIGH 2 — CWE-367):
///
/// The previous implementation decrypted `signing_key_passphrase` into a
/// `/tmp` (mode 1777 sticky-writable) file. A local user could pre-create
/// the leaf path as a symlink and race the post-decrypt permission set.
/// The same pattern was repeated by `execute_ops_e2e_membership_add`,
/// `execute_ops_e2e_issue_assignments`, and the bundle-issuance verbs
/// (`execute_ops_e2e_issue_assignment_bundles_from_env`,
/// `execute_ops_e2e_issue_traversal_bundles_from_env`,
/// `execute_ops_e2e_issue_dns_zone_bundles_from_env`). All callers now
/// go through this helper (BLOCKER 2 / HIGH 2).
///
/// The hardened path:
///   - Resolves the reviewed credentials-workspace root for the host OS
///     via `MembershipMutationPaths::for_current_platform()` (root:0700
///     on Linux, root:0700 under /usr/local/var/rustynet on macOS,
///     SYSTEM/Administrators-only ACL on Windows).
///   - Creates a fresh per-invocation workspace dir atomically via
///     `create_membership_workspace_dir_atomic` (mkdir(2) with mode 0700
///     applied at creation; rejects pre-existing leaves including
///     symlinks).
///   - Unwraps the signing-passphrase credential through the per-platform
///     `CredentialUnwrapBackend` (`stage_signing_passphrase_leaf`) into a
///     0600 file inside the workspace — MAC-D12: this used to
///     unconditionally spawn Linux-only `systemd-creds decrypt`, which
///     blocked `distribute_assignments` on macOS; macOS now unwraps from
///     System.keychain exactly like the (already live-proven) membership
///     path, Linux keeps systemd-creds, Windows uses DPAPI. Custody is
///     unchanged: OS-secure storage on every platform, no plaintext at
///     rest outside the 0600/0700 workspace.
///   - Returns `(workspace_dir, passphrase_path)` so the caller can
///     shred both on success and failure (mirrors
///     `stage_membership_signing_passphrase` for the membership
///     mutations).
///
/// The `prefix` argument is retained for the tempfile leaf so log
/// messages stay descriptive ("assignment", "traversal", "dns-zone").
fn materialize_signing_passphrase_workspace(prefix: &str) -> Result<(PathBuf, PathBuf), String> {
    let paths = MembershipMutationPaths::for_current_platform();
    stage_signing_passphrase_leaf(&paths, &format!("{prefix}.passphrase"))
}

/// Run `body` with the signing-passphrase credential unwrapped into a 0600
/// file inside a fresh 0700 credentials-workspace, and ALWAYS shred the file
/// and remove the workspace afterwards (success and failure alike).
///
/// This is the same materialize / use / shred shape every bundle-issuance verb
/// in this module uses (`execute_ops_e2e_issue_traversal_bundles_from_env`
/// and its siblings). It exists so a CLI-side caller that is NOT running under
/// the systemd unit's `LoadCredentialEncrypted=` (there is no
/// `%d/signing_key_passphrase` outside the unit) can still evaluate the SAME
/// assignment-authority gate the refresh service evaluates, without copying
/// the unwrap-and-shred sequence.
pub(crate) fn with_unwrapped_signing_passphrase<T>(
    prefix: &str,
    body: impl FnOnce(&Path) -> Result<T, String>,
) -> Result<T, String> {
    with_staged_passphrase(|| materialize_signing_passphrase_workspace(prefix), body)
}

/// Shreds the staged plaintext passphrase file and removes its workspace when dropped, so the
/// cleanup also runs when the caller's closure unwinds.
struct StagedPassphraseGuard {
    work_dir: PathBuf,
    passphrase_path: PathBuf,
}

impl Drop for StagedPassphraseGuard {
    fn drop(&mut self) {
        secure_remove_file(self.passphrase_path.as_path());
        let _ = fs::remove_dir_all(self.work_dir.as_path());
    }
}

/// The lifecycle of [`with_unwrapped_signing_passphrase`] with the staging injected, so the
/// shred-on-every-path contract is testable without systemd-creds.
fn with_staged_passphrase<T>(
    stage: impl FnOnce() -> Result<(PathBuf, PathBuf), String>,
    body: impl FnOnce(&Path) -> Result<T, String>,
) -> Result<T, String> {
    let (work_dir, passphrase_path) = stage()?;
    let guard = StagedPassphraseGuard {
        work_dir,
        passphrase_path,
    };
    body(guard.passphrase_path.as_path())
}

fn ensure_hex_32(label: &str, value: &str) -> Result<(), String> {
    if value.len() != 64 || !value.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(format!("{label} must be 64 hex characters"));
    }
    Ok(())
}

pub(crate) fn decode_hex_32(value: &str) -> Result<[u8; 32], String> {
    ensure_hex_32("hex", value)?;
    let mut out = [0u8; 32];
    // AQ-08: `ensure_hex_32` guarantees exactly 64 chars, so `chunks_exact(2)`
    // yields exactly 32 pairs and the old `chunk[0]`/`chunk[1]`/`out[index]`
    // accesses could not panic. The zip + slice-pattern pair keeps behaviour
    // identical without indexing.
    for (pair, slot) in value.as_bytes().chunks_exact(2).zip(out.iter_mut()) {
        let [hi_byte, lo_byte] = pair else { continue };
        let hi = decode_hex_nibble(*hi_byte).ok_or_else(|| "invalid hex".to_owned())?;
        let lo = decode_hex_nibble(*lo_byte).ok_or_else(|| "invalid hex".to_owned())?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn e2e_backend_mode_from_env() -> Result<Option<String>, String> {
    match std::env::var("RUSTYNET_BACKEND") {
        Ok(value) => parse_e2e_backend_mode_value(value.as_str()).map(|ok| ok.map(str::to_owned)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("RUSTYNET_BACKEND must be valid UTF-8".to_owned())
        }
    }
}

/// Validates and returns the backend label from a raw env-var value.
/// Returns `None` for empty string (no backend override).
fn parse_e2e_backend_mode_value(value: &str) -> Result<Option<&str>, String> {
    match value {
        "" => Ok(None),
        "linux-wireguard"
        | "linux-wireguard-userspace-shared"
        | "macos-wireguard"
        | "macos-wireguard-userspace-shared"
        | "windows-wireguard-nt" => Ok(Some(value)),
        _ => Err(format!(
            "unsupported RUSTYNET_BACKEND for e2e bootstrap/enforce: {value}"
        )),
    }
}

#[cfg(not(windows))]
fn ensure_running_as_root() -> Result<(), String> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    Err("this operation requires root".to_owned())
}

/// On Windows, `net session` succeeds only when the caller holds a local
/// Administrator token.  This is the standard zero-dependency elevation check.
#[cfg(windows)]
fn ensure_running_as_root() -> Result<(), String> {
    let output = Command::new("net")
        .args(["session"])
        .output()
        .map_err(|err| format!("admin privilege check failed: {err}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err("this operation requires Administrator privileges on Windows".to_string())
}

/// The logical name a spawn helper uses to mean "re-invoke myself".
pub(crate) const RUSTYNET_SELF: &str = "rustynet";

/// Where the CLI is installed on a managed host — the fallback used when the
/// running image cannot be located (see [`resolve_self_program`]). Matches
/// `main.rs`'s `PINNED_RUNTIME_RUSTYNET_BIN` and the installer's own target.
pub(crate) const RUSTYNET_INSTALL_PATH: &str = "/usr/local/bin/rustynet";

/// The daemon binary as named at the ~35 spawn sites in this module.
pub(crate) const RUSTYNETD_SELF: &str = "rustynetd";

/// Where the bootstrap installs the daemon. Resolving to this explicitly is
/// what makes those spawns work on distros whose sudo `secure_path` omits
/// `/usr/local/bin` -- RHEL and Rocky ship
/// `secure_path = /sbin:/bin:/usr/sbin:/usr/bin`, so a bare-name spawn there
/// fails with a bare ENOENT while the binary is present and executable.
pub(crate) const RUSTYNETD_INSTALL_PATH: &str = "/usr/local/bin/rustynetd";

/// Resolve the program a spawn helper should exec, re-execing the *currently
/// running* binary whenever the caller names [`RUSTYNET_SELF`].
///
/// Several ops subcommands re-invoke `rustynet`. Letting that resolve through
/// PATH is a portability defect, because `sudo` does not pass the caller's
/// PATH to the child — it substitutes `secure_path` from `/etc/sudoers`, and
/// the RHEL family ships
/// `Defaults secure_path = /sbin:/bin:/usr/sbin:/usr/bin`, which omits
/// `/usr/local/bin`, the install prefix. So `sudo rustynet ops
/// e2e-enforce-host` dies partway through with `failed to spawn rustynet: No
/// such file or directory (os error 2)` on Rocky/Fedora, while Debian and
/// Ubuntu — whose `secure_path` includes `/usr/local/bin` — pass. The
/// asymmetry hides the defect on a Debian-only topology.
///
/// Re-execing `current_exe()` is correct regardless of install prefix, and is
/// also the stricter choice: a PATH lookup could resolve to a *different*
/// `rustynet` than the one already running.
///
/// Never falls back to a PATH lookup: PATH is the thing `sudo` breaks, and
/// silently exec'ing some other `rustynet` is the behaviour worth preventing.
///
/// `current_exe()` is preferred but NOT trusted blindly. On Linux it reads
/// `/proc/self/exe`, which yields a literal `"<path> (deleted)"` once the
/// running image has been replaced — and the e2e bootstrap does exactly that,
/// installing a fresh binary over `/usr/local/bin/rustynet` while running from
/// it (`install -m 0755 <cli> /usr/local/bin/rustynet`). Spawning that string
/// fails with `No such file or directory`. So only a `current_exe()` that
/// still resolves to a real file is used; otherwise fall back to the install
/// path, which after a replacement holds the newly-installed binary — the one
/// we want anyway.
pub(crate) fn resolve_self_program(program: &str) -> Result<String, String> {
    if program == RUSTYNETD_SELF {
        // Resolve the daemon to its installed absolute path rather than leaving
        // it to `PATH`. Every spawn site names it bare, and `sudo`'s
        // `secure_path` on RHEL/Rocky omits `/usr/local/bin`, so the bare form
        // fails there with `No such file or directory` even though the binary
        // exists and runs -- an error that reads like a missing install rather
        // than a PATH policy. Fall back to the bare name when the install path
        // is absent, so a host that legitimately keeps the daemon elsewhere on
        // PATH behaves exactly as before.
        if Path::new(RUSTYNETD_INSTALL_PATH).is_file() {
            return Ok(RUSTYNETD_INSTALL_PATH.to_owned());
        }
        return Ok(program.to_owned());
    }
    if program != RUSTYNET_SELF {
        return Ok(program.to_owned());
    }
    if let Ok(exe) = std::env::current_exe()
        && exe.is_file()
    {
        return Ok(exe.to_string_lossy().into_owned());
    }
    if Path::new(RUSTYNET_INSTALL_PATH).is_file() {
        return Ok(RUSTYNET_INSTALL_PATH.to_owned());
    }
    Err(format!(
        "cannot locate the rustynet binary to re-invoke: the running image is \
         unavailable (replaced or deleted) and {RUSTYNET_INSTALL_PATH} does not exist"
    ))
}

fn run_status(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    context: &str,
) -> Result<(), String> {
    let resolved = resolve_self_program(program)?;
    let mut command = Command::new(resolved.as_str());
    command.args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command
        .output()
        .map_err(|err| format!("{context}: failed to spawn {resolved}: {err}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let detail = match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => "no stdout/stderr output".to_owned(),
        (true, false) => format!("stderr={stderr}"),
        (false, true) => format!("stdout={stdout}"),
        (false, false) => format!("stdout={stdout}; stderr={stderr}"),
    };
    Err(format!(
        "{context}: status={} {}",
        output.status.code().unwrap_or(-1),
        detail
    ))
}

fn run_allow_failure(program: &str, args: &[&str], envs: &[(&str, &str)]) {
    let mut command = Command::new(program);
    command.args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    let _ = command.output();
}

fn ensure_system_group(group_name: &str) -> Result<(), String> {
    if run_status(
        "getent",
        &["group", group_name],
        &[],
        "probing system group failed",
    )
    .is_ok()
    {
        return Ok(());
    }
    run_status(
        "groupadd",
        &["--system", group_name],
        &[],
        format!("creating system group {group_name} failed").as_str(),
    )
}

fn system_useradd_args(user_name: &str, group_name: &str) -> Vec<String> {
    vec![
        "--system".to_owned(),
        "--gid".to_owned(),
        group_name.to_owned(),
        "--no-create-home".to_owned(),
        "--home-dir".to_owned(),
        "/nonexistent".to_owned(),
        "--shell".to_owned(),
        "/sbin/nologin".to_owned(),
        user_name.to_owned(),
    ]
}

fn ensure_system_user(user_name: &str, group_name: &str) -> Result<(), String> {
    if run_status(
        "getent",
        &["passwd", user_name],
        &[],
        "probing system user failed",
    )
    .is_ok()
    {
        return Ok(());
    }
    let args = system_useradd_args(user_name, group_name);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_status(
        "useradd",
        arg_refs.as_slice(),
        &[],
        format!("creating system user {user_name} failed").as_str(),
    )
}

fn capture_stdout(program: &str, args: &[&str], envs: &[(&str, &str)]) -> Result<String, String> {
    let resolved = resolve_self_program(program)?;
    let mut command = Command::new(resolved.as_str());
    command.args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command
        .output()
        .map_err(|err| format!("failed to spawn {resolved}: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "{} exited unsuccessfully: {}",
            program,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn extract_first_ipv4(output: &str) -> Option<&str> {
    for line in output.lines() {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        for (index, token) in tokens.iter().enumerate() {
            if *token == "inet" {
                let cidr = tokens.get(index + 1)?;
                let address = cidr.split('/').next().unwrap_or_default();
                if !address.is_empty() {
                    return Some(address);
                }
            }
        }
    }
    None
}

fn secure_remove_file(path: &Path) {
    if !path.is_file() {
        return;
    }
    if ensure_command_exists("shred").is_ok() {
        let _ = Command::new("shred")
            .args(["--force", "--remove"])
            .arg(path)
            .status();
        return;
    }
    let _ = fs::write(path, []);
    let _ = fs::remove_file(path);
}

fn install_linux_e2e_prerequisites() -> Result<(), String> {
    let os_release = fs::read_to_string("/etc/os-release")
        .map_err(|err| format!("failed to read /etc/os-release: {err}"))?;
    let os_id = parse_os_release_value(os_release.as_str(), "ID");
    let os_like = parse_os_release_value(os_release.as_str(), "ID_LIKE");
    let is_fedora_like = os_id == "fedora"
        || os_like
            .split_whitespace()
            .any(|value| value == "fedora" || value == "rhel");
    let is_debian_like = os_id == "debian"
        || os_id == "ubuntu"
        || os_id == "linuxmint"
        || os_like
            .split_whitespace()
            .any(|value| value == "debian" || value == "ubuntu");

    if is_fedora_like {
        run_status(
            "dnf",
            &[
                "install",
                "-y",
                "ca-certificates",
                "curl",
                "git",
                "gcc",
                "gcc-c++",
                "make",
                "pkgconf-pkg-config",
                "openssl-devel",
                "sqlite-devel",
                "clang",
                "llvm",
                "nftables",
                "wireguard-tools",
                "openssl",
                "rustup",
            ],
            &[],
            "dnf install failed during e2e bootstrap",
        )?;
        return Ok(());
    }

    if is_debian_like {
        run_status(
            "apt-get",
            &["update"],
            &[],
            "apt update failed during e2e bootstrap",
        )?;
        run_status(
            "apt-get",
            &[
                "install",
                "-y",
                "--no-install-recommends",
                "ca-certificates",
                "curl",
                "git",
                "build-essential",
                "pkg-config",
                "libssl-dev",
                "libsqlite3-dev",
                "clang",
                "llvm",
                "nftables",
                "wireguard-tools",
                "openssl",
                "systemd-resolved",
                "libnss-resolve",
                "rustup",
            ],
            &[],
            "apt install failed during e2e bootstrap",
        )?;
        return Ok(());
    }

    Err(format!(
        "unsupported Linux distribution for e2e bootstrap (ID={os_id}, ID_LIKE={os_like})"
    ))
}

fn parse_os_release_value(contents: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    contents
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .map(|value| value.trim_matches('"').to_owned())
        .unwrap_or_default()
}

fn rust_toolchain_channel(repo_root: &Path) -> Result<String, String> {
    let toolchain_path = repo_root.join("rust-toolchain.toml");
    let contents = fs::read_to_string(toolchain_path.as_path()).map_err(|err| {
        format!(
            "failed to read required toolchain file {}: {err}",
            toolchain_path.display()
        )
    })?;
    for line in contents.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("channel") {
            continue;
        }
        let Some((_, value)) = trimmed.split_once('=') else {
            continue;
        };
        let channel = value.trim().trim_matches('"').to_owned();
        if !channel.is_empty() {
            return Ok(channel);
        }
    }
    Err(format!(
        "failed to parse required toolchain channel from {}",
        toolchain_path.display()
    ))
}

fn rustup_proxy_path(tool: &str) -> Result<PathBuf, String> {
    let home = env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("/root"), PathBuf::from);
    let path = home.join(".cargo").join("bin").join(tool);
    if is_executable(path.as_path()) {
        return Ok(path);
    }
    Err(format!(
        "missing rustup-managed {tool} proxy at {}; run rustup toolchain bootstrap first",
        path.display()
    ))
}

fn rustup_bootstrap_path() -> Result<PathBuf, String> {
    if let Ok(path) = rustup_proxy_path("rustup") {
        return Ok(path);
    }
    for candidate in [
        "/usr/bin/rustup",
        "/bin/rustup",
        "/usr/bin/rustup-init",
        "/bin/rustup-init",
    ] {
        let path = PathBuf::from(candidate);
        if is_executable(path.as_path()) {
            return Ok(path);
        }
    }
    Err("missing rustup bootstrap binary; expected rustup or rustup-init".to_owned())
}

fn ensure_pinned_rust_toolchain(repo_root: &Path) -> Result<String, String> {
    let toolchain = rust_toolchain_channel(repo_root)?;
    let bootstrap_path = rustup_bootstrap_path()?;
    let bootstrap_text = bootstrap_path.display().to_string();
    if rustup_proxy_path("rustup").is_err()
        && bootstrap_path
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|name| name == "rustup-init")
    {
        run_status(
            bootstrap_text.as_str(),
            &[
                "-y",
                "--profile",
                "minimal",
                "--default-toolchain",
                toolchain.as_str(),
                "--component",
                "rustfmt",
                "--component",
                "clippy",
            ],
            &[],
            "initializing rustup failed during e2e bootstrap",
        )?;
    }
    let rustup_cli = rustup_proxy_path("rustup").unwrap_or(bootstrap_path);
    let rustup_cli_text = rustup_cli.display().to_string();
    let existing_rustc = capture_stdout(
        rustup_cli_text.as_str(),
        &["run", toolchain.as_str(), "rustc", "--version"],
        &[],
    );
    let existing_cargo = capture_stdout(
        rustup_cli_text.as_str(),
        &["run", toolchain.as_str(), "cargo", "--version"],
        &[],
    );
    run_status(
        rustup_cli_text.as_str(),
        &["set", "profile", "minimal"],
        &[],
        "setting rustup profile failed during e2e bootstrap",
    )?;
    if existing_rustc.is_err() || existing_cargo.is_err() {
        run_status(
            rustup_cli_text.as_str(),
            &[
                "toolchain",
                "install",
                toolchain.as_str(),
                "--profile",
                "minimal",
                "--component",
                "rustfmt",
                "--component",
                "clippy",
            ],
            &[],
            "installing pinned rust toolchain failed during e2e bootstrap",
        )?;
    }
    run_status(
        rustup_cli_text.as_str(),
        &["default", toolchain.as_str()],
        &[],
        "setting default rust toolchain failed during e2e bootstrap",
    )?;
    let rustc_version = capture_stdout(
        rustup_cli_text.as_str(),
        &["run", toolchain.as_str(), "rustc", "--version"],
        &[],
    )
    .map_err(|err| format!("verifying pinned rust toolchain failed: {err}"))?;
    if rustc_version.trim().is_empty() {
        return Err("pinned rust toolchain verification returned empty rustc version".to_owned());
    }
    rustup_proxy_path("cargo")?;
    rustup_proxy_path("rustc")?;
    Ok(toolchain)
}

fn resolve_repo_root() -> Result<PathBuf, String> {
    let output = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|err| format!("failed to resolve repository root via git: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "git rev-parse --show-toplevel failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let root = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if root.is_empty() {
        return Err("repository root path is empty".to_owned());
    }
    Ok(PathBuf::from(root))
}

fn rev_parse_short(repo_root: &Path, repo_ref: &str) -> Result<String, String> {
    let status = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--verify", &format!("{repo_ref}^{{commit}}")])
        .status()
        .map_err(|err| format!("git rev-parse verify failed to start: {err}"))?;
    if !status.success() {
        return Err(format!("invalid git ref: {repo_ref}"));
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--short", &format!("{repo_ref}^{{commit}}")])
        .output()
        .map_err(|err| format!("git rev-parse short failed to start: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "git rev-parse short failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn ensure_command_exists(command: &str) -> Result<(), String> {
    let Some(paths) = env::var_os("PATH") else {
        return Err(format!(
            "PATH is not set; missing required local command: {command}"
        ));
    };
    for dir in env::split_paths(&paths) {
        let candidate = dir.join(command);
        if is_executable(candidate.as_path()) {
            return Ok(());
        }
    }
    Err(format!("missing required local command: {command}"))
}

fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            return metadata.permissions().mode() & 0o111 != 0;
        }
        false
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn ensure_executable_file(path: &Path, label: &str) -> Result<(), String> {
    if is_executable(path) {
        return Ok(());
    }
    Err(format!(
        "{label} is missing or not executable: {}",
        path.display()
    ))
}

fn resolve_ssh_known_hosts_file(path: Option<&Path>) -> Result<PathBuf, String> {
    let resolved = if let Some(path) = path {
        path.to_path_buf()
    } else {
        let Some(home) = env::var_os("HOME") else {
            return Err(
                "missing pinned known_hosts file; provide --ssh-known-hosts-file or set HOME"
                    .to_owned(),
            );
        };
        PathBuf::from(home).join(".ssh/known_hosts")
    };
    let metadata = fs::symlink_metadata(&resolved).map_err(|err| {
        format!(
            "pinned known_hosts file check failed for {}: {err}",
            resolved.display()
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "pinned known_hosts file must not be a symlink: {}",
            resolved.display()
        ));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "pinned known_hosts file is not a regular file: {}",
            resolved.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = metadata.mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(format!(
                "pinned known_hosts file must not be group/world writable: {:03o} ({})",
                mode,
                resolved.display()
            ));
        }
    }
    Ok(resolved)
}

fn ensure_known_hosts_has_entry(known_hosts: &Path, host: &str, port: u16) -> Result<(), String> {
    let lookup_host = if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    };
    let output = Command::new("ssh-keygen")
        .args(["-F", lookup_host.as_str(), "-f"])
        .arg(known_hosts)
        .output()
        .map_err(|err| {
            format!("failed checking pinned known_hosts entry for {lookup_host}: {err}")
        })?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "pinned known_hosts file {} lacks host key for {lookup_host}",
        known_hosts.display()
    ))
}

fn clear_rustynet_nftables_state() -> Result<(), String> {
    for _attempt in 0..3 {
        let table_listing = capture_stdout("nft", &["list", "tables"], &[]).unwrap_or_default();
        for line in table_listing.lines() {
            let tokens = line.split_whitespace().collect::<Vec<_>>();
            // AQ-08: the `tokens.len() == 3` condition made the old
            // `tokens[0..=2]` accesses panic-free; the irrefutable-in-branch
            // slice pattern keeps behaviour identical without indexing.
            if let [first_token, table_id, table_name] = tokens.as_slice()
                && *first_token == "table"
                && table_name.starts_with("rustynet")
            {
                run_allow_failure("nft", &["flush", "table", *table_id, *table_name], &[]);
                run_allow_failure("nft", &["delete", "table", *table_id, *table_name], &[]);
            }
        }
        let residual = capture_stdout("nft", &["list", "tables"], &[]).unwrap_or_default();
        if !residual.lines().any(|line| {
            line.split_whitespace()
                .nth(2)
                .is_some_and(|name| name.starts_with("rustynet"))
        }) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Err("residual rustynet nftables state remained after cleanup".to_owned())
}

fn qualify_target(raw: &str, ssh_user: &str) -> Target {
    if raw.contains('@') {
        let address = raw.split('@').nth(1).unwrap_or_default().to_owned();
        return Target {
            qualified: raw.to_owned(),
            address,
        };
    }
    Target {
        qualified: format!("{ssh_user}@{raw}"),
        address: raw.to_owned(),
    }
}

fn target_needs_sudo(target: &str, mode: SshSudoMode) -> bool {
    match mode {
        SshSudoMode::Always => true,
        SshSudoMode::Never => false,
        SshSudoMode::Auto => target.split('@').next().unwrap_or_default() != "root",
    }
}

fn load_sudo_password(path: Option<&Path>, required: bool) -> Result<String, String> {
    if !required {
        return Ok(String::new());
    }
    let Some(path) = path else {
        return Err(
            "sudo is required for non-root SSH targets; provide --sudo-password-file".to_owned(),
        );
    };
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| format!("sudo password file check failed: {err}"))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "--sudo-password-file must not be a symlink: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = metadata.mode() & 0o777;
        if mode != 0o600 {
            return Err(format!(
                "--sudo-password-file must be mode 0600; found {:03o} ({})",
                mode,
                path.display()
            ));
        }
    }
    let contents = fs::read_to_string(path).map_err(|err| {
        format!(
            "failed to read sudo password file {}: {err}",
            path.display()
        )
    })?;
    let first_line = contents
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned();
    if first_line.is_empty() {
        return Err(
            "--sudo-password-file must contain a non-empty password on first line".to_owned(),
        );
    }
    Ok(first_line)
}

fn build_ssh_base_options(
    workspace: &Workspace,
    port: u16,
    identity: Option<&PathBuf>,
) -> Vec<OsString> {
    let mut options = vec![
        OsString::from("-o"),
        OsString::from("ConnectTimeout=20"),
        OsString::from("-o"),
        OsString::from("ServerAliveInterval=20"),
        OsString::from("-o"),
        OsString::from("ServerAliveCountMax=3"),
        OsString::from("-o"),
        OsString::from("StrictHostKeyChecking=yes"),
        OsString::from("-o"),
        OsString::from(format!(
            "UserKnownHostsFile={}",
            workspace.known_hosts.display()
        )),
        OsString::from("-o"),
        OsString::from("ControlMaster=auto"),
        OsString::from("-o"),
        OsString::from("ControlPersist=600"),
        OsString::from("-o"),
        OsString::from(format!(
            "ControlPath={}/%C",
            workspace.control_dir.display()
        )),
        OsString::from("-p"),
        OsString::from(port.to_string()),
    ];
    if let Some(identity) = identity {
        options.push(OsString::from("-i"));
        options.push(identity.as_os_str().to_os_string());
        options.push(OsString::from("-o"));
        options.push(OsString::from("IdentitiesOnly=yes"));
    }
    options
}

fn open_master(options: &[OsString], host: &str) -> Result<(), String> {
    let output = Command::new("ssh")
        .args(options)
        .arg(host)
        .arg("true")
        .output()
        .map_err(|err| format!("failed opening ssh control master for {host}: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "failed opening ssh control master for {host}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

fn close_open_masters(options: &[OsString], hosts: &[String]) {
    for host in hosts {
        let _ = Command::new("ssh")
            .args(options)
            .arg("-O")
            .arg("exit")
            .arg(host)
            .status();
    }
}

fn create_git_archive(repo_root: &Path, repo_ref: &str, output_path: &Path) -> Result<(), String> {
    let output_file = File::create(output_path)
        .map_err(|err| format!("failed to create {}: {err}", output_path.display()))?;
    let status = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["archive", "--format=tar", repo_ref])
        .stdout(Stdio::from(output_file))
        .status()
        .map_err(|err| format!("git archive failed to start: {err}"))?;
    if !status.success() {
        return Err("git archive failed".to_owned());
    }
    Ok(())
}

fn run_remote_program(
    options: &[OsString],
    host: &str,
    sudo_password: Option<&str>,
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    allow_failure: bool,
) -> Result<Output, String> {
    let mut command = Command::new("ssh");
    command.args(options).arg(host);
    if sudo_password.is_some() {
        command
            .arg("sudo")
            .arg("-S")
            .arg("-p")
            .arg(REMOTE_SUDO_PROMPT);
    }
    if !envs.is_empty() {
        command.arg("env");
        for (key, value) in envs {
            ensure_safe_token("remote-env-key", key)?;
            ensure_safe_token("remote-env-value", value)?;
            command.arg(format!("{key}={value}"));
        }
    }
    command.arg(program);
    command.args(args);

    let mut payload = Vec::new();
    if let Some(password) = sudo_password {
        payload.extend_from_slice(password.as_bytes());
        payload.push(b'\n');
    }

    let output = run_command_with_input_allow_failure(command, payload.as_slice())?;
    if !allow_failure && !output.status.success() {
        return Err(format!(
            "remote command failed on {host}: {program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output)
}

fn run_remote_program_checked(
    options: &[OsString],
    host: &str,
    sudo_password: Option<&str>,
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> Result<(), String> {
    run_remote_program(options, host, sudo_password, program, args, envs, false).map(|_| ())
}

fn capture_remote_program_output(
    options: &[OsString],
    host: &str,
    sudo_password: Option<&str>,
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    allow_failure: bool,
) -> Result<String, String> {
    let output = run_remote_program(
        options,
        host,
        sudo_password,
        program,
        args,
        envs,
        allow_failure,
    )?;
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn copy_local_archive_to_host(
    options: &[OsString],
    host: &str,
    needs_sudo: bool,
    sudo_password: &str,
    local_archive: &Path,
    remote_src_dir: &str,
) -> Result<(), String> {
    ensure_safe_remote_path(remote_src_dir)?;
    let sudo = needs_sudo.then_some(sudo_password);
    run_remote_program_checked(options, host, sudo, "rm", &["-rf", remote_src_dir], &[])?;
    run_remote_program_checked(
        options,
        host,
        sudo,
        "install",
        &["-d", "-m", "0755", remote_src_dir],
        &[],
    )?;

    let archive_bytes = fs::read(local_archive)
        .map_err(|err| format!("failed to read {}: {err}", local_archive.display()))?;
    let mut command = Command::new("ssh");
    command.args(options).arg(host);
    if needs_sudo {
        command
            .arg("sudo")
            .arg("-S")
            .arg("-p")
            .arg(REMOTE_SUDO_PROMPT)
            .arg("tar")
            .arg("-xf")
            .arg("-")
            .arg("-C")
            .arg(remote_src_dir);
    } else {
        command
            .arg("tar")
            .arg("-xf")
            .arg("-")
            .arg("-C")
            .arg(remote_src_dir);
    }
    let mut payload = Vec::new();
    if needs_sudo {
        payload.extend_from_slice(sudo_password.as_bytes());
        payload.push(b'\n');
    }
    payload.extend_from_slice(&archive_bytes);
    run_command_with_input(command, payload.as_slice()).map(|_| ())
}

fn write_debian_remote_bootstrap_script(path: &Path) -> Result<(), String> {
    let script = r#"#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 6 ]]; then
  echo "usage: remote-bootstrap-host.sh <role> <node-id> <network-id> <src-dir> <ssh-allow-cidrs> <skip-apt>" >&2
  exit 2
fi

ROLE="$1"
NODE_ID="$2"
NETWORK_ID="$3"
SRC_DIR="$4"
SSH_ALLOW_CIDRS="$5"
SKIP_APT="$6"

export DEBIAN_FRONTEND=noninteractive

repair_local_hostname_resolution() {
  local current_hostname
  current_hostname="$(hostname)"
  [[ -n "${current_hostname}" ]] || return 0
  if grep -Eq "(^|[[:space:]])${current_hostname}([[:space:]]|$)" /etc/hosts; then
    return 0
  fi
  printf '\n127.0.1.1\t%s\n' "${current_hostname}" >> /etc/hosts
}

repair_local_nsswitch_hosts() {
  if grep -Eq '^[[:space:]]*hosts:.*\bresolve\b' /etc/nsswitch.conf; then
    sed -i 's/^[[:space:]]*hosts:.*/hosts:          files dns/' /etc/nsswitch.conf
  fi
}

is_valid_dns_resolver_literal() {
  local resolver="$1"
  if [[ "$resolver" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    local IFS='.'
    local octets=()
    local octet
    read -r -a octets <<< "$resolver"
    [[ "${#octets[@]}" -eq 4 ]] || return 1
    for octet in "${octets[@]}"; do
      [[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1
      ((octet >= 0 && octet <= 255)) || return 1
    done
    return 0
  fi
  [[ "$resolver" =~ ^[0-9A-Fa-f:]+$ ]]
}

is_loopback_dns_resolver() {
  local resolver="$1"
  case "$resolver" in
    127.*|::1|0.0.0.0|::)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

append_unique_dns_resolver() {
  local resolver="$1"
  local existing
  for existing in "${TRUSTED_DNS_RESOLVERS[@]:-}"; do
    if [[ "$existing" == "$resolver" ]]; then
      return 0
    fi
  done
  TRUSTED_DNS_RESOLVERS+=("$resolver")
}

collect_trusted_dns_resolvers_from_profile() {
  local raw configured resolver
  raw="${RUSTYNET_BOOTSTRAP_TRUSTED_DNS_RESOLVERS:-}"
  [[ -n "$raw" ]] || return 0
  configured="${raw//,/ }"
  for resolver in $configured; do
    resolver="${resolver%%\%*}"
    if ! is_valid_dns_resolver_literal "$resolver"; then
      echo "invalid resolver in RUSTYNET_BOOTSTRAP_TRUSTED_DNS_RESOLVERS: ${resolver}" >&2
      return 1
    fi
    if is_loopback_dns_resolver "$resolver"; then
      echo "loopback resolver is not allowed in RUSTYNET_BOOTSTRAP_TRUSTED_DNS_RESOLVERS: ${resolver}" >&2
      return 1
    fi
    append_unique_dns_resolver "$resolver"
  done
}

collect_trusted_dns_resolvers_from_file() {
  local path="$1"
  local resolver
  [[ -f "$path" ]] || return 0
  while IFS= read -r resolver; do
    resolver="${resolver%%\%*}"
    resolver="${resolver#"${resolver%%[![:space:]]*}"}"
    resolver="${resolver%"${resolver##*[![:space:]]}"}"
    [[ -n "$resolver" ]] || continue
    if ! is_valid_dns_resolver_literal "$resolver"; then
      continue
    fi
    if is_loopback_dns_resolver "$resolver"; then
      continue
    fi
    append_unique_dns_resolver "$resolver"
  done < <(awk '$1 == "nameserver" { print $2 }' "$path")
}

repair_local_dns_resolution() {
  local resolver tmp_resolv backup_resolv
  TRUSTED_DNS_RESOLVERS=()
  if timeout 5 getent hosts static.rust-lang.org >/dev/null 2>&1; then
    return 0
  fi
  collect_trusted_dns_resolvers_from_profile || return 1
  collect_trusted_dns_resolvers_from_file /run/systemd/resolve/resolv.conf
  collect_trusted_dns_resolvers_from_file /etc/resolv.conf
  if [[ "${#TRUSTED_DNS_RESOLVERS[@]}" -eq 0 ]]; then
    echo "DNS repair failed: no trusted resolver sources found in host configuration/profile" >&2
    return 1
  fi

  tmp_resolv="$(mktemp /tmp/rn-resolv.XXXXXX)"
  backup_resolv="$(mktemp /tmp/rn-resolv-backup.XXXXXX)"
  if [[ -f /etc/resolv.conf ]]; then
    cp -L /etc/resolv.conf "$backup_resolv" >/dev/null 2>&1 || true
  fi
  {
    for resolver in "${TRUSTED_DNS_RESOLVERS[@]}"; do
      printf 'nameserver %s\n' "${resolver}"
    done
    printf 'options timeout:2 attempts:2\n'
  } > "$tmp_resolv"
  install -m 0644 "$tmp_resolv" /etc/resolv.conf
  rm -f "$tmp_resolv"
  if timeout 5 getent hosts static.rust-lang.org >/dev/null 2>&1; then
    rm -f "$backup_resolv"
    return 0
  fi
  if [[ -s "$backup_resolv" ]]; then
    install -m 0644 "$backup_resolv" /etc/resolv.conf
  fi
  rm -f "$backup_resolv"
  echo "DNS repair failed for static.rust-lang.org via trusted resolvers: ${TRUSTED_DNS_RESOLVERS[*]}" >&2
  return 1
}

install_prereqs() {
  local attempt
  local -a apt_network_opts=(
    -o Acquire::Retries=3
    -o Acquire::ForceIPv4=true
    -o Acquire::http::Timeout=60
    -o Acquire::https::Timeout=60
    -o Dpkg::Use-Pty=0
  )
  for attempt in 1 2 3; do
    DEBIAN_FRONTEND=noninteractive apt-get update "${apt_network_opts[@]}"
    if DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      "${apt_network_opts[@]}" \
    ca-certificates \
    curl \
    git \
    build-essential \
    pkg-config \
    libssl-dev \
    libsqlite3-dev \
    clang \
    llvm \
    nftables \
    wireguard-tools \
    openssl \
    systemd-resolved \
    rustup; then
      return 0
    fi
    if [[ "${attempt}" -lt 3 ]]; then
      echo "[bootstrap] apt-get install attempt ${attempt} failed; retrying after DNS repair" >&2
      DEBIAN_FRONTEND=noninteractive apt-get clean >/dev/null 2>&1 || true
      repair_local_dns_resolution
      sleep 2
    fi
  done
  echo "[bootstrap] apt-get install failed after retries" >&2
  return 1
}

clear_residual_rustynet_state() {
  local kind family table
  for unit in rustynetd.service rustynetd-privileged-helper.service rustynetd-trust-refresh.service rustynetd-trust-refresh.timer rustynetd-assignment-refresh.service rustynetd-assignment-refresh.timer rustynetd-managed-dns.service; do
    systemctl disable --now "${unit}" >/dev/null 2>&1 || true
  done
  pkill -f 'rustynetd daemon' >/dev/null 2>&1 || true
  pkill -f 'rustynetd privileged-helper' >/dev/null 2>&1 || true
  pkill -f 'apt-get install' >/dev/null 2>&1 || true
  pkill -f 'apt-get update' >/dev/null 2>&1 || true
  pkill -f '/usr/lib/apt/methods/' >/dev/null 2>&1 || true
  pkill -f 'dpkg' >/dev/null 2>&1 || true
  ip link delete rustynet0 >/dev/null 2>&1 || true
  for _ in 1 2 3; do
    nft list tables 2>/dev/null | while read -r kind family table; do
      [ "${kind}" = "table" ] || continue
      case "${table}" in
        rustynet*)
          nft flush table "${family}" "${table}" >/dev/null 2>&1 || true
          nft delete table "${family}" "${table}" >/dev/null 2>&1 || true
          ;;
      esac
    done
  done
}

clear_residual_rustynet_state
repair_local_hostname_resolution
repair_local_nsswitch_hosts
repair_local_dns_resolution
if [[ "${SKIP_APT}" != "true" ]]; then
  install_prereqs
fi
repair_local_nsswitch_hosts
repair_local_dns_resolution
systemctl disable --now systemd-resolved >/dev/null 2>&1 || true

if ! command -v rustup >/dev/null 2>&1; then
  echo "rustup missing after prerequisite install" >&2
  exit 1
fi

RUST_TOOLCHAIN_CHANNEL="$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "${SRC_DIR}/rust-toolchain.toml" 2>/dev/null | head -n 1)"
if [[ -z "${RUST_TOOLCHAIN_CHANNEL}" ]]; then
  echo "failed to determine required Rust toolchain from rust-toolchain.toml" >&2
  exit 1
fi

export PATH="/root/.cargo/bin:${PATH}"
rustup set profile minimal
toolchain_dir="${HOME}/.rustup/toolchains/${RUST_TOOLCHAIN_CHANNEL}"
toolchain_rustc="${toolchain_dir}/bin/rustc"
toolchain_cargo="${toolchain_dir}/bin/cargo"
if [[ ! -x "${toolchain_rustc}" || ! -x "${toolchain_cargo}" ]]; then
  for attempt in 1 2 3; do
    if env \
      RUSTUP_DOWNLOAD_TIMEOUT=600 \
      RUSTUP_CONCURRENT_DOWNLOADS=1 \
      rustup toolchain install "${RUST_TOOLCHAIN_CHANNEL}" --profile minimal; then
      break
    fi
    if [[ "${attempt}" -lt 3 ]]; then
      echo "[bootstrap] rustup install attempt ${attempt} failed; retrying after DNS repair" >&2
      repair_local_dns_resolution
      sleep 2
    fi
  done
  if [[ ! -x "${toolchain_rustc}" || ! -x "${toolchain_cargo}" ]]; then
    echo "[bootstrap] rustup toolchain install failed after retries for ${RUST_TOOLCHAIN_CHANNEL}" >&2
    exit 1
  fi
fi
rustup default "${RUST_TOOLCHAIN_CHANNEL}"

if ! "${toolchain_rustc}" --version >/dev/null 2>&1 || ! "${toolchain_cargo}" --version >/dev/null 2>&1; then
  echo "[bootstrap] installed Rust toolchain binaries failed verification for ${RUST_TOOLCHAIN_CHANNEL}" >&2
  exit 1
fi

"${toolchain_cargo}" build --release --manifest-path "${SRC_DIR}/Cargo.toml" -p rustynetd -p rustynet-cli --features rustynet-cli/vm-lab
install -m 0755 "${SRC_DIR}/target/release/rustynetd" /usr/local/bin/rustynetd
install -m 0755 "${SRC_DIR}/target/release/rustynet-cli" /usr/local/bin/rustynet
getent group rustynetd >/dev/null 2>&1 || groupadd --system rustynetd

RUSTYNET_INSTALL_SOURCE_ROOT="${SRC_DIR}" rustynet ops e2e-bootstrap-host \
  --role "${ROLE}" \
  --node-id "${NODE_ID}" \
  --network-id "${NETWORK_ID}" \
  --src-dir "${SRC_DIR}" \
  --ssh-allow-cidrs "${SSH_ALLOW_CIDRS}" \
  --skip-apt
"#;
    fs::write(path, script.as_bytes())
        .map_err(|err| format!("failed writing {}: {err}", path.display()))?;
    set_unix_mode(path, 0o700)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_remote_debian_bootstrap_host(
    options: &[OsString],
    host: &str,
    needs_sudo: bool,
    sudo_password: &str,
    local_script_path: &Path,
    remote_script_path: &str,
    role: &str,
    node_id: &str,
    network_id: &str,
    remote_src_dir: &str,
    ssh_allow_cidrs: &str,
    skip_apt: bool,
) -> Result<(), String> {
    ensure_safe_remote_path(remote_script_path)?;
    ensure_safe_token("role", role)?;
    ensure_safe_token("node-id", node_id)?;
    ensure_safe_token("network-id", network_id)?;
    ensure_safe_token("ssh-allow-cidrs", ssh_allow_cidrs)?;
    copy_local_file_to_remote(
        options,
        host,
        needs_sudo,
        sudo_password,
        local_script_path,
        remote_script_path,
        "root",
        "root",
        "0700",
    )?;
    let sudo = needs_sudo.then_some(sudo_password);
    let result = run_remote_program_checked(
        options,
        host,
        sudo,
        "bash",
        &[
            remote_script_path,
            role,
            node_id,
            network_id,
            remote_src_dir,
            ssh_allow_cidrs,
            if skip_apt { "true" } else { "false" },
        ],
        &[],
    );
    let _ = run_remote_program_checked(options, host, sudo, "rm", &["-f", remote_script_path], &[]);
    result
}

fn run_remote_rustynet_ops_command(
    options: &[OsString],
    host: &str,
    needs_sudo: bool,
    sudo_password: &str,
    ops_args: &[&str],
) -> Result<(), String> {
    let mut remote_args = vec!["ops".to_owned()];
    for arg in ops_args {
        ensure_safe_token("remote-arg", arg)?;
        remote_args.push((*arg).to_owned());
    }
    let remote_refs = remote_args.iter().map(String::as_str).collect::<Vec<_>>();
    run_remote_program_command(
        options,
        host,
        needs_sudo,
        sudo_password,
        &[],
        "/usr/local/bin/rustynet",
        &remote_refs,
    )
}

fn run_remote_program_command(
    options: &[OsString],
    host: &str,
    needs_sudo: bool,
    sudo_password: &str,
    envs: &[(&str, &str)],
    program: &str,
    args: &[&str],
) -> Result<(), String> {
    let mut command = Command::new("ssh");
    command.args(options).arg(host);
    if needs_sudo {
        command
            .arg("sudo")
            .arg("-S")
            .arg("-p")
            .arg(REMOTE_SUDO_PROMPT);
    }
    if !envs.is_empty() {
        command.arg("env");
        for (key, value) in envs {
            ensure_safe_token("remote-env-key", key)?;
            ensure_safe_token("remote-env-value", value)?;
            command.arg(format!("{key}={value}"));
        }
    }
    command.arg(program);
    command.args(args);

    let mut payload = Vec::new();
    if needs_sudo {
        payload.extend_from_slice(sudo_password.as_bytes());
        payload.push(b'\n');
    }
    run_command_with_input(command, payload.as_slice()).map(|_| ())
}

fn copy_remote_file_to_local(
    options: &[OsString],
    host: &str,
    sudo_password: Option<&str>,
    remote_path: &str,
    local_path: &Path,
) -> Result<(), String> {
    ensure_safe_remote_path(remote_path)?;
    let output = capture_remote_program_output(
        options,
        host,
        sudo_password,
        "cat",
        &[remote_path],
        &[],
        false,
    )?;
    fs::write(local_path, output.as_bytes())
        .map_err(|err| format!("failed to write {}: {err}", local_path.display()))
}

#[allow(clippy::too_many_arguments)]
fn copy_local_file_to_remote(
    options: &[OsString],
    host: &str,
    needs_sudo: bool,
    sudo_password: &str,
    local_path: &Path,
    remote_path: &str,
    owner_user: &str,
    owner_group: &str,
    mode: &str,
) -> Result<(), String> {
    ensure_safe_remote_path(remote_path)?;
    ensure_safe_token("owner-user", owner_user)?;
    ensure_safe_token("owner-group", owner_group)?;
    ensure_safe_token("mode", mode)?;
    let bytes = fs::read(local_path)
        .map_err(|err| format!("failed to read {}: {err}", local_path.display()))?;
    let mut command = Command::new("ssh");
    command.args(options).arg(host);
    if needs_sudo {
        command
            .arg("sudo")
            .arg("-S")
            .arg("-p")
            .arg(REMOTE_SUDO_PROMPT);
    }
    command
        .arg("install")
        .arg("-D")
        .arg("-m")
        .arg(mode)
        .arg("-o")
        .arg(owner_user)
        .arg("-g")
        .arg(owner_group)
        .arg("/dev/stdin")
        .arg(remote_path);
    let mut payload = Vec::new();
    if needs_sudo {
        payload.extend_from_slice(sudo_password.as_bytes());
        payload.push(b'\n');
    }
    payload.extend_from_slice(bytes.as_slice());
    run_command_with_input(command, payload.as_slice()).map(|_| ())
}

struct RemoteRetryProgram<'a> {
    attempts: u32,
    sleep_secs: u64,
    program: &'a str,
    args: &'a [&'a str],
    envs: &'a [(&'a str, &'a str)],
}

fn retry_remote_program(
    options: &[OsString],
    host: &str,
    sudo_password: Option<&str>,
    retry: RemoteRetryProgram<'_>,
) -> Result<(), String> {
    for attempt in 1..=retry.attempts {
        match run_remote_program_checked(
            options,
            host,
            sudo_password,
            retry.program,
            retry.args,
            retry.envs,
        ) {
            Ok(()) => return Ok(()),
            Err(err) if attempt < retry.attempts => {
                let _ = err;
                std::thread::sleep(std::time::Duration::from_secs(retry.sleep_secs));
            }
            Err(err) => return Err(err),
        }
    }
    Err("retry exhausted".to_owned())
}

fn normalize_membership_permissions(
    options: &[OsString],
    host: &str,
    needs_sudo: bool,
    sudo_password: &str,
) -> Result<(), String> {
    let sudo = needs_sudo.then_some(sudo_password);
    run_remote_program_checked(
        options,
        host,
        sudo,
        "chown",
        &[
            "rustynetd:rustynetd",
            "/var/lib/rustynet/membership.snapshot",
            "/var/lib/rustynet/membership.log",
        ],
        &[],
    )?;
    run_remote_program_checked(
        options,
        host,
        sudo,
        "chmod",
        &[
            MEMBERSHIP_STATE_MODE,
            "/var/lib/rustynet/membership.snapshot",
            "/var/lib/rustynet/membership.log",
        ],
        &[],
    )?;
    Ok(())
}

/// Track B Phase 22 — generalised over the platform's membership-state paths.
///
/// Used by both the Linux-only legacy path (membership add) and the
/// cross-platform Phase 22 rewrite of `e2e-membership-set-capabilities`.
/// Linux + macOS: chown the snapshot/log/watermark to `<owner_group>` —
/// pass `root_owner_group()` (`root:root` on Linux, `root:wheel` on
/// macOS, MAC-D9) — and reset mode to 0600 so the running daemon can take
/// ownership back via
/// the daemon-group fixture once the mutation is applied. On Windows the
/// CLI is running as Administrator and the existing NTFS ACLs on the
/// reviewed membership-root grant SYSTEM + Administrators write access,
/// so an explicit chown step is a no-op (the existing daemon ACL stays
/// authoritative).
fn set_membership_state_permissions_for(paths: &[&str], owner_group: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        // On Windows the CLI runs as Administrator; the canonical
        // membership-root NTFS ACL (provisioned by the install script)
        // already grants SYSTEM and Administrators full control. There
        // is no chown/chmod analogue to perform here.
        let _ = (paths, owner_group);
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let existing_paths = paths
            .iter()
            .copied()
            .filter(|path| Path::new(path).exists())
            .collect::<Vec<_>>();
        if existing_paths.is_empty() {
            return Ok(());
        }

        let output = Command::new("chown")
            .arg(owner_group)
            .args(existing_paths.iter().copied())
            .output()
            .map_err(|err| format!("membership state chown spawn failed: {err}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let detail = match (stdout.is_empty(), stderr.is_empty()) {
                (true, true) => "no stdout/stderr output".to_owned(),
                (true, false) => format!("stderr={stderr}"),
                (false, true) => format!("stdout={stdout}"),
                (false, false) => format!("stdout={stdout}; stderr={stderr}"),
            };
            return Err(format!(
                "membership state chown failed: status={} {detail}",
                output.status.code().unwrap_or(-1)
            ));
        }

        for path in existing_paths {
            set_unix_mode(Path::new(path), 0o600)?;
        }
        Ok(())
    }
}

fn remote_stat_mode(
    options: &[OsString],
    host: &str,
    sudo_password: Option<&str>,
    path: &str,
) -> Result<String, String> {
    ensure_safe_remote_path(path)?;
    let output = capture_remote_program_output(
        options,
        host,
        sudo_password,
        "stat",
        &["-c", "%U:%G,%a", path],
        &[],
        false,
    )?;
    Ok(output.trim().replace(',', " "))
}

fn run_command_with_input(command: Command, input: &[u8]) -> Result<Output, String> {
    let output = run_command_with_input_allow_failure(command, input)?;
    if !output.status.success() {
        return Err(format!(
            "command failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output)
}

fn run_command_with_input_allow_failure(
    mut command: Command,
    input: &[u8],
) -> Result<Output, String> {
    let child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn command: {err}"))?;
    let mut child = child;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|err| format!("failed to write command stdin: {err}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed waiting for command: {err}"))?;
    Ok(output)
}

fn set_unix_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = fs::Permissions::from_mode(mode);
        fs::set_permissions(path, permissions)
            .map_err(|err| format!("failed setting permissions on {}: {err}", path.display()))?
    };
    Ok(())
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}", std::process::id())
}

fn base64_to_hex(value: &str) -> Result<String, String> {
    let decoded = decode_base64(value.trim())?;
    let mut output = String::with_capacity(decoded.len() * 2);
    for byte in decoded {
        output.push_str(format!("{byte:02x}").as_str());
    }
    Ok(output)
}

fn decode_base64(value: &str) -> Result<Vec<u8>, String> {
    const TABLE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut reverse = BTreeMap::new();
    for (index, ch) in TABLE.chars().enumerate() {
        reverse.insert(ch, index as u8);
    }
    let clean = value
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect::<Vec<_>>();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return Err("invalid base64 wireguard public key".to_owned());
    }
    let mut output = Vec::with_capacity(clean.len() / 4 * 3);
    // AQ-08: the `clean.len() % 4 != 0` guard above makes every chunk exactly
    // 4 chars, so the old `sextets[index]` writes and `sextets[0..=3]` reads
    // could not panic. `zip` + an irrefutable array pattern keep behaviour
    // identical without slice indexing.
    for chunk in clean.chunks_exact(4) {
        let mut sextets = [0u8; 4];
        let mut padding = 0usize;
        for (slot, ch) in sextets.iter_mut().zip(chunk) {
            if *ch == '=' {
                *slot = 0;
                padding += 1;
            } else if let Some(value) = reverse.get(ch) {
                *slot = *value;
            } else {
                return Err("invalid base64 wireguard public key".to_owned());
            }
        }
        let [s0, s1, s2, s3] = sextets;
        let b0 = (s0 << 2) | (s1 >> 4);
        let b1 = ((s1 & 0x0f) << 4) | (s2 >> 2);
        let b2 = ((s2 & 0x03) << 6) | s3;
        output.push(b0);
        if padding < 2 {
            output.push(b1);
        }
        if padding < 1 {
            output.push(b2);
        }
    }
    Ok(output)
}

fn extract_last_assignment_generated(status_line: &str) -> Option<u64> {
    let marker = "last_assignment=";
    let start = status_line.find(marker)?;
    let rest = &status_line[start + marker.len()..];
    let generated = rest.split(':').next()?;
    generated.trim().parse::<u64>().ok()
}

struct AssignmentRefreshEnv {
    target_node_id: String,
    nodes_spec: String,
    allow_spec: String,
    exit_node_id: Option<String>,
}

fn write_assignment_refresh_env(path: &Path, env: AssignmentRefreshEnv) -> Result<(), String> {
    let mut content = String::new();
    content.push_str(format_env_assignment("RUSTYNET_ASSIGNMENT_AUTO_REFRESH", "true")?.as_str());
    content.push('\n');
    content.push_str(
        format_env_assignment(
            "RUSTYNET_ASSIGNMENT_TARGET_NODE_ID",
            env.target_node_id.as_str(),
        )?
        .as_str(),
    );
    content.push('\n');
    content.push_str(
        format_env_assignment("RUSTYNET_ASSIGNMENT_NODES", env.nodes_spec.as_str())?.as_str(),
    );
    content.push('\n');
    content.push_str(
        format_env_assignment("RUSTYNET_ASSIGNMENT_ALLOW", env.allow_spec.as_str())?.as_str(),
    );
    content.push('\n');
    content.push_str(
        format_env_assignment(
            "RUSTYNET_ASSIGNMENT_SIGNING_SECRET",
            "/etc/rustynet/assignment.signing.secret",
        )?
        .as_str(),
    );
    content.push('\n');
    content.push_str(
        format_env_assignment(
            "RUSTYNET_ASSIGNMENT_SIGNING_SECRET_PASSPHRASE_FILE",
            "/run/credentials/rustynetd-assignment-refresh.service/signing_key_passphrase",
        )?
        .as_str(),
    );
    content.push('\n');
    content.push_str(
        format_env_assignment(
            "RUSTYNET_ASSIGNMENT_OUTPUT",
            "/var/lib/rustynet/rustynetd.assignment",
        )?
        .as_str(),
    );
    content.push('\n');
    content.push_str(
        format_env_assignment(
            "RUSTYNET_ASSIGNMENT_VERIFIER_KEY_OUTPUT",
            "/etc/rustynet/assignment.pub",
        )?
        .as_str(),
    );
    content.push('\n');
    content.push_str(format_env_assignment("RUSTYNET_ASSIGNMENT_TTL_SECS", "300")?.as_str());
    content.push('\n');
    content
        .push_str(format_env_assignment("RUSTYNET_ASSIGNMENT_MIN_REMAINING_SECS", "180")?.as_str());
    content.push('\n');
    if let Some(exit_node_id) = env.exit_node_id {
        content.push_str(
            format_env_assignment("RUSTYNET_ASSIGNMENT_EXIT_NODE_ID", exit_node_id.as_str())?
                .as_str(),
        );
        content.push('\n');
    }
    fs::write(path, content.as_bytes())
        .map_err(|err| format!("failed writing {}: {err}", path.display()))?;
    set_unix_mode(path, 0o600)?;
    Ok(())
}

struct ReportInputs {
    generated_at_utc: String,
    commit_sha: String,
    exit_target: String,
    client_target: String,
    exit_node_id: String,
    client_node_id: String,
    network_id: String,
    ssh_allow_cidrs: String,
    report: CheckReport,
    exit_status: String,
    exit_status_after_refresh: String,
    client_status: String,
    client_status_after_refresh: String,
    client_route: String,
    exit_wg_show: String,
}

fn write_report(path: &Path, input: ReportInputs) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed creating report directory {}: {err}",
                parent.display()
            )
        })?;
    }
    let mut report = String::new();
    report.push_str("# Debian Two-Node Clean Install + Tunnel Validation\n\n");
    report.push_str(format!("- generated_at_utc: {}\n", input.generated_at_utc).as_str());
    report.push_str(format!("- commit: {}\n", input.commit_sha).as_str());
    report.push_str(format!("- exit_host: {}\n", input.exit_target).as_str());
    report.push_str(format!("- client_host: {}\n", input.client_target).as_str());
    report.push_str(format!("- exit_node_id: {}\n", input.exit_node_id).as_str());
    report.push_str(format!("- client_node_id: {}\n", input.client_node_id).as_str());
    report.push_str(format!("- network_id: {}\n", input.network_id).as_str());
    report.push_str(format!("- ssh_allow_cidrs: {}\n\n", input.ssh_allow_cidrs).as_str());
    report.push_str("## Checks\n\n");
    report.push_str("| Check | Status | Detail |\n|---|---|---|\n");
    for (name, status, detail) in input.report.checks {
        report.push_str(format!("| {name} | {status} | {detail} |\n").as_str());
    }
    report.push_str("\n## Exit Status\n\n```text\n");
    report.push_str(input.exit_status.as_str());
    report.push_str("\n```\n\n## Exit Status After Assignment Refresh Window\n\n```text\n");
    report.push_str(input.exit_status_after_refresh.as_str());
    report.push_str("\n```\n\n## Client Status\n\n```text\n");
    report.push_str(input.client_status.as_str());
    report.push_str("\n```\n\n## Client Status After Assignment Refresh Window\n\n```text\n");
    report.push_str(input.client_status_after_refresh.as_str());
    report.push_str("\n```\n\n## Client Route Check\n\n```text\n");
    report.push_str(input.client_route.as_str());
    report.push_str("\n```\n\n## Exit WireGuard\n\n```text\n");
    report.push_str(input.exit_wg_show.as_str());
    report.push_str("\n```\n");

    fs::write(path, report.as_bytes())
        .map_err(|err| format!("failed writing report {}: {err}", path.display()))
}

fn utc_timestamp() -> String {
    let output = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output();
    match output {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }
        _ => "unknown".to_owned(),
    }
}

/// Waits until the daemon control socket at `socket_path` accepts a
/// connection, within `attempts` x `sleep_secs`.
///
/// A socket file alone is not readiness. rustynetd never unlinks its control
/// socket on shutdown and only removes and rebinds the path after its runtime
/// bootstrap (1-2 s), so right after a restart the path still names the
/// previous daemon's dead socket, and the one-shot IPC that follows this wait
/// is refused. Only a successful connect proves the new daemon is listening.
/// This is the contract of `ops_install_systemd::wait_for_unix_socket`, which
/// this module cannot call: it is also built into the library crate, where
/// that module does not exist.
pub fn wait_for_daemon_socket_locally(
    socket_path: &str,
    attempts: usize,
    sleep_secs: u64,
) -> Result<(), String> {
    let path = Path::new(socket_path);
    let mut last_state = "missing".to_owned();
    for attempt in 1..=attempts {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                last_state = "symlink".to_owned();
            }
            Ok(metadata) if metadata.file_type().is_socket() => {
                match std::os::unix::net::UnixStream::connect(path) {
                    Ok(_) => return Ok(()),
                    Err(err) => last_state = format!("socket-not-accepting ({err})"),
                }
            }
            Ok(_) => last_state = "not-socket".to_owned(),
            Err(err) => last_state = err.to_string(),
        }
        if attempt < attempts {
            std::thread::sleep(Duration::from_secs(sleep_secs));
        }
    }
    Err(format!(
        "daemon socket {socket_path} not ready after {attempts} attempts (last_state={last_state})"
    ))
}

#[cfg(test)]
mod daemon_socket_ready_tests {
    use super::wait_for_daemon_socket_locally;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Longest socket path these tests create. macOS caps a Unix socket path
    /// at 104 bytes (Linux at 108); keep clear of both.
    const SOCKET_TEST_PATH_MAX: usize = 100;
    const SOCKET_TEST_FILE: &str = "d.sock";

    /// A unique socket test dir: under the temp dir, or under /tmp when a
    /// long TMPDIR would push the socket path past SOCKET_TEST_PATH_MAX.
    fn short_socket_test_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock should be valid")
            .as_nanos();
        let name = format!(
            "rn-e2e-{tag}-{}-{}",
            std::process::id(),
            nanos % 1_000_000_000
        );
        let temp_dir = std::env::temp_dir();
        let socket_len = temp_dir.as_os_str().len() + name.len() + SOCKET_TEST_FILE.len() + 2;
        let base = if socket_len <= SOCKET_TEST_PATH_MAX {
            temp_dir
        } else {
            PathBuf::from("/tmp")
        };
        let dir = base.join(name);
        std::fs::create_dir_all(&dir).expect("test dir should exist");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("test dir permissions should be strict");
        dir
    }

    fn socket_str(path: &Path) -> &str {
        path.to_str().expect("socket path should be utf-8")
    }

    /// Waits until connecting to `path` is refused, so nothing listens on it.
    ///
    /// These tests need a socket file that no process listens on. On macOS,
    /// std does not create a listening socket with atomic close-on-exec
    /// (there is no SOCK_CLOEXEC: socket() runs first and FIOCLEX is set
    /// afterwards), so a child spawned concurrently in that window inherits
    /// the listener. After the test drops its listener the child keeps the
    /// socket alive and connect() still succeeds, which would defeat the
    /// stale-socket precondition. Polling until connect is refused makes the
    /// precondition explicit; if the inherited listener outlives the bound,
    /// the failure names the cause instead of failing deep in the assertion.
    fn wait_until_socket_refuses(path: &Path, timeout: std::time::Duration) -> Result<(), String> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match std::os::unix::net::UnixStream::connect(path) {
                Err(_) => return Ok(()),
                Ok(_) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(format!(
                            "socket still accepting: the listening fd was inherited by a concurrently spawned child ({})",
                            path.display()
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        }
    }

    const SOCKET_REFUSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

    #[test]
    fn rejects_a_socket_file_with_no_listener() {
        // After a restart the previous daemon's socket file is still on disk,
        // but nothing listens on it yet.
        let dir = short_socket_test_dir("stale");
        let socket_path = dir.join(SOCKET_TEST_FILE);
        drop(UnixListener::bind(&socket_path).expect("listener should bind"));
        assert!(
            std::fs::symlink_metadata(&socket_path)
                .expect("stale socket file should remain")
                .file_type()
                .is_socket(),
            "dropping the listener must leave its socket file behind"
        );
        wait_until_socket_refuses(&socket_path, SOCKET_REFUSE_TIMEOUT)
            .expect("stale socket should refuse connections once the listener is dropped");

        let err = wait_for_daemon_socket_locally(socket_str(&socket_path), 2, 0)
            .expect_err("a socket file with no listener must not count as ready");
        assert!(err.contains("last_state=socket-not-accepting"), "{err}");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn accepts_a_listening_socket() {
        let dir = short_socket_test_dir("live");
        let socket_path = dir.join(SOCKET_TEST_FILE);
        let listener = UnixListener::bind(&socket_path).expect("listener should bind");

        wait_for_daemon_socket_locally(socket_str(&socket_path), 1, 0)
            .expect("a listening socket must count as ready");

        drop(listener);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn waits_through_a_stale_file_until_the_rebind() {
        let dir = short_socket_test_dir("rebind");
        let socket_path = dir.join(SOCKET_TEST_FILE);
        drop(UnixListener::bind(&socket_path).expect("stale listener should bind"));
        wait_until_socket_refuses(&socket_path, SOCKET_REFUSE_TIMEOUT)
            .expect("stale socket should refuse connections once the listener is dropped");

        let rebind_started = Arc::new(AtomicBool::new(false));
        let rebind_flag = Arc::clone(&rebind_started);
        let rebind_path = socket_path.clone();
        let rebinder = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            rebind_flag.store(true, Ordering::SeqCst);
            std::fs::remove_file(&rebind_path).expect("stale socket should be removable");
            UnixListener::bind(&rebind_path).expect("new listener should bind")
        });

        let result = wait_for_daemon_socket_locally(socket_str(&socket_path), 10, 1);
        let returned_after_rebind = rebind_started.load(Ordering::SeqCst);
        let listener = rebinder.join().expect("rebind thread should finish");
        result.expect("the wait must keep polling past the stale file until the rebind");
        assert!(
            returned_after_rebind,
            "the wait returned while only the stale socket file existed"
        );

        drop(listener);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_a_symlink_to_a_socket() {
        let dir = short_socket_test_dir("link");
        let target = dir.join(SOCKET_TEST_FILE);
        let listener = UnixListener::bind(&target).expect("listener should bind");
        let link = dir.join("l.sock");
        std::os::unix::fs::symlink(&target, &link).expect("symlink should be created");

        let err = wait_for_daemon_socket_locally(socket_str(&link), 1, 0)
            .expect_err("a symlinked socket path must be rejected");
        assert!(err.contains("last_state=symlink"), "{err}");

        drop(listener);
        let _ = std::fs::remove_dir_all(dir);
    }
}

pub fn execute_ops_e2e_worker_refresh_trust_evidence(
    label: String,
    target: String,
    node_id: String,
) -> Result<String, String> {
    println!("[trust-refresh] {label} {target} ({node_id})");
    ensure_running_as_root()?;
    wait_for_daemon_socket_locally("/run/rustynet/rustynetd.sock", 20, 2)?;
    run_status(
        "rustynet",
        &["ops", "refresh-signed-trust"],
        &[],
        "failed to refresh signed trust",
    )?;
    Ok(format!("trust evidence refreshed for {node_id}"))
}

pub fn execute_ops_e2e_worker_refresh_runtime_state(
    label: String,
    target: String,
    node_id: String,
) -> Result<String, String> {
    println!("[runtime-refresh] {label} {target} ({node_id})");
    ensure_running_as_root()?;
    run_status(
        "rustynet",
        &["ops", "force-local-assignment-refresh-now"],
        &[],
        "failed to force local assignment refresh",
    )?;
    wait_for_daemon_socket_locally("/run/rustynet/rustynetd.sock", 20, 2)?;
    Ok(format!("runtime state refreshed for {node_id}"))
}

pub fn execute_ops_e2e_worker_refresh_signed_state(
    label: String,
    target: String,
    node_id: String,
) -> Result<String, String> {
    println!("[signed-state-refresh] {label} {target} ({node_id})");
    ensure_running_as_root()?;
    wait_for_daemon_socket_locally("/run/rustynet/rustynetd.sock", 20, 2)?;
    // The bash script does: env RUSTYNET_DAEMON_SOCKET=/run/rustynet/rustynetd.sock rustynet state refresh
    run_status(
        "rustynet",
        &["state", "refresh"],
        &[("RUSTYNET_DAEMON_SOCKET", "/run/rustynet/rustynetd.sock")],
        "failed to refresh signed state",
    )?;
    Ok(format!("signed state refreshed for {node_id}"))
}

pub fn execute_ops_e2e_worker_enforce_runtime(
    label: String,
    target: String,
    node_id: String,
    role: String,
    src_dir: PathBuf,
    ssh_allow_cidrs: String,
) -> Result<String, String> {
    println!("[runtime-enforce] {label} {target} ({node_id} {role})");
    ensure_running_as_root()?;

    execute_ops_e2e_enforce_host(role, node_id.clone(), src_dir, ssh_allow_cidrs)?;
    wait_for_daemon_socket_locally("/run/rustynet/rustynetd.sock", 20, 2)?;

    Ok(format!("runtime enforced for {node_id}"))
}

#[cfg(test)]
mod traversal_issue_ttl_tests {
    use super::parse_required_traversal_ttl_secs;

    // Live 2026-09-10 (lenovo-bot): a mid-run re-issue without a TTL took the
    // silent 120 s default and expired the fleet's traversal state two
    // minutes later. The issuer must refuse an env file that omits the TTL.
    #[test]
    fn missing_traversal_ttl_is_refused_not_defaulted() {
        let err = parse_required_traversal_ttl_secs(None).expect_err("no TTL must be an error");
        assert!(err.contains("TRAVERSAL_TTL_SECS is required"), "{err}");
        assert_eq!(
            parse_required_traversal_ttl_secs(Some(&"86400".to_owned())),
            Ok(86400)
        );
        assert!(parse_required_traversal_ttl_secs(Some(&"0".to_owned())).is_err());
        assert!(parse_required_traversal_ttl_secs(Some(&"86401".to_owned())).is_err());
        assert!(parse_required_traversal_ttl_secs(Some(&"x".to_owned())).is_err());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn issue_traversal_bundles_locally_hard_errors_without_traversal_ttl() {
        // TraversalBundleFreshnessPlan_2026-09-07: the former silent default
        // (None => 120) minted bundles that expired mid-run. Absence of the
        // var is now a hard error naming it; the orchestrator's
        // build_bundle_env always sets it (pinned by the
        // traversal_env_always_pins_the_traversal_ttl_explicitly test).
        let env_without_ttl = concat!(
            "NODES_SPEC=n1|10.0.0.1:51820|aabb|client,",
            "n2|10.0.0.2:51820|ccdd|exit_server\n",
            "ALLOW_SPEC=n1|n2\n"
        );
        let err = super::issue_traversal_bundles_locally(
            env_without_ttl,
            &std::env::temp_dir().join("rn-no-ttl-test"),
        )
        .expect_err("missing TRAVERSAL_TTL_SECS must be a hard error");
        assert!(
            err.contains("TRAVERSAL_TTL_SECS"),
            "error must name the missing env var: {err}"
        );
    }

    #[test]
    fn bootstrap_does_not_seed_the_enrollment_secret_outside_the_production_path() {
        // AQ-68 lab/production alignment witness: e2e bootstrap used to
        // unconditionally write a plaintext enrollment secret on EVERY node,
        // while the production installer seeds it for admin-role nodes only
        // ("Non-admin nodes leave it absent so the daemon's enrollment IPC
        // stays fail-closed — a security boundary"). The lab must not be
        // weaker than production: the bootstrap body must not touch the
        // secret at all (admin nodes are seeded by the `ops install-systemd`
        // run inside this same bootstrap, which receives RUSTYNET_NODE_ROLE),
        // and the installer's admin-only gate must still exist.
        let src = std::fs::read_to_string(format!("{}/src/ops_e2e.rs", env!("CARGO_MANIFEST_DIR")))
            .expect("read ops_e2e.rs source for the bootstrap custody witness");
        let bootstrap = src
            .split("pub fn execute_ops_e2e_bootstrap_host(")
            .nth(1)
            .expect("bootstrap fn must be present")
            .to_owned();
        let bootstrap_body = bootstrap
            .split("pub fn execute_ops_e2e_enforce_host(")
            .next()
            .expect("bootstrap body span (Linux enforce fn follows it)");
        assert!(
            !bootstrap_body.contains("enrollment.secret"),
            "e2e bootstrap must not seed the enrollment secret itself; admin nodes are \
             seeded by `ops install-systemd` (the production path) and non-admin nodes \
             must stay secretless (AQ-68 lab/production alignment)"
        );
        let installer = std::fs::read_to_string(format!(
            "{}/src/ops_install_systemd.rs",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("read ops_install_systemd.rs source for the custody witness");
        assert!(
            installer.contains("if node_role == \"admin\""),
            "the production installer's admin-only enrollment-secret gate must stay"
        );
        assert!(
            installer.contains("Non-admin nodes leave it absent"),
            "the installer's fail-closed non-admin boundary must stay"
        );
    }

    use std::collections::BTreeMap;
    use std::fs;

    use super::{
        AssignmentRefreshEnv, REMOTE_SUDO_PROMPT, RUSTYNET_SELF, RUSTYNETD_INSTALL_PATH,
        RUSTYNETD_SELF, assignment_verifier_key_hex, decode_base64, decode_hex_32,
        drive_post_restart_state_refresh, ensure_safe_token, extract_last_assignment_generated,
        issue_assignment_bundle_artifacts, issue_dns_zone_bundle_artifacts,
        issue_traversal_bundle_artifacts, issue_two_node_traversal_artifacts,
        parse_generic_allow_specs, parse_generic_assignment_specs, parse_generic_nodes,
        resolve_self_program, system_useradd_args, traversal_verifier_key_hex,
        write_assignment_refresh_env,
    };

    /// Gap A (MacosEnforceRefreshParityPlan_2026-09-02 §3.1) ordering pin:
    /// the post-restart signed-state refresh is issued ONLY after the daemon
    /// socket wait succeeds, and a refresh `Err` propagates as the enforce
    /// error (one attempt — no retry that could mask a failing daemon).
    #[test]
    fn enforce_refresh_sequences_socket_wait_before_refresh() {
        // Both driver closures record into one shared log; RefCell lets the
        // two `FnMut` closures each borrow it without aliasing `&mut`.
        let log = std::cell::RefCell::new(Vec::<&'static str>::new());

        // (a) Socket wait fails ⇒ refresh never issued, wait error propagates.
        let err = drive_post_restart_state_refresh(
            &mut || {
                log.borrow_mut().push("wait");
                Err("socket never came up".to_owned())
            },
            &mut || {
                log.borrow_mut().push("refresh");
                Ok("refresh ok".to_owned())
            },
        )
        .expect_err("wait failure must propagate");
        assert_eq!(*log.borrow(), vec!["wait"]);
        assert_eq!(err, "socket never came up");

        // (b) Wait succeeds ⇒ refresh runs, in that order.
        *log.borrow_mut() = Vec::new();
        let message = drive_post_restart_state_refresh(
            &mut || {
                log.borrow_mut().push("wait");
                Ok(())
            },
            &mut || {
                log.borrow_mut().push("refresh");
                Ok("refresh ok".to_owned())
            },
        )
        .expect("refresh must run after a successful wait");
        assert_eq!(*log.borrow(), vec!["wait", "refresh"]);
        assert_eq!(message, "refresh ok");

        // (c) Refresh fails after a good wait ⇒ the refresh error IS the
        // enforce error, not a warning.
        *log.borrow_mut() = Vec::new();
        let err = drive_post_restart_state_refresh(
            &mut || {
                log.borrow_mut().push("wait");
                Ok(())
            },
            &mut || {
                log.borrow_mut().push("refresh");
                Err("signed state refresh failed".to_owned())
            },
        )
        .expect_err("refresh failure must fail the enforce");
        assert_eq!(*log.borrow(), vec!["wait", "refresh"]);
        assert_eq!(err, "signed state refresh failed");
    }

    /// MAC-D12 source pin: the bundle-issuance credential materializer
    /// (`materialize_signing_passphrase_workspace`) must NEVER spawn
    /// `systemd-creds` directly — it must dispatch through the shared
    /// per-platform core (`stage_signing_passphrase_leaf`), which selects
    /// `LinuxSystemdCredsBackend` / `MacosKeychainBackend` /
    /// `WindowsDpapiBackend` at compile time. This is the regression that
    /// made `distribute_assignments` structurally impossible on macOS
    /// (MacCellsHarvest_2026-08-28 §17.3): the helper hardcoded the
    /// Linux-only `systemd-creds decrypt` spawn, so the macOS exit cell
    /// failed with "failed to spawn systemd-creds: No such file or
    /// directory". Mirrors the source-pinning test style of
    /// `rustynet_control::credential_unwrap`.
    #[test]
    fn materialize_signing_passphrase_workspace_pins_platform_backend_dispatch() {
        let source = include_str!("ops_e2e.rs");

        let materialize_start = source
            .find("fn materialize_signing_passphrase_workspace(")
            .expect("materialize_signing_passphrase_workspace must exist");
        let materialize_end = source[materialize_start..]
            .find("\n}\n")
            .expect("materialize_signing_passphrase_workspace body must terminate");
        let materialize_body = &source[materialize_start..materialize_start + materialize_end];

        // The materializer is a thin caller: no direct backend spawn, no
        // hardcoded credential path, and it must delegate to the shared
        // core with the descriptive leaf prefix.
        assert!(
            !materialize_body.contains("systemd-creds"),
            "materialize_signing_passphrase_workspace must not spawn systemd-creds \
             directly; it must dispatch through stage_signing_passphrase_leaf"
        );
        assert!(
            !materialize_body.contains("/etc/rustynet/credentials"),
            "materialize_signing_passphrase_workspace must not hardcode the Linux \
             credential path"
        );
        assert!(
            materialize_body.contains("stage_signing_passphrase_leaf"),
            "materialize_signing_passphrase_workspace must delegate to the shared \
             per-platform core"
        );

        // The shared core must select a backend per platform (all three
        // names appear in its cfg dispatch) rather than spawning any
        // helper binary directly.
        let core_start = source
            .find("fn stage_signing_passphrase_leaf(")
            .expect("stage_signing_passphrase_leaf must exist");
        let core_end = source[core_start..]
            .find("\n}\n")
            .expect("stage_signing_passphrase_leaf body must terminate");
        let core_body = &source[core_start..core_start + core_end];

        for backend in [
            "LinuxSystemdCredsBackend",
            "MacosKeychainBackend",
            "WindowsDpapiBackend",
        ] {
            assert!(
                core_body.contains(backend),
                "stage_signing_passphrase_leaf must dispatch {backend} in its \
                 per-platform backend selection"
            );
        }
        assert!(
            !core_body.contains("systemd-creds\""),
            "stage_signing_passphrase_leaf must unwrap via the CredentialUnwrapBackend \
             trait, not by spawning the systemd-creds binary directly"
        );
    }

    /// `with_unwrapped_signing_passphrase` must unwrap through the shared per-platform
    /// materializer (never spawn a credential backend itself); the shred/cleanup contract is
    /// pinned BEHAVIOURALLY by the `staged_passphrase_*` tests below.
    #[test]
    fn with_unwrapped_signing_passphrase_uses_the_shared_materializer_and_the_guarded_lifecycle() {
        let source = include_str!("ops_e2e.rs");
        let start = source
            .find("pub(crate) fn with_unwrapped_signing_passphrase<T>(")
            .expect("with_unwrapped_signing_passphrase must exist");
        let end = source[start..]
            .find("\n}\n")
            .map(|offset| start + offset)
            .expect("with_unwrapped_signing_passphrase body must terminate");
        let body = &source[start..end];
        assert!(body.contains("materialize_signing_passphrase_workspace(prefix)"));
        assert!(body.contains("with_staged_passphrase("));
        assert!(
            !body.contains("systemd-creds"),
            "no direct credential-backend spawn"
        );
    }

    fn stage_fake_passphrase(root: &std::path::Path) -> (super::PathBuf, super::PathBuf) {
        let work_dir = root.join("workspace-1");
        std::fs::create_dir(&work_dir).expect("create fake workspace");
        let passphrase_path = work_dir.join("assignment-authority.passphrase");
        std::fs::write(&passphrase_path, b"correct horse battery staple\n")
            .expect("write fake passphrase");
        (work_dir, passphrase_path)
    }

    #[test]
    fn staged_passphrase_is_shredded_and_the_workspace_removed_when_the_closure_succeeds() {
        let root = tempfile::TempDir::new().expect("tempdir");
        let (work_dir, passphrase_path) = stage_fake_passphrase(root.path());
        let seen = super::with_staged_passphrase(
            || Ok((work_dir.clone(), passphrase_path.clone())),
            |path| {
                assert!(path.is_file(), "the closure must see the staged file");
                Ok(path.to_path_buf())
            },
        )
        .expect("closure result is returned");
        assert_eq!(seen, passphrase_path);
        assert!(
            !passphrase_path.exists(),
            "plaintext passphrase must be gone"
        );
        assert!(!work_dir.exists(), "workspace must be gone");
    }

    #[test]
    fn staged_passphrase_is_shredded_and_the_workspace_removed_when_the_closure_fails() {
        let root = tempfile::TempDir::new().expect("tempdir");
        let (work_dir, passphrase_path) = stage_fake_passphrase(root.path());
        let err = super::with_staged_passphrase(
            || Ok((work_dir.clone(), passphrase_path.clone())),
            |_path| Err::<(), String>("gate failed".to_owned()),
        )
        .expect_err("the closure error must be returned unchanged");
        assert_eq!(err, "gate failed");
        assert!(
            !passphrase_path.exists(),
            "plaintext passphrase must be gone on the error path"
        );
        assert!(
            !work_dir.exists(),
            "workspace must be gone on the error path"
        );
    }

    #[test]
    fn staged_passphrase_is_shredded_and_the_workspace_removed_when_the_closure_panics() {
        let root = tempfile::TempDir::new().expect("tempdir");
        let (work_dir, passphrase_path) = stage_fake_passphrase(root.path());
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = super::with_staged_passphrase(
                || Ok((work_dir.clone(), passphrase_path.clone())),
                |_path| -> Result<(), String> { panic!("boom") },
            );
        }));
        assert!(outcome.is_err(), "the panic must propagate");
        assert!(
            !passphrase_path.exists(),
            "plaintext passphrase must be gone after a panic"
        );
        assert!(!work_dir.exists(), "workspace must be gone after a panic");
    }

    #[test]
    fn staged_passphrase_runs_no_closure_when_staging_fails() {
        let called = std::cell::Cell::new(false);
        let err = super::with_staged_passphrase(
            || Err::<(super::PathBuf, super::PathBuf), String>("no credential".to_owned()),
            |_path| {
                called.set(true);
                Ok(())
            },
        )
        .expect_err("a staging failure must be returned");
        assert_eq!(err, "no credential");
        assert!(
            !called.get(),
            "the closure must never run without a staged credential"
        );
    }

    /// MAC-D13 source pin (MacCellsHarvest_2026-08-28 §18.3): the macOS
    /// genesis must SEED the encrypted assignment-signing secret at the
    /// platform-canonical config root, under the same operator-staged
    /// passphrase it provisions into System.keychain, and every
    /// signed-bundle issuer must resolve the secret / owner key through
    /// the per-platform path constants instead of the Linux literals.
    /// Regression context: exit run #9's `distribute_assignments` failed
    /// closed with "assignment signing secret missing
    /// (/etc/rustynet/assignment.signing.secret)" because nothing on the
    /// macOS path minted that file. Mirrors the source-pinning style of
    /// `materialize_signing_passphrase_workspace_pins_platform_backend_dispatch`
    /// (genesis shells out to real OS paths, so a source pin is the
    /// cross-platform-verifiable contract).
    #[test]
    fn macos_bootstrap_seeds_assignment_signing_secret_and_issuers_resolve_platform_paths() {
        let source = include_str!("ops_e2e.rs");

        // 1. The Linux genesis contract is preserved verbatim: the host
        //    bootstrap still runs `assignment init-signing-secret` against
        //    the Linux canonical path.
        let linux_bootstrap_start = source
            .find("fn execute_ops_e2e_bootstrap_host(")
            .expect("execute_ops_e2e_bootstrap_host must exist");
        let linux_bootstrap_end = source[linux_bootstrap_start..]
            .find("\n}\n")
            .expect("execute_ops_e2e_bootstrap_host body must terminate");
        let linux_bootstrap_body =
            &source[linux_bootstrap_start..linux_bootstrap_start + linux_bootstrap_end];
        assert!(
            linux_bootstrap_body.contains("\"init-signing-secret\""),
            "Linux host bootstrap must keep seeding the assignment signing secret"
        );

        // 2. The macOS genesis now seeds the secret too, at the
        //    platform-canonical path, encrypted under the SAME staged
        //    passphrase file it provisions into System.keychain
        //    (custody chain: keychain item -> decrypts the at-rest
        //    secret; no plaintext secret at rest). Anchor on the
        //    macOS-gated definition: a non-macOS build also carries a
        //    `#[cfg(not(target_os = "macos"))]` stub of the same name,
        //    and `.find` must never pin the stub.
        let macos_bootstrap_start = source
            .find("#[cfg(target_os = \"macos\")]\npub fn execute_ops_e2e_bootstrap_macos(")
            .expect("cfg(target_os = \"macos\") genesis must exist");
        let macos_bootstrap_end = source[macos_bootstrap_start..]
            .find("\n}\n")
            .expect("macOS genesis body must terminate");
        let macos_bootstrap_body =
            &source[macos_bootstrap_start..macos_bootstrap_start + macos_bootstrap_end];
        for required in [
            "\"init-signing-secret\"",
            "ASSIGNMENT_SIGNING_SECRET_PATH",
            "--signing-secret-passphrase-file",
            "\"--force\"",
            "provision_macos_membership_signing_keychain_item",
        ] {
            assert!(
                macos_bootstrap_body.contains(required),
                "macOS genesis must contain {required} so the assignment \
                 signing secret is seeded with the keychain-provisioned \
                 passphrase (MAC-D13)"
            );
        }

        // 3. The per-platform constants carry the canonical paths for all
        //    three platforms.
        for (constant, canonical) in [
            (
                "ASSIGNMENT_SIGNING_SECRET_PATH",
                [
                    "#[cfg(target_os = \"linux\")]",
                    "/etc/rustynet/assignment.signing.secret",
                    "#[cfg(target_os = \"macos\")]",
                    "/usr/local/etc/rustynet/assignment.signing.secret",
                    "#[cfg(target_os = \"windows\")]",
                    "C:\\ProgramData\\RustyNet\\config\\assignment.signing.secret",
                ],
            ),
            (
                "MEMBERSHIP_OWNER_SIGNING_KEY_PATH",
                [
                    "#[cfg(target_os = \"linux\")]",
                    "/etc/rustynet/membership.owner.key",
                    "#[cfg(target_os = \"macos\")]",
                    "MACOS_OWNER_SIGNING_KEY_PATH",
                    "#[cfg(target_os = \"windows\")]",
                    "DEFAULT_WINDOWS_MEMBERSHIP_OWNER_SIGNING_KEY_PATH",
                ],
            ),
        ] {
            let const_start = source
                .find(&format!("const {constant}: &str"))
                .unwrap_or_else(|| {
                    panic!("the {constant} per-platform constant must exist");
                });
            // Walk back to the constant's doc block, then take the whole
            // constant group (doc + every cfg arm) up to the first blank
            // line, so every platform arm is covered, not just the one the
            // running build compiles.
            let block_start = source[..const_start]
                .rfind("\n/// Canonical")
                .unwrap_or(const_start);
            let block_end_rel = source[block_start..]
                .find("\n\n")
                .expect("constant group must be blank-line terminated");
            let block = &source[block_start..block_start + block_end_rel];
            for fragment in canonical {
                assert!(
                    block.contains(fragment),
                    "the {constant} constant block must contain {fragment}"
                );
            }
        }

        // 4. The bundle issuers resolve the platform constants and keep
        //    the fail-closed existence check: a node where genesis never
        //    seeded the secret errors loudly (`ensure_regular_file`
        //    "missing"), it never silently skips signing.
        for (fn_name, constant, banned_linux_literal) in [
            (
                "fn execute_ops_e2e_issue_assignment_bundles_from_env(",
                "ASSIGNMENT_SIGNING_SECRET_PATH",
                "/etc/rustynet/assignment.signing.secret",
            ),
            (
                "fn execute_ops_e2e_issue_traversal_bundles_from_env(",
                "ASSIGNMENT_SIGNING_SECRET_PATH",
                "/etc/rustynet/assignment.signing.secret",
            ),
            (
                "fn execute_ops_e2e_issue_dns_zone_bundles_from_env(",
                "MEMBERSHIP_OWNER_SIGNING_KEY_PATH",
                "/etc/rustynet/membership.owner.key",
            ),
        ] {
            let fn_start = source.find(fn_name).unwrap_or_else(|| {
                panic!("issuer {fn_name} must exist");
            });
            let fn_end = source[fn_start..]
                .find("\n}\n")
                .unwrap_or_else(|| panic!("issuer {fn_name} body must terminate"));
            let fn_body = &source[fn_start..fn_start + fn_end];
            assert!(
                fn_body.contains(constant),
                "{fn_name} must resolve the signing material via {constant} \
                 instead of a hardcoded Linux path (MAC-D13)"
            );
            assert!(
                !fn_body.contains(banned_linux_literal),
                "{fn_name} must not hardcode the Linux path {banned_linux_literal}"
            );
            if fn_name.contains("assignment") || fn_name.contains("traversal") {
                assert!(
                    fn_body.contains("ensure_regular_file"),
                    "{fn_name} must keep the fail-closed ensure_regular_file \
                     check: a missing signing secret must error, never skip \
                     signing"
                );
            }
        }

        // 5. The two-node assignment path's auto-init resolves the same
        //    platform constant (its `is_file` probe and its issue/load
        //    calls), so it stays usable on macOS too.
        let two_node_start = source
            .find("fn execute_ops_e2e_issue_assignments(")
            .expect("two-node assignment issuer must exist");
        let two_node_end = source[two_node_start..]
            .find("\n}\n")
            .expect("two-node issuer body must terminate");
        let two_node_body = &source[two_node_start..two_node_start + two_node_end];
        assert!(
            two_node_body.contains("Path::new(ASSIGNMENT_SIGNING_SECRET_PATH)"),
            "the two-node auto-init must probe the platform-canonical path"
        );
        assert!(
            !two_node_body.contains("/etc/rustynet/assignment.signing.secret"),
            "the two-node issuer must not hardcode the Linux signing-secret path"
        );

        // 6. On Linux (where this test runs in CI) the compiled constant is
        //    the Linux canonical path — behavior unchanged.
        #[cfg(target_os = "linux")]
        assert_eq!(
            super::ASSIGNMENT_SIGNING_SECRET_PATH,
            "/etc/rustynet/assignment.signing.secret"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            super::MEMBERSHIP_OWNER_SIGNING_KEY_PATH,
            "/etc/rustynet/membership.owner.key"
        );
    }
    use rustynet_control::ControlPlaneCore;
    use rustynet_policy::PolicySet;

    #[test]
    fn safe_token_accepts_expected_charset() {
        assert!(ensure_safe_token("token", "abc-DEF_123:/,@+=").is_ok());
        assert!(ensure_safe_token("token", "bad value with spaces").is_err());
    }

    #[test]
    fn service_user_is_system_nologin_without_home() {
        let args = system_useradd_args("rustynetd", "rustynetd");
        assert_eq!(
            args,
            [
                "--system",
                "--gid",
                "rustynetd",
                "--no-create-home",
                "--home-dir",
                "/nonexistent",
                "--shell",
                "/sbin/nologin",
                "rustynetd",
            ]
        );
    }

    #[test]
    fn decode_base64_roundtrip_wireguard_pubkey_shape() {
        let bytes = decode_base64("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=").unwrap();
        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[31], 32);
    }

    #[test]
    fn decode_hex_32_roundtrip_shape() {
        let bytes =
            decode_hex_32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .expect("hex decode should work");
        assert_eq!(bytes[0], 0);
        assert_eq!(bytes[31], 31);
    }

    #[test]
    fn extract_assignment_generated_from_status_line() {
        let value = extract_last_assignment_generated("state=ExitActive last_assignment=12345:999");
        assert_eq!(value, Some(12345));
        assert_eq!(extract_last_assignment_generated("state=ExitActive"), None);
    }

    #[test]
    fn assignment_refresh_env_quotes_structured_values() {
        let path = std::env::temp_dir().join(format!(
            "rustynet-assignment-refresh-env-test-{}.env",
            std::process::id()
        ));
        let env = AssignmentRefreshEnv {
            target_node_id: "client-50".to_owned(),
            nodes_spec:
                "client-50|192.168.18.50:51820|abc||||client;exit-49|192.168.18.49:51820|def||||anchor,exit_server"
                    .to_owned(),
            allow_spec: "client-50|exit-49;exit-49|client-50".to_owned(),
            exit_node_id: Some("exit-49".to_owned()),
        };
        write_assignment_refresh_env(path.as_path(), env).expect("write assignment refresh env");
        let body = fs::read_to_string(path.as_path()).expect("read assignment refresh env");
        let _ = fs::remove_file(path.as_path());
        assert!(body.contains("RUSTYNET_ASSIGNMENT_TARGET_NODE_ID=\"client-50\""));
        assert!(body.contains(
            "RUSTYNET_ASSIGNMENT_NODES=\"client-50|192.168.18.50:51820|abc||||client;exit-49|192.168.18.49:51820|def||||anchor,exit_server\""
        ));
        assert!(body.contains("RUSTYNET_ASSIGNMENT_ALLOW=\"client-50|exit-49;exit-49|client-50\""));
        assert!(body.contains("RUSTYNET_ASSIGNMENT_EXIT_NODE_ID=\"exit-49\""));
    }

    /// HP-3 provisioning finding (key pairing): for one signing secret the
    /// assignment verifier and the traversal (endpoint-hint) verifier are
    /// DIFFERENT keys (domain-separated seeds). Relay session tokens are signed
    /// with the endpoint-hint key, so a relay installed with `assignment.pub`
    /// (as `deploy_relay_service` does) cannot verify them. The relay must be
    /// given the traversal verifier; this pins that the two differ, so nobody
    /// "fixes" the pre-flight by comparing against the assignment key.
    #[test]
    fn assignment_and_traversal_verifier_keys_differ_for_one_secret() {
        let secret = [3u8; 32];
        assert_ne!(
            assignment_verifier_key_hex(&secret).expect("assignment verifier key"),
            traversal_verifier_key_hex(&secret).expect("traversal verifier key"),
            "assignment and endpoint-hint verifiers must be domain-separated"
        );
    }

    const RELAY_TOKEN_TEST_NODES: &str = "node-a|192.168.64.22:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f|client;\
node-b|192.168.64.24:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100|client;\
node-c|192.168.64.26:51820|0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020100|client";

    fn relay_token_test_env(extra: &[(&str, &str)]) -> BTreeMap<String, String> {
        let mut values = BTreeMap::new();
        for (key, value) in [
            ("NODES_SPEC", RELAY_TOKEN_TEST_NODES),
            ("ALLOW_SPEC", "node-a|node-b;node-b|node-a;node-a|node-c"),
            ("RELAY_ID", "relay-local"),
            ("RELAY_TOKEN_PAIRS", "node-a|node-b;node-b|node-a"),
            ("RELAY_TOKENS_PER_PAIR", "3"),
            ("RELAY_TOKEN_TTL_SECS", "120"),
        ] {
            values.insert(key.to_owned(), value.to_owned());
        }
        for (key, value) in extra {
            if value.is_empty() {
                values.remove(*key);
            } else {
                values.insert((*key).to_owned(), (*value).to_owned());
            }
        }
        values
    }

    fn issue_relay_tokens_for_test(
        values: &BTreeMap<String, String>,
        now: u64,
    ) -> Result<super::IssuedRelayTokenArtifacts, String> {
        let request = super::parse_relay_token_issue_request(values)?;
        let nodes = parse_generic_nodes(request.nodes_spec.as_str())?;
        let allow = parse_generic_allow_specs(request.allow_spec.as_str())?;
        super::issue_relay_session_token_artifacts(&[7u8; 32], &nodes, &allow, &request, now)
    }

    /// The spool reader only looks at this extension; a drift here silently
    /// makes the daemon ignore every minted token.
    #[test]
    fn relay_token_file_extension_matches_the_daemon_spool_reader() {
        assert_eq!(super::RELAY_TOKEN_FILE_EXTENSION, "relay-token");
        let daemon_source = include_str!("../../rustynetd/src/relay_client.rs");
        assert!(
            daemon_source
                .contains("const PREISSUED_RELAY_TOKEN_EXTENSION: &str = \"relay-token\";")
        );
    }

    #[test]
    fn relay_tokens_are_bound_to_one_triple_verify_and_expire_in_ttl() {
        let now = 1_791_000_000;
        let artifacts = issue_relay_tokens_for_test(&relay_token_test_env(&[]), now)
            .expect("tokens should issue");
        assert_eq!(artifacts.tokens.len(), 6, "2 pairs x 3 tokens");
        assert_eq!(
            artifacts.verifier_key_hex,
            traversal_verifier_key_hex(&[7u8; 32]).expect("traversal verifier key"),
            "tokens verify under the traversal (endpoint-hint) key"
        );
        assert_ne!(
            artifacts.verifier_key_hex,
            assignment_verifier_key_hex(&[7u8; 32]).expect("assignment verifier key")
        );
        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(
            &decode_hex_32(&artifacts.verifier_key_hex).expect("verifier hex"),
        )
        .expect("verifier key");
        let relay_id =
            rustynet_control::canonical_relay_id_from_label("relay-local").expect("relay id");
        let mut nonces = std::collections::BTreeSet::new();
        for token in &artifacts.tokens {
            let parsed = rustynet_control::parse_relay_session_token_wire(&token.wire)
                .expect("canonical wire");
            parsed.verify_signature(&verifying_key).expect("signature");
            assert!(
                (parsed.node_id.as_str(), parsed.peer_node_id.as_str()) == ("node-a", "node-b")
                    || (parsed.node_id.as_str(), parsed.peer_node_id.as_str())
                        == ("node-b", "node-a"),
                "only the two requested directed pairs may be minted"
            );
            assert_eq!(parsed.relay_id, relay_id);
            assert_eq!(parsed.issued_at_unix, now);
            assert_eq!(parsed.ttl_secs(), 120);
            assert!(nonces.insert(parsed.nonce), "nonces must be unique");
            assert!(
                token.file_name.ends_with(".relay-token"),
                "{}",
                token.file_name
            );
            assert!(
                token.file_name.starts_with("1791000000-"),
                "{}",
                token.file_name
            );
        }
        let mut names: Vec<_> = artifacts
            .tokens
            .iter()
            .map(|t| t.file_name.clone())
            .collect();
        let sorted = {
            let mut copy = names.clone();
            copy.sort();
            copy
        };
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 6, "file names must be unique");
        assert_eq!(names, sorted);
    }

    /// F3 (witness gap): the minted files are fed through the daemon's REAL
    /// `PreissuedRelaySessionTokenIssuer`, not a literal extension pin. Accepts
    /// under the traversal key; refuses under the assignment key, when expired,
    /// and when the file mode is 0644.
    fn spool_dir_with_minted_tokens(issued_at: u64) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "rn-relay-spool-test-{}-{}",
            std::process::id(),
            super::unique_suffix()
        ));
        fs::create_dir_all(&dir).expect("spool dir");
        super::set_unix_mode(&dir, 0o700).expect("0700");
        let artifacts =
            issue_relay_tokens_for_test(&relay_token_test_env(&[]), issued_at).expect("mint");
        for token in &artifacts.tokens {
            let path = dir.join(&token.file_name);
            fs::write(&path, token.wire.as_bytes()).expect("write token");
            super::set_unix_mode(&path, 0o600).expect("0600");
        }
        (dir, artifacts.verifier_key_hex)
    }

    fn real_spool_issue(dir: &std::path::Path, verifier_hex: &str) -> Result<(), String> {
        use rustynetd::relay_client::{PreissuedRelaySessionTokenIssuer, RelaySessionTokenIssuer};
        let key = ed25519_dalek::VerifyingKey::from_bytes(&decode_hex_32(verifier_hex)?)
            .map_err(|e| e.to_string())?;
        let issuer = PreissuedRelaySessionTokenIssuer::new(dir.to_path_buf(), key)
            .map_err(|e| e.to_string())?;
        let node = rustynet_backend_api::NodeId::new("node-a").map_err(|e| e.to_string())?;
        let peer = rustynet_backend_api::NodeId::new("node-b").map_err(|e| e.to_string())?;
        let relay_id = rustynet_control::canonical_relay_id_from_label("relay-local")?;
        issuer
            .issue_token(&node, &peer, relay_id, 120)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn the_real_daemon_spool_reader_accepts_minted_tokens_under_the_traversal_key() {
        let (dir, verifier) = spool_dir_with_minted_tokens(crate::secret_material::unix_now());
        // Seed [7;32] is the test secret: the traversal verifier is what the
        // daemon is configured with (RUSTYNET_TRAVERSAL_VERIFIER_KEY).
        assert_eq!(
            verifier,
            traversal_verifier_key_hex(&[7u8; 32]).expect("traversal verifier key")
        );
        real_spool_issue(&dir, &verifier).expect("accepted under the traversal key");
        // One-use: the consumed file is gone, the other 2 node-a tokens remain.
        let left = fs::read_dir(&dir).expect("ls").count();
        assert_eq!(left, 5, "one of six tokens consumed");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_real_daemon_spool_reader_rejects_tokens_under_the_assignment_key() {
        // B5 end to end: the key the lab used to pin the relay to.
        let (dir, _) = spool_dir_with_minted_tokens(crate::secret_material::unix_now());
        let err = real_spool_issue(
            &dir,
            &assignment_verifier_key_hex(&[7u8; 32]).expect("assignment verifier key"),
        )
        .expect_err("assignment key must not verify relay tokens");
        assert!(err.contains("signature invalid"), "{err}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_real_daemon_spool_reader_rejects_expired_and_loose_mode_tokens() {
        let (dir, verifier) =
            spool_dir_with_minted_tokens(crate::secret_material::unix_now().saturating_sub(1000));
        let err = real_spool_issue(&dir, &verifier).expect_err("expired token must be refused");
        assert!(err.contains("expired"), "{err}");
        fs::remove_dir_all(&dir).ok();

        let (dir, verifier) = spool_dir_with_minted_tokens(crate::secret_material::unix_now());
        for entry in fs::read_dir(&dir).expect("ls") {
            super::set_unix_mode(&entry.expect("entry").path(), 0o644).expect("loosen");
        }
        let err = real_spool_issue(&dir, &verifier).expect_err("0644 token must be refused");
        assert!(err.contains("permissions too broad"), "{err}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn relay_token_file_names_sort_chronologically_across_top_ups() {
        let env = relay_token_test_env(&[]);
        let older = issue_relay_tokens_for_test(&env, 1_791_000_000).expect("older");
        let newer = issue_relay_tokens_for_test(&env, 1_791_000_100).expect("newer");
        let oldest_new = newer
            .tokens
            .iter()
            .map(|t| t.file_name.clone())
            .min()
            .unwrap();
        let newest_old = older
            .tokens
            .iter()
            .map(|t| t.file_name.clone())
            .max()
            .unwrap();
        assert!(
            newest_old < oldest_new,
            "the daemon consumes the first sorted match, so older must sort first"
        );
    }

    #[test]
    fn relay_token_request_requires_every_key_and_bounds_ttl_count_and_pairs() {
        for key in [
            "NODES_SPEC",
            "ALLOW_SPEC",
            "RELAY_ID",
            "RELAY_TOKEN_PAIRS",
            "RELAY_TOKENS_PER_PAIR",
            "RELAY_TOKEN_TTL_SECS",
        ] {
            assert!(
                super::parse_relay_token_issue_request(&relay_token_test_env(&[(key, "")]))
                    .is_err(),
                "{key} must be required (no silent default)"
            );
        }
        for (key, value) in [
            ("RELAY_TOKEN_TTL_SECS", "0"),
            ("RELAY_TOKEN_TTL_SECS", "121"),
            ("RELAY_TOKEN_TTL_SECS", "600"),
            ("RELAY_TOKEN_TTL_SECS", "abc"),
            ("RELAY_TOKENS_PER_PAIR", "0"),
            ("RELAY_TOKENS_PER_PAIR", "9"),
            ("RELAY_ID", "this-relay-id-is-far-too-long"),
            ("RELAY_TOKEN_PAIRS", "node-a|node-a"),
            ("RELAY_TOKEN_PAIRS", "node-a|node-b;node-a|node-b"),
            ("RELAY_TOKEN_PAIRS", "node-a"),
            ("RELAY_TOKEN_PAIRS", "a|b;b|a;a|c;c|a;b|c;c|b;a|d;d|a;e|f"),
        ] {
            assert!(
                super::parse_relay_token_issue_request(&relay_token_test_env(&[(key, value)]))
                    .is_err(),
                "{key}={value} must be refused"
            );
        }
        super::parse_relay_token_issue_request(&relay_token_test_env(&[(
            "RELAY_TOKEN_TTL_SECS",
            "120",
        )]))
        .expect("the 120 s product maximum is allowed");
    }

    #[test]
    fn relay_tokens_are_refused_for_pairs_policy_does_not_allow_or_unknown_nodes() {
        let denied = relay_token_test_env(&[("RELAY_TOKEN_PAIRS", "node-b|node-c")]);
        let err = issue_relay_tokens_for_test(&denied, 1_791_000_000)
            .expect_err("a pair outside ALLOW_SPEC must not get a token");
        assert!(err.contains("denied by policy"), "{err}");
        let unknown = relay_token_test_env(&[("RELAY_TOKEN_PAIRS", "node-a|node-z")]);
        assert!(issue_relay_tokens_for_test(&unknown, 1_791_000_000).is_err());
    }

    #[test]
    fn remote_sudo_prompt_is_non_empty() {
        let prompt = REMOTE_SUDO_PROMPT.to_owned();
        assert!(!prompt.is_empty());
    }

    #[test]
    fn two_node_traversal_artifacts_are_directional_and_signed() {
        let artifacts = issue_two_node_traversal_artifacts(
            &[7u8; 32],
            "exit-node",
            "client-node",
            "192.168.64.22:51820",
            "192.168.64.24:51820",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
        )
        .expect("traversal artifacts should issue");
        assert!(!artifacts.verifier_key_hex.is_empty());
        assert!(
            artifacts
                .exit_bundle_wire
                .contains("source_node_id=exit-node")
        );
        assert!(
            artifacts
                .exit_bundle_wire
                .contains("target_node_id=client-node")
        );
        assert!(
            artifacts
                .exit_bundle_wire
                .contains("candidate.0.addr=192.168.64.24")
        );
        assert!(
            artifacts
                .client_bundle_wire
                .contains("source_node_id=client-node")
        );
        assert!(
            artifacts
                .client_bundle_wire
                .contains("target_node_id=exit-node")
        );
        assert!(
            artifacts
                .client_bundle_wire
                .contains("candidate.0.addr=192.168.64.22")
        );
        assert!(artifacts.exit_bundle_wire.contains("signature="));
        assert!(artifacts.client_bundle_wire.contains("signature="));
    }

    /// RN-28 review LOW-1: the production half of this module builds a
    /// `ControlPlaneCore` in exactly one place, inside the allow-all gate, and
    /// the gate validates the policy before it builds. A raw constructor added
    /// for a new helper, or one of the two verifier-key readers reverting to
    /// one, fails here. (Test helpers below the test marker are not read.)
    /// MUTANTS: a reader with a raw constructor; the gate without its check.
    #[test]
    fn the_only_production_core_constructor_of_this_module_is_the_allow_all_gate() {
        let source = include_str!("ops_e2e.rs");
        let production = &source[..source
            .find("\n#[cfg(test)]\nmod tests {")
            .expect("the test module marker exists")];
        let code: String = production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            code.matches("ControlPlaneCore::new(").count(),
            1,
            "one production constructor"
        );
        let gate = code
            .split("pub(crate) fn validated_control_plane_core(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("the gate body");
        let compact: String = gate.split_whitespace().collect();
        let validate = compact
            .find("policy.validate_safety()")
            .expect("the gate validates the policy");
        let build = compact
            .find("Ok(ControlPlaneCore::new(signing_secret,policy))")
            .expect("the gate builds the core from the validated policy");
        assert!(validate < build, "validate, then build");
        assert!(
            compact.contains("?;Ok(ControlPlaneCore::new"),
            "a refusal returns before the core is built"
        );
    }

    #[test]
    fn assignment_verifier_key_helper_matches_control_plane_core() {
        let signing_secret = [11u8; 32];
        assert_eq!(
            assignment_verifier_key_hex(signing_secret.as_slice())
                .expect("assignment verifier key"),
            ControlPlaneCore::new(signing_secret.to_vec(), PolicySet::default())
                .assignment_verifier_key_hex()
        );
    }

    #[test]
    fn traversal_verifier_key_helper_matches_control_plane_core() {
        let signing_secret = [12u8; 32];
        assert_eq!(
            traversal_verifier_key_hex(signing_secret.as_slice()).expect("traversal verifier key"),
            ControlPlaneCore::new(signing_secret.to_vec(), PolicySet::default())
                .endpoint_hint_verifier_key_hex()
        );
    }

    #[test]
    fn generic_dns_zone_bundle_artifacts_scope_records_per_subject() {
        let nodes = parse_generic_nodes(
            "exit-1|192.168.64.22:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;\
client-1|192.168.64.24:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100;\
client-2|192.168.64.25:51820|0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .expect("nodes should parse");
        let allow_pairs = parse_generic_allow_specs(
            "client-1|exit-1;exit-1|client-1;client-2|exit-1;exit-1|client-2",
        )
        .expect("allow pairs");

        let (verifier_key_hex, bundles) = issue_dns_zone_bundle_artifacts(
            &[23u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
            "rustynet",
            300,
        )
        .expect("dns zone bundles should issue");

        assert!(!verifier_key_hex.is_empty());
        assert_eq!(bundles.len(), 3);
        let exit_bundle = bundles
            .iter()
            .find(|bundle| bundle.subject_node_id == "exit-1")
            .expect("exit bundle");
        let client_one_bundle = bundles
            .iter()
            .find(|bundle| bundle.subject_node_id == "client-1")
            .expect("client-1 bundle");

        assert!(exit_bundle.wire.contains("subject_node_id=exit-1"));
        assert!(exit_bundle.wire.contains("label=exit-1"));
        assert!(exit_bundle.wire.contains("label=client-1"));
        assert!(exit_bundle.wire.contains("label=client-2"));

        assert!(client_one_bundle.wire.contains("subject_node_id=client-1"));
        assert!(client_one_bundle.wire.contains("label=client-1"));
        assert!(client_one_bundle.wire.contains("label=exit-1"));
        assert!(!client_one_bundle.wire.contains("label=client-2"));
    }

    #[test]
    fn generic_assignment_bundle_artifacts_issue_without_recursive_cli() {
        let nodes = parse_generic_nodes(
            "exit-1|192.168.64.22:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f|anchor,exit_server;\
client-1|192.168.64.24:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100|client",
        )
        .expect("nodes should parse");
        let allow_pairs =
            parse_generic_allow_specs("client-1|exit-1;exit-1|client-1").expect("allow pairs");
        let assignments =
            parse_generic_assignment_specs("exit-1|-;client-1|exit-1").expect("assignments");

        let (verifier_key_hex, bundles) = issue_assignment_bundle_artifacts(
            &[21u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
            assignments.as_slice(),
            300,
        )
        .expect("assignment artifacts should issue");

        assert!(!verifier_key_hex.is_empty());
        assert_eq!(bundles.len(), 2);
        let exit_bundle = bundles
            .iter()
            .find(|bundle| bundle.target_node_id == "exit-1")
            .expect("exit bundle");
        let client_bundle = bundles
            .iter()
            .find(|bundle| bundle.target_node_id == "client-1")
            .expect("client bundle");
        assert!(exit_bundle.wire.contains("node_id=exit-1"));
        assert!(exit_bundle.wire.contains("signature="));
        assert!(client_bundle.wire.contains("node_id=client-1"));
        assert!(client_bundle.wire.contains("kind=exit_default"));
        assert!(client_bundle.wire.contains("via_node=exit-1"));
    }

    /// katana-xnet-1 root cause A, guest side: a NODES_SPEC exit entry WITHOUT
    /// the optional capabilities field materializes as the issuer's `[Client]`
    /// default, and issuing a remote-exit assignment through that exit is
    /// REFUSED — the exact refusal the lab printed (`exit node ... lacks
    /// exit_server capability`, seven stage failures). This pins the refusal so
    /// the builder fix cannot "land" by weakening the validator: emitting the
    /// capability (provisioning `EXIT_NODE_CAPABILITIES`) is the fix.
    #[test]
    fn exit_spec_without_capability_defaults_to_client_and_is_refused() {
        let nodes = parse_generic_nodes(
            "exit-1|192.168.64.22:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;\
client-1|192.168.64.24:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
        )
        .expect("nodes should parse");
        let exit = nodes
            .iter()
            .find(|node| node.node_id == "exit-1")
            .expect("exit node entry");
        assert_eq!(
            exit.capabilities, None,
            "a 3-field entry must keep the issuer's default (no override)"
        );

        let allow_pairs =
            parse_generic_allow_specs("client-1|exit-1;exit-1|client-1").expect("allow pairs");
        let assignments =
            parse_generic_assignment_specs("exit-1|-;client-1|exit-1").expect("assignments");
        let err = issue_assignment_bundle_artifacts(
            &[21u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
            assignments.as_slice(),
            300,
        )
        .expect_err("a capability-less exit must not provide remote exit");
        assert!(
            err.contains("lacks exit_server capability"),
            "unexpected refusal message: {err}"
        );
    }

    /// Differential: every NODES_SPEC the cross-network scenario builders emit
    /// (direct, relay chain, and the failback roam alias re-spell) must parse
    /// with the REAL guest-side issuer parser, and exactly the exit entry may
    /// carry the `exit_server` capability override. This is the end-to-end pin
    /// for katana-xnet-1 root cause A: builder (provisioning.rs) and consumer
    /// (this parser) agree on the fourth field.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn scenario_node_specs_parse_with_real_issuer_parser() {
        use crate::vm_lab::orchestrator::stage::cross_network::scenario::provisioning::{
            EXIT_NODE_CAPABILITIES, NodeSpec, nodes_spec,
        };
        use rustynet_control::roles::RoleCapability;

        const EXIT_PUB: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const ENTRY_PUB: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        const CLIENT_PUB: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

        let exit_at = |address: &str| {
            NodeSpec::new("katana-exit-1-bootstrap", address, 51820, EXIT_PUB)
                .expect("exit spec")
                .with_capabilities(&EXIT_NODE_CAPABILITIES)
        };
        let entry = || {
            NodeSpec::new(
                "katana-entry-1-bootstrap",
                "192.168.122.57",
                51820,
                ENTRY_PUB,
            )
            .expect("entry spec")
        };
        let client = || {
            NodeSpec::new(
                "katana-client-1-bootstrap",
                "192.168.122.45",
                51820,
                CLIENT_PUB,
            )
            .expect("client spec")
        };

        let topologies = [
            (
                "direct",
                nodes_spec(&[exit_at("192.168.123.222"), client()]).expect("direct spec"),
                2,
            ),
            (
                "relay chain",
                nodes_spec(&[exit_at("192.168.123.222"), entry(), client()])
                    .expect("relay chain spec"),
                3,
            ),
            (
                "roam alias",
                nodes_spec(&[exit_at("10.10.0.7"), entry(), client()]).expect("roam spec"),
                3,
            ),
        ];

        for (name, spec, expected_len) in topologies {
            let nodes = parse_generic_nodes(&spec)
                .unwrap_or_else(|err| panic!("{name} spec must parse with the real parser: {err}"));
            assert_eq!(nodes.len(), expected_len, "{name}: entry count");

            let exit_entry = nodes
                .iter()
                .find(|node| node.node_id == "katana-exit-1-bootstrap")
                .expect("exit entry");
            assert_eq!(
                exit_entry.capabilities.as_deref(),
                Some(&[RoleCapability::Anchor, RoleCapability::ExitServer][..]),
                "{name}: exit entry must carry exactly anchor and exit_server"
            );
            for other in nodes
                .iter()
                .filter(|node| node.node_id != "katana-exit-1-bootstrap")
            {
                assert_eq!(
                    other.capabilities, None,
                    "{name}: non-exit entry {} must keep the default",
                    other.node_id
                );
            }
        }
    }

    /// katana-xnet-14/-16/-37: the client's bundle names the RELAY as its
    /// `exit_node`, so the relay must clear the same exit-provider check the
    /// final exit does. Spelled without the capability, the guest issuer
    /// refuses with `exit node katana-entry-1-bootstrap lacks exit_server
    /// capability` and the stage fails all eleven checks during issuance. Both
    /// exit providers are enforced as `admin`, which additionally requires
    /// `anchor` at runtime. End-to-end pin: the real guest parser and the real
    /// issuer must accept this `NODES_SPEC` and sign all three bundles.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn relay_chain_node_specs_issue_with_both_exit_providers() {
        use crate::vm_lab::orchestrator::stage::cross_network::scenario::provisioning::{
            NodeSpec, nodes_spec,
        };
        use crate::vm_lab::orchestrator::stage::cross_network::scenario::relay_remote_exit::{
            CHAIN_EXIT_NODE_CAPABILITIES, CHAIN_RELAY_NODE_CAPABILITIES,
        };
        use rustynet_control::roles::RoleCapability;

        let rendered = nodes_spec(&[
            NodeSpec::new(
                "katana-exit-1-bootstrap",
                "192.168.123.222",
                51820,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .expect("exit spec")
            .with_capabilities(&CHAIN_EXIT_NODE_CAPABILITIES),
            NodeSpec::new(
                "katana-entry-1-bootstrap",
                "192.168.122.57",
                51820,
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            )
            .expect("relay spec")
            .with_capabilities(&CHAIN_RELAY_NODE_CAPABILITIES),
            NodeSpec::new(
                "katana-client-1-bootstrap",
                "192.168.122.45",
                51820,
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            )
            .expect("client spec"),
        ])
        .expect("nodes spec");
        let nodes = parse_generic_nodes(&rendered)
            .expect("relay chain nodes spec must parse with the parser");

        let relay_capabilities = nodes
            .iter()
            .find(|node| node.node_id == "katana-entry-1-bootstrap")
            .and_then(|node| node.capabilities.as_deref())
            .expect("the relay is an exit provider and must carry its capabilities");
        assert_eq!(
            relay_capabilities,
            &CHAIN_RELAY_NODE_CAPABILITIES[..],
            "the relay must carry exactly anchor, client and exit_server"
        );
        assert!(
            relay_capabilities.contains(&RoleCapability::ExitServer),
            "the client's bundle names the relay as its exit node"
        );

        let allow_pairs = parse_generic_allow_specs(concat!(
            "katana-client-1-bootstrap|katana-entry-1-bootstrap;",
            "katana-entry-1-bootstrap|katana-client-1-bootstrap;",
            "katana-client-1-bootstrap|katana-exit-1-bootstrap;",
            "katana-exit-1-bootstrap|katana-client-1-bootstrap;",
            "katana-entry-1-bootstrap|katana-exit-1-bootstrap;",
            "katana-exit-1-bootstrap|katana-entry-1-bootstrap",
        ))
        .expect("allow pairs");
        let assignments = parse_generic_assignment_specs(concat!(
            "katana-exit-1-bootstrap|-;",
            "katana-entry-1-bootstrap|katana-exit-1-bootstrap;",
            "katana-client-1-bootstrap|katana-entry-1-bootstrap",
        ))
        .expect("assignments");

        let (_assignment_pub, bundles) = issue_assignment_bundle_artifacts(
            &[21u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
            assignments.as_slice(),
            300,
        )
        .expect("both exit providers carry exit_server, so the chain must issue");
        assert_eq!(bundles.len(), 3, "one bundle per chain node");
    }

    #[test]
    fn generic_traversal_bundle_artifacts_issue_pair_and_aggregate_outputs() {
        let nodes = parse_generic_nodes(
            "exit-1|192.168.64.22:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;\
client-1|192.168.64.24:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
        )
        .expect("nodes should parse");
        let allow_pairs =
            parse_generic_allow_specs("client-1|exit-1;exit-1|client-1").expect("allow pairs");

        let artifacts = issue_traversal_bundle_artifacts(
            &[22u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
            120,
            &BTreeMap::new(),
            None,
        )
        .expect("traversal artifacts should issue");

        assert!(!artifacts.verifier_key_hex.is_empty());
        assert_eq!(artifacts.pair_bundles.len(), 2);
        let nonces = artifacts
            .pair_bundles
            .iter()
            .filter_map(|bundle| {
                bundle
                    .wire
                    .lines()
                    .find_map(|line| line.strip_prefix("nonce="))
            })
            .collect::<std::collections::BTreeSet<_>>();
        let generated_at_values = artifacts
            .pair_bundles
            .iter()
            .filter_map(|bundle| {
                bundle
                    .wire
                    .lines()
                    .find_map(|line| line.strip_prefix("generated_at_unix="))
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(nonces.len(), 1);
        assert_eq!(generated_at_values.len(), 1);
        assert!(
            artifacts.pair_bundles[0]
                .wire
                .contains("source_node_id=client-1")
        );
        assert!(
            artifacts.pair_bundles[0]
                .wire
                .contains("target_node_id=exit-1")
        );
        assert!(artifacts.pair_bundles[0].wire.contains("candidate_count=1"));
        assert!(!artifacts.pair_bundles[0].wire.contains("type=relay"));
        assert!(
            artifacts
                .aggregate_bundles
                .get("client-1")
                .expect("client aggregate")
                .contains("candidate.0.addr=192.168.64.22")
        );
        let client_aggregate = artifacts
            .aggregate_bundles
            .get("client-1")
            .expect("client aggregate");
        let exit_aggregate = artifacts
            .aggregate_bundles
            .get("exit-1")
            .expect("exit aggregate");
        assert!(exit_aggregate.contains("candidate.0.addr=192.168.64.24"));
        assert!(client_aggregate.contains("type=traversal_coordination"));
        assert!(exit_aggregate.contains("type=traversal_coordination"));
        assert_eq!(
            client_aggregate
                .matches("type=traversal_coordination")
                .count(),
            1
        );
        assert_eq!(
            exit_aggregate
                .matches("type=traversal_coordination")
                .count(),
            1
        );
        assert!(client_aggregate.contains("node_a=client-1"));
        assert!(client_aggregate.contains("node_b=exit-1"));
        assert!(client_aggregate.contains("probe_start_unix="));
        assert!(client_aggregate.contains("session_id="));
    }

    #[test]
    fn generic_assignment_bundle_artifacts_reject_hostname_endpoints() {
        let nodes = parse_generic_nodes(
            "exit-1|debian-headless-1:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f|anchor,exit_server;\
client-1|debian-headless-2:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100|client",
        )
        .expect("nodes should parse");
        let allow_pairs =
            parse_generic_allow_specs("client-1|exit-1;exit-1|client-1").expect("allow pairs");
        let assignments =
            parse_generic_assignment_specs("exit-1|-;client-1|exit-1").expect("assignments");

        let err = issue_assignment_bundle_artifacts(
            &[21u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
            assignments.as_slice(),
            300,
        )
        .expect_err("hostname endpoints must fail closed");

        assert!(err.contains("requested node endpoint is invalid"));
    }

    #[test]
    fn generic_traversal_bundle_artifacts_reject_hostname_endpoints() {
        let nodes = parse_generic_nodes(
            "exit-1|debian-headless-1:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;\
client-1|debian-headless-2:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
        )
        .expect("nodes should parse");
        let allow_pairs =
            parse_generic_allow_specs("client-1|exit-1;exit-1|client-1").expect("allow pairs");

        let err = issue_traversal_bundle_artifacts(
            &[22u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
            120,
            &BTreeMap::new(),
            None,
        )
        .expect_err("hostname traversal endpoints must fail closed");

        assert!(err.contains("candidate endpoint is invalid"));
    }

    /// A peer must receive the host candidate AND, when known, the
    /// server-reflexive one -- with host ranked higher.
    ///
    /// Regression pin for the same-site failure measured live: with only the
    /// reflexive address in the bundle, two nodes behind the SAME NAT had to
    /// reach each other via their shared public address, which needs NAT
    /// hairpinning that the lab NAT does not implement. That pair saw 100%
    /// loss while every cross-site pair worked. Ranking host above srflx is
    /// what lets a same-site pair use the LAN address and a remote pair fall
    /// through to the reflexive one.
    #[test]
    fn traversal_candidates_rank_host_above_server_reflexive() {
        let candidates = super::traversal_candidates_for_target(
            "192.168.64.10:51820",
            Some(&"51.186.254.100:39235".to_owned()),
            None,
        );
        assert_eq!(candidates.len(), 2, "both candidates must be offered");

        assert_eq!(candidates[0].endpoint, "192.168.64.10:51820");
        assert!(matches!(
            candidates[0].candidate_type,
            super::EndpointHintCandidateType::Host
        ));
        assert_eq!(candidates[1].endpoint, "51.186.254.100:39235");
        assert!(matches!(
            candidates[1].candidate_type,
            super::EndpointHintCandidateType::ServerReflexive
        ));
        assert!(
            candidates[0].priority > candidates[1].priority,
            "host must outrank server-reflexive so a same-site pair does not require \
             NAT hairpinning"
        );

        // No reflexive address known: unchanged from the previous behaviour.
        let host_only = super::traversal_candidates_for_target("192.168.64.10:51820", None, None);
        assert_eq!(host_only.len(), 1);

        // A reflexive address equal to the host address must not be duplicated:
        // the control plane rejects duplicate endpoints in one bundle, and on a
        // publicly-addressed node the two legitimately coincide.
        let coincident = super::traversal_candidates_for_target(
            "203.0.113.7:51820",
            Some(&"203.0.113.7:51820".to_owned()),
            None,
        );
        assert_eq!(
            coincident.len(),
            1,
            "a reflexive candidate identical to the host address must be dropped"
        );
    }

    /// The candidate emitter exactly as it existed before RELAY_SPEC support
    /// (DESIGN-XNET-RELAY S2). The golden tests below pin the new emitter's
    /// absent-relay output to this function's output, so a RELAY_SPEC-less env
    /// file must produce byte-identical bundles after the change.
    fn golden_pre_relay_candidates(
        host_endpoint: &str,
        srflx_endpoint: Option<&String>,
    ) -> Vec<super::EndpointHintCandidate> {
        let mut candidates = vec![super::EndpointHintCandidate {
            candidate_type: super::EndpointHintCandidateType::Host,
            endpoint: host_endpoint.to_owned(),
            relay_id: None,
            priority: 900,
        }];
        if let Some(srflx) = srflx_endpoint.filter(|value| value.as_str() != host_endpoint) {
            candidates.push(super::EndpointHintCandidate {
                candidate_type: super::EndpointHintCandidateType::ServerReflexive,
                endpoint: srflx.clone(),
                relay_id: None,
                priority: 800,
            });
        }
        candidates
    }

    #[test]
    fn parse_relay_spec_validates_node_label_and_endpoint() {
        let endpoints = BTreeMap::from([
            ("node-a".to_owned(), "192.168.64.4:51820".to_owned()),
            ("node-b".to_owned(), "192.168.121.26:51820".to_owned()),
        ]);

        let parsed =
            super::parse_relay_spec(" node-a | relay-local | 198.18.64.5:4500 ", &endpoints)
                .expect("well-formed single-entry spec should parse")
                .expect("spec named a relay");
        assert_eq!(parsed.node_id, "node-a");
        assert_eq!(parsed.relay_label, "relay-local");
        assert_eq!(parsed.endpoint, "198.18.64.5:4500");

        // Absent/empty is the documented "no relay candidate" case.
        assert!(
            super::parse_relay_spec("", &endpoints)
                .expect("empty spec is valid")
                .is_none()
        );

        // Unknown node: hard error, never a skip.
        let err = super::parse_relay_spec("node-z|relay-local|198.18.64.5:4500", &endpoints)
            .expect_err("unknown node must fail closed");
        assert!(err.contains("missing in NODES_SPEC"), "got: {err}");

        // Wrong field count: hard error. Two fields fail the shape check; a
        // fourth field lands in the endpoint slot and fails the ip:port check.
        let err = super::parse_relay_spec("node-a|198.18.64.5:4500", &endpoints)
            .expect_err("two-field entry must fail closed");
        assert!(err.contains("node_id|relay_label|ip:port"), "got: {err}");
        let err = super::parse_relay_spec("node-a|relay-local|198.18.64.5:4500|extra", &endpoints)
            .expect_err("four-field entry must fail closed");
        assert!(err.contains("numeric ip:port"), "got: {err}");

        // Hostname endpoint: hard error, same discipline as SRFLX_SPEC.
        let err = super::parse_relay_spec("node-a|relay-local|relay.example.test:4500", &endpoints)
            .expect_err("hostname endpoint must fail closed");
        assert!(err.contains("numeric ip:port"), "got: {err}");

        // Missing port: hard error.
        let err = super::parse_relay_spec("node-a|relay-local|198.18.64.5", &endpoints)
            .expect_err("endpoint without port must fail closed");
        assert!(err.contains("numeric ip:port"), "got: {err}");

        // Invalid relay labels: hard error at mint time (empty, and the
        // canonical relay id bound is 16 ASCII bytes).
        let err = super::parse_relay_spec("node-a||198.18.64.5:4500", &endpoints)
            .expect_err("empty relay label must fail closed");
        assert!(err.contains("relay label"), "got: {err}");
        let err = super::parse_relay_spec(
            "node-a|way-too-long-relay-label|198.18.64.5:4500",
            &endpoints,
        )
        .expect_err("over-long relay label must fail closed");
        assert!(err.contains("relay label"), "got: {err}");

        // Two DIFFERENT nodes: hard error (a bundle carries one relay). The
        // message must name what actually happened — it must NOT claim the
        // second node was listed more than once (review note L5).
        let err = super::parse_relay_spec(
            "node-a|relay-local|198.18.64.5:4500;node-b|relay-two|198.18.64.6:4500",
            &endpoints,
        )
        .expect_err("multiple entries must fail closed");
        assert!(err.contains("must name exactly one relay"), "got: {err}");
        assert!(
            err.contains("node-b") && err.contains("node-a"),
            "got: {err}"
        );
        assert!(!err.contains("more than once"), "got: {err}");
    }

    #[test]
    fn parse_relay_spec_still_names_a_true_duplicate_more_than_once() {
        let endpoints = BTreeMap::from([("node-a".to_owned(), "198.18.64.5:51820".to_owned())]);
        let err = super::parse_relay_spec(
            "node-a|relay-local|198.18.64.5:4500;node-a|relay-local|198.18.64.5:4500",
            &endpoints,
        )
        .expect_err("a repeated node must fail closed");
        assert!(
            err.contains("lists node node-a more than once"),
            "got: {err}"
        );
    }

    /// DESIGN-XNET-RELAY S2 golden: with the relay emission ABSENT, the new
    /// emitter's candidate list equals the pre-change emitter's list field for
    /// field, and the resulting signed bundles are byte-identical on the wire.
    #[test]
    fn traversal_candidates_absent_relay_matches_pre_relay_emission_golden() {
        let cases: Vec<(&str, Option<&str>)> = vec![
            ("192.168.64.10:51820", None),
            ("192.168.64.10:51820", Some("51.186.254.100:39235")),
            ("203.0.113.7:51820", Some("203.0.113.7:51820")),
        ];
        for (host, srflx) in cases {
            let srflx_owned = srflx.map(str::to_owned);
            let golden = golden_pre_relay_candidates(host, srflx_owned.as_ref());
            let actual = super::traversal_candidates_for_target(host, srflx_owned.as_ref(), None);
            assert_eq!(
                actual, golden,
                "absent relay must reproduce the pre-relay candidate list for {host}"
            );
        }

        // Byte identity through the real signer: same generated_at and nonce,
        // same ttl, candidates from golden vs the new emitter with no relay --
        // the wire bytes must be exactly equal.
        let nodes = super::parse_generic_nodes(
            "exit-1|192.168.64.22:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;\
client-1|192.168.64.24:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
        )
        .expect("nodes should parse");
        let allow_pairs = super::parse_generic_allow_specs("client-1|exit-1").expect("pairs");
        let core = super::control_plane_core_from_generic_specs(
            &[22u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
        )
        .expect("core");
        let generated_at_unix: u64 = 1_700_000_000;
        let nonce = super::traversal_nonce(generated_at_unix, 0);
        let build_wire = |candidates: Vec<super::EndpointHintCandidate>| -> String {
            let bundle = core
                .signed_endpoint_hint_bundle(super::EndpointHintBundleRequest {
                    source_node_id: "client-1".to_owned(),
                    target_node_id: "exit-1".to_owned(),
                    generated_at_unix,
                    ttl_secs: 120,
                    nonce,
                    candidates,
                })
                .expect("bundle should sign");
            super::ControlPlaneCore::signed_endpoint_hint_bundle_to_wire(&bundle)
        };
        let srflx = "51.186.254.100:39235".to_owned();
        let golden_wire = build_wire(golden_pre_relay_candidates(
            "192.168.64.22:51820",
            Some(&srflx),
        ));
        let actual_wire = build_wire(super::traversal_candidates_for_target(
            "192.168.64.22:51820",
            Some(&srflx),
            None,
        ));
        assert_eq!(
            golden_wire.as_bytes(),
            actual_wire.as_bytes(),
            "RELAY_SPEC absent must leave bundle bytes untouched"
        );
        assert!(golden_wire.contains("candidate_count=2"));
        assert!(!golden_wire.contains("type=relay"));
    }

    /// DESIGN-XNET-RELAY S2: with an emission present every bundle carries a
    /// relay candidate at the LOWEST priority, labeled with the relay id.
    #[test]
    fn traversal_candidates_relay_emission_appends_lowest_priority_relay_candidate() {
        let relay = super::RelayCandidateEmission {
            node_id: "relay".to_owned(),
            relay_label: "relay-local".to_owned(),
            endpoint: "198.18.64.5:4500".to_owned(),
        };
        let srflx = "51.186.254.100:39235".to_owned();
        let candidates = super::traversal_candidates_for_target(
            "192.168.64.10:51820",
            Some(&srflx),
            Some(&relay),
        );

        assert_eq!(candidates.len(), 3, "host, srflx and relay must be offered");
        assert!(matches!(
            candidates[0].candidate_type,
            super::EndpointHintCandidateType::Host
        ));
        assert_eq!(candidates[0].priority, 900);
        assert_eq!(candidates[0].relay_id, None);
        assert!(matches!(
            candidates[1].candidate_type,
            super::EndpointHintCandidateType::ServerReflexive
        ));
        assert_eq!(candidates[1].priority, 800);
        assert_eq!(candidates[1].relay_id, None);
        assert!(matches!(
            candidates[2].candidate_type,
            super::EndpointHintCandidateType::Relay
        ));
        assert_eq!(candidates[2].endpoint, "198.18.64.5:4500");
        assert_eq!(candidates[2].relay_id.as_deref(), Some("relay-local"));
        assert_eq!(candidates[2].priority, 700);
        assert!(
            candidates[0].priority > candidates[1].priority
                && candidates[1].priority > candidates[2].priority,
            "relay is the last resort: strictly below host and srflx"
        );

        // No srflx known: host then relay, still in that order.
        let host_relay =
            super::traversal_candidates_for_target("192.168.64.10:51820", None, Some(&relay));
        assert_eq!(host_relay.len(), 2);
        assert!(matches!(
            host_relay[1].candidate_type,
            super::EndpointHintCandidateType::Relay
        ));
    }

    /// End-to-end mint: RELAY_SPEC present puts `type=relay` and the relay id
    /// into every pair bundle, and changes the wire bytes.
    #[test]
    fn traversal_bundle_artifacts_include_relay_candidate_when_spec_present() {
        let nodes = super::parse_generic_nodes(
            "exit-1|192.168.64.22:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;\
client-1|192.168.64.24:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
        )
        .expect("nodes should parse");
        let allow_pairs =
            super::parse_generic_allow_specs("client-1|exit-1;exit-1|client-1").expect("pairs");
        let relay = super::RelayCandidateEmission {
            node_id: "relay".to_owned(),
            relay_label: "relay-local".to_owned(),
            endpoint: "198.18.64.5:4500".to_owned(),
        };

        let with_relay = super::issue_traversal_bundle_artifacts(
            &[22u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
            120,
            &BTreeMap::new(),
            Some(&relay),
        )
        .expect("traversal artifacts should issue");
        let without_relay = super::issue_traversal_bundle_artifacts(
            &[23u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
            120,
            &BTreeMap::new(),
            None,
        )
        .expect("traversal artifacts should issue");

        for bundle in &with_relay.pair_bundles {
            assert!(bundle.wire.contains("type=relay"), "got: {}", bundle.wire);
            assert!(bundle.wire.contains("candidate_count=2"));
            assert!(bundle.wire.contains("candidate.1.relay_id=relay-local"));
            assert!(bundle.wire.contains("candidate.1.addr=198.18.64.5"));
            assert_eq!(bundle.wire.matches("type=relay").count(), 1);
        }
        for bundle in &without_relay.pair_bundles {
            assert!(!bundle.wire.contains("type=relay"));
        }
        assert_ne!(
            with_relay.pair_bundles[0].wire, without_relay.pair_bundles[0].wire,
            "a relay emission must change the bundle bytes"
        );
    }

    /// katana-xnet-1280: the relay host (entry) received bundles whose peer
    /// candidates named its OWN transport address, so the daemon pinned a bypass
    /// route to a `local` address and went FailClosed. Bundles sourced at the
    /// relay node must carry no relay candidate; every other source keeps it.
    #[test]
    fn traversal_bundles_sourced_at_the_relay_node_omit_the_relay_candidate() {
        let nodes = super::parse_generic_nodes(
            "exit-1|192.168.64.22:51820|000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;\
relay-1|192.168.64.23:51820|0f0e0d0c0b0a09080706050403020100000102030405060708090a0b0c0d0e0f;\
client-1|192.168.64.24:51820|1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
        )
        .expect("nodes should parse");
        let allow_pairs = super::parse_generic_allow_specs(
            "client-1|relay-1;relay-1|client-1;client-1|exit-1;exit-1|client-1;relay-1|exit-1;exit-1|relay-1",
        )
        .expect("pairs");
        let relay = super::RelayCandidateEmission {
            node_id: "relay-1".to_owned(),
            relay_label: "relay-local".to_owned(),
            endpoint: "198.18.64.5:4500".to_owned(),
        };
        let issued = super::issue_traversal_bundle_artifacts(
            &[22u8; 32],
            nodes.as_slice(),
            allow_pairs.as_slice(),
            120,
            &BTreeMap::new(),
            Some(&relay),
        )
        .expect("traversal artifacts should issue");
        assert_eq!(issued.pair_bundles.len(), 6);
        for bundle in &issued.pair_bundles {
            let has_relay = bundle.wire.contains("type=relay");
            if bundle.source_node_id == "relay-1" {
                assert!(
                    !has_relay && bundle.wire.contains("candidate_count=1"),
                    "relay-sourced bundle must not name the relay itself: {}",
                    bundle.wire
                );
            } else {
                assert!(
                    has_relay && bundle.wire.contains("candidate.1.addr=198.18.64.5"),
                    "non-relay source must keep the relay candidate: {}",
                    bundle.wire
                );
            }
        }
    }

    #[test]
    fn parse_srflx_spec_validates_nodes_and_endpoints() {
        let endpoints = BTreeMap::from([
            ("node-a".to_owned(), "192.168.64.4:51820".to_owned()),
            ("node-b".to_owned(), "192.168.121.26:51820".to_owned()),
        ]);

        let parsed = super::parse_srflx_spec(
            "node-a|203.0.113.7:41338; node-b|198.51.100.3:15782",
            &endpoints,
        )
        .expect("well-formed spec should parse");
        assert_eq!(
            parsed.get("node-a").map(String::as_str),
            Some("203.0.113.7:41338")
        );
        assert_eq!(
            parsed.get("node-b").map(String::as_str),
            Some("198.51.100.3:15782")
        );

        // Absent/empty is the documented "host candidates only" case.
        assert!(
            super::parse_srflx_spec("", &endpoints)
                .expect("empty spec is valid")
                .is_empty()
        );

        // Every rejection below is a hard error rather than a skip: silently
        // dropping a reflexive candidate yields a bundle that looks complete
        // while leaving remote peers unable to connect.
        for (bad, why) in [
            ("node-a=203.0.113.7:41338", "missing the | separator"),
            ("ghost|203.0.113.7:41338", "node absent from NODES_SPEC"),
            (
                "node-a|stun.example.com:3478",
                "hostname rather than ip:port",
            ),
            ("node-a|203.0.113.7", "missing port"),
            (
                "node-a|203.0.113.7:41338;node-a|198.51.100.3:1",
                "duplicate node",
            ),
        ] {
            assert!(
                super::parse_srflx_spec(bad, &endpoints).is_err(),
                "must reject {why}: {bad:?}"
            );
        }
    }

    #[test]
    fn e2e_backend_mode_value_parser_accepts_windows_wireguard_nt() {
        assert_eq!(
            super::parse_e2e_backend_mode_value("windows-wireguard-nt").unwrap(),
            Some("windows-wireguard-nt")
        );
    }

    #[test]
    fn e2e_backend_mode_value_parser_rejects_unknown_backend() {
        assert!(super::parse_e2e_backend_mode_value("unknown-backend").is_err());
    }

    #[test]
    fn e2e_backend_mode_value_parser_accepts_all_known_linux_macos_backends() {
        for backend in &[
            "linux-wireguard",
            "linux-wireguard-userspace-shared",
            "macos-wireguard",
            "macos-wireguard-userspace-shared",
        ] {
            assert!(
                super::parse_e2e_backend_mode_value(backend).is_ok(),
                "backend {backend} should be accepted"
            );
        }
    }

    #[test]
    fn e2e_backend_mode_value_parser_returns_none_for_empty() {
        assert_eq!(super::parse_e2e_backend_mode_value("").unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn membership_workspace_create_is_atomic_and_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let parent = tempfile::tempdir().expect("tempdir");
        let work_dir = super::create_membership_workspace_dir_atomic(parent.path())
            .expect("workspace should be created");
        assert!(
            work_dir.starts_with(parent.path()),
            "workspace must stay under reviewed parent"
        );
        let mode = std::fs::symlink_metadata(&work_dir)
            .expect("workspace metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "workspace must be created mode 0700");
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_dir_atomic_rejects_existing_symlink_leaf() {
        let parent = tempfile::tempdir().expect("tempdir");
        let attacker_target = tempfile::tempdir().expect("target");
        let symlink_leaf = parent.path().join("rustynet-membership-update.symlink");
        std::os::unix::fs::symlink(attacker_target.path(), &symlink_leaf).expect("symlink");

        let err = super::create_owner_only_dir_atomic(&symlink_leaf)
            .expect_err("mkdir must fail on existing symlink leaf");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::AlreadyExists,
            "atomic mkdir must not follow or chmod attacker-controlled symlink"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn install_windows_service_returns_error_on_non_windows() {
        let err = super::execute_ops_install_windows_service()
            .expect_err("must fail on non-Windows hosts");
        assert!(
            err.contains("only supported on Windows"),
            "unexpected error: {err}"
        );
    }

    /// The signtool resolver is duplicated verbatim in the daemon installer and
    /// the relay installer, because each script is SCP'd to the guest on its own
    /// and cannot dot-source a shared file. Nothing but this test stops the two
    /// copies drifting apart.
    ///
    /// Byte-equality here is not tidiness — the two copies reach a guest by
    /// *different delivery mechanisms*, so drift would surface asymmetrically and
    /// silently:
    /// * The daemon installer is `include_str!`-embedded into this binary
    ///   (`vm_lab/orchestrator/adapter/windows_install.rs`, and separately
    ///   `install/live_windows.rs` for the shipped installer), so a change to it
    ///   propagates only when the binary is REBUILT. A stale binary hides it.
    /// * The relay installer is resolved from the source root at run time, so a
    ///   change to it propagates when the guest's source tree is RE-SYNCED. A
    ///   stale guest tree hides it.
    ///
    /// One fix can therefore be live while the other is not, with no error
    /// anywhere — which is precisely the kind of invariant that rots unnoticed
    /// without a test asserting it.
    ///
    /// The failure it prevents: someone adds an `ARM` branch, reorders the
    /// architecture table, or changes the SDK-version filter in ONE installer and
    /// misses the other. The daemon and the relay would then be signed by
    /// different signtool binaries — or one would resolve an image that cannot
    /// execute — and nothing would catch it until a live run failed on a guest of
    /// the wrong architecture. The change this pins is the one that decides
    /// *which binary signs artifacts*, so per §4 it needs a verification method
    /// and not just a comment asking for the invariant to hold.

    #[test]
    fn windows_installers_share_one_signtool_resolver() {
        const BEGIN: &str = "# --- BEGIN shared signtool resolver";
        const END: &str = "# --- END shared signtool resolver";

        let scripts_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crate manifest should live under crates/rustynet-cli")
            .join("scripts/bootstrap/windows");

        let extract = |name: &str| -> String {
            let body = std::fs::read_to_string(scripts_dir.join(name))
                .unwrap_or_else(|err| panic!("{name} should be readable: {err}"));
            let start = body
                .find(BEGIN)
                .unwrap_or_else(|| panic!("{name} must carry the shared signtool resolver marker"));
            let end = body
                .find(END)
                .unwrap_or_else(|| panic!("{name} must carry the resolver END marker"));
            assert!(end > start, "{name}: resolver END marker precedes BEGIN");
            // Normalise line endings only — the region must otherwise match byte
            // for byte, so a reordered architecture table cannot slip through.
            body[start..end].replace("\r\n", "\n")
        };

        let daemon = extract("Install-RustyNetWindowsService.ps1");
        let relay = extract("Install-RustyNetWindowsRelayService.ps1");
        assert_eq!(
            daemon, relay,
            "the signtool resolver must stay byte-identical between the daemon and \
             relay installers; they are signed by the same tool and drift here means \
             one role silently gets a different (possibly unrunnable) signtool"
        );

        // Guard the properties the resolver exists to hold, so a same-in-both-copies
        // regression is still caught.
        for expected in [
            // x86 is the universally-runnable fallback and must appear in every
            // branch; dropping it is what would make omitting non-runnable
            // architectures unsafe.
            "'ARM64' { return @('arm64', 'x64', 'x86') }",
            "'AMD64' { return @('x64', 'x86') }",
            "'x86'   { return @('x86') }",
            // Unknown architecture must fail closed, not guess x64.
            "unsupported processor architecture for signtool selection",
            // Native architecture wins over the emulated report.
            "$env:PROCESSOR_ARCHITEW6432",
            // SDK directories are version-filtered and ordered numerically.
            r"^10\.\d+\.\d+\.\d+$",
            "[version]$_.Name",
        ] {
            assert!(
                daemon.contains(expected),
                "shared signtool resolver lost a required property: {expected}"
            );
        }
        // arm64 must NOT be reachable on an x64 host: that exact ordering bug
        // failed bootstrap_hosts on windows-x86-1.
        assert!(
            !daemon.contains("'AMD64' { return @('arm64'"),
            "an x64 host must never prefer the arm64 signtool"
        );
    }

    /// Mask PowerShell comments and quoted strings with spaces, preserving every
    /// byte offset, so that a brace scan over the result sees only braces that
    /// actually delimit blocks.
    ///
    /// Offsets are preserved deliberately: needles are located in the RAW text
    /// (where `'Root', 'LocalMachine'` survives) while block boundaries are
    /// computed on the MASKED text, and the two are compared directly. Without
    /// masking, a `{` inside a message string would corrupt the depth count and
    /// the enclosure assertions would be measuring nothing.
    fn ps_mask_strings_and_comments(src: &str) -> String {
        ps_mask(src, true)
    }

    /// Blank comments but KEEP string contents.
    ///
    /// Needed because the operations that write a trusted root store name it as
    /// a string argument — `X509Store('Root', 'LocalMachine')`,
    /// `Cert:\LocalMachine\Root` — so searching the fully masked text for them
    /// finds nothing. Searching the raw text instead finds the prose in the
    /// comments that explain the hazard, of which the daemon script has six. This
    /// is the only view that distinguishes "the script does this" from "the
    /// script talks about this".
    fn ps_mask_comments_only(src: &str) -> String {
        ps_mask(src, false)
    }

    fn ps_mask(src: &str, mask_strings: bool) -> String {
        #[derive(Clone, Copy, PartialEq)]
        enum State {
            Code,
            Single,
            Double,
            Line,
            Block,
        }
        let bytes = src.as_bytes();
        let mut out = bytes.to_vec();
        let mut state = State::Code;
        let mut index = 0usize;
        while index < bytes.len() {
            let byte = bytes[index];
            match state {
                State::Code => {
                    // A backtick escapes the next character in CODE too, not only
                    // inside a double-quoted string: `Write-Host x`"y` passes a
                    // literal quote and parses clean. Without consuming the
                    // escaped byte the scanner would treat that `"` as opening a
                    // string and invert string/code parity for the rest of the
                    // file.
                    if byte == b'`' && index + 1 < bytes.len() {
                        index += 2;
                        continue;
                    }
                    if byte == b'<' && bytes.get(index + 1) == Some(&b'#') {
                        out[index] = b' ';
                        out[index + 1] = b' ';
                        state = State::Block;
                        index += 2;
                        continue;
                    }
                    match byte {
                        b'#' => {
                            out[index] = b' ';
                            state = State::Line;
                        }
                        b'\'' => {
                            if mask_strings {
                                out[index] = b' ';
                            }
                            state = State::Single;
                        }
                        b'"' => {
                            if mask_strings {
                                out[index] = b' ';
                            }
                            state = State::Double;
                        }
                        _ => {}
                    }
                }
                State::Line => {
                    if byte == b'\n' {
                        state = State::Code;
                    } else {
                        out[index] = b' ';
                    }
                }
                State::Block => {
                    if byte == b'#' && bytes.get(index + 1) == Some(&b'>') {
                        out[index] = b' ';
                        out[index + 1] = b' ';
                        state = State::Code;
                        index += 2;
                        continue;
                    }
                    if byte != b'\n' {
                        out[index] = b' ';
                    }
                }
                State::Single => {
                    if mask_strings {
                        out[index] = b' ';
                    }
                    if byte == b'\'' {
                        state = State::Code;
                    }
                }
                State::Double => {
                    if mask_strings {
                        out[index] = b' ';
                    }
                    // A backtick escapes the next character, including a quote,
                    // so it must not be read as the string terminator.
                    if byte == b'`' && index + 1 < bytes.len() {
                        if mask_strings {
                            out[index + 1] = b' ';
                        }
                        index += 2;
                        continue;
                    }
                    if byte == b'"' {
                        state = State::Code;
                    }
                }
            }
            index += 1;
        }
        String::from_utf8(out).expect("masking only ever writes ASCII spaces")
    }

    /// Every operation these installers could use to write a machine-wide
    /// trusted root, as a pattern CLASS rather than the two literal spellings
    /// that happen to be in the file today. Deleting one space from
    /// `X509Store('Root', 'LocalMachine')` walked past the previous needle while
    /// still adding a root CA; so would `certutil -addstore Root`,
    /// `Import-Certificate -CertStoreLocation Cert:\LocalMachine\Root`, or
    /// `[X509Store]::new('Root','LocalMachine')`.
    const ROOT_STORE_WRITERS: &[&str] = &[
        "New-SelfSignedCertificate",
        "X509Store(",
        "X509Store]::new(",
        r"LocalMachine\Root",
        "certutil",
        "Import-Certificate",
    ];

    /// Byte offsets of every assignment to a variable whose name begins with
    /// `stem`, including scope-qualified forms and `Set-Variable`.
    ///
    /// Identifier-based on purpose. The first version of this check was
    /// `contains("$NoSelfSignedCodeSigning =")` — a `$`-prefixed substring with
    /// one hardcoded space — and every one of
    /// `$script:NoSelfSignedCodeSigning = $false` (the `:` breaks the `$` match),
    /// `$NoSelfSignedCodeSigning=$false` (no space) and
    /// `Set-Variable -Name NoSelfSignedCodeSigning -Value $false` neuters the
    /// gate while walking straight past it. The `$script:`-qualified form is the
    /// dangerous one: at script scope it IS the parameter variable, and it reads
    /// like a harmless refactor.
    fn ps_assignments_to(masked: &str, stem: &str) -> Vec<usize> {
        let bytes = masked.as_bytes();
        let is_word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
        let mut hits = Vec::new();

        for (at, _) in masked.match_indices(stem) {
            // `Set-Variable [-Name] <stem>` on the same line assigns without `=`.
            let set_variable = masked[..at]
                .rfind("Set-Variable")
                .is_some_and(|sv| !masked[sv..at].contains('\n'));
            if set_variable {
                hits.push(at);
                continue;
            }

            // Walk back over an optional `scope:` qualifier to find the sigil.
            let mut start = at;
            while start > 0 && is_word(bytes[start - 1]) {
                start -= 1;
            }
            if start > 0 && bytes[start - 1] == b':' {
                let mut scope = start - 1;
                while scope > 0 && is_word(bytes[scope - 1]) {
                    scope -= 1;
                }
                start = scope;
            }
            if start == 0 || bytes[start - 1] != b'$' {
                continue;
            }

            // Skip the rest of the identifier and any spaces, then require a
            // single `=` — `-eq` and `==` are comparisons, not assignments.
            let mut end = at + stem.len();
            while end < bytes.len() && is_word(bytes[end]) {
                end += 1;
            }
            while end < bytes.len() && (bytes[end] == b' ' || bytes[end] == b'\t') {
                end += 1;
            }
            if bytes.get(end) == Some(&b'=') && bytes.get(end + 1) != Some(&b'=') {
                hits.push(at);
            }
        }
        hits
    }

    /// Byte offset of the `}` matching the `{` at `open`.
    fn ps_block_end(masked: &str, open: usize) -> usize {
        let bytes = masked.as_bytes();
        assert_eq!(
            bytes[open], b'{',
            "ps_block_end must be given the offset of an opening brace"
        );
        let mut depth = 0usize;
        for (offset, byte) in bytes.iter().enumerate().skip(open) {
            match byte {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return offset;
                    }
                }
                _ => {}
            }
        }
        panic!("unbalanced braces from offset {open}");
    }

    /// QH-28. Certificate minting must be ENCLOSED by the opt-out gate, in both
    /// installers, and only the shipped caller may opt out.
    ///
    /// Both scripts mint a per-host code-signing certificate and add it to
    /// `LocalMachine\Root` — a new trusted root CA that makes anything signed by
    /// that key trusted for every purpose and every user until removed by hand.
    ///
    /// Both are reachable from the SHIPPED binary. The daemon script is
    /// `include_str!`-embedded into `install/live_windows.rs`. The relay script
    /// is NOT reached by `ops install-windows-relay-service` — that verb is
    /// `#[cfg(feature = "vm-lab")]` and absent from release builds — but by
    /// `role set`, which is ungated: `execute_role_plan` → `execute_role_action`
    /// → `DeployRelayService` → `execute_platform_relay_service_action`. That
    /// path passes `RelaySelfSignedCodeSigning::Disallow`; the vm-lab verb, which
    /// only ever runs against disposable guests, passes `Allow`.
    ///
    /// Asserts ENCLOSURE, not ordering, because ordering does not imply
    /// reachability. Two mutations defeated the ordering form of this test while
    /// keeping it green: moving the daemon arm's closing brace up so the whole
    /// mint sat at top level, and deleting the `return` from the relay guard so
    /// it logged "disabled; no certificate minted" and then minted anyway. So
    /// this slices the gated region by brace matching and requires the mint and
    /// the root-store write to appear ONLY inside it — an upper bound as well as
    /// a lower one — and requires the relay guard to actually return.
    #[test]
    fn certificate_minting_is_enclosed_by_the_optout_gate_in_both_installers() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crate manifest should live under crates/rustynet-cli");

        // Daemon installer: the mint sits inside the `} else {` arm of the gate.
        let daemon = std::fs::read_to_string(
            root.join("scripts/bootstrap/windows/Install-RustyNetWindowsService.ps1"),
        )
        .expect("daemon installer should be readable");
        let daemon_masked = ps_mask_strings_and_comments(&daemon);
        assert!(
            daemon.contains("[switch]$NoSelfSignedCodeSigning"),
            "daemon installer must expose the opt-out"
        );
        let gate_open = daemon_masked
            .find("if ($NoSelfSignedCodeSigning) {")
            .expect("daemon installer must gate on the switch");
        // Brace-match the `if` arm and require the `else` to open at ITS close,
        // rather than searching forward for the next `} else {`. The file has
        // thirteen others, so the forward search could measure a mutation
        // against whichever one happened to come next instead of against the
        // real arm — it would still go red here, but by luck of layout.
        let if_open = gate_open
            + daemon_masked[gate_open..]
                .find('{')
                .expect("the gate must open a block");
        let if_close = ps_block_end(&daemon_masked, if_open);
        assert!(
            daemon_masked[if_close..].starts_with("} else {"),
            "the signing arm must be the `else` of the gate's own `if`, not a \
             later block that happens to follow it"
        );
        let arm_open = if_close + "} else ".len();
        let arm_close = ps_block_end(&daemon_masked, arm_open);

        // Enclosure is only meaningful if the tested variable still holds what
        // the parameter bound. Assigning to it between the param block and the
        // gate neuters the gate while leaving the mint textually inside the arm.
        let daemon_assignments: Vec<usize> =
            ps_assignments_to(&daemon_masked, "NoSelfSignedCodeSigning")
                .into_iter()
                .filter(|at| *at < gate_open)
                .collect();
        assert!(
            daemon_assignments.is_empty(),
            "nothing may assign to $NoSelfSignedCodeSigning before the gate reads \
             it — found {daemon_assignments:?}"
        );

        // Comments explain the root-store hazard in prose, so search a view that
        // keeps string contents (the store is named by string argument) but drops
        // comments — otherwise the daemon's six mentions of the store in its own
        // commentary would be indistinguishable from six writes.
        let daemon_code = ps_mask_comments_only(&daemon);
        assert_eq!(
            daemon_code.matches("New-SelfSignedCertificate").count(),
            1,
            "daemon installer must mint exactly once"
        );
        for needle in ROOT_STORE_WRITERS {
            for (at, _) in daemon_code.match_indices(needle) {
                assert!(
                    at > arm_open && at < arm_close,
                    "{needle} must live INSIDE the gated signing arm and nowhere \
                     else (found at {at}; arm spans {arm_open}..{arm_close})"
                );
            }
        }

        // Relay installer: an early return at the top of the signing function,
        // which covers every call site. The guard is only a guard if it returns.
        let relay = std::fs::read_to_string(
            root.join("scripts/bootstrap/windows/Install-RustyNetWindowsRelayService.ps1"),
        )
        .expect("relay installer should be readable");
        let relay_masked = ps_mask_strings_and_comments(&relay);
        assert!(
            relay.contains("[switch]$NoSelfSignedCodeSigning"),
            "the relay installer mints and trusts a cert too, and is reachable \
             from the shipped binary via `role set`"
        );
        // The relay needs the SAME two-sided bound as the daemon. An earlier
        // version asserted only `mint > guard_close`, which rules out the mint
        // sitting in the first 255 lines and nothing else: hoisting the mint and
        // the root-store write to unconditional top-level code left exactly one
        // occurrence of each, both after the guard, guard still returning — and
        // the test stayed green while every relay install wrote a root CA.
        let function_marker = relay_masked
            .find("function Sign-RelayBinaryForAuthenticode {")
            .expect("the relay signing function must exist");
        let body_open = function_marker
            + relay_masked[function_marker..]
                .find('{')
                .expect("the signing function must open a body");
        let body_close = ps_block_end(&relay_masked, body_open);

        let guard_marker = relay_masked
            .find("if ($script:NoSelfSignedCodeSigningRequested) {")
            .expect("relay signing must be gated");
        assert!(
            guard_marker > body_open && guard_marker < body_close,
            "the guard must live inside the signing function, not beside it"
        );
        let guard_open = guard_marker
            + relay_masked[guard_marker..]
                .find('{')
                .expect("the relay guard must open a block");
        let guard_close = ps_block_end(&relay_masked, guard_open);
        // A STATEMENT-level `return`, not a substring: `$returnedEarly = $true`
        // contains "return" and returns from nothing, which restores the exact
        // "logs 'no certificate minted', then mints" behaviour the guard exists
        // to prevent.
        // The guard's LAST statement must be the return. Merely containing a line
        // that reads `return` is not enough: `if ($false) { return }` satisfies
        // that while returning from nothing, so the script logs "no certificate
        // minted" and then mints — byte-for-byte the behaviour this guard exists
        // to prevent.
        let guard_last_statement = relay_masked[guard_open + 1..guard_close]
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty())
            .unwrap_or("");
        assert_eq!(
            guard_last_statement, "return",
            "the relay guard's last statement must be a bare `return`, so that \
             nothing in the guard can be reached and fall through to the mint \
             (guard spans {guard_open}..{guard_close})"
        );

        // The relay binds the switch into a script-scoped variable so the signing
        // function can see it regardless of call scope. That binding is the whole
        // wiring: set its right-hand side to `$false` and the switch is inert,
        // every shipped `role set` writes a root CA, and nothing else in this
        // test notices. So it must be the ONLY assignment, and it must bind the
        // parameter.
        let relay_assignments = ps_assignments_to(&relay_masked, "NoSelfSignedCodeSigning");
        assert_eq!(
            relay_assignments.len(),
            1,
            "the relay must assign to the signing flag exactly once, at its \
             binding — found {relay_assignments:?}"
        );
        assert!(
            relay.contains(
                "$script:NoSelfSignedCodeSigningRequested = [bool]$NoSelfSignedCodeSigning"
            ),
            "the relay's script-scoped flag must be bound from the parameter, or \
             the -NoSelfSignedCodeSigning switch controls nothing"
        );

        let relay_code = ps_mask_comments_only(&relay);
        assert_eq!(
            relay_code.matches("New-SelfSignedCertificate").count(),
            1,
            "relay installer must mint exactly once"
        );
        for needle in ROOT_STORE_WRITERS {
            for (at, _) in relay_code.match_indices(needle) {
                assert!(
                    at > guard_close && at < body_close,
                    "{needle} must sit after the guard returns AND inside the \
                     guarded signing function — hoisting it to top level makes \
                     every install mint (found at {at}; guard closes at \
                     {guard_close}, function body spans {body_open}..{body_close})"
                );
            }
        }

        // The relay's protection now rests on one enum argument at one call
        // site, so pin that call site. Flipping `role set` to `Allow` restores
        // the original defect on the only shipped path, and nothing else in the
        // suite reads that argument.
        let main_rs =
            std::fs::read_to_string(root.join("crates/rustynet-cli/src/main.rs")).expect("main.rs");
        let shipped_fn = main_rs
            .find("fn execute_platform_relay_service_action")
            .expect("the shipped role-set relay path must exist");
        let shipped_body = &main_rs[shipped_fn..];
        let shipped_end = shipped_body
            .find("\n}\n")
            .expect("that function must terminate");
        let shipped_body = &shipped_body[..shipped_end];
        assert!(
            shipped_body.contains("RelaySelfSignedCodeSigning::Disallow"),
            "the shipped `role set` relay path must pass Disallow"
        );
        assert!(
            !shipped_body.contains("RelaySelfSignedCodeSigning::Allow"),
            "the shipped `role set` relay path must never pass Allow"
        );
        // The literal grep above escapes an import alias (`use
        // RelaySelfSignedCodeSigning as Signing;` + `Signing::Allow`) — the
        // Allow path returns under a spelling the needle cannot see while the
        // Disallow pin stays satisfied. Strip every Disallow mention; no bare
        // Allow spelling may remain anywhere on the shipped path.
        let without_disallow = shipped_body.replace("Disallow", "");
        assert!(
            !without_disallow.contains("Allow"),
            "the shipped `role set` relay path must never name the Allow signing \
             policy under ANY spelling (import aliases included) — Allow mints a \
             root CA on operator hosts"
        );
        // The two body-scoped rules above audit only the shipped function's
        // TEXT. An indirection defined OUTSIDE it — a module-level constant
        // bound to the minting variant and referenced from the body by name —
        // leaves this body spelling-free while the shipped path still reaches
        // that policy (proven by mutation: such a tree passes both rules above
        // AND the raw grep). Pin a crate-wide census instead: exactly TWO
        // sanctioned mentions of the variant path may exist under
        // rustynet-cli/src — the vm-lab-only lab verb call site in main.rs, and
        // THIS test's own raw needle above. The needle here is assembled at
        // runtime so this assertion does not count itself.
        let variant_path = ["SelfSignedCode", "Signing::Allow"].concat();
        let mut census = 0;
        let src_root = root.join("crates/rustynet-cli/src");
        let mut stack = vec![src_root];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("cli src tree readable") {
                let entry = entry.expect("cli src entries readable");
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                    let text = std::fs::read_to_string(&path)
                        .unwrap_or_else(|err| panic!("{} readable: {err}", path.display()));
                    census += text.matches(variant_path.as_str()).count();
                    // The census needle names the variant by FULL PATH only. An
                    // import alias (`use RelaySelfSignedCodeSigning as X;` +
                    // `X::Allow`) reaches the same variant under a spelling the
                    // census cannot see and the shipped-body rules never scan.
                    // Ban the alias import itself; comment lines are exempt
                    // because the rationale comment quotes the shape.
                    // ` as ` is assembled from fragments: a verbatim literal
                    // here sits on the SAME scanned line as the enum name once
                    // rustfmt joins the assert, and the rule would fire on its
                    // own source (proven when the first draft went red on this
                    // file at line 8548 right after cargo fmt).
                    let alias_needle = format!(" {} ", "as");
                    for (line_no, line) in text.lines().enumerate() {
                        let trimmed = line.trim_start();
                        if trimmed.starts_with("//") {
                            continue;
                        }
                        assert!(
                            !(line.contains("RelaySelfSignedCodeSigning")
                                && line.contains(alias_needle.as_str())),
                            "{}:{} imports RelaySelfSignedCodeSigning under an \
                             alias; aliased spellings evade the variant-path \
                             census and could route the shipped path to the \
                             minting policy unreviewed",
                            path.display(),
                            line_no + 1
                        );
                    }
                }
            }
        }
        assert_eq!(
            census, 2,
            "the Allow signing-policy variant must be named at exactly two \
             crate-local sites (the vm-lab install verb in main.rs and this \
             test's own needle); any further mention is an out-of-body \
             indirection that can route the SHIPPED relay path to the minting \
             policy"
        );
        // `Allow` itself is `#[cfg(feature = "vm-lab")]`, so a release build
        // cannot name it and the compiler — not this test — is what stops a
        // shipped caller from minting. This asserts that gate is still there,
        // because deleting it is silent under `--all-features`.
        let ops_rs = std::fs::read_to_string(root.join("crates/rustynet-cli/src/ops_e2e.rs"))
            .expect("ops_e2e.rs should be readable");
        let enum_open = ops_rs
            .find("pub enum RelaySelfSignedCodeSigning {")
            .expect("the signing-policy enum must exist");
        let allow_decl = enum_open
            + ops_rs[enum_open..]
                .find("    Allow,")
                .expect("the Allow variant must exist");
        assert!(
            ops_rs[enum_open..allow_decl].contains("#[cfg(feature = \"vm-lab\")]"),
            "the Allow variant must stay behind a vm-lab cfg gate, so a release \
             build cannot name it"
        );

        // Only the shipped installer opts out. No lab caller may.
        let shipped =
            std::fs::read_to_string(root.join("crates/rustynet-cli/src/install/live_windows.rs"))
                .expect("shipped installer should be readable");
        assert!(
            shipped.contains("-NoSelfSignedCodeSigning"),
            "the shipped installer must opt out of minting a root CA"
        );
        let lab = std::fs::read_to_string(
            root.join("crates/rustynet-cli/src/vm_lab/orchestrator/adapter/windows_install.rs"),
        )
        .expect("lab adapter should be readable");
        assert!(
            !lab.contains("NoSelfSignedCodeSigning"),
            "the lab installs self-built unsigned binaries and must KEEP signing"
        );
    }

    /// The installer must refuse to reach `rustynetd` without `wg.exe`, and must
    /// refuse BEFORE the first invocation rather than after.
    ///
    /// `rustynetd key init` is not dataplane-free: it shells out to `wg genkey`
    /// and `wg pubkey` (`key_material.rs`), so it resolves the wg binary and
    /// fails without it. Resolution is per-command, not at startup — `rustynetd
    /// --help` runs fine on a host with no WireGuard, which is why the absence
    /// stays invisible until this point. On windows-x86-1 in run
    /// winnat-20260727T095740Z it surfaced as `wg binary canonicalization failed`
    /// roughly 400 lines after the last successful step.
    ///
    /// Three things are asserted, and each covers a way the gate has already been
    /// got wrong:
    ///
    /// 1. ORDERING. A gate after the first invocation is decorative — the run has
    ///    already failed there with the message this exists to replace.
    /// 2. SCOPE. Byte-offset ordering alone is satisfied by a gate hoisted into a
    ///    function that is never called, which parses clean and leaves the install
    ///    completely unchecked. Brace depth pins it to top-level script scope.
    /// 3. PREDICATE. The gate must resolve wg.exe the way rustynetd does —
    ///    `RUSTYNET_WG_BINARY_PATH` then the canonical path, never PATH. An
    ///    earlier version fell back to `Get-Command wg.exe`, which passes on a
    ///    host whose only wg.exe is on PATH and then fails at `key init` anyway,
    ///    after telling the operator wg was found.
    #[test]
    fn windows_installer_requires_wg_binary_before_invoking_rustynetd() {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crate manifest should live under crates/rustynet-cli")
            .join("scripts/bootstrap/windows/Install-RustyNetWindowsService.ps1");
        let body = std::fs::read_to_string(&script)
            .unwrap_or_else(|err| panic!("installer should be readable: {err}"))
            .replace("\r\n", "\n");

        let gate = body
            .find("Set-InstallProgressStep 'require-wireguard-wg-binary'")
            .expect("installer must gate on the wg binary before using rustynetd");
        // Match the INVOCATION, not the prose: `key init` also appears in comments
        // above the gate, so searching for it compares the wrong offsets.
        let first_rustynetd_use = body
            .find("Invoke-RustyNetNativeCommand -Path $daemonDest")
            .expect("installer must still invoke the daemon for the rekey");
        assert!(
            gate < first_rustynetd_use,
            "the wg-binary gate must PRECEDE the first rustynetd invocation, or it \
             fires after the failure it exists to replace: gate at {gate}, first \
             use at {first_rustynetd_use}"
        );

        // The gate must execute. A block hoisted into an uncalled function keeps
        // its byte offset and parses clean, so ordering alone does not pin this.
        // Line comments are stripped first: a comment carrying an unbalanced
        // brace (a JSON fragment in a NOTE, say) parses clean but would red this
        // assertion. The file has no `<#` block comments, so splitting on `#`
        // suffices.
        let scanned: String = body[..gate]
            .lines()
            .map(|line| line.split('#').next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        let depth = scanned.chars().fold(0i32, |depth, ch| match ch {
            '{' => depth + 1,
            '}' => depth - 1,
            _ => depth,
        });
        assert_eq!(
            depth, 0,
            "the gate must run at top-level script scope; at brace depth {depth} it \
             sits inside a block that may never execute"
        );

        // The predicate must match rustynetd's resolver, in both directions.
        // Scoped to the RESOLVER BODY, not the whole file: the rationale comment
        // above the function names the rejected `Get-Command` fallback in order
        // to explain why it is wrong, and a file-wide assertion matches that
        // explanation and fails on its own documentation.
        const RESOLVER: &str = "function Get-RustyNetWgBinaryPath {";
        let resolver_start = body
            .find(RESOLVER)
            .expect("installer must define the wg resolver")
            + RESOLVER.len();
        let mut depth = 1i32;
        let mut resolver_end = resolver_start;
        for (offset, ch) in body[resolver_start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                resolver_end = resolver_start + offset;
                break;
            }
        }
        assert!(
            resolver_end > resolver_start,
            "the wg resolver function must be brace-balanced"
        );
        let resolver = &body[resolver_start..resolver_end];

        assert!(
            resolver.contains("$env:RUSTYNET_WG_BINARY_PATH"),
            "the resolver must honour RUSTYNET_WG_BINARY_PATH; the lab adapter sets \
             it immediately before `key init`, so ignoring it refuses working \
             installs: {resolver}"
        );
        assert!(
            resolver.contains(r"'C:\Program Files\WireGuard\wg.exe'"),
            "the resolver must fall back to the canonical path rustynetd defaults \
             to: {resolver}"
        );
        assert!(
            !resolver.contains("Get-Command"),
            "the resolver must NOT search PATH: rustynetd never does, so a \
             PATH-only wg.exe would pass this gate and then fail at key init \
             anyway, after telling the operator wg was found: {resolver}"
        );

        // And it must FAIL, not annotate.
        let gate_region = &body[gate..first_rustynetd_use];
        assert!(
            gate_region.contains("throw"),
            "a missing wg.exe must fail the install, not add a note: {gate_region}"
        );
        assert!(
            gate_region.contains("Install WireGuard for"),
            "the failure must tell the operator what to do: {gate_region}"
        );
        // The resolver being PATH-free is not enough: a fallback re-added at the
        // CALL SITE restores the original defect with the resolver untouched.
        assert!(
            !gate_region.contains("Get-Command"),
            "the gate must not re-add a PATH fallback beside the call either: \
             {gate_region}"
        );
        // And it must not advertise RUSTYNET_WG_BINARY_PATH as a REMEDY. The
        // Windows dataplane backend is built from compile-time constants and
        // never reads it, so following that advice yields a green install whose
        // service cannot bring up a tunnel.
        assert!(
            !gate_region.contains("or set RUSTYNET_WG_BINARY_PATH"),
            "the remediation must not point at a variable the dataplane ignores: \
             {gate_region}"
        );
    }

    #[test]
    fn windows_relay_service_install_script_contains_hardening_gates() {
        let script_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crate manifest should live under crates/rustynet-cli")
            .join("scripts/bootstrap/windows/Install-RustyNetWindowsRelayService.ps1");
        let body = std::fs::read_to_string(script_path)
            .expect("Windows relay service install script should exist");
        for expected in [
            "Test-ReviewedRelayServiceName",
            "C:\\ProgramData\\RustyNet\\relay",
            "RUSTYNET_RELAY_ARGS_JSON",
            "Ensure-ServiceSidTypeUnrestricted",
            "Set-RelayServiceFailureActions",
            "windows-service-hardening-check",
            "Repair-RelayBinaryAcl",
            "Repair-RelayRuntimeAcl",
            "ServiceReadOnly",
            "Sign-RelayBinaryForAuthenticode",
            "signtool.exe",
            "New-SelfSignedCertificate",
            "Set-RelayDatapathFirewallRule",
            "New-NetFirewallRule",
            "-RequireLoopback",
            "relay health bind port must not equal",
            "UTF8Encoding($false)",
        ] {
            assert!(
                body.contains(expected),
                "relay service install script missing hardening gate: {expected}"
            );
        }
        assert!(
            !body.contains("Invoke-Expression"),
            "relay service install script must not use Invoke-Expression"
        );
    }

    #[test]
    fn windows_relay_installer_defaults_datapath_to_loopback_and_opens_firewall_only_for_explicit_non_loopback_binds()
     {
        let script_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crate manifest should live under crates/rustynet-cli")
            .join("scripts/bootstrap/windows/Install-RustyNetWindowsRelayService.ps1");
        let body = std::fs::read_to_string(script_path)
            .expect("Windows relay service install script should exist");
        // RSA-0084: the datapath bind defaults to loopback. The previous
        // 0.0.0.0 default exposed the relay on every interface with no
        // firewall rule anywhere in the script.
        assert!(
            body.contains("[string]$Bind = '127.0.0.1:4600'"),
            "the relay datapath must default to loopback (RSA-0084)"
        );
        assert!(
            !body.contains("0.0.0.0:4600"),
            "no default or fallback may bind the datapath to every interface"
        );
        // The health bind keeps its loopback default.
        assert!(
            body.contains("[string]$HealthBind = '127.0.0.1:9100'"),
            "the health bind must keep its loopback default"
        );
        // A non-loopback bind opens exactly one inbound rule under a FIXED
        // name, scoped to the exact protocol + port + local address, so
        // re-running the installer is idempotent instead of accumulating
        // rules.
        assert!(
            body.contains("New-NetFirewallRule"),
            "a non-loopback bind must open an explicit inbound firewall rule (RSA-0084)"
        );
        assert!(
            body.contains("'RustyNetRelay-Datapath-Inbound-UDP'"),
            "the firewall rule must have a fixed name so re-running is idempotent"
        );
        assert!(
            body.contains("Set-RelayDatapathFirewallRule -Bind $Bind"),
            "the firewall step must run from the install flow, not merely exist"
        );
        // Loopback binds open nothing: the loopback decision must precede
        // rule creation inside the helper.
        let fn_start = body
            .find("function Set-RelayDatapathFirewallRule")
            .expect("the firewall helper must exist");
        let loopback_check = body[fn_start..]
            .find("IsLoopback")
            .expect("the helper must decide on loopback-ness");
        let rule_create = body[fn_start..]
            .find("New-NetFirewallRule")
            .expect("the helper must create the rule for non-loopback binds");
        assert!(
            loopback_check < rule_create,
            "loopback binds must be decided BEFORE any rule is created"
        );
        for scoped in [
            "-Protocol UDP",
            "-LocalPort $bindPort",
            "-LocalAddress $bindAddress",
        ] {
            assert!(
                body[fn_start..].contains(scoped),
                "the firewall rule must be scoped by {scoped}"
            );
        }
    }

    #[test]
    fn windows_relay_installer_opens_scoped_session_port_range_rule_for_non_loopback_binds() {
        let script_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crate manifest should live under crates/rustynet-cli")
            .join("scripts/bootstrap/windows/Install-RustyNetWindowsRelayService.ps1");
        let body = std::fs::read_to_string(script_path)
            .expect("Windows relay service install script should exist");
        // RSA-0084 follow-up: a non-loopback relay binds per-session UDP
        // sockets across --port-range on the bind address (rustynet-relay
        // default 50_000..59_999, crates/rustynet-relay/src/main.rs), so the
        // control-port rule alone leaves the data path closed under a
        // default-deny inbound policy. The installer must therefore open a
        // SECOND scoped rule for exactly the configured range on exactly the
        // bind address.
        assert!(
            body.contains("[string]$PortRange = '50000-59999'"),
            "the installer's default port range must match the relay default \
             (50_000..59_999 in crates/rustynet-relay/src/main.rs)"
        );
        // One source of truth: the same $PortRange goes to the relay args and
        // to the firewall step, so rule and relay cannot disagree.
        assert!(
            body.contains("'--port-range', $PortRange,"),
            "the relay service args must carry the configured port range explicitly"
        );
        assert!(
            body.contains("Set-RelayDatapathFirewallRule -Bind $Bind -PortRange $PortRange"),
            "the firewall step must receive the port range so the rule matches \
             the relay's session sockets"
        );
        let fn_start = body
            .find("function Set-RelayDatapathFirewallRule")
            .expect("the firewall helper must exist");
        let helper = &body[fn_start..];
        let loopback_check = helper
            .find("IsLoopback")
            .expect("the helper must decide on loopback-ness");
        let rule_creates: Vec<usize> = helper
            .match_indices("New-NetFirewallRule")
            .map(|(at, _)| at)
            .collect();
        assert!(
            rule_creates.len() == 2,
            "a non-loopback bind opens exactly two rules (control port + \
             session range); found {}",
            rule_creates.len()
        );
        // Loopback path creates none: the early return must sit before the
        // first rule creation.
        assert!(
            loopback_check < rule_creates[0],
            "loopback binds must be decided BEFORE any rule is created"
        );
        assert!(
            helper[loopback_check..rule_creates[0]].contains("return"),
            "loopback binds must RETURN before any rule is created, not merely \
             be inspected first"
        );
        // Order: the control-port rule is created first, the session range
        // second (each rule name precedes its own creation).
        let control_rule = helper
            .find("'RustyNetRelay-Datapath-Inbound-UDP'")
            .expect("the control-port rule name must exist");
        let range_rule = helper
            .find("'RustyNetRelay-Datapath-Range-Inbound-UDP'")
            .expect("the session range rule name must exist");
        let control_create = helper[control_rule..]
            .find("New-NetFirewallRule")
            .expect("the control-port rule must be created")
            + control_rule;
        let range_create = helper[range_rule..]
            .find("New-NetFirewallRule")
            .expect("the session range rule must be created")
            + range_rule;
        assert!(
            control_create < range_create,
            "the control-port rule must be created before the session range rule"
        );
        // Idempotent like the control rule: fixed name, remove-then-add.
        assert!(
            helper.contains("Remove-NetFirewallRule -Name $portRangeName"),
            "the session range rule must be replaced on re-run, not accumulated"
        );
        // Scoped exactly: UDP, the configured range verbatim, the bind
        // address only — inside the range rule's creation block.
        let range_scope_end = helper[range_create..]
            .find("Write-Host")
            .expect("the session range rule creation must be reported")
            + range_create;
        let range_region = &helper[range_create..range_scope_end];
        for scoped in [
            "-Protocol UDP",
            "-LocalPort $PortRange",
            "-LocalAddress $bindAddress",
        ] {
            assert!(
                range_region.contains(scoped),
                "the session range rule must be scoped by {scoped}"
            );
        }
    }

    #[test]
    fn windows_relay_service_uninstall_script_preserves_security_state() {
        let script_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crate manifest should live under crates/rustynet-cli")
            .join("scripts/bootstrap/windows/Uninstall-RustyNetWindowsRelayService.ps1");
        let body = std::fs::read_to_string(script_path)
            .expect("Windows relay service uninstall script should exist");
        for expected in [
            "Test-ReviewedRelayServiceName",
            "C:\\Program Files\\RustyNet",
            "C:\\ProgramData\\RustyNet\\relay",
            "Stop-Service",
            "sc.exe",
            "delete",
            "rustynet-relay.exe",
            "relay.env",
            "preserved_artifacts",
            "relay-verifier.key",
            "relay-replay.nonces",
        ] {
            assert!(
                body.contains(expected),
                "relay service uninstall script missing lifecycle gate: {expected}"
            );
        }
        assert!(
            !body.contains("Remove-Item -Recurse"),
            "relay service uninstall script must not recursively delete relay state"
        );
        assert!(
            !body.contains("Invoke-Expression"),
            "relay service uninstall script must not use Invoke-Expression"
        );
    }

    #[test]
    fn windows_relay_uninstall_script_removes_datapath_firewall_rules() {
        let script_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crate manifest should live under crates/rustynet-cli")
            .join("scripts/bootstrap/windows/Uninstall-RustyNetWindowsRelayService.ps1");
        let body = std::fs::read_to_string(script_path)
            .expect("Windows relay service uninstall script should exist");
        // RSA-0084 follow-up: the relay installer opens TWO fixed-name
        // inbound firewall rules for a non-loopback bind (control port +
        // per-session port range, Install-RustyNetWindowsRelayService.ps1
        // Set-RelayDatapathFirewallRule). A firewall ALLOW rule that outlives
        // the service it was scoped to is teardown residue; the uninstaller
        // must remove both by their fixed names.
        assert!(
            body.contains("$relayFirewallRuleNames = @("),
            "the installer's fixed rule names must be listed in one array consumed \
             by removal and verification"
        );
        for rule_name in [
            "'RustyNetRelay-Datapath-Inbound-UDP'",
            "'RustyNetRelay-Datapath-Range-Inbound-UDP'",
        ] {
            assert!(
                body.contains(rule_name),
                "uninstaller must name the installer's fixed firewall rule {rule_name}"
            );
        }
        // Absence-tolerant removal: each removal is guarded by a
        // SilentlyContinue presence probe, so a re-run (or an install whose
        // loopback bind never opened rules) still succeeds.
        assert!(
            body.contains("Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue"),
            "each rule removal must be guarded by a tolerate-absence presence probe"
        );
        assert!(
            body.contains("Remove-NetFirewallRule -Name $Name -ErrorAction Stop"),
            "an actual removal failure must throw into the uninstall trap (fail-closed)"
        );
        // Fail-closed verification, mirroring the existing service/binary/env
        // 'verify-removed' checks: a rule that survives uninstall fails it.
        assert!(
            body.contains("firewall rule remains after uninstall"),
            "uninstaller must verify the datapath rules are gone, like the \
             service/binary/env checks"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn install_windows_relay_service_returns_error_on_non_windows() {
        let err = super::execute_ops_install_windows_relay_service(
            super::RelaySelfSignedCodeSigning::Disallow,
        )
        .expect_err("must fail on non-Windows hosts");
        assert!(
            err.contains("only supported on Windows"),
            "unexpected error: {err}"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn uninstall_windows_relay_service_returns_error_on_non_windows() {
        let err = super::execute_ops_uninstall_windows_relay_service()
            .expect_err("must fail on non-Windows hosts");
        assert!(
            err.contains("only supported on Windows"),
            "unexpected error: {err}"
        );
    }
    /// `rustynet` re-invokes itself for several ops subcommands. Resolving
    /// that through PATH fails under `sudo`, which substitutes `secure_path`
    /// from /etc/sudoers for the caller's PATH; the RHEL family's
    /// `secure_path = /sbin:/bin:/usr/sbin:/usr/bin` omits /usr/local/bin,
    /// the install prefix. That made `sudo rustynet ops e2e-enforce-host`
    /// die with "failed to spawn rustynet: No such file or directory" on
    /// Rocky/Fedora while passing on Debian/Ubuntu, whose secure_path
    /// includes /usr/local/bin — so a Debian-only topology could not see it.
    /// Regression: the first cut of this resolver returned `current_exe()`
    /// verbatim and broke the e2e bootstrap on every distro. The bootstrap
    /// installs a fresh binary over /usr/local/bin/rustynet *while running
    /// from it*, after which Linux's /proc/self/exe reads
    /// "/usr/local/bin/rustynet (deleted)" — a literal path that does not
    /// exist — and the spawn died with "failed to spawn /usr/local/bin/
    /// rustynet (deleted): No such file or directory". Whatever this returns
    /// must therefore be a path that actually exists.
    #[test]
    fn self_program_never_returns_a_stale_or_deleted_image_path() {
        let resolved = resolve_self_program(RUSTYNET_SELF).expect("resolve self");
        assert!(
            !resolved.ends_with(" (deleted)"),
            "must not hand a replaced-image path to Command::new: {resolved:?}"
        );
        assert!(
            std::path::Path::new(&resolved).is_file(),
            "the resolved program must exist on disk, got {resolved:?}"
        );
    }

    #[test]
    fn self_program_resolves_to_the_running_binary_not_a_path_lookup() {
        let resolved = resolve_self_program(RUSTYNET_SELF).expect("resolve self");
        assert_ne!(
            resolved, RUSTYNET_SELF,
            "the bare name must not survive: PATH lookup is what breaks under sudo secure_path"
        );
        assert!(
            std::path::Path::new(&resolved).is_absolute(),
            "must resolve to an absolute path, got {resolved:?}"
        );
        let expected = std::env::current_exe().expect("current exe");
        assert_eq!(
            std::path::Path::new(&resolved),
            expected.as_path(),
            "must re-exec the running binary, not any other rustynet on PATH"
        );
    }

    /// The resolver must rewrite ONLY the two rustynet binaries. Every other
    /// spawn in these helpers (`systemctl`, `wg`, ...) is a genuine PATH lookup
    /// and must pass through untouched.
    #[test]
    fn self_program_leaves_other_programs_untouched() {
        for program in ["systemctl", "wg", "ip", "install", "/usr/bin/env"] {
            assert_eq!(
                resolve_self_program(program).expect("resolve"),
                program,
                "only the rustynet binaries are rewritten"
            );
        }
    }

    /// The daemon must resolve to its installed absolute path when that exists.
    ///
    /// Regression pin for a live Rocky 10 bootstrap failure: every spawn site
    /// names `rustynetd` bare, and RHEL/Rocky ship
    /// `secure_path = /sbin:/bin:/usr/sbin:/usr/bin`, which omits
    /// `/usr/local/bin`. Under `sudo` the bare name therefore failed with
    /// `failed to spawn rustynetd: No such file or directory (os error 2)`
    /// while `/usr/local/bin/rustynetd` was present and executable -- an error
    /// that reads like a missing install rather than a PATH policy.
    #[test]
    fn daemon_program_resolves_to_the_installed_path_when_present() {
        let resolved = resolve_self_program(RUSTYNETD_SELF).expect("resolve daemon");
        if std::path::Path::new(RUSTYNETD_INSTALL_PATH).is_file() {
            assert_eq!(
                resolved, RUSTYNETD_INSTALL_PATH,
                "the daemon must resolve to its absolute installed path so the spawn does \
                 not depend on /usr/local/bin being in sudo's secure_path"
            );
        } else {
            // No install on this build host: fall back to the bare name so a
            // host that legitimately keeps the daemon elsewhere on PATH keeps
            // working exactly as before.
            assert_eq!(
                resolved, RUSTYNETD_SELF,
                "with no installed binary the daemon must fall back to a PATH lookup"
            );
        }
    }
}

#[cfg(all(test, not(windows)))]
mod macos_enforce_tests {
    use super::{extract_string_tag, is_valid_utun, plist_env_value, plist_program_arg_value};

    const SAMPLE_PLIST: &str = r#"<plist version="1.0">
<dict>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/rustynetd</string>
        <string>daemon</string>
        <string>--node-id</string>
        <string>client-3</string>
        <string>--node-role</string>
        <string>blind_exit</string>
        <string>--wg-interface</string>
        <string>utun386</string>
        <string>--backend</string>
        <string>macos-wireguard-userspace-shared</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>RUSTYNET_NODE_ROLE</key>
        <string>blind_exit</string>
        <key>RUSTYNET_NETWORK_ID</key>
        <string>rustynet-lab-net</string>
    </dict>
</dict>
</plist>"#;

    #[test]
    fn program_arg_value_reads_the_following_string() {
        assert_eq!(
            plist_program_arg_value(SAMPLE_PLIST, "--wg-interface").as_deref(),
            Some("utun386")
        );
        assert_eq!(
            plist_program_arg_value(SAMPLE_PLIST, "--node-role").as_deref(),
            Some("blind_exit")
        );
        assert_eq!(plist_program_arg_value(SAMPLE_PLIST, "--absent"), None);
    }

    #[test]
    fn env_value_reads_network_id() {
        assert_eq!(
            plist_env_value(SAMPLE_PLIST, "RUSTYNET_NETWORK_ID").as_deref(),
            Some("rustynet-lab-net")
        );
        assert_eq!(plist_env_value(SAMPLE_PLIST, "RUSTYNET_MISSING"), None);
    }

    /// C-STUN (BashOrchestratorRetirementProgram): the embedded macOS install
    /// script must accept and render the STUN endpoint, and the enforce pass
    /// must be able to read it back from an installed plist so the re-render
    /// does not silently drop it.
    #[test]
    fn macos_install_script_supports_traversal_stun_servers() {
        assert!(
            super::MACOS_INSTALL_SERVICE_SCRIPT.contains("--traversal-stun-servers"),
            "the embedded installer must accept --traversal-stun-servers"
        );
        assert!(
            super::MACOS_INSTALL_SERVICE_SCRIPT.contains("TRAVERSAL_STUN_PLIST_FRAGMENT"),
            "the installer must render the STUN endpoint into the plist"
        );
    }

    #[test]
    fn plist_program_arg_value_reads_stun_servers() {
        let plist = "<array>\n<string>--traversal-stun-servers</string>\n<string>192.168.64.1:3478</string>\n</array>";
        assert_eq!(
            plist_program_arg_value(plist, "--traversal-stun-servers").as_deref(),
            Some("192.168.64.1:3478")
        );
    }

    #[test]
    fn extract_string_tag_handles_indentation() {
        assert_eq!(
            extract_string_tag("        <string>utun42</string>").as_deref(),
            Some("utun42")
        );
        assert_eq!(extract_string_tag("        <array>"), None);
    }

    #[test]
    fn is_valid_utun_requires_utun_prefix_and_digits() {
        assert!(is_valid_utun("utun0"));
        assert!(is_valid_utun("utun386"));
        assert!(!is_valid_utun("utun"));
        assert!(!is_valid_utun("en0"));
        assert!(!is_valid_utun("utunX"));
        assert!(!is_valid_utun("rustynet0"));
    }

    /// MAC-D9: the root owner:group string must name the platform's real
    /// gid-0 group — `wheel` on macOS (there is NO group named `root`;
    /// BSD chown rejects `root:root` with "illegal group name") and `root`
    /// on Linux. This pins the platform gate so a future refactor cannot
    /// reintroduce the Linux-only literal on the macOS membership path.
    #[test]
    fn root_owner_group_uses_platform_gid0_group_name() {
        let owner_group = super::root_owner_group();
        assert_eq!(owner_group.split(':').next(), Some("root"));

        #[cfg(target_os = "macos")]
        {
            assert_eq!(owner_group, "root:wheel");
            assert!(!owner_group.ends_with(":root"));
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!(owner_group, "root:root");
        }
    }
}

#[cfg(test)]
mod aq08_6b_differential {
    //! AQ-08 6b part 2 differential harness for the rewritten `ops_e2e`
    //! helpers (`parse_generic_nodes` field extraction, `decode_hex_32`,
    //! `decode_base64`, the nftables token matcher, and the node-row fields).
    //!
    //! `old_*` helpers are verbatim copies of the pre-AQ-08 index-based
    //! logic. The old code could not panic on the covered input space: every
    //! indexed access was guarded by a length check (or `chunks_exact`) in
    //! the same function. `random_nonzero_coordination_bytes` changed its
    //! failure surface from panic to `Err` on OS-RNG failure (fail-closed);
    //! that path cannot be triggered deterministically in-process and is
    //! disclosed as UNVERIFIED in the lane report.

    use super::*;

    fn old_decode_hex_32(value: &str) -> Result<[u8; 32], String> {
        ensure_hex_32("hex", value)?;
        let mut out = [0u8; 32];
        for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
            let hi = decode_hex_nibble(chunk[0]).ok_or_else(|| "invalid hex".to_owned())?;
            let lo = decode_hex_nibble(chunk[1]).ok_or_else(|| "invalid hex".to_owned())?;
            out[index] = (hi << 4) | lo;
        }
        Ok(out)
    }

    fn old_decode_base64(value: &str) -> Result<Vec<u8>, String> {
        const TABLE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut reverse = BTreeMap::new();
        for (index, ch) in TABLE.chars().enumerate() {
            reverse.insert(ch, index as u8);
        }
        let clean = value
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect::<Vec<_>>();
        if clean.is_empty() || clean.len() % 4 != 0 {
            return Err("invalid base64 wireguard public key".to_owned());
        }
        let mut output = Vec::with_capacity(clean.len() / 4 * 3);
        for chunk in clean.chunks(4) {
            let mut sextets = [0u8; 4];
            let mut padding = 0usize;
            for (index, ch) in chunk.iter().enumerate() {
                if *ch == '=' {
                    sextets[index] = 0;
                    padding += 1;
                } else if let Some(value) = reverse.get(ch) {
                    sextets[index] = *value;
                } else {
                    return Err("invalid base64 wireguard public key".to_owned());
                }
            }
            let b0 = (sextets[0] << 2) | (sextets[1] >> 4);
            let b1 = ((sextets[1] & 0x0f) << 4) | (sextets[2] >> 2);
            let b2 = ((sextets[2] & 0x03) << 6) | sextets[3];
            output.push(b0);
            if padding < 2 {
                output.push(b1);
            }
            if padding < 1 {
                output.push(b2);
            }
        }
        Ok(output)
    }

    /// Old NODES_SPEC field extraction: returns the trimmed first three
    /// fields plus the optional fourth (verbatim guard + indexing).
    fn old_nodes_spec_fields(
        trimmed: &str,
    ) -> Result<(String, String, String, Option<String>), String> {
        let parts = trimmed.split('|').collect::<Vec<_>>();
        if parts.len() < 3 {
            return Err(format!(
                "invalid NODES_SPEC entry {trimmed:?}; expected node_id|endpoint|public_key_hex[|...]"
            ));
        }
        let node_id = parts[0].trim();
        let endpoint = parts[1].trim();
        let public_key_hex = parts[2].trim();
        ensure_safe_token("node-id", node_id)?;
        ensure_safe_token("endpoint", endpoint)?;
        ensure_hex_32("node-public-key-hex", public_key_hex)?;
        let capabilities = if parts.len() >= 4 && !parts[3].trim().is_empty() {
            let csv = parts[3].trim();
            let parsed =
                rustynet_control::roles::parse_role_capability_csv(csv).map_err(|err| {
                    format!("invalid capabilities in NODES_SPEC entry {trimmed:?}: {err}")
                })?;
            Some(parsed)
        } else {
            None
        };
        Ok((
            node_id.to_owned(),
            endpoint.to_owned(),
            public_key_hex.to_owned(),
            capabilities.map(|caps| caps.iter().map(|cap| cap.as_str().to_owned()).collect()),
        ))
    }

    /// New NODES_SPEC field extraction mirroring the rewritten
    /// `parse_generic_nodes` body.
    fn new_nodes_spec_fields(
        trimmed: &str,
    ) -> Result<(String, String, String, Option<String>), String> {
        let parts = trimmed.split('|').collect::<Vec<_>>();
        let [node_id, endpoint, public_key_hex, rest @ ..] = parts.as_slice() else {
            return Err(format!(
                "invalid NODES_SPEC entry {trimmed:?}; expected node_id|endpoint|public_key_hex[|...]"
            ));
        };
        let node_id = node_id.trim();
        let endpoint = endpoint.trim();
        let public_key_hex = public_key_hex.trim();
        ensure_safe_token("node-id", node_id)?;
        ensure_safe_token("endpoint", endpoint)?;
        ensure_hex_32("node-public-key-hex", public_key_hex)?;
        let capabilities = match rest.first() {
            Some(csv) if !csv.trim().is_empty() => {
                let csv = csv.trim();
                Some(
                    rustynet_control::roles::parse_role_capability_csv(csv).map_err(|err| {
                        format!("invalid capabilities in NODES_SPEC entry {trimmed:?}: {err}")
                    })?,
                )
            }
            _ => None,
        };
        Ok((
            node_id.to_owned(),
            endpoint.to_owned(),
            public_key_hex.to_owned(),
            capabilities.map(|caps| caps.iter().map(|cap| cap.as_str().to_owned()).collect()),
        ))
    }

    fn old_nft_matches(line: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        for line in line.lines() {
            let tokens = line.split_whitespace().collect::<Vec<_>>();
            if tokens.len() == 3 && tokens[0] == "table" && tokens[2].starts_with("rustynet") {
                found.push((tokens[1].to_owned(), tokens[2].to_owned()));
            }
        }
        found
    }

    fn new_nft_matches(line: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        for line in line.lines() {
            let tokens = line.split_whitespace().collect::<Vec<_>>();
            if let [first_token, table_id, table_name] = tokens.as_slice()
                && *first_token == "table"
                && table_name.starts_with("rustynet")
            {
                found.push(((*table_id).to_owned(), (*table_name).to_owned()));
            }
        }
        found
    }

    #[test]
    fn differential_decode_hex_32_matrix() {
        let inputs: Vec<String> = vec![
            "".to_owned(),
            "00".to_owned(),
            "0011".to_owned(),
            "0g".to_owned(),
            "00".repeat(31) + "0g",
            "00".repeat(31) + "1f",
            format!("  {}  ", "00".repeat(32)),
        ];
        for input in inputs {
            assert_eq!(
                decode_hex_32(&input),
                old_decode_hex_32(&input),
                "divergence for {input:?}"
            );
        }
    }

    #[test]
    fn differential_decode_base64_matrix() {
        let inputs = [
            "",
            "QQ==",
            "QUI=",
            "QUJD",
            "QUJDRA==",
            "AU JD",
            "\tQUJD\n",
            "====",
            "A===",
            "AA==AA==",
            "QUJ",
            "QUJD!",
            "aaaa",
            "++++////",
            "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
        ];
        for input in inputs {
            assert_eq!(
                decode_base64(input),
                old_decode_base64(input),
                "divergence for {input:?}"
            );
        }
    }

    #[test]
    fn differential_nodes_spec_fields() {
        let inputs = [
            "",
            "only",
            "a|b",
            "a|b|c",
            "node-1|10.0.0.1:51820|<64-hex>",
            &format!("node-1|10.0.0.1:51820|{}", "0".repeat(64)),
            &format!(
                "node-1|10.0.0.1:51820|{}|anchor,exit_server",
                "0".repeat(64)
            ),
            &format!("node-1|10.0.0.1:51820|{}|", "0".repeat(64)),
            &format!("node-1|10.0.0.1:51820|{}|bogus_capability", "0".repeat(64)),
            &format!("node id|10.0.0.1:51820|{}", "0".repeat(64)),
            &format!("node-1|bad endpoint|{}", "0".repeat(64)),
            &format!("node-1|10.0.0.1:51820|{}", "0".repeat(63)),
            // Whitespace-padded fields: the old code trimmed each field before
            // validating it (an independent review caught the dropped trim).
            &format!(" node-1 | 10.0.0.1:51820 | {} ", "0".repeat(64)),
            &format!(" |10.0.0.1:51820|{}", "0".repeat(64)),
            &format!("node-1|10.0.0.1:51820| {} |anchor", "0".repeat(64)),
            &format!("\tnode-1\t|10.0.0.1:51820|{}", "0".repeat(64)),
        ];
        for input in inputs {
            assert_eq!(
                new_nodes_spec_fields(input),
                old_nodes_spec_fields(input),
                "divergence for {input:?}"
            );
        }
    }

    #[test]
    fn differential_nft_token_matcher() {
        let inputs = [
            "",
            "table",
            "table inet",
            "table inet rustynet_main",
            "table inet rustynet_main extra",
            "table ip rustynet_fw",
            "table ip other",
            "flush table inet rustynet_main",
            "table inet rustynet_a\ntable inet rustynet_b",
        ];
        for input in inputs {
            assert_eq!(
                new_nft_matches(input),
                old_nft_matches(input),
                "divergence for {input:?}"
            );
        }
    }

    #[test]
    fn differential_random_coordination_bytes_shape() {
        // The rewrite propagates OS-RNG failure as `Err` instead of panicking;
        // on success the value must be non-zero exactly like the old loop.
        for _ in 0..8 {
            let bytes = random_nonzero_coordination_bytes().expect("os randomness available");
            assert!(bytes.iter().any(|value| *value != 0));
        }
    }
}

#[cfg(test)]
mod x102_confirm_irreversible_argv_tests {
    //! X102: the human-facing `membership propose-add` / `propose-set-capabilities`
    //! verbs refuse blind_exit without `--confirm-irreversible`. These internal
    //! lab callers shell out to them with a caller-supplied capability CSV, so
    //! they must append the flag exactly when that CSV holds blind_exit.
    use super::{membership_propose_add_args, membership_propose_set_capabilities_args};

    const FLAG: &str = "--confirm-irreversible";

    fn add(csv: &str) -> Vec<String> {
        membership_propose_add_args("node-x", &"ab".repeat(32), "/w/add.record", csv, "/s", "/l")
    }

    fn set(csv: &str) -> Vec<String> {
        membership_propose_set_capabilities_args("node-x", csv, "/w/set.record", "/s", "/l")
    }

    #[test]
    fn blind_exit_capability_csv_carries_the_confirmation_flag() {
        for csv in [
            "blind_exit,exit_server",
            "blind-exit,exit_server",
            "client,blind_exit,exit_server",
        ] {
            let args = add(csv);
            assert_eq!(
                args.iter().filter(|a| *a == FLAG).count(),
                1,
                "add {csv}: {args:?}"
            );
            let args = set(csv);
            assert_eq!(
                args.iter().filter(|a| *a == FLAG).count(),
                1,
                "set {csv}: {args:?}"
            );
            // A bare flag, last, so the option parser cannot swallow a value.
            assert_eq!(args.last().map(String::as_str), Some(FLAG));
        }
    }

    #[test]
    fn other_capability_csvs_never_get_a_blanket_flag() {
        for csv in [
            "client",
            "client,exit_server",
            "anchor,relay_host,anchor.bundle_pull",
            "",
        ] {
            assert!(!add(csv).iter().any(|a| a == FLAG), "add {csv:?}");
            assert!(!set(csv).iter().any(|a| a == FLAG), "set {csv:?}");
        }
    }

    #[test]
    fn argv_shape_is_otherwise_unchanged() {
        let args = set("client");
        assert_eq!(
            args,
            [
                "membership",
                "propose-set-capabilities",
                "--node-id",
                "node-x",
                "--capabilities",
                "client",
                "--output",
                "/w/set.record",
                "--snapshot",
                "/s",
                "--log",
                "/l",
            ]
        );
        let args = add("client");
        assert_eq!(&args[..2], ["membership", "propose-add"]);
        assert_eq!(args.len(), 16);
    }
}
