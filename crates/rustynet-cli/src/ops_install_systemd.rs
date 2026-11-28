use std::collections::HashMap;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

use crate::env_file::{format_env_assignment, parse_env_value};
use nix::unistd::{Gid, Group, Uid, User, chown};
use rand::{TryRngCore, rngs::OsRng};
use rustynet_dns_zone::canonicalize_dns_zone_name;
use rustynetd::daemon::{
    DEFAULT_DNS_RESOLVER_BIND_ADDR, DEFAULT_DNS_ZONE_BUNDLE_PATH, DEFAULT_DNS_ZONE_MAX_AGE_SECS,
    DEFAULT_DNS_ZONE_NAME, DEFAULT_DNS_ZONE_VERIFIER_KEY_PATH, DEFAULT_DNS_ZONE_WATERMARK_PATH,
    DEFAULT_TRAVERSAL_STUN_GATHER_TIMEOUT_MS, GOSSIP_SIGNING_SECRET_PASSPHRASE_PATH_ENV,
    GOSSIP_SIGNING_SECRET_PATH_ENV,
};

const ENV_DST: &str = "/etc/default/rustynetd";
/// Provenance marker for the `RUSTYNET_EGRESS_INTERFACE` pin written into
/// [`ENV_DST`], recording WHO chose the value: an operator who set the variable
/// explicitly, or this installer deriving it from live routing state.
///
/// The distinction exists because the two want opposite failure behaviour when
/// the pinned interface has since disappeared. A derived pin describes the
/// machine as it was during some earlier install; when the interface it names
/// is gone, the pin is stale data and re-deriving it is the correct repair. An
/// operator pin is a deliberate configuration statement, and silently routing
/// egress somewhere the operator did not ask for is worse than refusing to
/// install — so that case must keep failing loudly.
///
/// The marker is a plain `KEY=VALUE` line so the existing env reader/writer
/// round-trips it with no format change.
pub(crate) const EGRESS_INTERFACE_SOURCE_KEY: &str = "RUSTYNET_EGRESS_INTERFACE_SOURCE";
/// Marker value for a pin an operator set explicitly.
const EGRESS_SOURCE_OPERATOR: &str = "operator";
/// Marker value for a pin this installer derived from live routing state.
pub(crate) const EGRESS_SOURCE_DERIVED: &str = "derived";
const SERVICE_CREDENTIAL_BLOB_PATH: &str = concat!(
    "/etc/rustynet/credentials/",
    "w",
    "g",
    "_key_passphrase.cred"
);
const SERVICE_SIGNING_CREDENTIAL_BLOB_PATH: &str =
    "/etc/rustynet/credentials/signing_key_passphrase.cred";
const RUNTIME_WIREGUARD_PASSPHRASE_CREDENTIAL_NAME: &str = concat!("w", "g", "_key_passphrase");
const ASSIGNMENT_REFRESH_ENV_DST: &str = "/etc/rustynet/assignment-refresh.env";
const ANCHOR_BUNDLE_PULL_TOKEN_PATH: &str = "/var/lib/rustynet/anchor-bundle-pull.token";
/// Anchor enrollment HMAC secret path. Matches the `RUSTYNET_ENROLLMENT_SECRET`
/// default the systemd unit template already declares + passes to the daemon.
/// `enrollment_token::load_secret` requires this file to be EXACTLY 32 raw
/// bytes (not hex/base64) with no group/world permission bits.
const ENROLLMENT_SECRET_PATH: &str = "/var/lib/rustynet/keys/enrollment.secret";
/// Gossip signing secret, minted by `rustynetd key init-gossip` during install.
/// Must match `install::live_linux::GOSSIP_SIGNING_SECRET_PATH`. Lives beside the
/// WireGuard encrypted key so it inherits the `wg-private-*.enc` ownership sweep
/// — the custody layer derives the real artifact name from this path, so this
/// file itself is a naming input plus a bootstrap precheck marker.
const GOSSIP_SIGNING_SECRET_PATH: &str = "/var/lib/rustynet/keys/gossip.signing.secret";
/// Value for `RUSTYNET_GOSSIP_SIGNING_SECRET_PASSPHRASE`.
///
/// **Inert on Linux by design.** `resolve_passphrase_source` ignores the path it
/// is handed and reads the process-global credential instead — the same one the
/// WireGuard key uses (`Environment=RUSTYNET_WG_KEY_PASSPHRASE_CREDENTIAL_PATH=%d/wg_key_passphrase`
/// in the unit). The value still has to be absolute and non-empty because
/// `validate_daemon_config` rejects both, and `build_gossip_node` rejects the
/// secret path without its passphrase sibling. Pointing it at the credential the
/// daemon actually reads keeps the env honest about the sharing rather than
/// naming a file nothing opens.
const GOSSIP_SIGNING_SECRET_PASSPHRASE_PATH: &str =
    "/run/credentials/rustynetd.service/wg_key_passphrase";
const DEFAULT_EXIT_ROUTE_CIDR: &str = "0.0.0.0/0";
const MAX_ASSIGNMENT_ROUTE_SCAN: usize = 4096;
const MAX_ASSIGNMENT_PEER_SCAN: usize = 4096;

const SERVICE_DST: &str = "/etc/systemd/system/rustynetd.service";
const HELPER_SERVICE_DST: &str = "/etc/systemd/system/rustynetd-privileged-helper.service";
const TRUST_REFRESH_SERVICE_DST: &str = "/etc/systemd/system/rustynetd-trust-refresh.service";
const TRUST_REFRESH_TIMER_DST: &str = "/etc/systemd/system/rustynetd-trust-refresh.timer";
const ASSIGNMENT_REFRESH_SERVICE_DST: &str =
    "/etc/systemd/system/rustynetd-assignment-refresh.service";
const ASSIGNMENT_REFRESH_TIMER_DST: &str = "/etc/systemd/system/rustynetd-assignment-refresh.timer";
const MANAGED_DNS_SERVICE_DST: &str = "/etc/systemd/system/rustynetd-managed-dns.service";

/// Some distros (confirmed: Ubuntu 26.04's `wireguard-tools` package; NOT
/// present on Debian 13) ship an enforcing AppArmor profile for `/usr/bin/wg`
/// scoped to `/etc/wireguard/**`. rustynetd deliberately keeps its
/// runtime-decrypted private key on tmpfs at `/run/rustynet/wireguard.key`
/// (0600, owned by the daemon service user) rather than persisting it to
/// disk, so the vendor profile does not cover it.
const WG_APPARMOR_VENDOR_PROFILE_PATH: &str = "/etc/apparmor.d/wg";
const WG_APPARMOR_LOCAL_OVERRIDE_PATH: &str = "/etc/apparmor.d/local/wg";
const WG_APPARMOR_LOCAL_OVERRIDE_CONTENTS: &str = "\
# rustynetd: allow wg to read the runtime-decrypted WireGuard private key at
# /run/rustynet/wireguard.key (0600, owned by the rustynetd service user),
# which the vendor profile does not cover (it only allows /etc/wireguard/).
# wg runs as root via the privileged helper, which grants CAP_DAC_OVERRIDE in
# its Linux capability set, but AppArmor gates USE of that capability
# independently of the kernel capability set, so it must also be granted here
# for the fopen() of a file owned by a different uid to succeed.
capability dac_override,
capability dac_read_search,
file rw /run/rustynet/{,**},
";

fn fill_os_random_bytes(bytes: &mut [u8], label: &str) -> Result<(), String> {
    OsRng
        .try_fill_bytes(bytes)
        .map_err(|err| format!("os randomness unavailable for {label}: {err}"))
}

#[derive(Debug, Clone)]
struct InstallSources {
    service: PathBuf,
    helper_service: PathBuf,
    trust_refresh_service: PathBuf,
    trust_refresh_timer: PathBuf,
    assignment_refresh_service: PathBuf,
    assignment_refresh_timer: PathBuf,
    managed_dns_service: PathBuf,
}

pub(crate) fn execute_ops_install_systemd() -> Result<String, String> {
    require_root_execution()?;
    require_linux_host()?;

    let existing_env = read_env_file_values(Path::new(ENV_DST))?;
    let existing_assignment_refresh_env =
        read_env_file_values(Path::new(ASSIGNMENT_REFRESH_ENV_DST))?;
    let source_root = resolve_source_root()?;
    let sources = install_sources(source_root.as_path());
    validate_source_paths(&sources)?;

    let service_user = env_string_or_default_process("RUSTYNET_DAEMON_USER", "rustynetd")?;
    let service_group = env_string_or_default_process("RUSTYNET_DAEMON_GROUP", "rustynetd")?;
    validate_simple_value("RUSTYNET_DAEMON_USER", service_user.as_str())?;
    validate_simple_value("RUSTYNET_DAEMON_GROUP", service_group.as_str())?;

    ensure_group_exists(service_group.as_str())?;
    ensure_user_exists(service_user.as_str(), service_group.as_str())?;

    let daemon_uid = lookup_uid(service_user.as_str())?;
    let daemon_gid = lookup_gid(service_group.as_str())?;

    ensure_directory_with_owner_mode(
        Path::new("/etc/rustynet"),
        0o750,
        Uid::from_raw(0),
        daemon_gid,
    )?;
    ensure_directory_with_owner_mode(
        Path::new("/run/rustynet"),
        0o770,
        Uid::from_raw(0),
        daemon_gid,
    )?;
    ensure_directory_with_owner_mode(
        Path::new("/var/lib/rustynet"),
        0o700,
        daemon_uid,
        daemon_gid,
    )?;
    // Phase 27 reviewer fold-in (MED 3): the canonical install flow
    // (`ops install-systemd`) used by operator-driven deployments
    // never provisioned `/var/lib/rustynet/credentials-workspace`.
    // Only the e2e bootstrap verb (`ops e2e-bootstrap-host`) did.
    // Membership-mutation ops verbs (`ops e2e-membership-*`) fail
    // closed with "credential workspace parent missing" until the
    // workspace exists, so non-e2e installs could not run the
    // mutation verbs. The workspace lives at root:rustynetd 0700
    // (same fence as `/var/lib/rustynet`); ops verbs run as root and
    // create per-invocation 0700 subdirs via mkdir(2) atomically.
    ensure_directory_with_owner_mode(
        Path::new("/var/lib/rustynet/credentials-workspace"),
        0o700,
        Uid::from_raw(0),
        daemon_gid,
    )?;
    install_file(
        sources.service.as_path(),
        Path::new(SERVICE_DST),
        0o644,
        Uid::from_raw(0),
        Gid::from_raw(0),
        "rustynetd.service",
    )?;
    install_file(
        sources.helper_service.as_path(),
        Path::new(HELPER_SERVICE_DST),
        0o644,
        Uid::from_raw(0),
        Gid::from_raw(0),
        "rustynetd-privileged-helper.service",
    )?;
    install_file(
        sources.trust_refresh_service.as_path(),
        Path::new(TRUST_REFRESH_SERVICE_DST),
        0o644,
        Uid::from_raw(0),
        Gid::from_raw(0),
        "rustynetd-trust-refresh.service",
    )?;
    install_file(
        sources.trust_refresh_timer.as_path(),
        Path::new(TRUST_REFRESH_TIMER_DST),
        0o644,
        Uid::from_raw(0),
        Gid::from_raw(0),
        "rustynetd-trust-refresh.timer",
    )?;
    install_file(
        sources.assignment_refresh_service.as_path(),
        Path::new(ASSIGNMENT_REFRESH_SERVICE_DST),
        0o644,
        Uid::from_raw(0),
        Gid::from_raw(0),
        "rustynetd-assignment-refresh.service",
    )?;
    install_file(
        sources.assignment_refresh_timer.as_path(),
        Path::new(ASSIGNMENT_REFRESH_TIMER_DST),
        0o644,
        Uid::from_raw(0),
        Gid::from_raw(0),
        "rustynetd-assignment-refresh.timer",
    )?;
    install_file(
        sources.managed_dns_service.as_path(),
        Path::new(MANAGED_DNS_SERVICE_DST),
        0o644,
        Uid::from_raw(0),
        Gid::from_raw(0),
        "rustynetd-managed-dns.service",
    )?;
    ensure_wireguard_apparmor_override()?;

    let socket_path = env_path_or_existing_default(
        "RUSTYNET_SOCKET",
        "/run/rustynet/rustynetd.sock",
        &existing_env,
    )?;
    let state_path = env_path_or_existing_default(
        "RUSTYNET_STATE",
        "/var/lib/rustynet/rustynetd.state",
        &existing_env,
    )?;
    let trust_evidence_path = env_path_or_existing_default(
        "RUSTYNET_TRUST_EVIDENCE",
        "/var/lib/rustynet/rustynetd.trust",
        &existing_env,
    )?;
    let trust_verifier_key_path = env_path_or_existing_default(
        "RUSTYNET_TRUST_VERIFIER_KEY",
        "/etc/rustynet/trust-evidence.pub",
        &existing_env,
    )?;
    let trust_watermark_path = env_path_or_existing_default(
        "RUSTYNET_TRUST_WATERMARK",
        "/var/lib/rustynet/rustynetd.trust.watermark",
        &existing_env,
    )?;
    let trust_signer_key_path = env_path_or_existing_default(
        "RUSTYNET_TRUST_SIGNER_KEY",
        "/etc/rustynet/trust-evidence.key",
        &existing_env,
    )?;
    let trust_auto_refresh_raw =
        env_string_or_existing_default("RUSTYNET_TRUST_AUTO_REFRESH", "false", &existing_env)?;
    let assignment_auto_refresh_raw =
        env_string_or_existing_default("RUSTYNET_ASSIGNMENT_AUTO_REFRESH", "false", &existing_env)?;
    let membership_snapshot_path = env_path_or_existing_default(
        "RUSTYNET_MEMBERSHIP_SNAPSHOT",
        "/var/lib/rustynet/membership.snapshot",
        &existing_env,
    )?;
    let membership_log_path = env_path_or_existing_default(
        "RUSTYNET_MEMBERSHIP_LOG",
        "/var/lib/rustynet/membership.log",
        &existing_env,
    )?;
    let membership_watermark_path = env_path_or_existing_default(
        "RUSTYNET_MEMBERSHIP_WATERMARK",
        "/var/lib/rustynet/membership.watermark",
        &existing_env,
    )?;
    let membership_owner_signing_key_path = env_path_or_existing_default(
        "RUSTYNET_MEMBERSHIP_OWNER_SIGNING_KEY",
        "/etc/rustynet/membership.owner.key",
        &existing_env,
    )?;
    let auto_tunnel_enforce_raw =
        env_string_or_existing_default("RUSTYNET_AUTO_TUNNEL_ENFORCE", "true", &existing_env)?;
    let auto_tunnel_bundle_path = env_path_or_existing_default(
        "RUSTYNET_AUTO_TUNNEL_BUNDLE",
        "/var/lib/rustynet/rustynetd.assignment",
        &existing_env,
    )?;
    let auto_tunnel_verifier_key_path = env_path_or_existing_default(
        "RUSTYNET_AUTO_TUNNEL_VERIFIER_KEY",
        "/etc/rustynet/assignment.pub",
        &existing_env,
    )?;
    let auto_tunnel_watermark_path = env_path_or_existing_default(
        "RUSTYNET_AUTO_TUNNEL_WATERMARK",
        "/var/lib/rustynet/rustynetd.assignment.watermark",
        &existing_env,
    )?;
    let auto_tunnel_max_age_secs = env_string_or_existing_default(
        "RUSTYNET_AUTO_TUNNEL_MAX_AGE_SECS",
        // Default 3600s to align with the orchestrator's BUNDLE_TTL_SECS
        // and RUSTYNET_ASSIGNMENT_TTL_SECS. Anything shorter causes the
        // daemon to reject the freshly-issued lab bundle as stale before
        // validate_baseline_runtime even completes a single refresh cycle.
        "3600",
        &existing_env,
    )?;
    let traversal_bundle_path = env_path_or_existing_default(
        "RUSTYNET_TRAVERSAL_BUNDLE",
        "/var/lib/rustynet/rustynetd.traversal",
        &existing_env,
    )?;
    let traversal_verifier_key_path = env_path_or_existing_default(
        "RUSTYNET_TRAVERSAL_VERIFIER_KEY",
        "/etc/rustynet/traversal.pub",
        &existing_env,
    )?;
    let traversal_watermark_path = env_path_or_existing_default(
        "RUSTYNET_TRAVERSAL_WATERMARK",
        "/var/lib/rustynet/rustynetd.traversal.watermark",
        &existing_env,
    )?;
    let coordination_replay_store_path = env_path_or_existing_default(
        "RUSTYNET_COORDINATION_REPLAY_STORE",
        "/var/lib/rustynet/rustynetd.coordination-replay",
        &existing_env,
    )?;
    let traversal_max_age_secs =
        env_string_or_existing_default("RUSTYNET_TRAVERSAL_MAX_AGE_SECS", "120", &existing_env)?;
    let traversal_stun_servers_raw =
        env_string_or_existing_default("RUSTYNET_TRAVERSAL_STUN_SERVERS", "", &existing_env)?;
    let traversal_stun_gather_timeout_default =
        DEFAULT_TRAVERSAL_STUN_GATHER_TIMEOUT_MS.to_string();
    let traversal_stun_gather_timeout_ms = env_string_or_existing_default(
        "RUSTYNET_TRAVERSAL_STUN_GATHER_TIMEOUT_MS",
        traversal_stun_gather_timeout_default.as_str(),
        &existing_env,
    )?;
    let dns_zone_max_age_default = DEFAULT_DNS_ZONE_MAX_AGE_SECS.to_string();
    let dns_zone_bundle_path = env_path_or_existing_default(
        "RUSTYNET_DNS_ZONE_BUNDLE",
        DEFAULT_DNS_ZONE_BUNDLE_PATH,
        &existing_env,
    )?;
    let dns_zone_verifier_key_path = env_path_or_existing_default(
        "RUSTYNET_DNS_ZONE_VERIFIER_KEY",
        DEFAULT_DNS_ZONE_VERIFIER_KEY_PATH,
        &existing_env,
    )?;
    let dns_zone_watermark_path = env_path_or_existing_default(
        "RUSTYNET_DNS_ZONE_WATERMARK",
        DEFAULT_DNS_ZONE_WATERMARK_PATH,
        &existing_env,
    )?;
    let dns_zone_max_age_secs = env_string_or_existing_default(
        "RUSTYNET_DNS_ZONE_MAX_AGE_SECS",
        dns_zone_max_age_default.as_str(),
        &existing_env,
    )?;
    let dns_zone_name_raw = env_string_or_existing_default(
        "RUSTYNET_DNS_ZONE_NAME",
        DEFAULT_DNS_ZONE_NAME,
        &existing_env,
    )?;
    let dns_resolver_bind_addr_raw = env_string_or_existing_default(
        "RUSTYNET_DNS_RESOLVER_BIND_ADDR",
        DEFAULT_DNS_RESOLVER_BIND_ADDR,
        &existing_env,
    )?;
    let node_id = env_string_or_existing_required("RUSTYNET_NODE_ID", &existing_env)?;
    let assignment_refresh_default_target_node_id = node_id.clone();
    let node_role = env_string_or_existing_default("RUSTYNET_NODE_ROLE", "client", &existing_env)?;
    let backend_mode =
        env_string_or_existing_default("RUSTYNET_BACKEND", "linux-wireguard", &existing_env)?;
    let wireguard_interface =
        env_string_or_existing_default("RUSTYNET_WG_INTERFACE", "rustynet0", &existing_env)?;
    let wireguard_listen_port_raw =
        env_string_or_existing_default("RUSTYNET_WG_LISTEN_PORT", "51820", &existing_env)?;
    let wireguard_private_key_path = env_path_or_existing_default(
        "RUSTYNET_WG_PRIVATE_KEY",
        "/run/rustynet/wireguard.key",
        &existing_env,
    )?;
    let wireguard_encrypted_private_key_path = env_path_or_existing_default(
        "RUSTYNET_WG_ENCRYPTED_PRIVATE_KEY",
        "/var/lib/rustynet/keys/wireguard.key.enc",
        &existing_env,
    )?;
    let wireguard_key_passphrase_credential_blob_path = env_path_or_existing_default(
        "RUSTYNET_WG_KEY_PASSPHRASE_CREDENTIAL_BLOB",
        SERVICE_CREDENTIAL_BLOB_PATH,
        &existing_env,
    )?;
    let signing_key_passphrase_credential_blob_path = env_path_or_existing_default(
        "RUSTYNET_SIGNING_KEY_PASSPHRASE_CREDENTIAL_BLOB",
        SERVICE_SIGNING_CREDENTIAL_BLOB_PATH,
        &existing_env,
    )?;
    let wireguard_public_key_path = env_path_or_existing_default(
        "RUSTYNET_WG_PUBLIC_KEY",
        "/var/lib/rustynet/keys/wireguard.pub",
        &existing_env,
    )?;
    let dataplane_mode =
        env_string_or_existing_default("RUSTYNET_DATAPLANE_MODE", "hybrid-native", &existing_env)?;
    let privileged_helper_socket = env_path_or_existing_default(
        "RUSTYNET_PRIVILEGED_HELPER_SOCKET",
        "/run/rustynet/rustynetd-privileged.sock",
        &existing_env,
    )?;
    let privileged_helper_timeout_ms_raw = env_string_or_existing_default(
        "RUSTYNET_PRIVILEGED_HELPER_TIMEOUT_MS",
        "2000",
        &existing_env,
    )?;
    let reconcile_interval_ms =
        env_string_or_existing_default("RUSTYNET_RECONCILE_INTERVAL_MS", "1000", &existing_env)?;
    let max_reconcile_failures =
        env_string_or_existing_default("RUSTYNET_MAX_RECONCILE_FAILURES", "5", &existing_env)?;
    let fail_closed_ssh_allow_raw =
        env_string_or_existing_default("RUSTYNET_FAIL_CLOSED_SSH_ALLOW", "false", &existing_env)?;
    let fail_closed_ssh_allow_cidrs =
        env_string_or_existing_default("RUSTYNET_FAIL_CLOSED_SSH_ALLOW_CIDRS", "", &existing_env)?;
    let auto_port_forward_exit_raw =
        env_string_or_existing_default("RUSTYNET_AUTO_PORT_FORWARD_EXIT", "false", &existing_env)?;
    let auto_port_forward_lease_secs_raw = env_string_or_existing_default(
        "RUSTYNET_AUTO_PORT_FORWARD_LEASE_SECS",
        "1200",
        &existing_env,
    )?;

    if wireguard_key_passphrase_credential_blob_path.as_path()
        != Path::new(SERVICE_CREDENTIAL_BLOB_PATH)
    {
        return Err(format!(
            "invalid credential blob path: expected {SERVICE_CREDENTIAL_BLOB_PATH}"
        ));
    }
    if signing_key_passphrase_credential_blob_path.as_path()
        != Path::new(SERVICE_SIGNING_CREDENTIAL_BLOB_PATH)
    {
        return Err(format!(
            "invalid signing credential blob path: expected {SERVICE_SIGNING_CREDENTIAL_BLOB_PATH}"
        ));
    }

    validate_node_role(node_role.as_str())?;
    let fail_closed_ssh_allow_enabled = parse_install_bool(
        "RUSTYNET_FAIL_CLOSED_SSH_ALLOW",
        fail_closed_ssh_allow_raw.as_str(),
    )?;
    let trust_auto_refresh_enabled = parse_install_bool(
        "RUSTYNET_TRUST_AUTO_REFRESH",
        trust_auto_refresh_raw.as_str(),
    )?;
    let assignment_auto_refresh_enabled = parse_install_bool(
        "RUSTYNET_ASSIGNMENT_AUTO_REFRESH",
        assignment_auto_refresh_raw.as_str(),
    )?;
    let auto_tunnel_enforce_enabled = parse_install_bool(
        "RUSTYNET_AUTO_TUNNEL_ENFORCE",
        auto_tunnel_enforce_raw.as_str(),
    )?;
    parse_install_bool(
        "RUSTYNET_AUTO_PORT_FORWARD_EXIT",
        auto_port_forward_exit_raw.as_str(),
    )?;
    parse_nonzero_u64(
        "RUSTYNET_AUTO_PORT_FORWARD_LEASE_SECS",
        auto_port_forward_lease_secs_raw.as_str(),
    )?;
    parse_nonzero_u64(
        "RUSTYNET_TRAVERSAL_MAX_AGE_SECS",
        traversal_max_age_secs.as_str(),
    )?;
    parse_traversal_stun_servers_install(traversal_stun_servers_raw.as_str())?;
    parse_nonzero_u64(
        "RUSTYNET_TRAVERSAL_STUN_GATHER_TIMEOUT_MS",
        traversal_stun_gather_timeout_ms.as_str(),
    )?;
    parse_nonzero_u64(
        "RUSTYNET_DNS_ZONE_MAX_AGE_SECS",
        dns_zone_max_age_secs.as_str(),
    )?;
    let dns_zone_name = canonicalize_dns_zone_name(dns_zone_name_raw.as_str())
        .map_err(|err| format!("invalid dns zone name: {err}"))?;
    let dns_resolver_bind_addr =
        parse_dns_resolver_bind_addr_install(dns_resolver_bind_addr_raw.as_str())?;

    if fail_closed_ssh_allow_enabled && fail_closed_ssh_allow_cidrs.trim().is_empty() {
        return Err(
            "fail-closed ssh allow enabled but no cidrs supplied (RUSTYNET_FAIL_CLOSED_SSH_ALLOW_CIDRS)".to_owned(),
        );
    }

    let privileged_helper_timeout_ms = parse_nonzero_u64(
        "RUSTYNET_PRIVILEGED_HELPER_TIMEOUT_MS",
        privileged_helper_timeout_ms_raw.as_str(),
    )?;
    let wireguard_listen_port = parse_wireguard_port(wireguard_listen_port_raw.as_str())?;

    let selected_exit_endpoint = detect_selected_exit_endpoint_for_egress(
        auto_tunnel_bundle_path.as_path(),
        Path::new(ASSIGNMENT_REFRESH_ENV_DST),
    )?;
    let mut resolved_egress = resolve_egress_interface(
        env_optional_string("RUSTYNET_EGRESS_INTERFACE")?,
        existing_env.get("RUSTYNET_EGRESS_INTERFACE").cloned(),
        EgressPinProvenance::from_marker(
            existing_env
                .get(EGRESS_INTERFACE_SOURCE_KEY)
                .map(String::as_str),
        ),
        selected_exit_endpoint.as_deref(),
        wireguard_interface.as_str(),
    )?;
    if resolved_egress.interface.trim().is_empty() {
        return Err(
            "unable to detect default egress interface; set RUSTYNET_EGRESS_INTERFACE".to_owned(),
        );
    }
    // Do not blindly trust a pin inherited from the env file. A previous run
    // can have derived an interface that no longer exists — a lab overlay link
    // torn down since, a renamed or removed NIC — and the inherited value then
    // fails `ensure_interface_exists` on every subsequent ordinary install even
    // though live detection would produce a correct answer. Repair that case,
    // loudly, and ONLY when the marker says this installer derived the value.
    // An operator pin (or a pin of unknown provenance) still falls through to
    // the hard failure below: overriding explicit operator configuration
    // silently is worse than refusing to install.
    if inherited_pin_may_be_rederived(&resolved_egress)
        && ensure_interface_exists(resolved_egress.interface.as_str()).is_err()
    {
        let rederived = detect_default_egress_interface()?;
        println!(
            "warning: recorded egress interface {} no longer exists and was derived by a previous \
             install (not set by an operator); re-deriving from live routing state as {rederived}",
            resolved_egress.interface
        );
        resolved_egress.interface = rederived;
        resolved_egress.inherited = false;
    }
    ensure_interface_exists(resolved_egress.interface.as_str())?;
    let egress_interface_source = resolved_egress.provenance;
    let egress_interface = resolved_egress.interface;

    for mutable_target in [
        state_path.as_path(),
        membership_snapshot_path.as_path(),
        membership_log_path.as_path(),
        trust_watermark_path.as_path(),
        membership_watermark_path.as_path(),
        auto_tunnel_watermark_path.as_path(),
        dns_zone_bundle_path.as_path(),
        dns_zone_watermark_path.as_path(),
        traversal_watermark_path.as_path(),
        coordination_replay_store_path.as_path(),
        wireguard_private_key_path.as_path(),
    ] {
        ensure_parent_dir_if_missing(mutable_target, daemon_uid, daemon_gid, 0o750)?;
    }

    for key_material_target in [
        wireguard_encrypted_private_key_path.as_path(),
        wireguard_public_key_path.as_path(),
    ] {
        let parent = key_material_target.parent().ok_or_else(|| {
            format!(
                "key material path has no parent: {}",
                key_material_target.display()
            )
        })?;
        ensure_directory_with_owner_mode(parent, 0o700, daemon_uid, daemon_gid)?;
    }

    let wireguard_cred_dir = wireguard_key_passphrase_credential_blob_path
        .parent()
        .ok_or_else(|| {
            format!(
                "wireguard credential blob has no parent: {}",
                wireguard_key_passphrase_credential_blob_path.display()
            )
        })?;
    ensure_directory_with_owner_mode(
        wireguard_cred_dir,
        0o700,
        Uid::from_raw(0),
        Gid::from_raw(0),
    )?;

    let signing_cred_dir = signing_key_passphrase_credential_blob_path
        .parent()
        .ok_or_else(|| {
            format!(
                "signing credential blob has no parent: {}",
                signing_key_passphrase_credential_blob_path.display()
            )
        })?;
    ensure_directory_with_owner_mode(signing_cred_dir, 0o700, Uid::from_raw(0), Gid::from_raw(0))?;

    ensure_parent_dir_if_missing(socket_path.as_path(), daemon_uid, daemon_gid, 0o750)?;
    ensure_parent_dir_if_missing(
        privileged_helper_socket.as_path(),
        Uid::from_raw(0),
        daemon_gid,
        0o750,
    )?;

    let legacy_encrypted_key_path = Path::new("/etc/rustynet/wireguard.key.enc");
    let legacy_public_key_path = Path::new("/etc/rustynet/wireguard.pub");
    let legacy_passphrase_path = Path::new("/etc/rustynet/wireguard.passphrase");
    let bootstrap_passphrase_path = Path::new("/var/lib/rustynet/keys/wireguard.passphrase");

    let legacy_encrypted_exists = match fs::symlink_metadata(legacy_encrypted_key_path) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(format!(
                "inspect legacy encrypted key path {} failed: {err}",
                legacy_encrypted_key_path.display()
            ));
        }
    };
    let legacy_public_exists = match fs::symlink_metadata(legacy_public_key_path) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(format!(
                "inspect legacy public key path {} failed: {err}",
                legacy_public_key_path.display()
            ));
        }
    };
    if legacy_encrypted_exists && !wireguard_encrypted_private_key_path.exists() {
        return Err(format!(
            "legacy encrypted key path detected at {} while canonical path {} is missing; implicit migration is disabled. Move/re-encrypt key material explicitly before running install-systemd",
            legacy_encrypted_key_path.display(),
            wireguard_encrypted_private_key_path.display()
        ));
    }
    if legacy_public_exists && !wireguard_public_key_path.exists() {
        return Err(format!(
            "legacy public key path detected at {} while canonical path {} is missing; implicit migration is disabled. Move/recreate key material explicitly before running install-systemd",
            legacy_public_key_path.display(),
            wireguard_public_key_path.display()
        ));
    }

    if !wireguard_key_passphrase_credential_blob_path.is_file() {
        return Err(format!(
            "missing encrypted credential blob: {}\nrun ./start.sh first-run setup to regenerate secure key custody artifacts",
            wireguard_key_passphrase_credential_blob_path.display()
        ));
    }
    if !signing_key_passphrase_credential_blob_path.is_file() {
        return Err(format!(
            "missing encrypted signing credential blob: {}\nrun ./start.sh first-run setup to regenerate secure signing custody artifacts",
            signing_key_passphrase_credential_blob_path.display()
        ));
    }

    set_owner_mode_if_exists(
        wireguard_key_passphrase_credential_blob_path.as_path(),
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o600,
    )?;
    set_owner_mode_if_exists(
        signing_key_passphrase_credential_blob_path.as_path(),
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o600,
    )?;

    secure_remove_file(bootstrap_passphrase_path)?;
    if legacy_passphrase_path != wireguard_key_passphrase_credential_blob_path.as_path() {
        secure_remove_file(legacy_passphrase_path)?;
    }
    secure_remove_file(legacy_encrypted_key_path)?;
    secure_remove_file(legacy_public_key_path)?;

    for readonly_target in [
        trust_evidence_path.as_path(),
        trust_verifier_key_path.as_path(),
        trust_signer_key_path.as_path(),
        auto_tunnel_bundle_path.as_path(),
        auto_tunnel_verifier_key_path.as_path(),
        traversal_bundle_path.as_path(),
        traversal_verifier_key_path.as_path(),
        membership_owner_signing_key_path.as_path(),
    ] {
        ensure_parent_dir_if_missing(readonly_target, Uid::from_raw(0), daemon_gid, 0o750)?;
    }

    set_owner_mode_if_exists(state_path.as_path(), daemon_uid, daemon_gid, 0o600)?;
    set_owner_mode_if_exists(
        membership_snapshot_path.as_path(),
        daemon_uid,
        daemon_gid,
        0o600,
    )?;
    set_owner_mode_if_exists(membership_log_path.as_path(), daemon_uid, daemon_gid, 0o600)?;
    set_owner_mode_if_exists(
        trust_watermark_path.as_path(),
        daemon_uid,
        daemon_gid,
        0o600,
    )?;
    set_owner_mode_if_exists(
        membership_watermark_path.as_path(),
        daemon_uid,
        daemon_gid,
        0o600,
    )?;
    set_owner_mode_if_exists(
        auto_tunnel_watermark_path.as_path(),
        daemon_uid,
        daemon_gid,
        0o600,
    )?;
    set_owner_mode_if_exists(
        traversal_watermark_path.as_path(),
        daemon_uid,
        daemon_gid,
        0o600,
    )?;
    set_owner_mode_if_exists(
        coordination_replay_store_path.as_path(),
        daemon_uid,
        daemon_gid,
        0o600,
    )?;
    set_owner_mode_if_exists(
        wireguard_private_key_path.as_path(),
        daemon_uid,
        daemon_gid,
        0o600,
    )?;
    set_owner_mode_if_exists(
        wireguard_encrypted_private_key_path.as_path(),
        daemon_uid,
        daemon_gid,
        0o600,
    )?;
    set_owner_mode_on_key_custody_artifacts(
        wireguard_encrypted_private_key_path.as_path(),
        daemon_uid,
        daemon_gid,
        0o600,
    )?;
    set_owner_mode_if_exists(
        wireguard_public_key_path.as_path(),
        daemon_uid,
        daemon_gid,
        0o644,
    )?;

    set_owner_mode_if_exists(
        trust_evidence_path.as_path(),
        Uid::from_raw(0),
        daemon_gid,
        0o640,
    )?;
    set_owner_mode_if_exists(
        auto_tunnel_bundle_path.as_path(),
        Uid::from_raw(0),
        daemon_gid,
        0o640,
    )?;
    set_owner_mode_if_exists(
        traversal_bundle_path.as_path(),
        Uid::from_raw(0),
        daemon_gid,
        0o640,
    )?;
    set_owner_mode_if_exists(
        trust_verifier_key_path.as_path(),
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o644,
    )?;
    set_owner_mode_if_exists(
        trust_signer_key_path.as_path(),
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o600,
    )?;
    set_owner_mode_if_exists(
        auto_tunnel_verifier_key_path.as_path(),
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o644,
    )?;
    set_owner_mode_if_exists(
        traversal_verifier_key_path.as_path(),
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o644,
    )?;
    set_owner_mode_if_exists(
        dns_zone_verifier_key_path.as_path(),
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o644,
    )?;
    set_owner_mode_if_exists(
        membership_owner_signing_key_path.as_path(),
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o600,
    )?;

    let trust_auto_refresh_normalized = if trust_auto_refresh_enabled {
        "true"
    } else {
        "false"
    };
    let assignment_auto_refresh_normalized = if assignment_auto_refresh_enabled {
        "true"
    } else {
        "false"
    };

    // Seed the anchor bundle-pull token for admin nodes. Written once
    // at install time so the daemon can start its loopback bundle-pull
    // listener without separate operator provisioning. The token is
    // preserved across re-installs (mode/owner are corrected but
    // content is kept so existing peers remain authorised). Non-admin
    // nodes leave the service-default empty path so the listener stays
    // disabled — a security boundary not an optimisation.
    let anchor_bundle_pull_token_env = if node_role == "admin" {
        let token_path = Path::new(ANCHOR_BUNDLE_PULL_TOKEN_PATH);
        let token_exists = match fs::symlink_metadata(token_path) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(format!(
                    "inspect anchor bundle-pull token at {} failed: {err}",
                    token_path.display()
                ));
            }
        };
        if !token_exists {
            let mut random_bytes = [0u8; 32];
            fill_os_random_bytes(&mut random_bytes, "anchor bundle-pull token")?;
            let token = bytes_to_hex(&random_bytes);
            let parent = token_path.parent().expect("token path has parent");
            let tmp = create_secure_temp_file(parent, "rustynetd.abpt.tmp.")?;
            {
                let mut file = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(tmp.as_path())
                    .map_err(|err| {
                        format!(
                            "open anchor bundle-pull token tmp {} failed: {err}",
                            tmp.display()
                        )
                    })?;
                file.write_all(token.as_bytes()).map_err(|err| {
                    format!("write anchor bundle-pull token content failed: {err}")
                })?;
            }
            publish_file_with_owner_mode(
                tmp.as_path(),
                token_path,
                daemon_uid,
                daemon_gid,
                0o600,
                "anchor bundle-pull token",
            )?;
        } else {
            set_owner_mode_if_exists(token_path, daemon_uid, daemon_gid, 0o600)?;
        }
        display_path(token_path)
    } else {
        String::new()
    };

    // Seed the anchor enrollment secret for admin nodes, mirroring the
    // bundle-pull token above. The daemon's enrollment IPC (mint/verify/
    // admit) HMACs tokens with this 32-byte secret. The systemd unit
    // template already points `--enrollment-secret` at ENROLLMENT_SECRET_PATH
    // (a built-in `Environment=` default in scripts/systemd/rustynetd.service),
    // but nothing created the file, so the enrollment subsystem fail-closed
    // with "enrollment subsystem not configured" on any node. Written once at
    // install time and preserved across re-installs (content kept so
    // previously-minted tokens stay verifiable; mode/owner corrected).
    // Non-admin nodes leave it absent so the daemon's enrollment IPC stays
    // fail-closed — a security boundary, not an optimisation. The consumed-
    // token ledger is daemon-managed (enrollment_token::load_ledger tolerates
    // an absent file and write_ledger creates it on first consume), so it is
    // intentionally not seeded here.
    if node_role == "admin" {
        let secret_path = Path::new(ENROLLMENT_SECRET_PATH);
        let secret_exists = match fs::symlink_metadata(secret_path) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(format!(
                    "inspect enrollment secret at {} failed: {err}",
                    secret_path.display()
                ));
            }
        };
        if !secret_exists {
            // 32 RAW bytes (not hex): load_secret requires the file to be
            // exactly ENROLLMENT_SECRET_LEN (32) raw bytes.
            let mut random_bytes = [0u8; 32];
            fill_os_random_bytes(&mut random_bytes, "anchor enrollment secret")?;
            let parent = secret_path
                .parent()
                .expect("enrollment secret path has parent");
            let tmp = create_secure_temp_file(parent, "rustynetd.enroll.tmp.")?;
            {
                let mut file = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(tmp.as_path())
                    .map_err(|err| {
                        format!("open enrollment secret tmp {} failed: {err}", tmp.display())
                    })?;
                file.write_all(&random_bytes)
                    .map_err(|err| format!("write enrollment secret content failed: {err}"))?;
            }
            publish_file_with_owner_mode(
                tmp.as_path(),
                secret_path,
                daemon_uid,
                daemon_gid,
                0o600,
                "anchor enrollment secret",
            )?;
        } else {
            set_owner_mode_if_exists(secret_path, daemon_uid, daemon_gid, 0o600)?;
        }
    }

    let mut env_entries = vec![
        ("RUSTYNET_NODE_ID".to_owned(), node_id),
        ("RUSTYNET_NODE_ROLE".to_owned(), node_role.clone()),
        (
            "RUSTYNET_SOCKET".to_owned(),
            display_path(socket_path.as_path()),
        ),
        (
            "RUSTYNET_STATE".to_owned(),
            display_path(state_path.as_path()),
        ),
        (
            "RUSTYNET_TRUST_EVIDENCE".to_owned(),
            display_path(trust_evidence_path.as_path()),
        ),
        (
            "RUSTYNET_TRUST_VERIFIER_KEY".to_owned(),
            display_path(trust_verifier_key_path.as_path()),
        ),
        (
            "RUSTYNET_TRUST_WATERMARK".to_owned(),
            display_path(trust_watermark_path.as_path()),
        ),
        (
            "RUSTYNET_TRUST_SIGNER_KEY".to_owned(),
            display_path(trust_signer_key_path.as_path()),
        ),
        (
            "RUSTYNET_TRUST_AUTO_REFRESH".to_owned(),
            trust_auto_refresh_normalized.to_owned(),
        ),
        (
            "RUSTYNET_ASSIGNMENT_AUTO_REFRESH".to_owned(),
            assignment_auto_refresh_normalized.to_owned(),
        ),
        (
            "RUSTYNET_MEMBERSHIP_SNAPSHOT".to_owned(),
            display_path(membership_snapshot_path.as_path()),
        ),
        (
            "RUSTYNET_MEMBERSHIP_LOG".to_owned(),
            display_path(membership_log_path.as_path()),
        ),
        (
            "RUSTYNET_MEMBERSHIP_WATERMARK".to_owned(),
            display_path(membership_watermark_path.as_path()),
        ),
        (
            "RUSTYNET_MEMBERSHIP_OWNER_SIGNING_KEY".to_owned(),
            display_path(membership_owner_signing_key_path.as_path()),
        ),
        (
            "RUSTYNET_AUTO_TUNNEL_ENFORCE".to_owned(),
            auto_tunnel_enforce_raw,
        ),
        (
            "RUSTYNET_AUTO_TUNNEL_BUNDLE".to_owned(),
            display_path(auto_tunnel_bundle_path.as_path()),
        ),
        (
            "RUSTYNET_AUTO_TUNNEL_VERIFIER_KEY".to_owned(),
            display_path(auto_tunnel_verifier_key_path.as_path()),
        ),
        (
            "RUSTYNET_AUTO_TUNNEL_WATERMARK".to_owned(),
            display_path(auto_tunnel_watermark_path.as_path()),
        ),
        (
            "RUSTYNET_AUTO_TUNNEL_MAX_AGE_SECS".to_owned(),
            auto_tunnel_max_age_secs,
        ),
        (
            "RUSTYNET_DNS_ZONE_BUNDLE".to_owned(),
            display_path(dns_zone_bundle_path.as_path()),
        ),
        (
            "RUSTYNET_DNS_ZONE_VERIFIER_KEY".to_owned(),
            display_path(dns_zone_verifier_key_path.as_path()),
        ),
        (
            "RUSTYNET_DNS_ZONE_WATERMARK".to_owned(),
            display_path(dns_zone_watermark_path.as_path()),
        ),
        (
            "RUSTYNET_DNS_ZONE_MAX_AGE_SECS".to_owned(),
            dns_zone_max_age_secs,
        ),
        ("RUSTYNET_DNS_ZONE_NAME".to_owned(), dns_zone_name),
        (
            "RUSTYNET_DNS_RESOLVER_BIND_ADDR".to_owned(),
            dns_resolver_bind_addr.to_string(),
        ),
        (
            "RUSTYNET_TRAVERSAL_BUNDLE".to_owned(),
            display_path(traversal_bundle_path.as_path()),
        ),
        (
            "RUSTYNET_TRAVERSAL_VERIFIER_KEY".to_owned(),
            display_path(traversal_verifier_key_path.as_path()),
        ),
        (
            "RUSTYNET_TRAVERSAL_WATERMARK".to_owned(),
            display_path(traversal_watermark_path.as_path()),
        ),
        (
            "RUSTYNET_COORDINATION_REPLAY_STORE".to_owned(),
            display_path(coordination_replay_store_path.as_path()),
        ),
        (
            "RUSTYNET_TRAVERSAL_MAX_AGE_SECS".to_owned(),
            traversal_max_age_secs,
        ),
        (
            "RUSTYNET_TRAVERSAL_STUN_SERVERS".to_owned(),
            traversal_stun_servers_raw,
        ),
        (
            "RUSTYNET_TRAVERSAL_STUN_GATHER_TIMEOUT_MS".to_owned(),
            traversal_stun_gather_timeout_ms,
        ),
        ("RUSTYNET_BACKEND".to_owned(), backend_mode),
        ("RUSTYNET_WG_INTERFACE".to_owned(), wireguard_interface),
        wireguard_listen_port_env_entry(wireguard_listen_port),
        (
            "RUSTYNET_WG_PRIVATE_KEY".to_owned(),
            display_path(wireguard_private_key_path.as_path()),
        ),
        (
            "RUSTYNET_WG_ENCRYPTED_PRIVATE_KEY".to_owned(),
            display_path(wireguard_encrypted_private_key_path.as_path()),
        ),
        (
            "RUSTYNET_WG_KEY_PASSPHRASE".to_owned(),
            format!(
                "/run/credentials/rustynetd.service/{RUNTIME_WIREGUARD_PASSPHRASE_CREDENTIAL_NAME}",
            ),
        ),
        (
            "RUSTYNET_WG_KEY_PASSPHRASE_CREDENTIAL_BLOB".to_owned(),
            display_path(wireguard_key_passphrase_credential_blob_path.as_path()),
        ),
        (
            "RUSTYNET_SIGNING_KEY_PASSPHRASE_CREDENTIAL_BLOB".to_owned(),
            display_path(signing_key_passphrase_credential_blob_path.as_path()),
        ),
        (
            "RUSTYNET_WG_PUBLIC_KEY".to_owned(),
            display_path(wireguard_public_key_path.as_path()),
        ),
        (
            "RUSTYNET_EGRESS_INTERFACE".to_owned(),
            egress_interface.clone(),
        ),
        // Written alongside the pin, never separately: the marker describes
        // that exact value, and a marker outliving the value it describes
        // would misreport provenance on the next install.
        (
            EGRESS_INTERFACE_SOURCE_KEY.to_owned(),
            egress_interface_source.as_str().to_owned(),
        ),
        (
            "RUSTYNET_AUTO_PORT_FORWARD_EXIT".to_owned(),
            auto_port_forward_exit_raw,
        ),
        (
            "RUSTYNET_AUTO_PORT_FORWARD_LEASE_SECS".to_owned(),
            auto_port_forward_lease_secs_raw,
        ),
        ("RUSTYNET_DATAPLANE_MODE".to_owned(), dataplane_mode),
        (
            "RUSTYNET_PRIVILEGED_HELPER_SOCKET".to_owned(),
            display_path(privileged_helper_socket.as_path()),
        ),
        (
            "RUSTYNET_PRIVILEGED_HELPER_TIMEOUT_MS".to_owned(),
            privileged_helper_timeout_ms_raw,
        ),
        (
            "RUSTYNET_PRIVILEGED_HELPER_ALLOWED_UID".to_owned(),
            daemon_uid.as_raw().to_string(),
        ),
        (
            "RUSTYNET_PRIVILEGED_HELPER_ALLOWED_GID".to_owned(),
            daemon_gid.as_raw().to_string(),
        ),
        ("RUSTYNET_DAEMON_GROUP".to_owned(), service_group),
        (
            "RUSTYNET_RECONCILE_INTERVAL_MS".to_owned(),
            reconcile_interval_ms,
        ),
        (
            "RUSTYNET_MAX_RECONCILE_FAILURES".to_owned(),
            max_reconcile_failures,
        ),
        (
            "RUSTYNET_FAIL_CLOSED_SSH_ALLOW".to_owned(),
            fail_closed_ssh_allow_raw,
        ),
        (
            "RUSTYNET_FAIL_CLOSED_SSH_ALLOW_CIDRS".to_owned(),
            fail_closed_ssh_allow_cidrs,
        ),
    ];
    if !anchor_bundle_pull_token_env.is_empty() {
        env_entries.push((
            "RUSTYNET_ANCHOR_BUNDLE_PULL_TOKEN_PATH".to_owned(),
            anchor_bundle_pull_token_env,
        ));
    }

    // Gossip signing secret, emitted ONLY as a pair and ONLY when the secret was
    // actually minted. Three things make this shape mandatory rather than tidy:
    //
    // * `build_gossip_node` treats exactly-one-of-the-pair as a hard
    //   `InvalidConfig`, and its result is propagated out of `DaemonRuntime::new`
    //   — so a half-emitted pair does not disable gossip, it stops the daemon
    //   starting. Every node in the field today has no gossip secret, which is
    //   why this cannot be an unconditional default.
    // * An EMPTY value is equally fatal: env parsing yields `Some(PathBuf::new())`
    //   and `validate_daemon_config` rejects an empty path before the runtime is
    //   built. So the pair is skipped entirely rather than emitted blank.
    // * This file is rewritten WHOLESALE from `env_entries` on every install, so
    //   the pair has to live here. Written anywhere else it would be silently
    //   erased by the next `ops install-systemd` and gossip would revert to
    //   `unconfigured` with no error.
    //
    // The env var names carry no `_PATH` suffix even though the daemon-side Rust
    // constants are named `..._PATH_ENV`; the daemon reads these exact strings.
    // The emit is additionally gated on the gossip secret sharing a directory
    // with the WireGuard encrypted key, because that is the ONLY reason its
    // custody blob gets chowned to the daemon uid: the sweep above runs over
    // `wireguard_encrypted_private_key_path.parent()`, matching the
    // `wg-private-*.enc` shape the key-id derivation emits for any path.
    //
    // That WireGuard path is operator-overridable via
    // `RUSTYNET_WG_ENCRYPTED_PRIVATE_KEY` while the gossip path is fixed. Point
    // it elsewhere and the gossip blob is never swept — it stays root-owned, and
    // the daemon's `directory_uid == Uid::effective()` check fails, which by
    // §build_gossip_node is a refusal to START, not a gossip outage.
    //
    // So when the invariant does not hold, skip the pair: gossip stays dormant,
    // which is recoverable, instead of the node refusing to boot, which is not.
    let gossip_secret_path = Path::new(GOSSIP_SIGNING_SECRET_PATH);
    if should_emit_gossip_env_pair(
        gossip_secret_path,
        wireguard_encrypted_private_key_path.as_path(),
        gossip_secret_path.exists(),
    ) {
        set_owner_mode_if_exists(gossip_secret_path, daemon_uid, daemon_gid, 0o600)?;
        // Emit the daemon's OWN constants rather than restating the strings.
        // The daemon-side identifiers are named `..._PATH_ENV` while their
        // values carry no `_PATH` suffix, so a restated literal is one typo away
        // from a variable nothing reads and gossip silently stays dormant.
        // Referencing the constants removes that drift class by construction.
        env_entries.push((
            GOSSIP_SIGNING_SECRET_PATH_ENV.to_owned(),
            display_path(gossip_secret_path),
        ));
        env_entries.push((
            GOSSIP_SIGNING_SECRET_PASSPHRASE_PATH_ENV.to_owned(),
            display_path(Path::new(GOSSIP_SIGNING_SECRET_PASSPHRASE_PATH)),
        ));
    } else if gossip_secret_path.exists() {
        // Say so. A secret that exists but is skipped is the surprising case,
        // and silence here reads exactly like a successful install — which is
        // how gossip stayed dormant unnoticed in the first place.
        println!(
            "warning: gossip signing secret at {} is NOT in the swept key directory {} \
             (RUSTYNET_WG_ENCRYPTED_PRIVATE_KEY overrides it); leaving gossip unconfigured \
             rather than emitting a pair the daemon could not load",
            gossip_secret_path.display(),
            wireguard_encrypted_private_key_path
                .parent()
                .unwrap_or(Path::new("<none>"))
                .display()
        );
    }

    let mut rendered_env = String::new();
    for (key, value) in env_entries {
        validate_env_line(key.as_str(), value.as_str())?;
        rendered_env.push_str(key.as_str());
        rendered_env.push('=');
        rendered_env.push_str(value.as_str());
        rendered_env.push('\n');
    }
    write_atomic_text_file(
        Path::new(ENV_DST),
        rendered_env.as_str(),
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o644,
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o755,
    )?;
    if assignment_auto_refresh_enabled {
        let rendered_assignment_refresh_env = render_assignment_refresh_env_contents(
            assignment_refresh_default_target_node_id.as_str(),
            env_optional_string("RUSTYNET_ASSIGNMENT_TARGET_NODE_ID")?,
            env_optional_string("RUSTYNET_ASSIGNMENT_NODES")?,
            env_optional_string("RUSTYNET_ASSIGNMENT_ALLOW")?,
            env_optional_string("RUSTYNET_ASSIGNMENT_EXIT_NODE_ID")?,
            &existing_assignment_refresh_env,
        )?;
        write_atomic_text_file(
            Path::new(ASSIGNMENT_REFRESH_ENV_DST),
            rendered_assignment_refresh_env.as_str(),
            Uid::from_raw(0),
            Gid::from_raw(0),
            0o600,
            Uid::from_raw(0),
            daemon_gid,
            0o750,
        )?;
    }

    ensure_managed_dns_control_plane_ready()?;
    run_command_checked("systemctl", &["daemon-reload"])?;
    run_command_checked(
        "systemctl",
        &["enable", "rustynetd-privileged-helper.service"],
    )?;
    run_command_checked("systemctl", &["enable", "rustynetd.service"])?;
    if auto_tunnel_enforce_enabled {
        run_command_checked("systemctl", &["enable", "rustynetd-managed-dns.service"])?;
    } else {
        let _ = run_command_checked(
            "systemctl",
            &["disable", "--now", "rustynetd-managed-dns.service"],
        );
    }

    if trust_auto_refresh_enabled {
        if !trust_signer_key_path.is_file() {
            return Err(format!(
                "trust auto-refresh enabled but signer key missing: {}",
                trust_signer_key_path.display()
            ));
        }
        run_command_checked("systemctl", &["enable", "rustynetd-trust-refresh.timer"])?;
    } else {
        let _ = run_command_checked(
            "systemctl",
            &["disable", "--now", "rustynetd-trust-refresh.timer"],
        );
    }

    if assignment_auto_refresh_enabled {
        if !auto_tunnel_verifier_key_path.is_file() {
            return Err(format!(
                "assignment auto-refresh enabled but verifier key missing: {}",
                auto_tunnel_verifier_key_path.display()
            ));
        }
        run_command_checked(
            "systemctl",
            &["enable", "rustynetd-assignment-refresh.timer"],
        )?;
    } else {
        let _ = run_command_checked(
            "systemctl",
            &["disable", "--now", "rustynetd-assignment-refresh.timer"],
        );
    }

    let _ = run_command_checked(
        "systemctl",
        &[
            "reset-failed",
            "rustynetd-privileged-helper.service",
            "rustynetd.service",
            "rustynetd-trust-refresh.service",
            "rustynetd-trust-refresh.timer",
            "rustynetd-assignment-refresh.service",
            "rustynetd-assignment-refresh.timer",
            "rustynetd-managed-dns.service",
        ],
    );

    run_command_checked(
        "systemctl",
        &["restart", "rustynetd-privileged-helper.service"],
    )?;

    if assignment_auto_refresh_enabled {
        run_command_checked(
            "systemctl",
            &["start", "rustynetd-assignment-refresh.service"],
        )?;
    }
    if trust_auto_refresh_enabled {
        run_command_checked("systemctl", &["start", "rustynetd-trust-refresh.service"])?;
    }

    run_command_checked("systemctl", &["restart", "rustynetd.service"])?;
    wait_for_unit_active("rustynetd.service", 40, 250)?;

    if trust_auto_refresh_enabled || assignment_auto_refresh_enabled || auto_tunnel_enforce_enabled
    {
        wait_for_daemon_socket(socket_path.as_path())?;
        let socket_value = display_path(socket_path.as_path());
        run_command_checked_with_env(
            "rustynet",
            &["state", "refresh"],
            &[("RUSTYNET_DAEMON_SOCKET", socket_value.as_str())],
        )?;
    }
    if auto_tunnel_enforce_enabled {
        run_command_checked("systemctl", &["restart", "rustynetd-managed-dns.service"])?;
        wait_for_unit_active("rustynetd-managed-dns.service", 40, 250)?;
    }

    if trust_auto_refresh_enabled {
        run_command_checked("systemctl", &["restart", "rustynetd-trust-refresh.timer"])?;
    }
    if assignment_auto_refresh_enabled {
        run_command_checked(
            "systemctl",
            &["restart", "rustynetd-assignment-refresh.timer"],
        )?;
    }

    run_command_stream(
        "systemctl",
        &[
            "--no-pager",
            "--full",
            "status",
            "rustynetd-privileged-helper.service",
        ],
    )?;
    if trust_auto_refresh_enabled {
        run_command_stream(
            "systemctl",
            &[
                "--no-pager",
                "--full",
                "status",
                "rustynetd-trust-refresh.timer",
            ],
        )?;
    }
    if assignment_auto_refresh_enabled {
        run_command_stream(
            "systemctl",
            &[
                "--no-pager",
                "--full",
                "status",
                "rustynetd-assignment-refresh.timer",
            ],
        )?;
    }
    if auto_tunnel_enforce_enabled {
        run_systemctl_status_with_retry("rustynetd-managed-dns.service", 20, 250)?;
    } else {
        wait_for_unit_inactive("rustynetd-managed-dns.service", 20, 250)?;
        let enabled_state = systemctl_unit_enabled_state("rustynetd-managed-dns.service")?;
        if enabled_state != "disabled" {
            return Err(format!(
                "managed DNS routing unit must remain disabled while auto-tunnel enforcement is off (state={enabled_state})"
            ));
        }
    }
    run_command_stream(
        "systemctl",
        &["--no-pager", "--full", "status", "rustynetd.service"],
    )?;

    Ok(format!(
        "systemd installer completed: role={node_role} wireguard_listen_port={wireguard_listen_port} egress_interface={egress_interface} timeout_ms={privileged_helper_timeout_ms}",
    ))
}

/// No-op when the host has no `wg` AppArmor profile (e.g. Debian). When one
/// is present, install a local policy override rather than editing the
/// vendor-owned profile file directly — the vendor profile explicitly
/// supports this via `include if exists <local/wg>`, so a package upgrade
/// cannot silently drop the fix — then reload it so the change takes effect
/// immediately without a reboot.
fn ensure_wireguard_apparmor_override() -> Result<(), String> {
    if !Path::new(WG_APPARMOR_VENDOR_PROFILE_PATH).is_file() {
        return Ok(());
    }
    write_atomic_text_file(
        Path::new(WG_APPARMOR_LOCAL_OVERRIDE_PATH),
        WG_APPARMOR_LOCAL_OVERRIDE_CONTENTS,
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o644,
        Uid::from_raw(0),
        Gid::from_raw(0),
        0o755,
    )?;
    run_command_checked("apparmor_parser", &["-r", WG_APPARMOR_VENDOR_PROFILE_PATH])
}

fn require_root_execution() -> Result<(), String> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    Err("run as root".to_owned())
}

fn require_linux_host() -> Result<(), String> {
    if cfg!(target_os = "linux") {
        return Ok(());
    }
    Err("ops install-systemd is only supported on Linux hosts".to_owned())
}

fn resolve_source_root() -> Result<PathBuf, String> {
    if let Some(candidate) = env_optional_string("RUSTYNET_INSTALL_SOURCE_ROOT")? {
        let path = PathBuf::from(candidate);
        if !path.is_absolute() {
            return Err(format!(
                "RUSTYNET_INSTALL_SOURCE_ROOT must be an absolute path: {}",
                path.display()
            ));
        }
        if has_install_sources(path.as_path()) {
            return Ok(path);
        }
        return Err(format!(
            "RUSTYNET_INSTALL_SOURCE_ROOT missing required systemd files: {}",
            path.display()
        ));
    }

    let cwd = std::env::current_dir().map_err(|err| format!("resolve cwd failed: {err}"))?;
    if has_install_sources(cwd.as_path()) {
        return Ok(cwd);
    }

    Err(
        "unable to resolve installer source root; set RUSTYNET_INSTALL_SOURCE_ROOT to repository root".to_owned(),
    )
}

fn install_sources(root: &Path) -> InstallSources {
    InstallSources {
        service: root.join("scripts/systemd/rustynetd.service"),
        helper_service: root.join("scripts/systemd/rustynetd-privileged-helper.service"),
        trust_refresh_service: root.join("scripts/systemd/rustynetd-trust-refresh.service"),
        trust_refresh_timer: root.join("scripts/systemd/rustynetd-trust-refresh.timer"),
        assignment_refresh_service: root
            .join("scripts/systemd/rustynetd-assignment-refresh.service"),
        assignment_refresh_timer: root.join("scripts/systemd/rustynetd-assignment-refresh.timer"),
        managed_dns_service: root.join("scripts/systemd/rustynetd-managed-dns.service"),
    }
}

fn has_install_sources(root: &Path) -> bool {
    let sources = install_sources(root);
    [
        sources.service,
        sources.helper_service,
        sources.trust_refresh_service,
        sources.trust_refresh_timer,
        sources.assignment_refresh_service,
        sources.assignment_refresh_timer,
        sources.managed_dns_service,
    ]
    .iter()
    .all(|path| path.is_file())
}

fn validate_source_paths(paths: &InstallSources) -> Result<(), String> {
    for (label, path) in [
        ("rustynetd.service", paths.service.as_path()),
        (
            "rustynetd-privileged-helper.service",
            paths.helper_service.as_path(),
        ),
        (
            "rustynetd-trust-refresh.service",
            paths.trust_refresh_service.as_path(),
        ),
        (
            "rustynetd-trust-refresh.timer",
            paths.trust_refresh_timer.as_path(),
        ),
        (
            "rustynetd-assignment-refresh.service",
            paths.assignment_refresh_service.as_path(),
        ),
        (
            "rustynetd-assignment-refresh.timer",
            paths.assignment_refresh_timer.as_path(),
        ),
        (
            "rustynetd-managed-dns.service",
            paths.managed_dns_service.as_path(),
        ),
    ] {
        validate_regular_file_non_symlink(path, label)?;
    }
    Ok(())
}

fn validate_regular_file_non_symlink(path: &Path, label: &str) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| format!("missing {label}: {} ({err})", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("{label} must not be a symlink: {}", path.display()));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{label} must be a regular file: {}",
            path.display()
        ));
    }
    Ok(())
}

pub(crate) fn read_env_file_values(path: &Path) -> Result<HashMap<String, String>, String> {
    let mut values = HashMap::new();
    if !path.exists() {
        return Ok(values);
    }
    let content = fs::read_to_string(path)
        .map_err(|err| format!("read environment file {} failed: {err}", path.display()))?;
    for raw_line in content.lines() {
        let line = raw_line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = raw_line.split_once('=') {
            if key.is_empty() || values.contains_key(key) {
                continue;
            }
            let parsed = parse_env_value(value).map_err(|err| {
                format!(
                    "parse environment file {} failed for key {key}: {err}",
                    path.display()
                )
            })?;
            values.insert(key.to_owned(), parsed);
        }
    }
    Ok(values)
}

fn env_optional_string(key: &str) -> Result<Option<String>, String> {
    match std::env::var(key) {
        Ok(value) => {
            if value.is_empty() {
                Ok(None)
            } else {
                Ok(Some(value))
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("environment variable {key} contains non-utf8 data"))
        }
    }
}

fn env_string_or_existing_default(
    key: &str,
    default: &str,
    existing: &HashMap<String, String>,
) -> Result<String, String> {
    match env_optional_string(key)? {
        Some(value) => Ok(value),
        None => match existing.get(key) {
            Some(value) if !value.is_empty() => Ok(value.clone()),
            _ => Ok(default.to_owned()),
        },
    }
}

fn env_string_or_existing_required(
    key: &str,
    existing: &HashMap<String, String>,
) -> Result<String, String> {
    match env_optional_string(key)? {
        Some(value) => Ok(value),
        None => match existing.get(key) {
            Some(value) if !value.is_empty() => Ok(value.clone()),
            _ => Err(format!(
                "missing required environment value: {key} (set it explicitly before install)"
            )),
        },
    }
}

fn env_string_or_default_process(key: &str, default: &str) -> Result<String, String> {
    match env_optional_string(key)? {
        Some(value) => Ok(value),
        None => Ok(default.to_owned()),
    }
}

fn env_path_or_existing_default(
    key: &str,
    default: &str,
    existing: &HashMap<String, String>,
) -> Result<PathBuf, String> {
    let value = env_string_or_existing_default(key, default, existing)?;
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(format!(
            "{key} must be an absolute path: {}",
            path.display()
        ));
    }
    Ok(path)
}

fn validate_node_role(value: &str) -> Result<(), String> {
    match value {
        "admin" | "client" | "blind_exit" => Ok(()),
        _ => Err(format!(
            "invalid node role: {value} (expected admin|client|blind_exit)"
        )),
    }
}

fn parse_install_bool(key: &str, value: &str) -> Result<bool, String> {
    match value {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(format!(
            "invalid {} value: {} (expected true|false)",
            key.to_lowercase().replace('_', " "),
            value
        )),
    }
}

fn parse_nonzero_u64(key: &str, value: &str) -> Result<u64, String> {
    let parsed = value.parse::<u64>().map_err(|_| {
        format!(
            "invalid {}: {}",
            key.to_lowercase().replace('_', " "),
            value
        )
    })?;
    if parsed == 0 {
        return Err(format!(
            "invalid {}: {}",
            key.to_lowercase().replace('_', " "),
            value
        ));
    }
    Ok(parsed)
}

fn parse_traversal_stun_servers_install(value: &str) -> Result<Vec<SocketAddr>, String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .parse::<SocketAddr>()
                .map_err(|err| format!("invalid traversal stun servers entry {entry}: {err}"))
        })
        .collect()
}

fn parse_dns_resolver_bind_addr_install(value: &str) -> Result<SocketAddr, String> {
    let addr = value
        .parse::<SocketAddr>()
        .map_err(|err| format!("invalid dns resolver bind addr: {err}"))?;
    if !addr.ip().is_loopback() {
        return Err("dns resolver bind addr must be loopback".to_owned());
    }
    if !matches!(addr.ip(), IpAddr::V4(_)) {
        return Err(
            "dns resolver bind addr for managed DNS routing must be an IPv4 loopback address"
                .to_owned(),
        );
    }
    Ok(addr)
}

/// D3: the env entry always holds the CANONICAL decimal of the parsed port,
/// so a raw `051820` or `+51820` spelling is normalised before it is written
/// (the CS4 pin reader refuses non-canonical spellings).
fn wireguard_listen_port_env_entry(port: u16) -> (String, String) {
    ("RUSTYNET_WG_LISTEN_PORT".to_owned(), port.to_string())
}

fn parse_wireguard_port(value: &str) -> Result<u16, String> {
    let port = value
        .parse::<u16>()
        .map_err(|_| format!("invalid wireguard listen port: {value} (expected 1-65535)"))?;
    if port == 0 {
        return Err(format!(
            "invalid wireguard listen port: {value} (expected 1-65535)"
        ));
    }
    // R-1 (owner): the gossip and anchor bundle-pull ports are reserved for
    // those listeners. Refuse the PARSED number (051821/+51821 parse to
    // 51821), before anything is written: the call site runs ahead of the
    // env-file write, so a refused port aborts the install (fail closed).
    if port == rustynetd::gossip_transport::RUSTYNET_GOSSIP_PORT {
        return Err(format!(
            "invalid wireguard listen port: {value} (port {port} is reserved for the gossip transport; choose another port)"
        ));
    }
    let anchor_pull_port = rustynetd::daemon::DEFAULT_ANCHOR_BUNDLE_PULL_ADDR
        .rsplit_once(':')
        .and_then(|(_, port_text)| port_text.parse::<u16>().ok());
    let Some(anchor_pull_port) = anchor_pull_port else {
        return Err(format!(
            "invalid wireguard listen port: {value} (cannot parse the port of rustynetd::daemon::DEFAULT_ANCHOR_BUNDLE_PULL_ADDR; refusing every port)"
        ));
    };
    if port == anchor_pull_port {
        return Err(format!(
            "invalid wireguard listen port: {value} (port {port} is reserved for the anchor bundle pull listener; choose another port)"
        ));
    }
    Ok(port)
}

fn detect_default_egress_interface() -> Result<String, String> {
    let output = run_command_capture("ip", &["-o", "-4", "route", "show", "to", "default"])?;
    if let Some(interface) = parse_first_route_interface(output.as_str()) {
        return Ok(interface);
    }
    Err("unable to detect default egress interface; set RUSTYNET_EGRESS_INTERFACE".to_owned())
}

/// Who chose the `RUSTYNET_EGRESS_INTERFACE` value now in [`ENV_DST`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EgressPinProvenance {
    /// An operator set `RUSTYNET_EGRESS_INTERFACE` explicitly (or a prior
    /// install recorded that they had).
    Operator,
    /// This installer derived the value from live routing state.
    Derived,
}

impl EgressPinProvenance {
    fn as_str(self) -> &'static str {
        match self {
            Self::Operator => EGRESS_SOURCE_OPERATOR,
            Self::Derived => EGRESS_SOURCE_DERIVED,
        }
    }

    /// Read the marker written by a previous install.
    ///
    /// Anything that is not exactly `derived` — a missing marker (every env
    /// file written before this marker existed), an empty value, or an
    /// unrecognised one — reads as [`Self::Operator`]. That is the fail-closed
    /// direction: unknown provenance keeps the strict behaviour of refusing to
    /// install against a pin naming an absent interface, so an operator's
    /// explicit configuration is never overridden on a guess.
    fn from_marker(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some(value) if value == EGRESS_SOURCE_DERIVED => Self::Derived,
            _ => Self::Operator,
        }
    }
}

/// The resolved egress interface plus enough provenance to decide whether a
/// pin naming a now-absent interface may be repaired or must fail the install.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ResolvedEgressInterface {
    interface: String,
    provenance: EgressPinProvenance,
    /// True only when the value was carried over from the existing env file
    /// rather than computed from live state during this run. A value computed
    /// this run is by construction not stale, so only an inherited one is ever
    /// a re-derive candidate.
    inherited: bool,
}

/// Whether an inherited pin whose interface no longer exists may be re-derived
/// rather than failing the install.
///
/// Both conditions are required. `inherited` excludes values this run just
/// computed (re-deriving those would loop on a genuine detection failure), and
/// `Derived` excludes operator configuration, which must keep failing loudly.
fn inherited_pin_may_be_rederived(resolved: &ResolvedEgressInterface) -> bool {
    resolved.inherited && resolved.provenance == EgressPinProvenance::Derived
}

/// The subset of the lab substrate-transit attestation this installer needs:
/// which interface carries the overlay and which one carries the underlay.
///
/// LAB-ONLY (AQ-256, design D): compiled only under `--features vm-lab`, so a
/// default (shipped) CLI carries no lab-aware code at all. The write side
/// lives in the vm-lab-gated `ops_vm_lab_substrate_transit` module.
#[cfg(feature = "vm-lab")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LabTransitAttestation {
    pub(crate) overlay_interface: String,
    pub(crate) underlay_interface: String,
}

#[cfg(feature = "vm-lab")]
impl LabTransitAttestation {
    /// Strict parser mirroring the daemon contract: the first line must be
    /// `version=1`, the overlay/underlay keys must each appear exactly once,
    /// the overlay must be one of the known lab overlay interfaces, and at
    /// least one peer line must be present.
    pub(crate) fn parse(content: &str) -> Result<Self, String> {
        const OVERLAY_INTERFACES: [&str; 2] = ["rustynet-vx0", "rustynet-vxl"];
        let mut overlay: Option<String> = None;
        let mut underlay: Option<String> = None;
        let mut peers = 0usize;
        for (index, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim_end_matches('\r');
            if index == 0 {
                if line != "version=1" {
                    return Err("attestation must start with version=1".to_owned());
                }
                continue;
            }
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!("malformed attestation line: {line}"));
            };
            match key {
                "version" => return Err("duplicate version= line".to_owned()),
                "overlay_interface" => {
                    if overlay.replace(value.to_owned()).is_some() {
                        return Err("duplicate overlay_interface= line".to_owned());
                    }
                }
                "underlay_interface" => {
                    if underlay.replace(value.to_owned()).is_some() {
                        return Err("duplicate underlay_interface= line".to_owned());
                    }
                }
                "peer" => peers += 1,
                other => return Err(format!("unknown attestation key: {other}")),
            }
        }
        let overlay_interface =
            overlay.ok_or_else(|| "attestation missing overlay_interface".to_owned())?;
        let underlay_interface =
            underlay.ok_or_else(|| "attestation missing underlay_interface".to_owned())?;
        if !OVERLAY_INTERFACES.contains(&overlay_interface.as_str()) {
            return Err(format!(
                "attestation overlay_interface {overlay_interface} is not a lab overlay interface"
            ));
        }
        if underlay_interface.is_empty() {
            return Err("attestation underlay_interface is empty".to_owned());
        }
        if peers == 0 {
            return Err("attestation carries no peer= lines".to_owned());
        }
        Ok(Self {
            overlay_interface,
            underlay_interface,
        })
    }
}

/// Path duplicated from the vm-lab-gated ops module (that module is
/// binary-only under `--features vm-lab` and cannot be referenced from here).
#[cfg(feature = "vm-lab")]
const LAB_SUBSTRATE_TRANSIT_PATH: &str = "/etc/rustynet/lab/substrate-transit";

/// Reads and parses the lab attestation at `path`, if present. Any absence or
/// parse failure degrades to `None`: the installer must keep behaving
/// byte-for-byte like the pre-substrate installer whenever no lab attestation
/// exists. Only a regular file (never a symlink) owned by root and not
/// group/other-writable counts, mirroring the daemon's leaf rules.
#[cfg(feature = "vm-lab")]
fn read_lab_transit_attestation_at(
    path: &Path,
    required_uid: u32,
) -> Option<LabTransitAttestation> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file()
        || metadata.mode() & 0o022 != 0
        || metadata.uid() != required_uid
    {
        return None;
    }
    let content = std::fs::read_to_string(path).ok()?;
    LabTransitAttestation::parse(&content).ok()
}

/// Egress interface for a selected exit endpoint, honoring the lab substrate
/// attestation: when the route to the exit endpoint lands on the attested
/// overlay interface, the underlay interface is what traffic must use. A
/// route answer equal to the configured tunnel interface carries no
/// information about the physical route — the running daemon's policy table
/// captured the lookup — so with an attestation it swaps to the underlay for
/// exactly the same reason; without one the answer is returned unchanged
/// (fail closed: never a swap from an untrusted source).
#[cfg(feature = "vm-lab")]
fn resolve_endpoint_derived_egress(
    route_derived: &str,
    lab_transit: Option<&LabTransitAttestation>,
    tunnel_interface: &str,
) -> String {
    match lab_transit {
        Some(attestation)
            if attestation.overlay_interface == route_derived
                || route_derived == tunnel_interface =>
        {
            attestation.underlay_interface.clone()
        }
        _ => route_derived.to_owned(),
    }
}

/// The egress interface the selected exit endpoint routes through. Without
/// the lab feature this is exactly the route-derived interface; with it, the
/// lab substrate attestation may substitute the underlay for the overlay —
/// or for a tunnel-captured route answer (see
/// [`resolve_endpoint_derived_egress`]). `tunnel_interface` is the CONFIGURED
/// tunnel name (`RUSTYNET_WG_INTERFACE`), never a hard-coded literal.
fn derive_endpoint_egress(
    endpoint: &str,
    #[cfg(feature = "vm-lab")] tunnel_interface: &str,
    #[cfg(not(feature = "vm-lab"))] _tunnel_interface: &str,
) -> Result<String, String> {
    #[cfg(feature = "vm-lab")]
    {
        derive_endpoint_egress_with(
            endpoint,
            tunnel_interface,
            &detect_egress_interface_for_endpoint,
            Path::new(LAB_SUBSTRATE_TRANSIT_PATH),
            0,
        )
    }
    #[cfg(not(feature = "vm-lab"))]
    {
        detect_egress_interface_for_endpoint(endpoint)
    }
}

/// [`derive_endpoint_egress`] with the route detector, the attestation path
/// and the required owner injected, so the glue (the attestation actually being
/// consulted and its underlay actually substituted) is unit-testable.
#[cfg(feature = "vm-lab")]
fn derive_endpoint_egress_with(
    endpoint: &str,
    tunnel_interface: &str,
    detect: &dyn Fn(&str) -> Result<String, String>,
    attestation_path: &Path,
    required_uid: u32,
) -> Result<String, String> {
    let route_derived = detect(endpoint)?;
    let attestation = read_lab_transit_attestation_at(attestation_path, required_uid);
    Ok(resolve_endpoint_derived_egress(
        &route_derived,
        attestation.as_ref(),
        tunnel_interface,
    ))
}

/// An explicit egress value must match the (substituted) endpoint-derived one,
/// otherwise the operator pin would silently steer traffic somewhere the
/// selected exit endpoint does not route through.
fn confirm_explicit_egress(
    explicit_egress: Option<&str>,
    derived: &str,
    endpoint: &str,
) -> Result<bool, String> {
    let Some(explicit_value) = explicit_egress else {
        return Ok(false);
    };
    if explicit_value.trim().is_empty() {
        return Ok(false);
    }
    if explicit_value != derived {
        return Err(format!(
            "explicit egress interface {explicit_value} does not route to selected exit endpoint {endpoint}; expected {derived}"
        ));
    }
    Ok(true)
}

fn resolve_egress_interface(
    explicit_egress: Option<String>,
    existing_egress: Option<String>,
    existing_provenance: EgressPinProvenance,
    selected_exit_endpoint: Option<&str>,
    tunnel_interface: &str,
) -> Result<ResolvedEgressInterface, String> {
    // The seam keeps its `Fn(&str)` shape: the configured tunnel name is
    // captured here so the endpoint-derived egress can recognise a
    // tunnel-captured route answer without threading another parameter
    // through every seam consumer.
    resolve_egress_interface_with(
        explicit_egress,
        existing_egress,
        existing_provenance,
        selected_exit_endpoint,
        &|endpoint| derive_endpoint_egress(endpoint, tunnel_interface),
    )
}

/// [`resolve_egress_interface`] with the endpoint-derived egress injected.
fn resolve_egress_interface_with(
    explicit_egress: Option<String>,
    existing_egress: Option<String>,
    existing_provenance: EgressPinProvenance,
    selected_exit_endpoint: Option<&str>,
    derive_egress: &dyn Fn(&str) -> Result<String, String>,
) -> Result<ResolvedEgressInterface, String> {
    if let Some(endpoint) = selected_exit_endpoint {
        let derived = derive_egress(endpoint)?;
        let operator_confirmed =
            confirm_explicit_egress(explicit_egress.as_deref(), &derived, endpoint)?;
        return Ok(ResolvedEgressInterface {
            interface: derived,
            // The operator did state this value explicitly; it merely happens
            // to agree with the derived one. Recording it as derived would
            // downgrade a real operator pin into an auto-healable one.
            provenance: if operator_confirmed {
                EgressPinProvenance::Operator
            } else {
                EgressPinProvenance::Derived
            },
            inherited: false,
        });
    }

    if let Some(value) = explicit_egress
        && !value.trim().is_empty()
    {
        return Ok(ResolvedEgressInterface {
            interface: value,
            provenance: EgressPinProvenance::Operator,
            inherited: false,
        });
    }
    if let Some(value) = existing_egress
        && !value.trim().is_empty()
    {
        return Ok(ResolvedEgressInterface {
            interface: value,
            // Carry the recorded provenance forward. Re-classifying an
            // inherited value as derived would let one marker-less re-install
            // turn an operator pin into one this installer may overwrite.
            provenance: existing_provenance,
            inherited: true,
        });
    }
    Ok(ResolvedEgressInterface {
        interface: detect_default_egress_interface()?,
        provenance: EgressPinProvenance::Derived,
        inherited: false,
    })
}

fn detect_egress_interface_for_endpoint(endpoint: &str) -> Result<String, String> {
    let socket_addr = endpoint
        .parse::<SocketAddr>()
        .map_err(|_| format!("invalid selected-exit endpoint format: {endpoint}"))?;
    detect_egress_interface_for_ip(socket_addr.ip())
}

fn detect_egress_interface_for_ip(ip: IpAddr) -> Result<String, String> {
    let (args_prefix, ip_arg) = match ip {
        IpAddr::V4(value) => (vec!["-o", "-4", "route", "get"], value.to_string()),
        IpAddr::V6(value) => (vec!["-o", "-6", "route", "get"], value.to_string()),
    };
    let mut args = args_prefix;
    args.push(ip_arg.as_str());
    let output = run_command_capture("ip", args.as_slice())?;
    if let Some(interface) = parse_first_route_interface(output.as_str()) {
        return Ok(interface);
    }
    Err(format!(
        "unable to detect egress interface for selected exit destination {ip}"
    ))
}

fn parse_first_route_interface(output: &str) -> Option<String> {
    output
        .lines()
        .find_map(parse_dev_interface_token)
        .map(std::string::ToString::to_string)
}

fn parse_dev_interface_token(line: &str) -> Option<&str> {
    let tokens = line.split_whitespace().collect::<Vec<_>>();
    for (idx, token) in tokens.iter().enumerate() {
        if *token == "dev" {
            return tokens.get(idx + 1).copied();
        }
    }
    tokens.get(4).copied()
}

fn detect_selected_exit_endpoint_for_egress(
    assignment_bundle_path: &Path,
    assignment_refresh_env_path: &Path,
) -> Result<Option<String>, String> {
    let preferred_exit_node_id = read_assignment_refresh_exit_node_id(assignment_refresh_env_path)?;
    if !assignment_bundle_path.exists() {
        if let Some(exit_node_id) = preferred_exit_node_id {
            return Err(format!(
                "selected exit node {exit_node_id} is set but assignment bundle is missing: {}",
                assignment_bundle_path.display()
            ));
        }
        return Ok(None);
    }
    if !assignment_bundle_path.is_file() {
        return Err(format!(
            "assignment bundle path must be a regular file: {}",
            assignment_bundle_path.display()
        ));
    }
    let fields = read_env_file_values(assignment_bundle_path)?;
    let selected_exit_node_id =
        resolve_selected_exit_node_id(&fields, preferred_exit_node_id.as_deref());
    let Some(exit_node_id) = selected_exit_node_id else {
        return Ok(None);
    };
    let endpoint = assignment_peer_endpoint(&fields, exit_node_id.as_str())?;
    Ok(Some(endpoint))
}

fn read_assignment_refresh_exit_node_id(path: &Path) -> Result<Option<String>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let values = read_env_file_values(path)?;
    let raw = match values.get("RUSTYNET_ASSIGNMENT_EXIT_NODE_ID") {
        Some(value) => value.trim(),
        None => return Ok(None),
    };
    if raw.is_empty() {
        return Ok(None);
    }
    if !is_valid_assignment_node_id(raw) {
        return Err(format!(
            "invalid RUSTYNET_ASSIGNMENT_EXIT_NODE_ID in {}: {}",
            path.display(),
            raw
        ));
    }
    Ok(Some(raw.to_owned()))
}

fn render_assignment_refresh_env_contents(
    fallback_target_node_id: &str,
    target_node_id_raw: Option<String>,
    nodes_spec_raw: Option<String>,
    allow_spec_raw: Option<String>,
    exit_node_id_raw: Option<String>,
    existing: &HashMap<String, String>,
) -> Result<String, String> {
    let target_node_id = resolve_assignment_refresh_value(
        "RUSTYNET_ASSIGNMENT_TARGET_NODE_ID",
        target_node_id_raw,
        existing,
        Some(fallback_target_node_id),
    )?;
    if !is_valid_assignment_node_id(target_node_id.as_str()) {
        return Err(format!(
            "assignment auto-refresh requires a valid RUSTYNET_ASSIGNMENT_TARGET_NODE_ID; unsupported characters in {target_node_id}",
        ));
    }

    let nodes_spec = resolve_assignment_refresh_value(
        "RUSTYNET_ASSIGNMENT_NODES",
        nodes_spec_raw,
        existing,
        None,
    )?;
    let allow_spec = resolve_assignment_refresh_value(
        "RUSTYNET_ASSIGNMENT_ALLOW",
        allow_spec_raw,
        existing,
        None,
    )?;
    let exit_node_id = resolve_assignment_refresh_optional_value(
        "RUSTYNET_ASSIGNMENT_EXIT_NODE_ID",
        exit_node_id_raw,
        existing,
    )?;
    if let Some(value) = exit_node_id.as_deref()
        && !is_valid_assignment_node_id(value)
    {
        return Err(format!(
            "assignment auto-refresh requires a valid RUSTYNET_ASSIGNMENT_EXIT_NODE_ID; unsupported characters in {value}",
        ));
    }

    let mut rendered = String::new();
    rendered.push_str(
        format_env_assignment(
            "RUSTYNET_ASSIGNMENT_TARGET_NODE_ID",
            target_node_id.as_str(),
        )?
        .as_str(),
    );
    rendered.push('\n');
    rendered.push_str(
        format_env_assignment("RUSTYNET_ASSIGNMENT_NODES", nodes_spec.as_str())?.as_str(),
    );
    rendered.push('\n');
    rendered.push_str(
        format_env_assignment("RUSTYNET_ASSIGNMENT_ALLOW", allow_spec.as_str())?.as_str(),
    );
    rendered.push('\n');
    if let Some(value) = exit_node_id {
        rendered.push_str(
            format_env_assignment("RUSTYNET_ASSIGNMENT_EXIT_NODE_ID", value.as_str())?.as_str(),
        );
        rendered.push('\n');
    }
    Ok(rendered)
}

fn resolve_assignment_refresh_value(
    key: &str,
    explicit: Option<String>,
    existing: &HashMap<String, String>,
    fallback: Option<&str>,
) -> Result<String, String> {
    let resolved = explicit
        .or_else(|| existing.get(key).cloned())
        .unwrap_or_else(|| fallback.unwrap_or_default().to_owned())
        .trim()
        .to_owned();
    if resolved.is_empty() {
        return Err(format!(
            "assignment auto-refresh requires {key}; set it explicitly or provide it in {ASSIGNMENT_REFRESH_ENV_DST}"
        ));
    }
    validate_env_line(key, resolved.as_str())?;
    Ok(resolved)
}

fn resolve_assignment_refresh_optional_value(
    key: &str,
    explicit: Option<String>,
    existing: &HashMap<String, String>,
) -> Result<Option<String>, String> {
    let Some(raw) = explicit.or_else(|| existing.get(key).cloned()) else {
        return Ok(None);
    };
    let normalized = raw.trim().to_owned();
    if normalized.is_empty() {
        return Ok(None);
    }
    validate_env_line(key, normalized.as_str())?;
    Ok(Some(normalized))
}

fn is_valid_assignment_node_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-'))
}

fn resolve_selected_exit_node_id(
    fields: &HashMap<String, String>,
    preferred_exit_node_id: Option<&str>,
) -> Option<String> {
    if let Some(value) = preferred_exit_node_id
        && !value.trim().is_empty()
    {
        return Some(value.to_owned());
    }

    let route_count = fields
        .get("route_count")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0)
        .min(MAX_ASSIGNMENT_ROUTE_SCAN);

    for index in 0..route_count {
        let destination_key = format!("route.{index}.destination_cidr");
        let kind_key = format!("route.{index}.kind");
        let via_key = format!("route.{index}.via_node");
        let Some(destination) = fields.get(destination_key.as_str()) else {
            continue;
        };
        let Some(kind) = fields.get(kind_key.as_str()) else {
            continue;
        };
        let Some(via_node) = fields.get(via_key.as_str()) else {
            continue;
        };
        let destination = destination.trim();
        let kind = kind.trim();
        let via_node = via_node.trim();
        if destination == DEFAULT_EXIT_ROUTE_CIDR && kind == "exit_default" && !via_node.is_empty()
        {
            return Some(via_node.to_owned());
        }
    }

    for (key, value) in fields {
        let Some(index) = parse_indexed_key_component(key.as_str(), "route.", ".destination_cidr")
        else {
            continue;
        };
        if value.trim() != DEFAULT_EXIT_ROUTE_CIDR {
            continue;
        }
        let kind_key = format!("route.{index}.kind");
        let via_key = format!("route.{index}.via_node");
        let Some(kind) = fields.get(kind_key.as_str()) else {
            continue;
        };
        let Some(via_node) = fields.get(via_key.as_str()) else {
            continue;
        };
        let kind = kind.trim();
        let via_node = via_node.trim();
        if kind == "exit_default" && !via_node.is_empty() {
            return Some(via_node.to_owned());
        }
    }

    None
}

fn assignment_peer_endpoint(
    fields: &HashMap<String, String>,
    target_node_id: &str,
) -> Result<String, String> {
    let peer_count = fields
        .get("peer_count")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0)
        .min(MAX_ASSIGNMENT_PEER_SCAN);

    for index in 0..peer_count {
        let node_id_key = format!("peer.{index}.node_id");
        let endpoint_key = format!("peer.{index}.endpoint");
        let Some(node_id) = fields.get(node_id_key.as_str()) else {
            continue;
        };
        if node_id.trim() != target_node_id {
            continue;
        }
        let endpoint = fields.get(endpoint_key.as_str()).ok_or_else(|| {
            format!("assignment bundle missing endpoint for selected exit node {target_node_id}")
        })?;
        let endpoint = endpoint.trim();
        endpoint.parse::<SocketAddr>().map_err(|_| {
            format!("assignment bundle has invalid endpoint for selected exit node {target_node_id}: {endpoint}")
        })?;
        return Ok(endpoint.to_owned());
    }

    for (key, value) in fields {
        let Some(index) = parse_indexed_key_component(key.as_str(), "peer.", ".node_id") else {
            continue;
        };
        if value.trim() != target_node_id {
            continue;
        }
        let endpoint_key = format!("peer.{index}.endpoint");
        let endpoint = fields.get(endpoint_key.as_str()).ok_or_else(|| {
            format!("assignment bundle missing endpoint for selected exit node {target_node_id}")
        })?;
        let endpoint = endpoint.trim();
        endpoint.parse::<SocketAddr>().map_err(|_| {
            format!("assignment bundle has invalid endpoint for selected exit node {target_node_id}: {endpoint}")
        })?;
        return Ok(endpoint.to_owned());
    }

    Err(format!(
        "assignment bundle missing selected exit node peer entry: {target_node_id}"
    ))
}

fn parse_indexed_key_component(key: &str, prefix: &str, suffix: &str) -> Option<usize> {
    if !key.starts_with(prefix) || !key.ends_with(suffix) {
        return None;
    }
    let middle = &key[prefix.len()..key.len().saturating_sub(suffix.len())];
    if middle.is_empty() || !middle.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    middle.parse::<usize>().ok()
}

fn ensure_interface_exists(interface: &str) -> Result<(), String> {
    run_command_checked("ip", &["link", "show", interface])
        .map_err(|_| format!("egress interface does not exist: {interface}"))
}

fn ensure_group_exists(group_name: &str) -> Result<(), String> {
    if lookup_gid_optional(group_name)?.is_some() {
        return Ok(());
    }
    run_command_checked("groupadd", &["--system", group_name])?;
    if lookup_gid_optional(group_name)?.is_none() {
        return Err(format!("failed to create system group: {group_name}"));
    }
    Ok(())
}

fn ensure_user_exists(user_name: &str, group_name: &str) -> Result<(), String> {
    if lookup_uid_optional(user_name)?.is_some() {
        return Ok(());
    }
    run_command_checked(
        "useradd",
        &[
            "--system",
            "--gid",
            group_name,
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
            user_name,
        ],
    )?;
    if lookup_uid_optional(user_name)?.is_none() {
        return Err(format!("failed to create system user: {user_name}"));
    }
    Ok(())
}

fn lookup_gid_optional(group_name: &str) -> Result<Option<Gid>, String> {
    Group::from_name(group_name)
        .map_err(|err| format!("resolve group {group_name} failed: {err}"))
        .map(|group| group.map(|entry| entry.gid))
}

fn lookup_gid(group_name: &str) -> Result<Gid, String> {
    lookup_gid_optional(group_name)?
        .ok_or_else(|| format!("group not found after setup: {group_name}"))
}

fn lookup_uid_optional(user_name: &str) -> Result<Option<Uid>, String> {
    User::from_name(user_name)
        .map_err(|err| format!("resolve user {user_name} failed: {err}"))
        .map(|user| user.map(|entry| entry.uid))
}

fn lookup_uid(user_name: &str) -> Result<Uid, String> {
    lookup_uid_optional(user_name)?
        .ok_or_else(|| format!("user not found after setup: {user_name}"))
}

fn ensure_directory_with_owner_mode(
    path: &Path,
    mode: u32,
    owner: Uid,
    group: Gid,
) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "directory must not be a symlink: {}",
                    path.display()
                ));
            }
            if !metadata.file_type().is_dir() {
                return Err(format!("path must be a directory: {}", path.display()));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|create_err| {
                format!("create directory {} failed: {create_err}", path.display())
            })?;
        }
        Err(err) => {
            return Err(format!(
                "inspect directory {} failed: {err}",
                path.display()
            ));
        }
    }

    chown(path, Some(owner), Some(group))
        .map_err(|err| format!("set directory owner {} failed: {err}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|err| format!("set directory mode {} failed: {err}", path.display()))?;
    Ok(())
}

fn ensure_parent_dir_if_missing(
    target: &Path,
    owner: Uid,
    group: Gid,
    mode: u32,
) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| format!("target path has no parent directory: {}", target.display()))?;
    match fs::symlink_metadata(parent) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "parent directory must not be a symlink: {}",
                    parent.display()
                ));
            }
            if !metadata.file_type().is_dir() {
                return Err(format!(
                    "parent path is not a directory: {}",
                    parent.display()
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent).map_err(|create_err| {
                format!("create directory {} failed: {create_err}", parent.display())
            })?;
            chown(parent, Some(owner), Some(group)).map_err(|chown_err| {
                format!(
                    "set directory owner {} failed: {chown_err}",
                    parent.display()
                )
            })?;
            fs::set_permissions(parent, fs::Permissions::from_mode(mode)).map_err(|perm_err| {
                format!("set directory mode {} failed: {perm_err}", parent.display())
            })?;
            Ok(())
        }
        Err(err) => Err(format!(
            "inspect directory {} failed: {err}",
            parent.display()
        )),
    }
}

fn install_file(
    source: &Path,
    destination: &Path,
    mode: u32,
    owner: Uid,
    group: Gid,
    label: &str,
) -> Result<(), String> {
    copy_file_with_owner_mode(source, destination, owner, group, mode, label)
}

fn copy_file_with_owner_mode(
    source: &Path,
    destination: &Path,
    owner: Uid,
    group: Gid,
    mode: u32,
    label: &str,
) -> Result<(), String> {
    validate_regular_file_non_symlink(source, label)?;

    match fs::symlink_metadata(destination) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "destination must not be a symlink: {}",
                    destination.display()
                ));
            }
            if metadata.file_type().is_dir() {
                return Err(format!(
                    "destination must be a file path: {}",
                    destination.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "inspect destination {} failed: {err}",
                destination.display()
            ));
        }
    }

    fs::copy(source, destination).map_err(|err| {
        format!(
            "install {label} {} -> {} failed: {err}",
            source.display(),
            destination.display()
        )
    })?;

    chown(destination, Some(owner), Some(group))
        .map_err(|err| format!("set {label} owner {} failed: {err}", destination.display()))?;
    fs::set_permissions(destination, fs::Permissions::from_mode(mode))
        .map_err(|err| format!("set {label} mode {} failed: {err}", destination.display()))?;
    Ok(())
}

fn set_owner_mode_if_exists(path: &Path, owner: Uid, group: Gid, mode: u32) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!("path must not be a symlink: {}", path.display()));
            }
            chown(path, Some(owner), Some(group))
                .map_err(|err| format!("set owner {} failed: {err}", path.display()))?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .map_err(|err| format!("set mode {} failed: {err}", path.display()))?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("inspect {} failed: {err}", path.display())),
    }
}

fn set_owner_mode_on_key_custody_artifacts(
    encrypted_key_path: &Path,
    owner: Uid,
    group: Gid,
    mode: u32,
) -> Result<(), String> {
    let parent = encrypted_key_path.parent().ok_or_else(|| {
        format!(
            "encrypted key path has no parent directory: {}",
            encrypted_key_path.display()
        )
    })?;
    let entries = fs::read_dir(parent).map_err(|err| {
        format!(
            "read key custody directory {} failed: {err}",
            parent.display()
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "read key custody entry in {} failed: {err}",
                parent.display()
            )
        })?;
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if !is_private_key_custody_artifact_name(file_name.as_ref()) {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(path.as_path()).map_err(|err| {
            format!(
                "inspect key custody artifact {} failed: {err}",
                path.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "key custody artifact must not be a symlink: {}",
                path.display()
            ));
        }
        if !metadata.file_type().is_file() {
            return Err(format!(
                "key custody artifact must be a regular file: {}",
                path.display()
            ));
        }
        chown(path.as_path(), Some(owner), Some(group)).map_err(|err| {
            format!(
                "set key custody artifact owner {} failed: {err}",
                path.display()
            )
        })?;
        fs::set_permissions(path.as_path(), fs::Permissions::from_mode(mode)).map_err(|err| {
            format!(
                "set key custody artifact mode {} failed: {err}",
                path.display()
            )
        })?;
    }
    Ok(())
}

/// Whether `ops install-systemd` should emit the gossip env pair.
///
/// Extracted so the decision is testable. The surrounding function needs root
/// and a real system, so a test that only compared path constants passed even
/// with the rule deleted — which is exactly what the first version of this
/// test did.
///
/// Two necessary conditions. The secret must exist, and it must sit in the
/// directory the ownership sweep covers — the parent of the WireGuard encrypted
/// key, which is operator-overridable while the gossip path is fixed. Emitting
/// without the second hands the daemon a secret it cannot read, and
/// `build_gossip_node` turns that into a refusal to START.
fn should_emit_gossip_env_pair(
    gossip_secret_path: &Path,
    wireguard_encrypted_private_key_path: &Path,
    gossip_secret_exists: bool,
) -> bool {
    gossip_secret_exists
        && gossip_secret_path.parent() == wireguard_encrypted_private_key_path.parent()
}

fn is_private_key_custody_artifact_name(file_name: &str) -> bool {
    const PREFIX: &[u8] = b"wg-private-";
    let bytes = file_name.as_bytes();
    bytes.starts_with(PREFIX) && file_name.ends_with(".enc")
}

fn secure_remove_file(path: &Path) -> Result<(), String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("inspect {} failed: {err}", path.display())),
    };

    if metadata.file_type().is_symlink() {
        fs::remove_file(path)
            .map_err(|err| format!("remove symlink {} failed: {err}", path.display()))?;
        return Ok(());
    }

    if !metadata.file_type().is_file() {
        return Err(format!(
            "secure remove requires a regular file: {}",
            path.display()
        ));
    }

    scrub_file_contents(path)?;
    fs::remove_file(path).map_err(|err| format!("remove {} failed: {err}", path.display()))?;
    Ok(())
}

fn scrub_file_contents(path: &Path) -> Result<(), String> {
    let metadata = fs::metadata(path)
        .map_err(|err| format!("inspect file {} failed: {err}", path.display()))?;
    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|err| format!("open {} failed: {err}", path.display()))?;
    let mut remaining = metadata.len();
    let zero_chunk = [0u8; 8192];
    while remaining > 0 {
        let write_len = usize::try_from(std::cmp::min(remaining, zero_chunk.len() as u64))
            .map_err(|_| "internal length conversion failed".to_owned())?;
        file.write_all(&zero_chunk[..write_len])
            .map_err(|err| format!("scrub write {} failed: {err}", path.display()))?;
        remaining = remaining.saturating_sub(write_len as u64);
    }
    file.sync_all()
        .map_err(|err| format!("sync {} failed: {err}", path.display()))?;
    file.set_len(0)
        .map_err(|err| format!("truncate {} failed: {err}", path.display()))?;
    file.sync_all()
        .map_err(|err| format!("sync {} after truncate failed: {err}", path.display()))?;
    Ok(())
}

fn bytes_to_hex(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn create_secure_temp_file(dir: &Path, prefix: &str) -> Result<PathBuf, String> {
    let mut random_bytes = [0u8; 8];
    for _ in 0..32 {
        fill_os_random_bytes(&mut random_bytes, "temporary filename")?;
        let candidate = dir.join(format!("{prefix}{}", bytes_to_hex(&random_bytes)));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        match options.open(&candidate) {
            Ok(_) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "create temporary file {} failed: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "unable to allocate secure temporary file in {}",
        dir.display()
    ))
}

fn publish_file_with_owner_mode(
    source_tmp_path: &Path,
    destination_path: &Path,
    owner: Uid,
    group: Gid,
    mode: u32,
    label: &str,
) -> Result<(), String> {
    chown(source_tmp_path, Some(owner), Some(group)).map_err(|err| {
        format!(
            "set {label} owner {} failed: {err}",
            source_tmp_path.display()
        )
    })?;
    fs::set_permissions(source_tmp_path, fs::Permissions::from_mode(mode)).map_err(|err| {
        format!(
            "set {label} mode {} failed: {err}",
            source_tmp_path.display()
        )
    })?;
    fs::rename(source_tmp_path, destination_path).map_err(|err| {
        format!(
            "publish {label} to {} failed: {err}",
            destination_path.display()
        )
    })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_atomic_text_file(
    target: &Path,
    body: &str,
    owner: Uid,
    group: Gid,
    mode: u32,
    parent_owner: Uid,
    parent_group: Gid,
    parent_mode: u32,
) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| format!("target path has no parent: {}", target.display()))?;
    ensure_directory_with_owner_mode(parent, parent_mode, parent_owner, parent_group)?;

    let tmp = create_secure_temp_file(parent, "rustynetd.env.tmp.")?;
    {
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(tmp.as_path())
            .map_err(|err| format!("open temporary file {} failed: {err}", tmp.display()))?;
        file.write_all(body.as_bytes())
            .map_err(|err| format!("write temporary file {} failed: {err}", tmp.display()))?;
        file.sync_all()
            .map_err(|err| format!("sync temporary file {} failed: {err}", tmp.display()))?;
    }
    publish_file_with_owner_mode(
        tmp.as_path(),
        target,
        owner,
        group,
        mode,
        "environment file",
    )
}

fn run_command_capture(command: &str, args: &[&str]) -> Result<String, String> {
    let output = crate::root_exec::command(command)?
        .args(args)
        .output()
        .map_err(|err| format!("execute {} failed: {err}", format_command(command, args)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let details = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!(
            "command failed ({}): {}",
            format_command(command, args),
            details
        ));
    }

    String::from_utf8(output.stdout).map_err(|err| {
        format!(
            "decode output for {} failed: {err}",
            format_command(command, args)
        )
    })
}

fn run_command_checked(command: &str, args: &[&str]) -> Result<(), String> {
    run_command_capture(command, args).map(|_| ())
}

fn run_command_capture_with_env(
    command: &str,
    args: &[&str],
    env_vars: &[(&str, &str)],
) -> Result<String, String> {
    // `rustynet` here means "re-invoke myself"; resolve it to the running
    // binary instead of letting PATH decide. Under `sudo` the child gets
    // `secure_path` from /etc/sudoers, which on the RHEL family omits
    // /usr/local/bin — so a bare spawn fails there and only there. See
    // `ops_e2e::resolve_self_program`.
    if command != crate::ops_e2e::RUSTYNET_SELF {
        return Err(format!(
            "spawn with an environment is reserved for the rustynet self re-exec, got: {command}"
        ));
    }
    let resolved = crate::ops_e2e::resolve_self_program(command)?;
    let mut command_builder = Command::new(resolved.as_str());
    command_builder.args(args);
    for (key, value) in env_vars {
        command_builder.env(key, value);
    }
    let output = command_builder
        .output()
        .map_err(|err| format!("execute {} failed: {err}", format_command(&resolved, args)))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let details = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!(
            "command failed ({}): {}",
            format_command(command, args),
            details
        ));
    }

    String::from_utf8(output.stdout).map_err(|err| {
        format!(
            "decode output for {} failed: {err}",
            format_command(command, args)
        )
    })
}

fn run_command_checked_with_env(
    command: &str,
    args: &[&str],
    env_vars: &[(&str, &str)],
) -> Result<(), String> {
    run_command_capture_with_env(command, args, env_vars).map(|_| ())
}

/// Probes of the daemon control socket after `systemctl restart
/// rustynetd.service`, and the pause between probes: 120 x 250 ms = 30 s.
///
/// The daemon binds its control socket only after its runtime bootstrap, and
/// the bootstrap can block for one relay hello round trip: a relay-client
/// node whose relay does not answer waits one relay session timeout
/// (`RelayClientConfig::session_timeout`, 10 s, set in
/// `crates/rustynetd/src/relay_client.rs`) before it gives up on that peer
/// and carries on. The former wait of 40 x 250 ms = 10 s ended at the same
/// moment, so a daemon that was alive and only waiting for its relay was
/// reported as having no socket (live-lab katana-xnet-1470, exit node). The
/// budget must cover two such timeouts plus 5 s of ordinary start-up; a unit
/// test pins that against `RelayClientConfig::default()`. A daemon that never
/// binds its socket still fails this step, only 20 s later than before.
const DAEMON_SOCKET_WAIT_ATTEMPTS: usize = 120;
const DAEMON_SOCKET_WAIT_SLEEP_MS: u64 = 250;

/// Waits for the daemon control socket within the budget above. The enforce
/// step calls this and nothing else, so the budget lives in one place.
fn wait_for_daemon_socket(path: &Path) -> Result<(), String> {
    wait_for_unix_socket(
        path,
        DAEMON_SOCKET_WAIT_ATTEMPTS,
        DAEMON_SOCKET_WAIT_SLEEP_MS,
    )
}

/// Waits until the daemon control socket at `path` accepts a connection.
///
/// A socket file alone is not readiness. rustynetd never unlinks its socket
/// on shutdown, and after a restart it only removes and rebinds the path once
/// its runtime bootstrap is done (1-2 s on the lab guests). Straight after
/// `systemctl restart` the path therefore still names the previous daemon's
/// dead socket and `connect` is refused (live-lab katana-u16: the follow-up
/// `rustynet state refresh` ran 17 ms after the unit started). Only a
/// successful connect proves the new daemon is listening. The probe sends no
/// command; the daemon logs the empty connection as `ipc_command_read_failed`
/// and carries on.
fn wait_for_unix_socket(path: &Path, attempts: usize, sleep_ms: u64) -> Result<(), String> {
    let mut last_state = "missing".to_owned();
    for attempt in 1..=attempts {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    last_state = "symlink".to_owned();
                } else if metadata.file_type().is_socket() {
                    match UnixStream::connect(path) {
                        Ok(_) => return Ok(()),
                        Err(err) => {
                            last_state = format!("socket-not-accepting ({err})");
                        }
                    }
                } else {
                    last_state = "not-socket".to_owned();
                }
            }
            Err(err) => {
                last_state = err.to_string();
            }
        }
        if attempt < attempts {
            sleep(Duration::from_millis(sleep_ms));
        }
    }
    Err(format!(
        "daemon socket {} failed to become available after {attempts} attempts (last_state={last_state})",
        path.display()
    ))
}

fn wait_for_unit_active(unit: &str, attempts: usize, sleep_ms: u64) -> Result<(), String> {
    let mut last_state = String::new();
    for attempt in 1..=attempts {
        let output = crate::root_exec::command("systemctl")?
            .args(["is-active", unit])
            .output()
            .map_err(|err| format!("execute systemctl is-active {unit} failed: {err}"))?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        last_state = if !stdout.is_empty() {
            stdout
        } else if !stderr.is_empty() {
            stderr
        } else {
            "unknown".to_owned()
        };
        if output.status.success() && last_state == "active" {
            return Ok(());
        }
        if attempt < attempts {
            sleep(Duration::from_millis(sleep_ms));
        }
    }
    Err(format!(
        "systemd unit {unit} failed to reach active state after {attempts} attempts (last_state={last_state})",
    ))
}

fn ensure_managed_dns_control_plane_ready() -> Result<(), String> {
    if !Path::new("/usr/bin/resolvectl").is_file() {
        return Err(
            "managed DNS routing requires /usr/bin/resolvectl; install and enable systemd-resolved before running install-systemd".to_owned(),
        );
    }

    if let Err(initial_err) = run_command_checked("resolvectl", &["status"]) {
        run_command_checked("systemctl", &["reload", "dbus"])?;
        run_command_checked("systemctl", &["restart", "systemd-resolved.service"])?;
        if let Err(retry_err) = run_command_checked("resolvectl", &["status"]) {
            return Err(format!(
                "managed DNS control plane is unhealthy after dbus reload and systemd-resolved restart: initial_check={initial_err}; retry_check={retry_err}"
            ));
        }
    }

    Ok(())
}

fn run_command_stream(command: &str, args: &[&str]) -> Result<(), String> {
    let status = crate::root_exec::command(command)?
        .args(args)
        .status()
        .map_err(|err| format!("execute {} failed: {err}", format_command(command, args)))?;
    if status.success() {
        return Ok(());
    }
    Err(format!(
        "command failed: {} (exit={})",
        format_command(command, args),
        status
    ))
}

fn run_systemctl_status_with_retry(
    unit: &str,
    attempts: usize,
    sleep_ms: u64,
) -> Result<(), String> {
    let status_args = ["--no-pager", "--full", "status", unit];
    let command_text = format_command("systemctl", &status_args);
    let mut last_state = "unknown".to_owned();
    let mut last_exit = "unknown".to_owned();
    for attempt in 1..=attempts {
        let output = crate::root_exec::command("systemctl")?
            .args(status_args)
            .output()
            .map_err(|err| format!("execute {command_text} failed: {err}"))?;
        if !output.stdout.is_empty() {
            print!("{}", String::from_utf8_lossy(&output.stdout));
        }
        if !output.stderr.is_empty() {
            eprint!("{}", String::from_utf8_lossy(&output.stderr));
        }
        if output.status.success() {
            return Ok(());
        }
        last_exit = format!("{}", output.status);
        last_state = systemctl_unit_active_state(unit)?;
        if attempt < attempts && systemctl_state_retryable(last_state.as_str()) {
            sleep(Duration::from_millis(sleep_ms));
            continue;
        }
        return Err(format!(
            "command failed: {command_text} (exit={last_exit}, active_state={last_state}, attempt={attempt}/{attempts})"
        ));
    }
    Err(format!(
        "command failed: {command_text} (exit={last_exit}, active_state={last_state})"
    ))
}

fn systemctl_unit_active_state(unit: &str) -> Result<String, String> {
    let output = crate::root_exec::command("systemctl")?
        .args(["is-active", unit])
        .output()
        .map_err(|err| format!("execute systemctl is-active {unit} failed: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !stdout.is_empty() {
        return Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !stderr.is_empty() {
        return Ok(stderr);
    }
    Ok("unknown".to_owned())
}

fn systemctl_unit_enabled_state(unit: &str) -> Result<String, String> {
    let output = crate::root_exec::command("systemctl")?
        .args(["is-enabled", unit])
        .output()
        .map_err(|err| format!("execute systemctl is-enabled {unit} failed: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !stdout.is_empty() {
        return Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !stderr.is_empty() {
        return Ok(stderr);
    }
    Ok("unknown".to_owned())
}

fn systemctl_state_retryable(state: &str) -> bool {
    matches!(
        state,
        "activating" | "deactivating" | "reloading" | "inactive" | "unknown"
    )
}

fn wait_for_unit_inactive(unit: &str, attempts: usize, sleep_ms: u64) -> Result<(), String> {
    let mut last_state = "unknown".to_owned();
    for attempt in 1..=attempts {
        last_state = systemctl_unit_active_state(unit)?;
        if last_state == "inactive" {
            return Ok(());
        }
        if attempt < attempts
            && matches!(
                last_state.as_str(),
                "activating" | "deactivating" | "reloading" | "active" | "unknown"
            )
        {
            sleep(Duration::from_millis(sleep_ms));
            continue;
        }
        return Err(format!(
            "systemd unit {unit} failed to reach inactive state after {attempts} attempts (last_state={last_state}, attempt={attempt}/{attempts})"
        ));
    }
    Err(format!(
        "systemd unit {unit} failed to reach inactive state after {attempts} attempts (last_state={last_state})"
    ))
}

fn format_command(command: &str, args: &[&str]) -> String {
    if args.is_empty() {
        return command.to_owned();
    }
    format!("{} {}", command, args.join(" "))
}

#[cfg(test)]
fn installer_unit_start_order(
    trust_auto_refresh_enabled: bool,
    assignment_auto_refresh_enabled: bool,
    auto_tunnel_enforce_enabled: bool,
) -> Vec<&'static str> {
    let mut order = vec!["restart rustynetd-privileged-helper.service"];
    if assignment_auto_refresh_enabled {
        order.push("start rustynetd-assignment-refresh.service (strict pre-daemon)");
    }
    if trust_auto_refresh_enabled {
        order.push("start rustynetd-trust-refresh.service (strict pre-daemon)");
    }
    order.push("restart rustynetd.service");
    order.push("wait rustynetd.service active");
    if trust_auto_refresh_enabled || assignment_auto_refresh_enabled || auto_tunnel_enforce_enabled
    {
        order.push("run rustynet state refresh (strict)");
    }
    if auto_tunnel_enforce_enabled {
        order.push("restart rustynetd-managed-dns.service");
        order.push("wait rustynetd-managed-dns.service active");
    }
    if trust_auto_refresh_enabled {
        order.push("restart rustynetd-trust-refresh.timer");
    }
    if assignment_auto_refresh_enabled {
        order.push("restart rustynetd-assignment-refresh.timer");
    }
    order
}

fn display_path(path: &Path) -> String {
    path.to_string_lossy().to_string()
}

fn validate_simple_value(key: &str, value: &str) -> Result<(), String> {
    validate_env_line(key, value)
}

fn validate_env_line(key: &str, value: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("environment key must not be empty".to_owned());
    }
    if key.contains('\n') || key.contains('\r') || key.contains('\0') {
        return Err(format!("environment key contains unsafe characters: {key}"));
    }
    if value.contains('\n') || value.contains('\r') || value.contains('\0') {
        return Err(format!(
            "environment value contains unsafe characters: {key}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{
        DAEMON_SOCKET_WAIT_ATTEMPTS, DAEMON_SOCKET_WAIT_SLEEP_MS, EGRESS_SOURCE_DERIVED,
        EGRESS_SOURCE_OPERATOR, EgressPinProvenance, ResolvedEgressInterface,
        assignment_peer_endpoint, bytes_to_hex, confirm_explicit_egress,
        inherited_pin_may_be_rederived, installer_unit_start_order, parse_dev_interface_token,
        parse_dns_resolver_bind_addr_install, parse_install_bool,
        parse_traversal_stun_servers_install, read_env_file_values,
        render_assignment_refresh_env_contents, resolve_egress_interface,
        resolve_selected_exit_node_id, systemctl_state_retryable, wait_for_unix_socket,
    };
    #[cfg(feature = "vm-lab")]
    use super::{
        LabTransitAttestation, derive_endpoint_egress_with, read_lab_transit_attestation_at,
        resolve_egress_interface_with, resolve_endpoint_derived_egress,
    };

    #[test]
    fn with_env_spawn_refuses_non_self_programs() {
        // Mutation caught: the self-re-exec guard removed (a bare program
        // would be spawned with an environment).
        let err = super::run_command_capture_with_env("systemctl", &["--version"], &[])
            .expect_err("a non-self program must be refused before any spawn");
        assert!(
            err.contains("reserved for the rustynet self re-exec"),
            "{err}"
        );
        let err = super::run_command_checked_with_env("ip", &[], &[])
            .expect_err("a non-self program must be refused before any spawn");
        assert!(
            err.contains("reserved for the rustynet self re-exec"),
            "{err}"
        );
    }

    #[test]
    fn command_helpers_refuse_unreviewed_programs_before_spawning() {
        // Mutation caught: a helper reverted to Command::new(command) ("sh"
        // would run and return Ok instead of being refused before any spawn).
        let err = super::run_command_capture("not-in-table", &[])
            .expect_err("an unreviewed program must be refused before any spawn");
        assert!(err.contains("not in the reviewed table"), "{err}");
        let err = super::run_command_stream("sh", &[])
            .expect_err("an unreviewed program must be refused before any spawn");
        assert!(err.contains("not in the reviewed table"), "{err}");
        let err = super::run_command_checked("rm", &[])
            .expect_err("an unreviewed program must be refused before any spawn");
        assert!(err.contains("not in the reviewed table"), "{err}");
    }

    /// The provenance marker is the ONLY thing that distinguishes a pin this
    /// installer derived from one an operator set. Every value other than the
    /// exact `derived` token must read as operator — including a missing marker,
    /// which is what every env file written before the marker existed looks
    /// like. Reading those as derived would let the installer start silently
    /// overriding real operator configuration.
    #[test]
    fn only_the_exact_derived_marker_reads_as_installer_derived() {
        assert_eq!(
            EgressPinProvenance::from_marker(Some(EGRESS_SOURCE_DERIVED)),
            EgressPinProvenance::Derived
        );
        assert_eq!(
            EgressPinProvenance::from_marker(Some("  derived  ")),
            EgressPinProvenance::Derived
        );
        for raw in [
            None,
            Some(""),
            Some(EGRESS_SOURCE_OPERATOR),
            Some("DERIVED"),
        ] {
            assert_eq!(
                EgressPinProvenance::from_marker(raw),
                EgressPinProvenance::Operator,
                "unexpected provenance for marker {raw:?}"
            );
        }
    }

    /// An operator pin naming an absent interface must keep failing the install
    /// loudly; only an inherited, installer-derived pin may be re-derived.
    #[test]
    fn only_an_inherited_derived_pin_may_be_rederived() {
        let cases = [
            (EgressPinProvenance::Derived, true, true),
            (EgressPinProvenance::Operator, true, false),
            // Computed this run, so it is not stale by construction —
            // re-deriving it would loop on a genuine detection failure.
            (EgressPinProvenance::Derived, false, false),
            (EgressPinProvenance::Operator, false, false),
        ];
        for (provenance, inherited, expected) in cases {
            let resolved = ResolvedEgressInterface {
                interface: "rustynet-vx0".to_owned(),
                provenance,
                inherited,
            };
            assert_eq!(
                inherited_pin_may_be_rederived(&resolved),
                expected,
                "unexpected verdict for {provenance:?} inherited={inherited}"
            );
        }
    }

    /// An explicit `RUSTYNET_EGRESS_INTERFACE` is operator configuration and is
    /// recorded as such, so a later install cannot auto-heal it away.
    #[test]
    fn an_explicit_egress_interface_is_recorded_as_operator_configuration() {
        let resolved = resolve_egress_interface(
            Some("eth0".to_owned()),
            Some("rustynet-vx0".to_owned()),
            EgressPinProvenance::Derived,
            None,
            "rustynet0",
        )
        .expect("explicit value should resolve");
        assert_eq!(
            resolved,
            ResolvedEgressInterface {
                interface: "eth0".to_owned(),
                provenance: EgressPinProvenance::Operator,
                inherited: false,
            }
        );
    }

    /// Re-installing without an explicit value must carry the RECORDED
    /// provenance forward. Re-classifying an inherited value as derived would
    /// let one re-install downgrade an operator pin into an auto-healable one.
    #[test]
    fn an_inherited_egress_interface_carries_its_recorded_provenance_forward() {
        for provenance in [EgressPinProvenance::Derived, EgressPinProvenance::Operator] {
            let resolved = resolve_egress_interface(
                None,
                Some("rustynet-vx0".to_owned()),
                provenance,
                None,
                "rustynet0",
            )
            .expect("existing value should resolve");
            assert_eq!(
                resolved,
                ResolvedEgressInterface {
                    interface: "rustynet-vx0".to_owned(),
                    provenance,
                    inherited: true,
                }
            );
        }
    }

    /// The lab substrate attestation rewrites the endpoint-derived egress
    /// ONLY when the route lands on the attested overlay interface or was
    /// captured by the tunnel's own policy table (the answer equals the
    /// CONFIGURED tunnel interface); every other route — and every
    /// no-attestation run — must resolve unchanged.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn lab_transit_substitutes_underlay_only_for_the_attested_overlay() {
        let attestation = LabTransitAttestation {
            overlay_interface: "rustynet-vx0".to_owned(),
            underlay_interface: "mgmt0".to_owned(),
        };
        assert_eq!(
            resolve_endpoint_derived_egress("rustynet-vx0", Some(&attestation), "rustynet0"),
            "mgmt0"
        );
        // A tunnel-captured route answer (the lookup fell through to the
        // daemon's policy table and answered `default dev rustynet0`) carries
        // no information about the physical route: swap to the underlay.
        assert_eq!(
            resolve_endpoint_derived_egress("rustynet0", Some(&attestation), "rustynet0"),
            "mgmt0",
            "a tunnel-captured answer with an attestation swaps to the underlay"
        );
        // Without an attestation the tunnel answer is NEVER swapped.
        assert_eq!(
            resolve_endpoint_derived_egress("rustynet0", None, "rustynet0"),
            "rustynet0",
            "a tunnel-captured answer without an attestation stays the tunnel name"
        );
        assert_eq!(
            resolve_endpoint_derived_egress("rustynet-vxl", Some(&attestation), "rustynet0"),
            "rustynet-vxl"
        );
        assert_eq!(
            resolve_endpoint_derived_egress("eth0", Some(&attestation), "rustynet0"),
            "eth0"
        );
        assert_eq!(
            resolve_endpoint_derived_egress("rustynet-vx0", None, "rustynet0"),
            "rustynet-vx0"
        );
    }

    /// The comparison is against the CONFIGURED tunnel name, never a
    /// hard-coded literal: with `RUSTYNET_WG_INTERFACE=rn7` a lookup that
    /// answers `rn7` swaps, while a lookup that answers `rustynet0` does not.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn tunnel_captured_lookup_swaps_only_against_the_configured_name() {
        let attestation = LabTransitAttestation {
            overlay_interface: "rustynet-vx0".to_owned(),
            underlay_interface: "mgmt0".to_owned(),
        };
        assert_eq!(
            resolve_endpoint_derived_egress("rn7", Some(&attestation), "rn7"),
            "mgmt0",
            "the configured custom tunnel name captures the lookup and swaps"
        );
        assert_eq!(
            resolve_endpoint_derived_egress("rustynet0", Some(&attestation), "rn7"),
            "rustynet0",
            "the default tunnel name must not swap for a custom configuration"
        );
        // The attested overlay keeps swapping regardless of the tunnel config.
        assert_eq!(
            resolve_endpoint_derived_egress("rustynet-vx0", Some(&attestation), "rn7"),
            "mgmt0"
        );
    }

    /// Without an attestation the explicit-vs-derived comparison is untouched:
    /// an explicit egress that disagrees with the endpoint-derived interface
    /// must still be refused with the established error text.
    #[test]
    fn without_attestation_explicit_mismatch_still_refuses() {
        let err = confirm_explicit_egress(Some("wlan0"), "eth0", "100.64.0.1:41820")
            .expect_err("mismatching explicit egress must be refused");
        assert_eq!(
            err,
            "explicit egress interface wlan0 does not route to selected exit endpoint 100.64.0.1:41820; expected eth0"
        );
        assert!(!confirm_explicit_egress(None, "eth0", "100.64.0.1:41820").unwrap());
        assert!(!confirm_explicit_egress(Some("  "), "eth0", "100.64.0.1:41820").unwrap());
        assert!(confirm_explicit_egress(Some("eth0"), "eth0", "100.64.0.1:41820").unwrap());
    }

    /// The attestation parser is strict: version first, each key at most once,
    /// known overlay interfaces only, at least one peer.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn lab_transit_attestation_parser_is_strict() {
        let good = LabTransitAttestation::parse(
            "version=1\noverlay_interface=rustynet-vx0\nunderlay_interface=mgmt0\npeer=100.64.0.11\n",
        )
        .expect("valid attestation should parse");
        assert_eq!(good.overlay_interface, "rustynet-vx0");
        assert_eq!(good.underlay_interface, "mgmt0");

        for (bad, fragment) in [
            (
                "overlay_interface=rustynet-vx0\nunderlay_interface=mgmt0\npeer=100.64.0.11\n",
                "version=1",
            ),
            (
                "version=2\noverlay_interface=rustynet-vx0\nunderlay_interface=mgmt0\npeer=100.64.0.11\n",
                "version=1",
            ),
            (
                "version=1\noverlay_interface=rustynet-vx0\noverlay_interface=rustynet-vxl\nunderlay_interface=mgmt0\npeer=100.64.0.11\n",
                "duplicate",
            ),
            (
                "version=1\noverlay_interface=eth0\nunderlay_interface=mgmt0\npeer=100.64.0.11\n",
                "not a lab overlay interface",
            ),
            (
                "version=1\noverlay_interface=rustynet-vx0\npeer=100.64.0.11\n",
                "missing underlay_interface",
            ),
            (
                "version=1\noverlay_interface=rustynet-vx0\nunderlay_interface=mgmt0\n",
                "no peer= lines",
            ),
            (
                "version=1\noverlay_interface=rustynet-vx0\nunderlay_interface=mgmt0\nsurprise=yes\npeer=100.64.0.11\n",
                "unknown attestation key",
            ),
        ] {
            let err =
                LabTransitAttestation::parse(bad).expect_err("invalid attestation must be refused");
            assert!(
                err.contains(fragment),
                "unexpected error for {fragment}: {err}"
            );
        }
    }

    /// A scratch attestation file owned by the running user (the stand-in for
    /// root) with the given mode, plus that user's uid.
    #[cfg(feature = "vm-lab")]
    fn scratch_attestation(tag: &str, mode: u32, body: &str) -> (std::path::PathBuf, u32) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir =
            std::env::temp_dir().join(format!("rn-install-attest-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("substrate-transit");
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let uid = std::fs::metadata(&path).unwrap().uid();
        (path, uid)
    }

    #[cfg(feature = "vm-lab")]
    const GOOD_ATTESTATION: &str =
        "version=1\noverlay_interface=rustynet-vx0\nunderlay_interface=mgmt0\npeer=100.64.0.11\n";

    /// The glue the unit tests above do not reach: the installer must actually
    /// CONSULT the attestation file and substitute the attested underlay, but
    /// only for the attested overlay, and only from a trustworthy file.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn the_endpoint_derived_egress_consults_the_attestation_file() {
        let overlay = |_: &str| Ok("rustynet-vx0".to_owned());
        let (path, uid) = scratch_attestation("glue", 0o644, GOOD_ATTESTATION);
        assert_eq!(
            derive_endpoint_egress_with("100.64.0.1:51820", "rustynet0", &overlay, &path, uid)
                .unwrap(),
            "mgmt0",
            "the attested underlay replaces the attested overlay"
        );
        // Route lands elsewhere: untouched.
        let nic = |_: &str| Ok("eth0".to_owned());
        assert_eq!(
            derive_endpoint_egress_with("100.64.0.1:51820", "rustynet0", &nic, &path, uid).unwrap(),
            "eth0"
        );
        // A detector answering the CONFIGURED tunnel name swaps to the
        // underlay — and so does a detector answering a custom-configured
        // name, while any other answer keeps a non-swap.
        let tunneled = |_: &str| Ok("rustynet0".to_owned());
        assert_eq!(
            derive_endpoint_egress_with("100.64.0.1:51820", "rustynet0", &tunneled, &path, uid)
                .unwrap(),
            "mgmt0",
            "a tunnel-captured answer is replaced by the attested underlay"
        );
        let custom = |_: &str| Ok("rn7".to_owned());
        assert_eq!(
            derive_endpoint_egress_with("e", "rn7", &custom, &path, uid).unwrap(),
            "mgmt0",
            "a custom-configured tunnel name is honoured through the real file"
        );
        // A route-detection failure propagates untouched.
        let failing = |_: &str| Err("no route".to_owned());
        assert_eq!(
            derive_endpoint_egress_with("100.64.0.1:51820", "rustynet0", &failing, &path, uid)
                .unwrap_err(),
            "no route"
        );
        // Untrustworthy or absent attestations never substitute: wrong owner,
        // group/other-writable, a symlink, a directory, a missing file. The
        // tunnel answer stays the tunnel name in every one of those cases
        // (fail closed: never a swap from an untrusted file).
        assert_eq!(
            derive_endpoint_egress_with("e", "rustynet0", &overlay, &path, uid.wrapping_add(1))
                .unwrap(),
            "rustynet-vx0",
            "wrong owner"
        );
        let (loose, loose_uid) = scratch_attestation("glue-loose", 0o664, GOOD_ATTESTATION);
        assert_eq!(
            derive_endpoint_egress_with("e", "rustynet0", &overlay, &loose, loose_uid).unwrap(),
            "rustynet-vx0",
            "group-writable"
        );
        assert_eq!(
            derive_endpoint_egress_with("e", "rustynet0", &tunneled, &loose, loose_uid).unwrap(),
            "rustynet0",
            "group-writable file never swaps a tunnel answer"
        );
        let link = path.with_file_name("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert_eq!(
            derive_endpoint_egress_with("e", "rustynet0", &overlay, &link, uid).unwrap(),
            "rustynet-vx0",
            "symlink"
        );
        assert_eq!(
            derive_endpoint_egress_with("e", "rustynet0", &tunneled, &link, uid).unwrap(),
            "rustynet0",
            "symlink never swaps a tunnel answer"
        );
        let missing = path.with_file_name("nope");
        assert_eq!(
            derive_endpoint_egress_with("e", "rustynet0", &overlay, &missing, uid).unwrap(),
            "rustynet-vx0",
            "absent"
        );
        assert_eq!(
            derive_endpoint_egress_with("e", "rustynet0", &tunneled, &missing, uid).unwrap(),
            "rustynet0",
            "absent attestation never swaps a tunnel answer"
        );
        assert!(read_lab_transit_attestation_at(path.parent().unwrap(), uid).is_none());
        let (bad, bad_uid) = scratch_attestation("glue-bad", 0o644, "version=2\n");
        assert_eq!(
            derive_endpoint_egress_with("e", "rustynet0", &overlay, &bad, bad_uid).unwrap(),
            "rustynet-vx0",
            "unparseable"
        );
        assert_eq!(
            derive_endpoint_egress_with("e", "rustynet0", &tunneled, &bad, bad_uid).unwrap(),
            "rustynet0",
            "unparseable attestation never swaps a tunnel answer"
        );
    }

    /// An explicit egress value is compared against the SUBSTITUTED
    /// interface: the underlay is accepted (and recorded as an operator pin),
    /// the overlay the route reported is refused.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn explicit_egress_is_compared_against_the_substituted_interface() {
        let (path, uid) = scratch_attestation("explicit", 0o644, GOOD_ATTESTATION);
        let derive = |endpoint: &str| {
            derive_endpoint_egress_with(
                endpoint,
                "rustynet0",
                &|_| Ok("rustynet-vx0".to_owned()),
                &path,
                uid,
            )
        };
        let ok = resolve_egress_interface_with(
            Some("mgmt0".to_owned()),
            None,
            EgressPinProvenance::Derived,
            Some("100.64.0.1:51820"),
            &derive,
        )
        .unwrap();
        assert_eq!(ok.interface, "mgmt0");
        assert_eq!(ok.provenance, EgressPinProvenance::Operator);
        assert!(!ok.inherited);
        let err = resolve_egress_interface_with(
            Some("rustynet-vx0".to_owned()),
            None,
            EgressPinProvenance::Derived,
            Some("100.64.0.1:51820"),
            &derive,
        )
        .unwrap_err();
        assert!(err.contains("expected mgmt0"), "{err}");
        // No explicit value: the substituted interface is recorded as derived.
        let derived = resolve_egress_interface_with(
            None,
            None,
            EgressPinProvenance::Derived,
            Some("100.64.0.1:51820"),
            &derive,
        )
        .unwrap();
        assert_eq!(derived.interface, "mgmt0");
        assert_eq!(derived.provenance, EgressPinProvenance::Derived);
    }

    /// End to end through a real attestation file with the route detector
    /// answering the CONFIGURED tunnel name: the explicit-vs-derived
    /// comparison keeps its exact behaviour, but against the SUBSTITUTED
    /// underlay — an operator pin naming the raw tunnel answer is refused,
    /// and a differing explicit egress errors exactly as before.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn explicit_egress_is_compared_against_the_tunnel_substituted_interface() {
        let (path, uid) = scratch_attestation("explicit-tunnel", 0o644, GOOD_ATTESTATION);
        let derive = |endpoint: &str| {
            derive_endpoint_egress_with(
                endpoint,
                "rustynet0",
                &|_| Ok("rustynet0".to_owned()),
                &path,
                uid,
            )
        };
        // The underlay (the substituted value) is accepted as operator config.
        let ok = resolve_egress_interface_with(
            Some("mgmt0".to_owned()),
            None,
            EgressPinProvenance::Derived,
            Some("100.64.0.1:51820"),
            &derive,
        )
        .unwrap();
        assert_eq!(ok.interface, "mgmt0");
        assert_eq!(ok.provenance, EgressPinProvenance::Operator);
        assert!(!ok.inherited);
        // The raw tunnel answer is NOT accepted: the pin would steer traffic
        // into the tunnel, so it must be refused with the established text.
        let err = resolve_egress_interface_with(
            Some("rustynet0".to_owned()),
            None,
            EgressPinProvenance::Derived,
            Some("100.64.0.1:51820"),
            &derive,
        )
        .unwrap_err();
        assert_eq!(
            err,
            "explicit egress interface rustynet0 does not route to selected exit endpoint \
             100.64.0.1:51820; expected mgmt0"
        );
        // An explicit value differing from the substituted interface errors
        // exactly as before.
        let err = resolve_egress_interface_with(
            Some("wlan0".to_owned()),
            None,
            EgressPinProvenance::Derived,
            Some("100.64.0.1:51820"),
            &derive,
        )
        .unwrap_err();
        assert_eq!(
            err,
            "explicit egress interface wlan0 does not route to selected exit endpoint \
             100.64.0.1:51820; expected mgmt0"
        );
        // No explicit value: the substituted interface is recorded as derived.
        let derived = resolve_egress_interface_with(
            None,
            None,
            EgressPinProvenance::Derived,
            Some("100.64.0.1:51820"),
            &derive,
        )
        .unwrap();
        assert_eq!(derived.interface, "mgmt0");
        assert_eq!(derived.provenance, EgressPinProvenance::Derived);
    }

    /// The production egress derivation must compare a tunnel-captured route
    /// answer against the CONFIGURED tunnel interface name, never a
    /// hard-coded literal. The derivation runs real `ip` commands and the
    /// attestation lives at a root-owned path, so the wiring cannot be
    /// exercised behaviourally in-process; this file's established
    /// source-pin convention (see
    /// `install_systemd_source_pins_credentials_workspace_provisioning`)
    /// pins both the forwarding closure and the call site that hands the
    /// configured name in.
    #[test]
    fn install_systemd_source_pins_configured_tunnel_name_in_egress_derivation() {
        let source = include_str!("ops_install_systemd.rs");
        // The fragments are assembled with concat! so this assertion's own
        // source text does not satisfy contains(): the pin must reflect the
        // production occurrences only.
        let forward_fragment = concat!(
            "&|endpoint| derive_endpoint_egress(endpoint, ",
            "tunnel_interface)"
        );
        assert!(
            source.contains(forward_fragment),
            "resolve_egress_interface must forward the configured tunnel interface name \
             into derive_endpoint_egress (tunnel-captured route answers may swap only \
             against the configured RUSTYNET_WG_INTERFACE value)"
        );
        let call_site_fragment = concat!("wireguard_interface", ".as_str(),");
        assert!(
            source.contains(call_site_fragment),
            "the install call site must pass the configured RUSTYNET_WG_INTERFACE value \
             into resolve_egress_interface"
        );
    }

    /// The tunnel comparison is an exact, case-sensitive, whole-name match
    /// and an empty configured name matches nothing: near-miss lookups and an
    /// empty name must never swap to the underlay.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn tunnel_capture_is_an_exact_name_match_only() {
        let attestation = LabTransitAttestation {
            overlay_interface: "rustynet-vx0".to_owned(),
            underlay_interface: "mgmt0".to_owned(),
        };
        for (lookup, tunnel) in [
            ("RUSTYNET0", "rustynet0"),
            ("rustynet0", "RUSTYNET0"),
            ("rustynet01", "rustynet0"),
            ("rustynet0-bak", "rustynet0"),
            ("rn70", "rn7"),
            ("eth0", ""),
            ("rustynet0", ""),
            ("", "rustynet0"),
        ] {
            assert_eq!(
                resolve_endpoint_derived_egress(lookup, Some(&attestation), tunnel),
                lookup,
                "lookup {lookup:?} with configured tunnel {tunnel:?} must not swap"
            );
        }
    }

    /// Text pin on the production wiring with comments stripped, so a
    /// trailing comment cannot keep a pin satisfied while the code passes
    /// something else: the install call site hands the configured
    /// RUSTYNET_WG_INTERFACE binding to `resolve_egress_interface`, and the
    /// lab derivation reads the attestation as root (uid 0).
    #[test]
    fn production_egress_wiring_is_pinned_without_comments() {
        let source = include_str!("ops_install_systemd.rs");
        let production = source
            .split_once("\n#[cfg(test)]\nmod tests {")
            .expect("test module marker must exist")
            .0;
        let compact: String = production
            .lines()
            .map(|line| line.split("//").next().unwrap_or(""))
            .flat_map(|line| line.split_whitespace())
            .collect();
        assert!(
            compact.contains(concat!(
                "selected_exit_endpoint.as_deref(),",
                "wireguard_interface.as_str(),)?;"
            )),
            "the install call site must pass the configured tunnel name as the last argument"
        );
        assert!(
            compact.contains(concat!("Path::new(LAB_SUBSTRATE_TRANSIT_PATH),", "0,)")),
            "the production lab derivation must require a root-owned attestation (uid 0)"
        );
    }

    /// The installer must never ignore an attestation the daemon accepts: a
    /// file the daemon parses is a file this reader parses to the same
    /// overlay and underlay.
    #[cfg(all(feature = "vm-lab", target_os = "linux"))]
    #[test]
    fn whatever_the_daemon_accepts_the_installer_reader_accepts() {
        use rustynetd::lab_substrate_transit::parse_attestation;
        for (overlay, underlay) in [
            ("rustynet-vx0", "eth0"),
            ("rustynet-vxl", "enp0s8"),
            ("rustynet-vx0", "br-lan_dev"),
        ] {
            let doc = format!(
                "version=1\noverlay_interface={overlay}\nunderlay_interface={underlay}\n\
                 peer=10.0.0.2\npeer=100.64.0.3\n"
            );
            let daemon = parse_attestation(&doc).expect("daemon accepts");
            let installer = LabTransitAttestation::parse(&doc).expect("installer accepts");
            assert_eq!(installer.overlay_interface, daemon.overlay_interface());
            assert_eq!(installer.underlay_interface, daemon.underlay_interface());
        }
    }

    /// Phase 27 reviewer fold-in (MED 3): the canonical install flow
    /// (`ops install-systemd`) must provision the
    /// credentials-workspace root that the membership-mutation ops
    /// verbs depend on. Without this provisioning step, non-e2e
    /// installs cannot run the mutation verbs (they fail closed with
    /// "credential workspace parent missing").
    #[test]
    fn install_systemd_source_pins_credentials_workspace_provisioning() {
        let source = include_str!("ops_install_systemd.rs");
        // The source-grep tests in this module follow the same
        // pin-against-the-source pattern used elsewhere. The
        // credentials-workspace dir provisioning lives in
        // `execute_ops_install_systemd` (private fn) — pin the
        // literal path so a future refactor cannot silently drop it
        // and reintroduce the non-e2e gap.
        assert!(
            source.contains("/var/lib/rustynet/credentials-workspace"),
            "ops install-systemd must create /var/lib/rustynet/credentials-workspace \
             so the membership-mutation ops verbs (ops e2e-membership-...) work on \
             non-e2e installs (Phase 27 MED 3)"
        );
    }

    #[test]
    fn parse_install_bool_accepts_expected_variants() {
        assert!(parse_install_bool("TEST", "true").expect("true should parse"));
        assert!(parse_install_bool("TEST", "1").expect("1 should parse"));
        assert!(parse_install_bool("TEST", "yes").expect("yes should parse"));
        assert!(!parse_install_bool("TEST", "false").expect("false should parse"));
        assert!(!parse_install_bool("TEST", "0").expect("0 should parse"));
        assert!(!parse_install_bool("TEST", "no").expect("no should parse"));
        assert!(parse_install_bool("TEST", "TRUE").is_err());
    }

    #[test]
    fn systemctl_state_retryable_is_strict() {
        assert!(systemctl_state_retryable("activating"));
        assert!(systemctl_state_retryable("deactivating"));
        assert!(systemctl_state_retryable("reloading"));
        assert!(systemctl_state_retryable("inactive"));
        assert!(!systemctl_state_retryable("failed"));
        assert!(!systemctl_state_retryable("active"));
    }

    #[test]
    fn installer_order_primes_signed_state_before_first_daemon_start() {
        let order = installer_unit_start_order(true, true, true);
        let daemon_idx = order
            .iter()
            .position(|entry| *entry == "restart rustynetd.service")
            .expect("daemon restart should be present");
        let strict_assignment_idx = order
            .iter()
            .position(|entry| {
                *entry == "start rustynetd-assignment-refresh.service (strict pre-daemon)"
            })
            .expect("strict assignment refresh start should be present");
        let strict_trust_idx = order
            .iter()
            .position(|entry| *entry == "start rustynetd-trust-refresh.service (strict pre-daemon)")
            .expect("strict trust refresh start should be present");
        let strict_state_refresh_idx = order
            .iter()
            .position(|entry| *entry == "run rustynet state refresh (strict)")
            .expect("strict state refresh should be present");
        let managed_dns_restart_idx = order
            .iter()
            .position(|entry| *entry == "restart rustynetd-managed-dns.service")
            .expect("managed DNS restart should be present");
        assert!(
            strict_assignment_idx < daemon_idx,
            "assignment refresh must seed signed state before daemon restart"
        );
        assert!(
            strict_trust_idx < daemon_idx,
            "trust refresh must seed signed state before daemon restart"
        );
        assert!(
            strict_assignment_idx < strict_state_refresh_idx,
            "assignment priming must precede strict state refresh"
        );
        assert!(
            strict_trust_idx < strict_state_refresh_idx,
            "trust priming must precede strict state refresh"
        );
        assert!(
            strict_state_refresh_idx < managed_dns_restart_idx,
            "strict state refresh must precede managed DNS routing restart"
        );
    }

    #[test]
    fn installer_order_skips_managed_dns_when_auto_tunnel_is_disabled() {
        let order = installer_unit_start_order(true, false, false);
        assert!(
            !order
                .iter()
                .any(|entry| entry.contains("rustynetd-managed-dns")),
            "managed DNS routing must not start before auto-tunnel enforcement is enabled"
        );
    }

    #[test]
    fn parse_dns_resolver_bind_addr_install_requires_ipv4_loopback() {
        let loopback = parse_dns_resolver_bind_addr_install("127.0.0.1:53535")
            .expect("ipv4 loopback should parse");
        assert_eq!(loopback.to_string(), "127.0.0.1:53535");

        let non_loopback = parse_dns_resolver_bind_addr_install("192.0.2.10:53535")
            .expect_err("non-loopback resolver should be rejected");
        assert!(non_loopback.contains("loopback"));

        let ipv6_loopback = parse_dns_resolver_bind_addr_install("[::1]:53535")
            .expect_err("ipv6 loopback resolver should be rejected");
        assert!(ipv6_loopback.contains("IPv4 loopback"));
    }

    #[test]
    fn parse_traversal_stun_servers_install_accepts_empty_and_valid_socket_addr_lists() {
        let empty = parse_traversal_stun_servers_install("").expect("empty list should parse");
        assert!(empty.is_empty());

        let parsed = parse_traversal_stun_servers_install("203.0.113.10:3478, 198.51.100.20:3478")
            .expect("socket addr list should parse");
        assert_eq!(
            parsed,
            vec![
                "203.0.113.10:3478".parse().unwrap(),
                "198.51.100.20:3478".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn parse_traversal_stun_servers_install_rejects_invalid_entries() {
        let err = parse_traversal_stun_servers_install("stun.example.com:3478")
            .expect_err("hostname entry should fail strict install validation");
        assert!(err.contains("invalid traversal stun servers entry"));
    }

    #[test]
    fn refresh_service_templates_execute_refresh_ops_before_socket_aware_state_refresh() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let assignment_template = std::fs::read_to_string(
            repo_root.join("scripts/systemd/rustynetd-assignment-refresh.service"),
        )
        .expect("assignment refresh template should be readable");
        assert!(
            assignment_template
                .contains("ExecStart=/usr/local/bin/rustynet ops refresh-assignment"),
            "assignment refresh service must execute the Rust assignment refresh path"
        );
        assert!(
            assignment_template.contains(
                "ExecStartPost=/usr/local/bin/rustynet ops state-refresh-if-socket-present"
            ),
            "assignment refresh service must use the socket-aware daemon revalidation path after refreshing signed assignment state"
        );

        let trust_template = std::fs::read_to_string(
            repo_root.join("scripts/systemd/rustynetd-trust-refresh.service"),
        )
        .expect("trust refresh template should be readable");
        assert!(
            trust_template.contains("ExecStart=/usr/local/bin/rustynet ops refresh-trust"),
            "trust refresh service must execute the Rust trust refresh path"
        );
        assert!(
            trust_template.contains(
                "ExecStartPost=/usr/local/bin/rustynet ops state-refresh-if-socket-present"
            ),
            "trust refresh service must use the socket-aware daemon revalidation path after refreshing signed trust state"
        );
    }

    #[test]
    fn rustynetd_service_template_passes_traversal_stun_configuration() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let service_template =
            std::fs::read_to_string(repo_root.join("scripts/systemd/rustynetd.service"))
                .expect("rustynetd service template should be readable");
        assert!(
            service_template.contains("Environment=RUSTYNET_TRAVERSAL_STUN_SERVERS="),
            "rustynetd service template must expose traversal stun servers in the environment"
        );
        assert!(
            service_template.contains("Environment=RUSTYNET_TRAVERSAL_STUN_GATHER_TIMEOUT_MS=2000"),
            "rustynetd service template must expose traversal stun gather timeout in the environment"
        );
        assert!(
            service_template
                .contains("--traversal-stun-servers ${RUSTYNET_TRAVERSAL_STUN_SERVERS}"),
            "rustynetd service template must pass traversal stun servers to the daemon"
        );
        assert!(
            service_template.contains(
                "--traversal-stun-gather-timeout-ms ${RUSTYNET_TRAVERSAL_STUN_GATHER_TIMEOUT_MS}"
            ),
            "rustynetd service template must pass traversal stun gather timeout to the daemon"
        );
    }

    #[test]
    fn rustynetd_service_template_persists_coordination_replay_store() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let service_template =
            std::fs::read_to_string(repo_root.join("scripts/systemd/rustynetd.service"))
                .expect("rustynetd service template should be readable");
        assert!(
            service_template.contains(
                "Environment=RUSTYNET_COORDINATION_REPLAY_STORE=/var/lib/rustynet/rustynetd.coordination-replay"
            ),
            "rustynetd service template must default the coordination replay store path (RSA-0029)"
        );
        assert!(
            service_template
                .contains("--coordination-replay-store ${RUSTYNET_COORDINATION_REPLAY_STORE}"),
            "rustynetd service template must pass the coordination replay store to the daemon"
        );
    }

    /// The installer mint and the installer env writer must name the SAME path,
    /// because the custody layer derives the real artifact name from the path
    /// STRING. A drift of even one character changes the derived key id, so the
    /// daemon would look for a blob that was never written and refuse to start.
    #[test]
    fn gossip_secret_mint_and_env_paths_agree() {
        assert_eq!(
            super::GOSSIP_SIGNING_SECRET_PATH,
            crate::install::live_linux::GOSSIP_SIGNING_SECRET_PATH,
            "the mint path and the env path derive different key ids if they differ"
        );
    }

    /// The secret must live where the installer already chowns to the daemon uid.
    /// `/etc/rustynet` would brick the node twice: the custody writer chmods its
    /// parent to 0700, stripping group-execute from a directory deliberately
    /// 0750 that holds the daemon-readable `*.pub` files, and the loader requires
    /// the directory to be owned by the effective uid while that one is root's.
    #[test]
    fn gossip_secret_lives_under_the_daemon_owned_key_directory() {
        assert!(
            super::GOSSIP_SIGNING_SECRET_PATH.starts_with("/var/lib/rustynet/keys/"),
            "gossip secret must live in the daemon-owned key directory, got {}",
            super::GOSSIP_SIGNING_SECRET_PATH
        );
        assert!(
            !super::GOSSIP_SIGNING_SECRET_PATH.starts_with("/etc/rustynet"),
            "/etc/rustynet is root-owned 0750 and would be chmodded to 0700 by the custody writer"
        );
    }

    /// The installer emits the daemon's own constants, so drift is impossible by
    /// construction. This pins the property those constants must have and that a
    /// restated literal would get wrong: the identifiers are named `..._PATH_ENV`
    /// but the VALUES carry no `_PATH` suffix.
    #[test]
    fn gossip_env_constants_carry_no_path_suffix() {
        for value in [
            super::GOSSIP_SIGNING_SECRET_PATH_ENV,
            super::GOSSIP_SIGNING_SECRET_PASSPHRASE_PATH_ENV,
        ] {
            assert!(
                !value.ends_with("_PATH"),
                "{value} would be a variable the daemon never reads"
            );
        }
        assert_eq!(
            super::GOSSIP_SIGNING_SECRET_PATH_ENV,
            "RUSTYNET_GOSSIP_SIGNING_SECRET"
        );
    }

    /// Exercises the emit DECISION, not the constants around it.
    ///
    /// The first version compared the two parents directly and so passed with the
    /// production rule deleted — a mutation removing the gate did not fail it.
    /// Same tautology class this module already removed once. It now calls the
    /// function the installer calls.
    #[test]
    fn gossip_env_pair_emits_only_from_the_swept_directory() {
        let gossip = std::path::Path::new(super::GOSSIP_SIGNING_SECRET_PATH);
        let default_wg = std::path::Path::new("/var/lib/rustynet/keys/wireguard.key.enc");
        let moved_wg = std::path::Path::new("/srv/rustynet/keys/wireguard.key.enc");

        assert!(
            super::should_emit_gossip_env_pair(gossip, default_wg, true),
            "default layout with the secret present must emit"
        );
        assert!(
            !super::should_emit_gossip_env_pair(gossip, default_wg, false),
            "no secret means no pair, or the daemon gets a path to nothing"
        );
        assert!(
            !super::should_emit_gossip_env_pair(gossip, moved_wg, true),
            "an overridden WireGuard path leaves the blob unswept and root-owned; \
             emitting anyway would stop the daemon booting"
        );
    }

    /// The ownership repair the design depends on is keyed off the WireGuard
    /// encrypted key's PARENT: `set_owner_mode_on_key_custody_artifacts` sweeps
    /// that directory for `wg-private-*.enc`, which is the shape
    /// `key_custody_key_id` derives for any path. The gossip blob inherits that
    /// sweep only while it shares the directory. Move it and the sweep silently
    /// stops covering it, leaving a root-owned blob the daemon cannot read —
    /// which is a refusal to start, not a gossip outage.
    #[test]
    fn gossip_secret_shares_the_swept_key_directory() {
        let gossip_parent = std::path::Path::new(super::GOSSIP_SIGNING_SECRET_PATH)
            .parent()
            .expect("gossip secret path has a parent");
        let wireguard_parent = std::path::Path::new("/var/lib/rustynet/keys/wireguard.key.enc")
            .parent()
            .expect("wireguard key path has a parent");
        assert_eq!(
            gossip_parent, wireguard_parent,
            "the gossip blob is only chowned because it shares the swept directory"
        );
    }

    /// The passphrase value is inert on Linux but must still be absolute and
    /// non-empty: `validate_daemon_config` rejects both, and `build_gossip_node`
    /// rejects a secret path whose passphrase sibling is missing.
    #[test]
    fn gossip_passphrase_env_value_is_absolute_and_non_empty() {
        let value = super::GOSSIP_SIGNING_SECRET_PASSPHRASE_PATH;
        assert!(
            !value.is_empty(),
            "an empty value is rejected at config validation"
        );
        assert!(
            std::path::Path::new(value).is_absolute(),
            "a relative path is rejected at config validation, got {value}"
        );
    }

    #[test]
    fn enrollment_secret_install_path_matches_service_template_default() {
        // The install seeds ENROLLMENT_SECRET_PATH for admin nodes; the daemon
        // reads --enrollment-secret from the template's built-in Environment=
        // default. If the two drift, the install would create a 32-byte secret
        // the daemon never reads and enrollment would still fail-closed despite
        // the file existing.
        let secret_path = super::ENROLLMENT_SECRET_PATH;
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let service_template =
            std::fs::read_to_string(repo_root.join("scripts/systemd/rustynetd.service"))
                .expect("rustynetd service template should be readable");
        assert!(
            service_template.contains(&format!(
                "Environment=RUSTYNET_ENROLLMENT_SECRET={secret_path}"
            )),
            "service template enrollment-secret default must match the install path {secret_path}"
        );
        assert!(
            service_template.contains("--enrollment-secret ${RUSTYNET_ENROLLMENT_SECRET}"),
            "service template must pass the enrollment secret to the daemon"
        );
    }

    #[test]
    fn rustynetd_service_template_preserves_backend_env_and_tun_device_access() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let service_template =
            std::fs::read_to_string(repo_root.join("scripts/systemd/rustynetd.service"))
                .expect("rustynetd service template should be readable");
        assert!(
            service_template.contains("Environment=RUSTYNET_BACKEND=linux-wireguard"),
            "rustynetd service template must keep linux-wireguard as the default backend"
        );
        assert!(
            service_template.contains("--backend ${RUSTYNET_BACKEND}"),
            "rustynetd service template must pass the configured backend mode through unchanged"
        );
        assert!(
            service_template.contains("BindPaths=/dev/net/tun"),
            "rustynetd service template must expose only /dev/net/tun into the private device namespace"
        );
        assert!(
            service_template.contains("DeviceAllow=/dev/net/tun rw"),
            "rustynetd service template must allow read/write access to /dev/net/tun for userspace-shared mode"
        );
    }

    #[test]
    fn rustynetd_service_template_wires_graceful_shutdown_signal_path_and_failsafe_cleanup() {
        // The Unix signal handler installed in
        // rustynetd::unix_shutdown_signals only matters if systemd
        // actually gives the daemon time to handle SIGTERM and then
        // scrubs leftover kernel state in case the daemon dies
        // ungracefully. Both invariants live in the unit file:
        // `TimeoutStopSec` bounds the graceful window, and the
        // `disconnect-cleanup` ExecStopPost is the fail-safe that
        // prevents the L8 boot-time killswitch check from refusing
        // the next start because the tunnel interface is still up
        // after a crash. Removing either is a silent regression of
        // the live-lab restart story, so pin them here.
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let service_template =
            std::fs::read_to_string(repo_root.join("scripts/systemd/rustynetd.service"))
                .expect("rustynetd service template should be readable");
        assert!(
            service_template.contains("TimeoutStopSec="),
            "rustynetd service template must bound the SIGTERM-to-SIGKILL window so graceful shutdown actually runs"
        );
        assert!(
            service_template
                .contains("ExecStopPost=-/usr/local/bin/rustynet ops disconnect-cleanup"),
            "rustynetd service template must run the kernel-state scrubber after the daemon exits so a panic or SIGKILL cannot leave the tunnel interface up without its killswitch table"
        );
        // The leading `-` is load-bearing: it tells systemd to
        // ignore the ExecStopPost exit code so a clean shutdown
        // (nothing to clean) cannot mask the daemon's exit status.
        assert!(
            service_template.contains("ExecStopPost=-/"),
            "rustynetd service template must mark ExecStopPost with the systemd `-` ignore-failure prefix"
        );
    }

    #[test]
    fn privileged_helper_service_template_preserves_tun_device_access_for_helper_owned_setup() {
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let service_template = std::fs::read_to_string(
            repo_root.join("scripts/systemd/rustynetd-privileged-helper.service"),
        )
        .expect("rustynetd privileged-helper service template should be readable");
        assert!(
            service_template.contains("PrivateDevices=true"),
            "rustynetd privileged-helper service template should keep the private device namespace enabled"
        );
        assert!(
            service_template.contains("BindPaths=/dev/net/tun"),
            "rustynetd privileged-helper service template must expose only /dev/net/tun into the private device namespace for helper-assisted TUN creation"
        );
        assert!(
            service_template.contains("DeviceAllow=/dev/net/tun rw"),
            "rustynetd privileged-helper service template must allow read/write access to /dev/net/tun for helper-assisted userspace-shared setup"
        );
    }

    #[test]
    fn wait_for_unix_socket_rejects_regular_file_path() {
        let unique = format!(
            "rustynet-cli-install-socket-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(format!("{unique}.dir"));
        std::fs::create_dir_all(&dir).expect("test dir should exist");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("test dir permissions should be strict");
        let socket_path = dir.join("rustynetd.sock");
        std::fs::write(&socket_path, b"not-a-socket").expect("regular file should exist");
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            .expect("regular file permissions should be owner-only");

        let err = wait_for_unix_socket(&socket_path, 1, 0)
            .expect_err("regular file must not validate as a socket");
        assert!(err.contains("last_state=not-socket"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn wait_for_unix_socket_rejects_symlink_path() {
        let unique = format!(
            "rustynet-cli-install-socket-link-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(format!("{unique}.dir"));
        std::fs::create_dir_all(&dir).expect("test dir should exist");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("test dir permissions should be strict");
        let socket_path = dir.join("rustynetd.sock.target");
        std::fs::write(&socket_path, b"not-a-socket").expect("target file should exist");
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            .expect("target file permissions should be owner-only");
        let symlink_path = dir.join("rustynetd.sock.link");
        symlink(&socket_path, &symlink_path).expect("symlink should be created");

        let err =
            wait_for_unix_socket(&symlink_path, 1, 0).expect_err("symlink path must be rejected");
        assert!(err.contains("last_state=symlink"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn wait_for_unix_socket_reports_missing_path() {
        let unique = format!(
            "rustynet-cli-install-socket-missing-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = std::env::temp_dir()
            .join(format!("{unique}.dir"))
            .join("rustynetd.sock");

        let err = wait_for_unix_socket(&path, 1, 0)
            .expect_err("missing path must not validate as a socket");
        assert!(err.contains("failed to become available"));
    }

    /// Longest socket path the socket tests create. macOS caps a Unix socket
    /// path at 104 bytes (Linux at 108); keep clear of both.
    const SOCKET_TEST_PATH_MAX: usize = 100;
    /// File name of the socket inside a `short_socket_test_dir`.
    const SOCKET_TEST_FILE: &str = "d.sock";

    /// Base directory for socket test dirs: the temp dir, unless a socket
    /// under it would pass SOCKET_TEST_PATH_MAX. The default macOS temp dir is
    /// already about 49 bytes and a build may set a much longer TMPDIR, so in
    /// that case the tests fall back to /tmp.
    fn socket_test_base(temp_dir: &std::path::Path, dir_name: &str) -> PathBuf {
        let socket_len = temp_dir.as_os_str().len() + dir_name.len() + SOCKET_TEST_FILE.len() + 2;
        if socket_len <= SOCKET_TEST_PATH_MAX {
            temp_dir.to_path_buf()
        } else {
            PathBuf::from("/tmp")
        }
    }

    /// Unique socket test directory whose socket path stays under the cap.
    fn short_socket_test_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock should be valid")
            .as_nanos();
        let name = format!("rn-{tag}-{}-{}", std::process::id(), nanos % 1_000_000_000);
        let dir = socket_test_base(&std::env::temp_dir(), &name).join(name);
        std::fs::create_dir_all(&dir).expect("test dir should exist");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("test dir permissions should be strict");
        dir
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
    fn wait_until_socket_refuses(
        path: &std::path::Path,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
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
    fn socket_test_paths_fall_back_to_tmp_under_a_long_temp_dir() {
        let name = "rn-rebind-4294967295-999999999";
        let default_macos_tmp =
            std::path::Path::new("/var/folders/ab/abcdefghijklmnopqrstuvwxyz0123/T/");
        assert_eq!(
            socket_test_base(default_macos_tmp, name),
            default_macos_tmp.to_path_buf()
        );
        let long_tmp = std::path::Path::new(
            "/Users/someone/rustysuite-fleet/builds/rustynet-a65-r-install-socket-connect-witness-v4-group/tmp",
        );
        let base = socket_test_base(long_tmp, name);
        assert_eq!(base, PathBuf::from("/tmp"));
        let socket = base.join(name).join(SOCKET_TEST_FILE);
        assert!(
            socket.as_os_str().len() <= SOCKET_TEST_PATH_MAX,
            "{}",
            socket.display()
        );
        let live = short_socket_test_dir("len").join(SOCKET_TEST_FILE);
        assert!(
            live.as_os_str().len() <= SOCKET_TEST_PATH_MAX,
            "{}",
            live.display()
        );
        let _ = std::fs::remove_dir_all(live.parent().expect("socket has a parent dir"));
    }

    #[test]
    fn wait_for_unix_socket_rejects_socket_file_with_no_listener() {
        // The katana-u16 failure: after a restart the previous daemon's socket
        // file is still on disk, but nothing listens on it yet.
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

        let err = wait_for_unix_socket(&socket_path, 2, 0)
            .expect_err("a socket file with no listener must not count as ready");
        assert!(err.contains("last_state=socket-not-accepting"), "{err}");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn wait_for_unix_socket_accepts_listening_socket() {
        let dir = short_socket_test_dir("live");
        let socket_path = dir.join(SOCKET_TEST_FILE);
        let listener = UnixListener::bind(&socket_path).expect("listener should bind");

        wait_for_unix_socket(&socket_path, 1, 0).expect("a listening socket must count as ready");

        drop(listener);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn wait_for_unix_socket_waits_through_stale_file_until_rebind() {
        // The restart sequence end to end: a stale socket file first, then the
        // new daemon removes it and binds a listener.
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

        let result = wait_for_unix_socket(&socket_path, 400, 25);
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

    /// katana-xnet-1470: the exit daemon's runtime bootstrap blocked for one
    /// relay hello round trip (`RelayClientConfig::session_timeout`, 10 s)
    /// before it bound its control socket, and the enforce step's wait of
    /// 40 x 250 ms = 10 s ran out first. The wait must cover two relay
    /// session timeouts plus 5 s. MUTANT: 40 attempts (or a shorter pause)
    /// and this test fails.
    #[test]
    fn daemon_socket_wait_outlasts_two_relay_session_timeouts() {
        let session_timeout = rustynetd::relay_client::RelayClientConfig::default().session_timeout;
        let attempts = u32::try_from(DAEMON_SOCKET_WAIT_ATTEMPTS).expect("attempt count fits u32");
        let budget = std::time::Duration::from_millis(DAEMON_SOCKET_WAIT_SLEEP_MS) * attempts;
        let required = 2 * session_timeout + std::time::Duration::from_secs(5);
        assert!(
            budget >= required,
            "the daemon socket wait ({budget:?}) must be at least two relay session \
             timeouts plus 5 s ({required:?})"
        );
    }

    /// The enforce step must wait through the named budget, not through a
    /// literal that could drift back to the old 40 x 250 ms, and the helper
    /// must hand the wait's result back unchanged (a missing or dead daemon
    /// socket must still fail the step). The helper is too slow to run here
    /// (30 s on a missing path), so this reads the implementation half of
    /// this file (everything before the test module).
    #[test]
    fn install_systemd_waits_for_the_daemon_socket_through_the_named_budget() {
        let source = include_str!("ops_install_systemd.rs");
        let (implementation, _tests) = source
            .split_once("\n#[cfg(test)]\nmod tests {")
            .expect("the test module marker must be present");
        // Whitespace-free (and without rustfmt's trailing comma), so line
        // wrapping cannot change the match.
        let compact = implementation
            .split_whitespace()
            .collect::<String>()
            .replace(",)", ")");
        assert!(
            compact.contains("wait_for_daemon_socket(socket_path.as_path())?;"),
            "the enforce step must call wait_for_daemon_socket and propagate its error"
        );
        assert!(
            compact.contains(
                "fnwait_for_daemon_socket(path:&Path)->Result<(),String>{\
                 wait_for_unix_socket(path,DAEMON_SOCKET_WAIT_ATTEMPTS,DAEMON_SOCKET_WAIT_SLEEP_MS)}"
            ),
            "wait_for_daemon_socket must be the raw wait over the two named constants, \
             returning its result unchanged"
        );
        assert!(
            !compact.contains("wait_for_unix_socket(socket_path.as_path()"),
            "the enforce step must not call the raw wait with its own numbers"
        );
    }

    #[test]
    fn read_env_file_values_takes_first_assignment_only() {
        let unique = format!(
            "rustynet-cli-env-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(format!("{unique}.env"));
        std::fs::write(
            &path,
            "# comment\nRUSTYNET_NODE_ID=a\nRUSTYNET_NODE_ID=b\nRUSTYNET_NODE_ROLE=client\n",
        )
        .expect("env file should be written");

        let values = read_env_file_values(path.as_path()).expect("env should parse");
        assert_eq!(values.get("RUSTYNET_NODE_ID").expect("node id"), "a");
        assert_eq!(
            values.get("RUSTYNET_NODE_ROLE").expect("node role"),
            "client"
        );

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn read_env_file_values_decodes_quoted_values() {
        let unique = format!(
            "rustynet-cli-env-quoted-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(format!("{unique}.env"));
        std::fs::write(
            &path,
            concat!(
                "RUSTYNET_ASSIGNMENT_EXIT_NODE_ID=\"exit-49\"\n",
                "RUSTYNET_ASSIGNMENT_ALLOW=\"client-50|exit-49;exit-49|client-50\"\n"
            ),
        )
        .expect("env file should be written");

        let values = read_env_file_values(path.as_path()).expect("env should parse");
        assert_eq!(
            values
                .get("RUSTYNET_ASSIGNMENT_EXIT_NODE_ID")
                .expect("exit node id"),
            "exit-49"
        );
        assert_eq!(
            values
                .get("RUSTYNET_ASSIGNMENT_ALLOW")
                .expect("allow rules"),
            "client-50|exit-49;exit-49|client-50"
        );

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn bytes_to_hex_encodes_expected_value() {
        assert_eq!(bytes_to_hex(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn parse_dev_interface_token_extracts_interface() {
        let line = "1.1.1.1 via 192.168.18.1 dev enp0s9 src 192.168.18.51 uid 0";
        assert_eq!(parse_dev_interface_token(line), Some("enp0s9"));
    }

    #[test]
    fn resolve_selected_exit_node_prefers_explicit_exit_id() {
        let mut fields = HashMap::new();
        fields.insert("route_count".to_owned(), "1".to_owned());
        fields.insert(
            "route.0.destination_cidr".to_owned(),
            "0.0.0.0/0".to_owned(),
        );
        fields.insert("route.0.kind".to_owned(), "exit_default".to_owned());
        fields.insert("route.0.via_node".to_owned(), "exit-a".to_owned());

        let resolved = resolve_selected_exit_node_id(&fields, Some("exit-b"));
        assert_eq!(resolved.as_deref(), Some("exit-b"));
    }

    #[test]
    fn resolve_selected_exit_node_from_default_route() {
        let mut fields = HashMap::new();
        fields.insert("route_count".to_owned(), "1".to_owned());
        fields.insert(
            "route.0.destination_cidr".to_owned(),
            "0.0.0.0/0".to_owned(),
        );
        fields.insert("route.0.kind".to_owned(), "exit_default".to_owned());
        fields.insert("route.0.via_node".to_owned(), "exit-a".to_owned());

        let resolved = resolve_selected_exit_node_id(&fields, None);
        assert_eq!(resolved.as_deref(), Some("exit-a"));
    }

    #[test]
    fn assignment_peer_endpoint_resolves_peer_endpoint() {
        let mut fields = HashMap::new();
        fields.insert("peer_count".to_owned(), "2".to_owned());
        fields.insert("peer.0.node_id".to_owned(), "entry".to_owned());
        fields.insert(
            "peer.0.endpoint".to_owned(),
            "192.168.18.50:51820".to_owned(),
        );
        fields.insert("peer.1.node_id".to_owned(), "final-exit".to_owned());
        fields.insert(
            "peer.1.endpoint".to_owned(),
            "192.168.18.49:51820".to_owned(),
        );

        let endpoint =
            assignment_peer_endpoint(&fields, "final-exit").expect("peer endpoint should resolve");
        assert_eq!(endpoint, "192.168.18.49:51820");
    }

    #[test]
    fn render_assignment_refresh_env_defaults_target_node_id_and_quotes_values() {
        let mut existing = HashMap::new();
        existing.insert(
            "RUSTYNET_ASSIGNMENT_NODES".to_owned(),
            "client-50|192.168.18.50:51820|abc;exit-49|192.168.18.49:51820|def".to_owned(),
        );
        existing.insert(
            "RUSTYNET_ASSIGNMENT_ALLOW".to_owned(),
            "client-50|exit-49;exit-49|client-50".to_owned(),
        );

        let rendered =
            render_assignment_refresh_env_contents("client-50", None, None, None, None, &existing)
                .expect("assignment refresh env should render");

        assert!(rendered.contains("RUSTYNET_ASSIGNMENT_TARGET_NODE_ID=\"client-50\""));
        assert!(rendered.contains(
            "RUSTYNET_ASSIGNMENT_NODES=\"client-50|192.168.18.50:51820|abc;exit-49|192.168.18.49:51820|def\""
        ));
        assert!(
            rendered.contains("RUSTYNET_ASSIGNMENT_ALLOW=\"client-50|exit-49;exit-49|client-50\"")
        );
    }

    #[test]
    fn render_assignment_refresh_env_requires_nodes_and_allow() {
        let err = render_assignment_refresh_env_contents(
            "client-50",
            None,
            None,
            None,
            None,
            &HashMap::new(),
        )
        .expect_err("missing assignment refresh fields should fail");
        assert!(err.contains("RUSTYNET_ASSIGNMENT_NODES"));
    }

    #[test]
    fn render_assignment_refresh_env_rejects_invalid_exit_node_id() {
        let mut existing = HashMap::new();
        existing.insert(
            "RUSTYNET_ASSIGNMENT_NODES".to_owned(),
            "client-50|192.168.18.50:51820|abc;exit-49|192.168.18.49:51820|def".to_owned(),
        );
        existing.insert(
            "RUSTYNET_ASSIGNMENT_ALLOW".to_owned(),
            "client-50|exit-49;exit-49|client-50".to_owned(),
        );

        let err = render_assignment_refresh_env_contents(
            "client-50",
            None,
            None,
            None,
            Some("exit 49".to_owned()),
            &existing,
        )
        .expect_err("invalid exit node id should fail");
        assert!(err.contains("RUSTYNET_ASSIGNMENT_EXIT_NODE_ID"));
    }
}

#[cfg(test)]
mod wg_listen_port_pin_tests {
    use super::*;

    #[test]
    fn canonical_env_entry_value() {
        // Mutation caught: writing the raw spelling (051820/+51820) into the
        // env file, which the strict CS4 pin reader would then refuse.
        for raw in ["51820", "051820", "+51820"] {
            let port = parse_wireguard_port(raw).expect("default port shape");
            let entry = wireguard_listen_port_env_entry(port);
            assert_eq!(entry.0, "RUSTYNET_WG_LISTEN_PORT");
            assert_eq!(entry.1, "51820");
        }
    }

    #[test]
    fn reserved_ports_are_refused() {
        // I1 (R-1). Mutation caught: refusal on the raw text (leading-zero
        // bypass), only one port refused, off-by-one range, refusal that
        // also kills the default 51820.
        for raw in ["51821", "051821", "+51821"] {
            let err = parse_wireguard_port(raw).expect_err("gossip port must be refused");
            assert!(
                err.contains("reserved for the gossip transport"),
                "{raw}: {err}"
            );
        }
        for raw in ["51822", "051822", "+51822"] {
            let err = parse_wireguard_port(raw).expect_err("anchor pull port must be refused");
            assert!(
                err.contains("reserved for the anchor bundle pull listener"),
                "{raw}: {err}"
            );
        }
        for (raw, want) in [
            ("51819", 51819u16),
            ("51820", 51820),
            ("51823", 51823),
            ("1", 1),
            ("65535", 65535),
        ] {
            assert_eq!(parse_wireguard_port(raw), Ok(want), "{raw}");
        }
        for raw in ["0", "65536", "", "abc"] {
            let err = parse_wireguard_port(raw).expect_err("old range check must stay");
            assert!(err.contains("expected 1-65535"), "{raw}: {err}");
        }
    }

    #[test]
    fn reserved_ports_come_from_the_daemon_constants() {
        // I2. Mutation caught: a hard-coded copy that drifts from the daemon.
        let gossip = rustynetd::gossip_transport::RUSTYNET_GOSSIP_PORT;
        assert!(parse_wireguard_port(&gossip.to_string()).is_err());
        let anchor_text = rustynetd::daemon::DEFAULT_ANCHOR_BUNDLE_PULL_ADDR;
        let anchor_port: u16 = anchor_text
            .rsplit_once(':')
            .expect("anchor addr holds a port")
            .1
            .parse()
            .expect("anchor port is a u16");
        assert_eq!(anchor_port, 51822);
        let err = parse_wireguard_port(&anchor_port.to_string())
            .expect_err("anchor pull port must be refused");
        assert!(
            err.contains("reserved for the anchor bundle pull listener"),
            "{err}"
        );
    }

    #[test]
    #[cfg(feature = "vm-lab")]
    fn module_mirrors_match_the_daemon() {
        // I3. Mutation caught: the checker's mirrors and the installer's
        // refusal drifting apart.
        assert_eq!(
            crate::ops_control_surface_expected_set::GOSSIP_PORT,
            rustynetd::gossip_transport::RUSTYNET_GOSSIP_PORT
        );
        assert_eq!(
            crate::ops_control_surface_expected_set::ANCHOR_PULL_ADDR,
            rustynetd::daemon::DEFAULT_ANCHOR_BUNDLE_PULL_ADDR
        );
    }

    #[test]
    #[cfg(feature = "vm-lab")]
    fn installer_and_checker_agree_on_the_pin() {
        // D6(d) drift test: the installer's file path and key mirror the
        // checker's consts, and the checker's reader accepts the canonical
        // entry the installer writes.
        assert_eq!(
            ENV_DST,
            crate::ops_control_surface_expected_set::DAEMON_ENV_FILE_PATH
        );
        let entry = wireguard_listen_port_env_entry(51820);
        assert_eq!(
            entry.0,
            crate::ops_control_surface_expected_set::WG_LISTEN_PORT_ENV_KEY
        );
        for port in [1u16, 51820, 65535] {
            let entry = wireguard_listen_port_env_entry(port);
            assert_eq!(
                crate::ops_control_surface_expected_set::parse_wg_listen_port_pin(&format!(
                    "{}={}\n",
                    entry.0, entry.1
                )),
                Ok(port)
            );
        }
    }

    #[test]
    fn install_systemd_source_pins_canonical_wg_port_env_entry() {
        // Mutation caught: the entry call site reverted to writing the raw
        // port string next to the key instead of the canonicalising helper.
        let source = include_str!("ops_install_systemd.rs");
        // Fragments assembled with concat! so this assertion's own source text
        // never satisfies contains(): the pin reflects production only.
        let entry_call = concat!(
            "wireguard_listen_port_env_entry(",
            "wireguard_listen_port),"
        );
        assert!(
            source.contains(entry_call),
            "the env entry call site must use wireguard_listen_port_env_entry(wireguard_listen_port)"
        );
        let raw_entry = concat!(
            "\"RUSTYNET_WG_LISTEN_PORT\".to_owned(), ",
            "wireguard_listen_port_raw"
        );
        assert!(
            !source.contains(raw_entry),
            "the env entry must not write the raw port string next to the key"
        );
    }

    #[test]
    fn install_systemd_source_pins_env_dst_root_owned_world_readable() {
        // Mutation caught: the ENV_DST file mode loosened to group/other
        // writable (0o666/0o664/0o660) instead of root-owned world-readable.
        let source = include_str!("ops_install_systemd.rs");
        let call_name = concat!("write_atomic_text_file", "(");
        let env_dst_arg = concat!("Path::new(", "ENV_DST)");
        let mut found = false;
        for segment in source.split(call_name) {
            if segment.trim_start().starts_with(env_dst_arg) {
                found = true;
                let call_text = segment.split(")?;").next().unwrap_or("");
                assert!(
                    call_text.contains("0o644"),
                    "ENV_DST must be written root-owned world-readable (0o644)"
                );
                for bad in ["0o666", "0o664", "0o660"] {
                    assert!(
                        !call_text.contains(bad),
                        "ENV_DST write must not use mode {bad}"
                    );
                }
            }
        }
        assert!(found, "the ENV_DST write_atomic_text_file call must exist");
    }
}

#[cfg(test)]
mod unit_exec_line_shell_syntax_tests {
    //! PF-3 guard: systemd does NOT run `Exec*=` lines through a shell, so
    //! shell substitution in an Exec line is either a unit-parse error
    //! (`$(` → "Invalid environment variable name", status=2) or arrives
    //! at the binary as literal text. Shell syntax is only legitimate
    //! behind an explicit `/bin/sh -c` (or `/bin/bash -c`) form, where
    //! systemd splits the argv and the shell interprets exactly the one
    //! quoted script argument. Every unit and timer shipped under
    //! `scripts/systemd/` is pinned below so a newly added file cannot
    //! silently skip this check.

    use std::collections::BTreeSet;
    use std::path::PathBuf;

    /// Where the shipped units live, relative to this crate's manifest dir
    /// (`crates/rustynet-cli`): the workspace repo root's `scripts/systemd`.
    const UNIT_DIR: &str = "../../scripts/systemd";

    /// (file name, contents) for every unit/timer under `scripts/systemd/`.
    /// `install_rustynetd_service.sh` is deliberately absent: it is a shell
    /// script run by a shell interpreter, not a systemd unit.
    const EMBEDDED_UNITS: &[(&str, &str)] = &[
        (
            "rustynet-exit.service",
            include_str!("../../../scripts/systemd/rustynet-exit.service"),
        ),
        (
            "rustynet-llm-gateway.service",
            include_str!("../../../scripts/systemd/rustynet-llm-gateway.service"),
        ),
        (
            "rustynet-nas.service",
            include_str!("../../../scripts/systemd/rustynet-nas.service"),
        ),
        (
            "rustynet-relay.service",
            include_str!("../../../scripts/systemd/rustynet-relay.service"),
        ),
        (
            "rustynetd-anchor.service",
            include_str!("../../../scripts/systemd/rustynetd-anchor.service"),
        ),
        (
            "rustynetd-assignment-refresh.service",
            include_str!("../../../scripts/systemd/rustynetd-assignment-refresh.service"),
        ),
        (
            "rustynetd-assignment-refresh.timer",
            include_str!("../../../scripts/systemd/rustynetd-assignment-refresh.timer"),
        ),
        (
            "rustynetd-managed-dns.service",
            include_str!("../../../scripts/systemd/rustynetd-managed-dns.service"),
        ),
        (
            "rustynetd-privileged-helper.service",
            include_str!("../../../scripts/systemd/rustynetd-privileged-helper.service"),
        ),
        (
            "rustynetd-trust-refresh.service",
            include_str!("../../../scripts/systemd/rustynetd-trust-refresh.service"),
        ),
        (
            "rustynetd-trust-refresh.timer",
            include_str!("../../../scripts/systemd/rustynetd-trust-refresh.timer"),
        ),
        (
            "rustynetd.service",
            include_str!("../../../scripts/systemd/rustynetd.service"),
        ),
    ];

    /// Shell metacharacters that make an Exec line shell-dependent when
    /// they appear outside an explicit `/bin/sh -c` script argument.
    /// `${VAR}`/`$VAR` are systemd's own environment expansion and are
    /// therefore not in this list.
    const SHELL_METACHARS: &[&str] = &["$(", "`", "&&", "||", ";", "|", ">", "<"];

    /// Joins systemd line continuations (`\` as the last non-blank
    /// character of a line) so each logical Exec line is one string.
    fn logical_lines(unit: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut pending: Option<String> = None;
        for raw in unit.lines() {
            let line = match pending.take() {
                Some(mut prev) => {
                    prev.push(' ');
                    prev.push_str(raw.trim_start());
                    prev
                }
                None => raw.to_string(),
            };
            if line.trim_end().ends_with('\\') {
                let mut trimmed = line.trim_end().to_string();
                trimmed.pop();
                pending = Some(trimmed);
            } else {
                out.push(line);
            }
        }
        if let Some(last) = pending {
            out.push(last);
        }
        out
    }

    /// systemd's only escape relevant to shell detection is `$$` → a
    /// literal `$` handed to the command; every other `$` form is systemd
    /// environment expansion performed by the manager itself.
    fn systemd_unescape_dollar(line: &str) -> String {
        line.replace("$$", "$")
    }

    /// Fails (Err) if the Exec line depends on shell syntax outside an
    /// explicit `/bin/sh -c` / `/bin/bash -c` form.
    fn check_exec_line(file: &str, line: &str) -> Result<(), String> {
        let eq = line
            .find('=')
            .ok_or_else(|| format!("{file}: Exec line without '=': {line}"))?;
        let mut body = line[eq + 1..].trim();
        // systemd's special executable prefixes (`-`, `+`, `!`, `!!` —
        // combinable in any order, systemd.service(5)) select error and
        // privilege behaviour, not which program runs, so strip them all
        // before identifying the shell form. Only stripping `-` makes a
        // legitimate `+/bin/sh -c ...` look like a non-shell program.
        body = body.trim_start_matches(['-', '+', '!']).trim_start();
        let mut tokens = body.split_whitespace();
        let program = tokens.next().unwrap_or_default();
        if (program == "/bin/sh" || program == "/bin/bash")
            && tokens.next().is_some_and(|flag| flag.starts_with("-c"))
        {
            // Explicit shell form: systemd passes the quoted script as one
            // argument and the shell interprets it. Allowed by design.
            return Ok(());
        }
        let unescaped = systemd_unescape_dollar(line);
        for meta in SHELL_METACHARS {
            if unescaped.contains(meta) {
                return Err(format!(
                    "{file}: Exec line uses shell syntax ({meta:?}) outside an explicit \
                     /bin/sh -c form; systemd will not run it through a shell: {line}"
                ));
            }
        }
        Ok(())
    }

    /// Directory-scan filter for the pin test below: a scanned entry is a
    /// real (non-hidden) `.service`/`.timer` name. Dotfiles are excluded —
    /// macOS tar/rsync drop AppleDouble `._foo.service` shadows next to
    /// real units, and counting them fails the gate on a clean tree.
    fn is_scanned_unit_file(name: &str) -> bool {
        !name.starts_with('.') && (name.ends_with(".service") || name.ends_with(".timer"))
    }

    #[test]
    fn every_repo_unit_and_timer_is_embedded_in_this_test() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(UNIT_DIR);
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|err| panic!("read_dir {}: {err}", dir.display()));
        let mut on_disk = BTreeSet::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_scanned_unit_file(&name) {
                on_disk.insert(name);
            }
        }
        let embedded: BTreeSet<String> = EMBEDDED_UNITS
            .iter()
            .map(|(name, _)| (*name).to_string())
            .collect();
        assert_eq!(
            on_disk, embedded,
            "scripts/systemd/ units and the embedded pin list have drifted; add the new \
             unit to EMBEDDED_UNITS so the Exec-line shell-syntax guard covers it"
        );
    }

    #[test]
    fn embedded_exec_lines_use_no_shell_syntax_outside_explicit_shell() {
        for (name, body) in EMBEDDED_UNITS {
            for line in logical_lines(body) {
                let trimmed = line.trim_start();
                if !trimmed.starts_with("Exec") {
                    continue;
                }
                if let Err(err) = check_exec_line(name, &line) {
                    panic!("{err}");
                }
            }
        }
    }

    #[test]
    fn detector_rejects_the_pf3_command_substitution_form() {
        // The exact ExecStartPost that shipped broken (PF-3, seen live in
        // the katana-u20 guest journal as status=2/INVALIDARGUMENT).
        let broken =
            "ExecStartPost=/usr/bin/test \"$(/usr/sbin/sysctl -n net.ipv4.ip_forward)\" = \"1\"";
        assert!(
            check_exec_line("rustynet-exit.service", broken).is_err(),
            "the broken PF-3 form must be rejected"
        );
        // The fixed form: explicit /bin/sh -c with systemd's $$ escape.
        let fixed = "ExecStartPost=/bin/sh -c 'test \"$$(/usr/sbin/sysctl -n net.ipv4.ip_forward)\" = \"1\"'";
        assert!(
            check_exec_line("rustynet-exit.service", fixed).is_ok(),
            "the fixed /bin/sh -c form must be allowed"
        );
    }

    #[test]
    fn unit_scan_ignores_appledouble_and_other_dotfiles() {
        assert!(!is_scanned_unit_file("._rustynet-exit.service"));
        assert!(!is_scanned_unit_file(".gitignore"));
        assert!(!is_scanned_unit_file("."));
        assert!(is_scanned_unit_file("rustynet-exit.service"));
        assert!(is_scanned_unit_file("rustynetd-assignment-refresh.timer"));
        assert!(!is_scanned_unit_file("install_rustynetd_service.sh"));
        assert!(!is_scanned_unit_file("README.md"));
    }

    #[test]
    fn detector_accepts_shell_form_behind_systemd_exec_prefixes() {
        // systemd.service(5) special executable prefixes combine freely and
        // never change which program runs, so a prefixed `/bin/sh -c` is
        // still an explicit shell form the guard must allow.
        for prefix in ["", "-", "+", "!", "!!", "-+", "!-"] {
            let line = format!(
                "ExecStartPost={prefix}/bin/sh -c \
                 'test \"$$(/usr/sbin/sysctl -n net.ipv4.ip_forward)\" = \"1\"'"
            );
            assert!(
                check_exec_line("rustynet-exit.service", &line).is_ok(),
                "prefixed explicit shell form must be accepted: {line}"
            );
        }
        // Prefixes must not bypass the metachar scan on non-shell programs.
        let broken_script = r#"test "$(/usr/sbin/sysctl -n net.ipv4.ip_forward)" = "1""#;
        let privileged_broken = format!("ExecStartPost=+/usr/bin/test {broken_script}");
        assert!(
            check_exec_line("rustynet-exit.service", &privileged_broken).is_err(),
            "a prefix on a non-shell program must still reject shell syntax"
        );
    }
}
