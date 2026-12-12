// AQ-08 step 3 finish: test-only code is exempt from the crate-wide
// panic-family deny table (crates/rustynetd/Cargo.toml [lints.clippy]),
// the steps 1-2 pattern.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![deny(unsafe_code)]

pub mod anchor_port_mapping_status;
/// Per-source failure budget for the anchor's TCP listeners. Not wired
/// into the accept loops yet: the change that does that follows.
pub mod anchor_source_limiter;
pub mod anchor_tls;
pub mod binary_validation;
pub mod blind_exit_reversal_audit;
#[cfg(test)]
/// RN-32 content gate: the bootstrap scripts must stay free of NOPASSWD,
/// sudoers writes, and fetch-piped-to-shell patterns, and must follow the
/// D5 policy (owner decision 2026-11-25): one pinned-download shape, no
/// sudoers access, no setuid/setgid modes or file capabilities, explicit
/// in-script errexit, and no swallowed verification.
mod bootstrap_script_audit;
pub mod bundle_pull_token;
pub mod coordination_replay_store;
pub mod core_hardening;
pub mod daemon;
pub mod dataplane_candidates;
mod durable_sync;
pub mod enrollment_consume;
#[cfg(test)]
mod enrollment_lifecycle_audit;
pub mod enrollment_replay_audit;
pub mod enrollment_revocation;
pub mod enrollment_secret_credential;
pub mod enrollment_secret_custody;
pub mod enrollment_token;
pub mod enrollment_token_journal;
pub mod exit_codes;
pub mod fetcher;
mod freshness_anchor;
pub mod gossip_revoked_readmit_audit;
pub mod gossip_runtime;
pub mod gossip_transport;
pub mod ice_priority;
pub mod peer_gossip;
pub mod peer_traversal_prior;

pub mod ipc;
pub mod keepalive;
pub mod key_material;
pub mod key_rotation;
pub mod killswitch_precedence;
// LAB-ONLY (AQ-256): compiled only with the default-OFF `lab-substrate`
// feature, so release builds carry none of the vxlan substrate transit.
#[cfg(all(target_os = "linux", feature = "lab-substrate"))]
pub mod lab_substrate_transit;
pub mod linux_authenticode;
pub mod linux_blind_exit;
pub mod linux_blind_exit_dataplane;
pub mod linux_conntrack_flush;
pub mod linux_dns_failclosed;
pub mod linux_dns_protect;
pub mod linux_exit_dns_failclosed;
pub mod linux_exit_nat_lifecycle;
pub mod linux_firewalld_zone;
pub mod linux_ipv6_leak;
pub mod linux_key_custody;
pub mod linux_killswitch_boot;
pub mod linux_mesh_status;
pub mod linux_protected_dns_floor;
pub mod linux_relay_bypass;
pub mod linux_runtime_acls;
pub mod linux_runtime_nftables;
pub mod linux_service_hardening;
pub mod linux_tandem_dns_redirect;
pub mod macos_authenticode;
pub mod macos_blind_exit;
pub mod macos_dns_failclosed;
pub mod macos_dns_sc_protect;
pub mod macos_exit_dns_failclosed;
pub mod macos_exit_killswitch_precedence;
pub mod macos_exit_nat;
pub mod macos_exit_nat_lifecycle;
pub mod macos_ipv6_leak;
pub mod macos_key_custody;
pub mod macos_mesh_status;
pub mod macos_pf_load_spec;
pub(crate) mod macos_pf_mesh_cidr;
pub mod macos_runtime_acls;
pub mod macos_service_hardening;
pub mod macos_tandem_dns_redirect;
#[cfg(target_os = "macos")]
pub mod macos_utun_helper;
#[cfg(target_os = "macos")]
pub mod macos_utun_helper_server;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(crate) mod macos_utun_helper_unsafe;
pub mod membership_revoke_audit;
pub mod membership_signature_audit;
/// The node's side of the relay observed-address pair (rules, store).
/// Not wired into the daemon yet: the change that sends the request follows.
pub mod observed_address;
pub mod path_mtu;
/// Which of a peer's own signed reflexive candidates may be probed.
pub mod peer_signed_candidates;
pub mod perf;
pub mod phase10;
pub mod platform;
pub mod policy_default_deny_audit;
pub mod port_mapper;
pub mod privileged_helper;
pub mod privileged_helper_allowlist_audit;
pub mod relay_client;
pub mod resilience;
pub mod revoked_peer_denied_audit;
pub mod secret_log_audit;
pub mod service_access_state;
pub mod service_exposure;
pub mod shutdown_residue;
pub mod stun_client;
#[cfg(test)]
/// RN-30 pinning gate: rust-toolchain.toml, bootstrap_ci_tools.rs and the CI
/// workflow must keep naming the same toolchain version.
mod toolchain_pin_audit;
pub mod traversal;
#[cfg(unix)]
pub mod unix_shutdown_signals;
pub mod windows_authenticode;
pub mod windows_backend_gate;
pub mod windows_backend_readiness;
pub mod windows_dns_failclosed;
pub mod windows_exit_nat_lifecycle;
pub mod windows_ipc;
pub mod windows_key_custody;
pub mod windows_killswitch_smoke;
pub mod windows_mesh_status;
pub mod windows_paths;
pub mod windows_registry_acls;
pub mod windows_runtime_boundary;
pub mod windows_service;
pub mod windows_service_hardening;
pub mod windows_tunnel_smoke;
pub mod wireguard_go_terminate;

#[cfg(test)]
mod witness_listing;

#[cfg(test)]
mod spawn_shape_audit;
