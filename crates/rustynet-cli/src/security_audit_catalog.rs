#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy)]
pub struct CheckMetadata {
    pub severity: &'static str,
    pub title: &'static str,
    pub rationale: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct CheckMetadataEntry {
    pub key: &'static str,
    pub metadata: CheckMetadata,
}

#[derive(Debug, Clone, Copy)]
pub struct ValidationSpec {
    pub key: &'static str,
    pub mode: &'static str,
    pub title: &'static str,
    pub exploit_family: &'static str,
    pub script_path: &'static str,
    pub default_report_name: &'static str,
    pub coverage_targets: &'static [&'static str],
    pub required_args: &'static [&'static str],
    pub supported_args: &'static [&'static str],
    pub required_report_fields: &'static [&'static str],
    pub required_check_keys: &'static [&'static str],
    pub affected_files: &'static [&'static str],
    pub check_metadata: &'static [CheckMetadataEntry],
    pub unknown_failure_title: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct ComparativeCommandSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub argv: &'static [&'static str],
}

#[derive(Debug, Clone, Copy)]
pub struct ComparativeCatalogEntry {
    pub project: &'static str,
    pub incident: &'static str,
    pub date: &'static str,
    pub exploit_class: &'static str,
    pub summary: &'static str,
    pub rustynet_analog: &'static str,
    pub attack_family: &'static str,
    pub coverage_status: &'static str,
    pub command_keys: &'static [&'static str],
    pub live_validation_scripts: &'static [&'static str],
    pub expected_secure_result: &'static str,
    pub sources: &'static [&'static str],
}

const CONTROL_SURFACE_EXPOSURE_CHECKS: &[CheckMetadataEntry] = &[
    CheckMetadataEntry {
        key: "all_daemon_sockets_secure",
        metadata: CheckMetadata {
            severity: "critical",
            title: "Daemon socket custody weakened",
            rationale: "An insecure daemon socket can let an untrusted local principal impersonate the control surface.",
        },
    },
    CheckMetadataEntry {
        key: "all_helper_sockets_secure",
        metadata: CheckMetadata {
            severity: "critical",
            title: "Privileged helper socket custody weakened",
            rationale: "An insecure privileged helper socket can expose root-adjacent operations to an attacker on the host.",
        },
    },
    CheckMetadataEntry {
        key: "no_rustynet_tcp_listeners",
        metadata: CheckMetadata {
            severity: "critical",
            title: "Unexpected TCP control listener exposed",
            rationale: "A browser-reachable or peer-reachable TCP listener widens the attack surface toward rebinding and unauthenticated probing classes.",
        },
    },
    CheckMetadataEntry {
        key: "rustynet_udp_loopback_only",
        metadata: CheckMetadata {
            severity: "high",
            title: "Unexpected rustynetd UDP listener (legacy DNS-only definition)",
            rationale: "Legacy check: rejects any rustynetd UDP listener other than the managed-DNS bind. Predates the userspace WireGuard backend, whose data-plane and gossip sockets it therefore rejects on every healthy userspace node; the cross_network_traversal_adversarial stage now gates on the CS4 exact expected-listener-set instead. Still enforced by the security-audit workflows, which judge nodes with this legacy definition.",
        },
    },
    // N12: metadata for the aggregate the CS4 expected-listener-set report
    // exposes (ops_control_surface_expected_set::EXPECTED_SET_AGGREGATE_KEY).
    // Additive only: `validation_check_metadata` looks entries up by key, and
    // the shipped report still carries exactly the five keys above, so the
    // shipped entries are unchanged.
    CheckMetadataEntry {
        key: "expected_listener_set_all_hosts",
        metadata: CheckMetadata {
            severity: "critical",
            title: "Rustynetd listener set drifted from the per-node expected set",
            rationale: "The CS4 expected-listener-set check demands the EXACT set of rustynetd listeners per node: the managed-DNS bind exactly once; on the userspace WireGuard backend exactly one UDP socket bound to the wildcard address on the port PINNED by RUSTYNET_WG_LISTEN_PORT in the root-owned /etc/default/rustynetd (never the daemon's self-report); exactly one gossip bind at the same-session rustynet0 IPv4 on port 51821 iff gossip is active; exactly tcp 127.0.0.1:51822 on nodes whose signed record holds anchor.bundle_pull; and NOTHING else. A missing, duplicate, wildcard or wrongly bound product socket, any unexpected listener, an unknown backend, or unparsable evidence fails closed.",
        },
    },
    CheckMetadataEntry {
        key: "remote_underlay_dns_probe_blocked",
        metadata: CheckMetadata {
            severity: "high",
            title: "Peer underlay reached the managed DNS listener",
            rationale: "If a peer can query the authoritative resolver over underlay, managed DNS is no longer isolated to the local host.",
        },
    },
];

const SERVER_IP_BYPASS_CHECKS: &[CheckMetadataEntry] = &[
    CheckMetadataEntry {
        key: "internet_route_via_rustynet0",
        metadata: CheckMetadata {
            severity: "critical",
            title: "Protected internet route bypassed tunnel",
            rationale: "If the default route no longer prefers rustynet0, protected traffic may leak outside the mesh.",
        },
    },
    CheckMetadataEntry {
        key: "probe_host_self_service_reachable",
        metadata: CheckMetadata {
            severity: "medium",
            title: "Probe host did not serve the expected underlay endpoint",
            rationale: "The test environment may be invalid; confirm the probe service came up before trusting the rest of the result.",
        },
    },
    CheckMetadataEntry {
        key: "probe_endpoint_route_direct_not_tunnelled",
        metadata: CheckMetadata {
            severity: "high",
            title: "Peer endpoint bypass route not tightly scoped",
            rationale: "Endpoint reachability should be direct and explicit, not tunnelled through broad fallback routing.",
        },
    },
    CheckMetadataEntry {
        key: "probe_service_blocked_from_client",
        metadata: CheckMetadata {
            severity: "critical",
            title: "Client reached forbidden underlay service over bypass path",
            rationale: "This is the direct TunnelCrack-style failure: management or endpoint bypass widened into general service reachability.",
        },
    },
    CheckMetadataEntry {
        key: "no_unexpected_bypass_routes",
        metadata: CheckMetadata {
            severity: "critical",
            title: "Unexpected bypass routes present in protected table",
            rationale: "Broad bypass routes create unbounded leak paths for traffic that should stay inside the tunnel policy.",
        },
    },
];

const ENDPOINT_HIJACK_CHECKS: &[CheckMetadataEntry] = &[
    CheckMetadataEntry {
        key: "baseline_runtime_secure",
        metadata: CheckMetadata {
            severity: "medium",
            title: "Baseline runtime was not in a secure state before hijack test",
            rationale: "The hijack test cannot be trusted if the node already started from fail-closed or otherwise degraded runtime state.",
        },
    },
    CheckMetadataEntry {
        key: "hijack_drives_fail_closed",
        metadata: CheckMetadata {
            severity: "critical",
            title: "Tampered endpoint assignment did not drive fail-closed behavior",
            rationale: "A signed-state endpoint hijack must push runtime into fail-closed rather than allowing mutated path adoption.",
        },
    },
    CheckMetadataEntry {
        key: "restricted_safe_mode_engaged",
        metadata: CheckMetadata {
            severity: "high",
            title: "Restricted safe mode did not engage on endpoint hijack",
            rationale: "The daemon should make the trust failure explicit and restrictive when traversal or assignment integrity is violated.",
        },
    },
    CheckMetadataEntry {
        key: "netcheck_reports_fail_closed",
        metadata: CheckMetadata {
            severity: "high",
            title: "Netcheck did not surface fail-closed traversal state",
            rationale: "Operators must see the traversal integrity failure directly in diagnostics or they cannot distinguish secure denial from random breakage.",
        },
    },
    CheckMetadataEntry {
        key: "rogue_endpoint_not_adopted",
        metadata: CheckMetadata {
            severity: "critical",
            title: "Rogue endpoint was adopted after assignment tamper",
            rationale: "Adopting a forged endpoint defeats the signed traversal and assignment trust model.",
        },
    },
    CheckMetadataEntry {
        key: "recovery_restores_secure_runtime",
        metadata: CheckMetadata {
            severity: "high",
            title: "Runtime did not recover cleanly after restoring trusted assignment",
            rationale: "Recovery must be deterministic and not leave the node stuck in a weakened or ambiguous state.",
        },
    },
    CheckMetadataEntry {
        key: "recovery_keeps_rogue_endpoint_rejected",
        metadata: CheckMetadata {
            severity: "critical",
            title: "Rogue endpoint persisted after recovery",
            rationale: "If the rogue endpoint survives restoration, the trust boundary is still broken after nominal recovery.",
        },
    },
];

pub const LIVE_VALIDATION_SPECS: &[ValidationSpec] = &[
    ValidationSpec {
        key: "control_surface_exposure",
        mode: "live_linux_control_surface_exposure",
        title: "Local control surface exposure",
        exploit_family: "local-socket-spoofing",
        script_path: "scripts/e2e/live_linux_control_surface_exposure_test.sh",
        default_report_name: "live_linux_control_surface_exposure_report.json",
        coverage_targets: &["Tailscale TS-2022-005"],
        required_args: &["client_host"],
        supported_args: &[
            "exit_host",
            "client_host",
            "entry_host",
            "aux_host",
            "extra_host",
            "probe_host",
            "dns_bind_addr",
        ],
        required_report_fields: &[
            "phase",
            "mode",
            "evidence_mode",
            "captured_at",
            "captured_at_unix",
            "status",
            "checks",
            "hosts",
            "evidence",
            "dns_bind_addr",
        ],
        required_check_keys: &[
            "all_daemon_sockets_secure",
            "all_helper_sockets_secure",
            "no_rustynet_tcp_listeners",
            "rustynet_udp_loopback_only",
            "remote_underlay_dns_probe_blocked",
        ],
        affected_files: &[
            "crates/rustynet-cli/src/main.rs",
            "crates/rustynetd/src/privileged_helper.rs",
            "crates/rustynetd/src/daemon.rs",
        ],
        check_metadata: CONTROL_SURFACE_EXPOSURE_CHECKS,
        unknown_failure_title: "Control surface exposure report failed",
    },
    ValidationSpec {
        key: "server_ip_bypass",
        mode: "live_linux_server_ip_bypass",
        title: "Server-IP and local-network bypass scoping",
        exploit_family: "route-hijack",
        script_path: "scripts/e2e/live_linux_server_ip_bypass_test.sh",
        default_report_name: "live_linux_server_ip_bypass_report.json",
        coverage_targets: &["WireGuard-based clients TunnelCrack"],
        required_args: &["client_host", "probe_host"],
        supported_args: &["client_host", "probe_host", "ssh_allow_cidrs", "probe_port"],
        required_report_fields: &[
            "phase",
            "mode",
            "evidence_mode",
            "captured_at",
            "captured_at_unix",
            "status",
            "checks",
            "evidence",
            "probe_host_ip",
            "probe_port",
        ],
        required_check_keys: &[
            "internet_route_via_rustynet0",
            "probe_host_self_service_reachable",
            "probe_endpoint_route_direct_not_tunnelled",
            "probe_service_blocked_from_client",
            "no_unexpected_bypass_routes",
        ],
        affected_files: &[
            "crates/rustynetd/src/phase10.rs",
            "crates/rustynet-backend-wireguard/src/lib.rs",
        ],
        check_metadata: SERVER_IP_BYPASS_CHECKS,
        unknown_failure_title: "Server-IP bypass report failed",
    },
    ValidationSpec {
        key: "endpoint_hijack",
        mode: "live_linux_endpoint_hijack",
        title: "Endpoint hijack and traversal fail-closed behavior",
        exploit_family: "traversal-abuse",
        script_path: "scripts/e2e/live_linux_endpoint_hijack_test.sh",
        default_report_name: "live_linux_endpoint_hijack_report.json",
        coverage_targets: &["WireGuard Known Limitations & Tradeoffs"],
        required_args: &["client_host", "rogue_endpoint_ip"],
        supported_args: &[
            "client_host",
            "rogue_endpoint_ip",
            "socket_path",
            "assignment_path",
        ],
        required_report_fields: &[
            "phase",
            "mode",
            "evidence_mode",
            "captured_at",
            "captured_at_unix",
            "status",
            "checks",
            "evidence",
            "rogue_endpoint_ip",
        ],
        required_check_keys: &[
            "baseline_runtime_secure",
            "hijack_drives_fail_closed",
            "restricted_safe_mode_engaged",
            "netcheck_reports_fail_closed",
            "rogue_endpoint_not_adopted",
            "recovery_restores_secure_runtime",
            "recovery_keeps_rogue_endpoint_rejected",
        ],
        affected_files: &[
            "crates/rustynetd/src/daemon.rs",
            "crates/rustynetd/src/traversal.rs",
            "crates/rustynetd/src/phase10.rs",
        ],
        check_metadata: ENDPOINT_HIJACK_CHECKS,
        unknown_failure_title: "Endpoint hijack report failed",
    },
];

pub const VALIDATION_ARG_FLAGS: &[(&str, &str)] = &[
    ("exit_host", "--exit-host"),
    ("client_host", "--client-host"),
    ("entry_host", "--entry-host"),
    ("aux_host", "--aux-host"),
    ("extra_host", "--extra-host"),
    ("probe_host", "--probe-host"),
    ("dns_bind_addr", "--dns-bind-addr"),
    ("ssh_allow_cidrs", "--ssh-allow-cidrs"),
    ("probe_port", "--probe-port"),
    ("rogue_endpoint_ip", "--rogue-endpoint-ip"),
    ("socket_path", "--socket-path"),
    ("assignment_path", "--assignment-path"),
];

pub const COMPARATIVE_COMMAND_SPECS: &[ComparativeCommandSpec] = &[
    ComparativeCommandSpec {
        key: "control_socket_validator",
        label: "CLI daemon-socket trust validation",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynet-cli",
            "control_socket_validator",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "helper_arg_count",
        label: "Privileged helper rejects too many arguments",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "privileged_helper::tests::validate_request_rejects_too_many_arguments",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "helper_arg_size",
        label: "Privileged helper rejects oversized arguments",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "privileged_helper::tests::validate_request_rejects_argument_over_max_bytes",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "helper_shell_metacharacters",
        label: "Privileged helper rejects shell metacharacters",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "privileged_helper::tests::fuzzgate_rejects_unknown_tokens_and_shell_metacharacters",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "helper_no_shell_construction",
        label: "Admin helper validation rejects shell construction",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynet-control",
            "admin::tests::privileged_helper_validation_rejects_shell_construction",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "phase4_fail_closed",
        label: "Dataplane fail-closed tunnel and DNS behavior",
        // RN-02: validate the LIVE Phase10Controller fail-close path, not the
        // removed dead `dataplane.rs` module.
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "phase10::tests::full_tunnel_dns_assert_failure_holds_dns_fail_closed_and_blocks_exit_mode",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "phase10_exit_nat",
        label: "Exit serving requires NAT/forwarding",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "phase10::tests::apply_exit_serving_requires_nat_forwarding",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "route_mgmt_bypass_ipv4",
        label: "Management bypass route scoping for IPv4",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "phase10::tests::management_bypass_route_args_use_ipv4_routing_for_ipv4_cidr",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "route_peer_bypass_ipv4",
        label: "Peer endpoint bypass host-route scoping for IPv4",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "phase10::tests::peer_endpoint_bypass_route_args_use_ipv4_host_route",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "dns_servfail_missing_zone",
        label: "Managed DNS SERVFAIL when signed zone is missing",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "dns_resolver_servfails_managed_name_when_zone_is_missing",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "dns_refuse_non_managed",
        label: "Managed resolver refuses non-managed names",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "dns_resolver_refuses_non_managed_name",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "dns_ip_crosscheck",
        label: "DNS bundle rejects record IP outside assignment",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "load_dns_zone_bundle_rejects_record_ip_outside_assignment",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "role_blocks_admin",
        label: "Client role blocks admin mutations",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "daemon_runtime_client_role_blocks_admin_mutations",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "revoked_exit_denied",
        label: "Revoked membership node denied as exit",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "daemon_runtime_denies_exit_selection_for_revoked_membership_node",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "policy_denies_unknown",
        label: "Policy denies revoked and unknown nodes",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynet-policy",
            "membership_aware_contextual_policy_denies_revoked_and_unknown_nodes",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "policy_preserves_protocol_filters",
        label: "Policy preserves protocol filters",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynet-policy",
            "membership_aware_policy_preserves_protocol_filters",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "policy_shared_exit_protocol_filters",
        label: "Shared-exit context preserves protocol filters",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynet-policy",
            "protocol_filter_is_preserved_for_shared_exit_context",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "redaction_structured_logs",
        label: "Structured logger never writes cleartext secrets",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynet-control",
            "operations::tests::structured_logger_never_writes_cleartext_secrets",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "redaction_ingestion_paths",
        label: "Redaction covers all ingestion paths",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynet-control",
            "operations::tests::redaction_covers_all_ingestion_paths",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "throwaway_single_use",
        label: "Throwaway credentials stay single-use under concurrency",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynet-control",
            "throwaway_credential_atomic_single_use_under_concurrency",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "restricted_safe_mode_without_trust",
        label: "Runtime enters restricted safe mode without trust evidence",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "daemon::tests::daemon_runtime_enters_restricted_safe_mode_without_trust_evidence",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "present_bundle_requires_verifier",
        label: "Preflight rejects traversal bundle without verifier key",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "daemon::tests::preflight_rejects_present_traversal_bundle_when_verifier_key_missing",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "traversal_tamper_replay",
        label: "Traversal bundle rejects tampering and replay",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "daemon::tests::load_traversal_bundle_rejects_tampered_signature_and_replay",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "traversal_wrong_signer",
        label: "Traversal adversarial gate rejects stale, forged, and replayed hints",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "daemon::tests::traversal_adversarial_gate_rejects_forged_stale_wrong_signer_and_nonce_replay",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "traversal_netcheck_fail_closed",
        label: "Netcheck rejects forged traversal hints",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "daemon::tests::daemon_runtime_netcheck_rejects_forged_traversal_hint_fail_closed",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "traversal_nat_mismatch",
        label: "Traversal gate blocks unauthorized direct path and keeps relay fallback",
        argv: &[
            "cargo",
            "test",
            "-p",
            "rustynetd",
            "traversal::tests::adversarial_gate_nat_mismatch_blocks_unauthorized_direct_and_keeps_safe_relay_fallback",
            "--",
            "--nocapture",
        ],
    },
    ComparativeCommandSpec {
        key: "constant_time_backlog",
        label: "HP3 constant-time backlog marker",
        argv: &[
            "rg",
            "-n",
            "constant-time auth/token checks",
            "documents/operations/done/SecurityHardeningBacklog_2026-03-09.md",
        ],
    },
];

pub const COMPARATIVE_STATUS_ORDER: &[(&str, usize)] = &[
    ("covered", 0),
    ("partially_covered", 1),
    ("architecturally_not_applicable", 2),
    ("future_surface_gap", 3),
];

pub const COMPARATIVE_CATALOG: &[ComparativeCatalogEntry] = &[
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2022-004",
        date: "2022",
        exploit_class: "Local API DNS rebinding",
        summary: "Browser-originated DNS rebinding could reach a localhost control API and trigger local command execution.",
        rustynet_analog: "Local control surface spoofing and privileged-boundary hardening.",
        attack_family: "local-socket-spoofing",
        coverage_status: "covered",
        command_keys: &[
            "control_socket_validator",
            "helper_shell_metacharacters",
            "helper_no_shell_construction",
        ],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet rejects insecure local control surfaces before connecting and never shells untrusted helper input.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2022-005",
        date: "2022",
        exploit_class: "Peer API DNS rebinding",
        summary: "Browser-originated requests could reach a peer API and expose local env or response data.",
        rustynet_analog: "No browser-reachable peer control API, plus socket trust validation and secret redaction.",
        attack_family: "local-socket-spoofing",
        coverage_status: "partially_covered",
        command_keys: &[
            "control_socket_validator",
            "redaction_structured_logs",
            "redaction_ingestion_paths",
        ],
        live_validation_scripts: &["scripts/e2e/live_linux_control_surface_exposure_test.sh"],
        expected_secure_result: "Rustynet keeps the control plane off localhost HTTP surfaces and redacts secret-bearing output paths.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2024-005",
        date: "2024",
        exploit_class: "Insufficient inbound packet filtering on exit or subnet nodes",
        summary: "Linux exit-node or routed modes did not filter inbound traffic tightly enough.",
        rustynet_analog: "Exit-serving must keep fail-closed packet filtering and forwarding constraints.",
        attack_family: "route-hijack",
        coverage_status: "covered",
        command_keys: &["phase4_fail_closed", "phase10_exit_nat"],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet blocks tunnel or DNS leakage and refuses exit-serving without required NAT/forwarding policy.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2024-007",
        date: "2024",
        exploit_class: "Split-DNS namespace handling bug",
        summary: "Special-domain handling under split DNS could yield unsafe resolver behavior.",
        rustynet_analog: "Managed DNS namespace integrity with refuse-or-servfail semantics.",
        attack_family: "dns-integrity",
        coverage_status: "covered",
        command_keys: &[
            "dns_servfail_missing_zone",
            "dns_refuse_non_managed",
            "dns_ip_crosscheck",
        ],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet SERVFAILs managed names when signed state is bad and refuses non-managed names instead of guessing or forwarding.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2025-002",
        date: "2025",
        exploit_class: "Header spoofing against local file-transfer auth",
        summary: "A trusted local HTTP header could be spoofed to bypass authorization.",
        rustynet_analog: "Avoid spoofable local HTTP auth surfaces; rely on Unix sockets and OS identity instead.",
        attack_family: "local-socket-spoofing",
        coverage_status: "architecturally_not_applicable",
        command_keys: &[
            "control_socket_validator",
            "helper_arg_count",
            "helper_arg_size",
        ],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet keeps local privilege-sensitive control on pinned Unix sockets and strict request schemas, not trustable HTTP headers.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2025-003",
        date: "2025",
        exploit_class: "Non-constant-time relay auth comparison",
        summary: "Relay auth secrets were compared in a timing-sensitive way.",
        rustynet_analog: "Future HP3 relay auth tokens or MACs must use constant-time comparison.",
        attack_family: "traversal-abuse",
        coverage_status: "future_surface_gap",
        command_keys: &["constant_time_backlog"],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet must not ship relay auth without explicit constant-time checks and dedicated regression coverage.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2025-004",
        date: "2025",
        exploit_class: "Tenant trust flaw through shared public email domains",
        summary: "Authorization trusted a shared public email-domain assumption too broadly.",
        rustynet_analog: "Signed node identity and membership authorization must deny unknown or revoked principals.",
        attack_family: "missing-state-fail-closed",
        coverage_status: "covered",
        command_keys: &["policy_denies_unknown", "revoked_exit_denied"],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet authorizes by signed node identity and current membership state, not weak shared-domain assumptions.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2025-005",
        date: "2025",
        exploit_class: "Auth key or secret logging",
        summary: "Auth keys could be logged in plaintext.",
        rustynet_analog: "Secret redaction across structured logs, debug output, and operational flows.",
        attack_family: "secret-custody",
        coverage_status: "covered",
        command_keys: &["redaction_structured_logs", "redaction_ingestion_paths"],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet logs remain redacted across all ingestion paths and debug surfaces.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2025-006",
        date: "2025",
        exploit_class: "Protocol-filter omission in granted access paths",
        summary: "Authorization paths could omit protocol restrictions and widen access.",
        rustynet_analog: "Membership-aware policy must preserve protocol filters across contextual and shared-exit evaluation.",
        attack_family: "route-hijack",
        coverage_status: "covered",
        command_keys: &[
            "policy_preserves_protocol_filters",
            "policy_shared_exit_protocol_filters",
        ],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet keeps protocol filters intact through every policy path.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2025-007",
        date: "2025",
        exploit_class: "One-off auth key reuse race",
        summary: "Concurrent requests could reuse one-off auth keys.",
        rustynet_analog: "Throwaway enrollment credentials must stay single-use under concurrency.",
        attack_family: "control-plane-replay",
        coverage_status: "covered",
        command_keys: &["throwaway_single_use"],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet single-use credentials remain atomic under concurrency.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2025-008",
        date: "2025",
        exploit_class: "Missing-state fail-open in trusted-state enforcement",
        summary: "A lock or trust mechanism could be bypassed when its state directory was missing.",
        rustynet_analog: "Missing signed state or verifier keys must force restricted safe mode or hard failure.",
        attack_family: "missing-state-fail-closed",
        coverage_status: "covered",
        command_keys: &[
            "restricted_safe_mode_without_trust",
            "present_bundle_requires_verifier",
        ],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet does not silently continue when trust-critical state disappears.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "Tailscale",
        incident: "TS-2026-001",
        date: "2026",
        exploit_class: "Shell injection to root command execution",
        summary: "Shell construction allowed arbitrary root command execution.",
        rustynet_analog: "Privileged helper boundary must remain argv-only with strict schema validation.",
        attack_family: "helper-input-abuse",
        coverage_status: "covered",
        command_keys: &[
            "helper_no_shell_construction",
            "helper_shell_metacharacters",
        ],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet helper requests cannot cross the privilege boundary via shell metacharacters or freeform shell strings.",
        sources: &["https://tailscale.com/security-bulletins"],
    },
    ComparativeCatalogEntry {
        project: "OpenVPN",
        incident: "CVE-2024-24974 / CVE-2024-27459 / CVE-2024-27903",
        date: "2024",
        exploit_class: "Privileged local service abuse or escalation",
        summary: "Client or helper surfaces permitted local abuse or privilege escalation.",
        rustynet_analog: "Privileged helper socket trust and strict request validation.",
        attack_family: "helper-input-abuse",
        coverage_status: "covered",
        command_keys: &[
            "control_socket_validator",
            "helper_arg_count",
            "helper_arg_size",
            "helper_no_shell_construction",
        ],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet rejects malformed helper requests and refuses insecure local control surfaces before any privileged action.",
        sources: &["https://openvpn.net/security-advisories/"],
    },
    ComparativeCatalogEntry {
        project: "OpenVPN",
        incident: "CVE-2024-8474",
        date: "2024",
        exploit_class: "Secret leakage in logs",
        summary: "Debug logging exposed private keys or credentials.",
        rustynet_analog: "Structured logging and debug formatting must redact secrets by default.",
        attack_family: "secret-custody",
        coverage_status: "covered",
        command_keys: &["redaction_structured_logs", "redaction_ingestion_paths"],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet logs never emit cleartext secret material.",
        sources: &["https://openvpn.net/security-advisories/"],
    },
    ComparativeCatalogEntry {
        project: "NetBird",
        incident: "2024 Security Announcement",
        date: "2024",
        exploit_class: "Authorization bypass in management API",
        summary: "A valid token could reach resources outside the caller's authorization boundary.",
        rustynet_analog: "Role/auth matrix enforcement and membership-aware policy denial of unauthorized principals.",
        attack_family: "missing-state-fail-closed",
        coverage_status: "covered",
        command_keys: &["role_blocks_admin", "policy_denies_unknown"],
        live_validation_scripts: &[],
        expected_secure_result: "Rustynet denies out-of-role and out-of-membership mutations even when the caller is otherwise authenticated.",
        sources: &["https://forum.netbird.io/t/security-announcement/165"],
    },
    ComparativeCatalogEntry {
        project: "WireGuard-based clients",
        incident: "TunnelCrack",
        date: "2023",
        exploit_class: "Tunnel bypass via local-network and server-IP routing assumptions",
        summary: "VPN clients could leak or bypass traffic because local-network trust and server-route handling were too permissive.",
        rustynet_analog: "Management-bypass and peer-endpoint bypass routes must be tightly scoped and auditable.",
        attack_family: "route-hijack",
        coverage_status: "partially_covered",
        command_keys: &[
            "route_mgmt_bypass_ipv4",
            "route_peer_bypass_ipv4",
            "phase4_fail_closed",
        ],
        live_validation_scripts: &["scripts/e2e/live_linux_server_ip_bypass_test.sh"],
        expected_secure_result: "Rustynet bypass routes are host- or CIDR-scoped and do not create broad tunnel leaks.",
        sources: &["https://tunnelcrack.mathyvanhoef.com/details.html"],
    },
    ComparativeCatalogEntry {
        project: "WireGuard",
        incident: "Known Limitations & Tradeoffs",
        date: "ongoing",
        exploit_class: "Host-integration and endpoint-mobility risk class",
        summary: "WireGuard deliberately leaves policy, identity, and many host-integration responsibilities to the surrounding system.",
        rustynet_analog: "Signed traversal authority and replay-resistant endpoint/state ingestion above the backend.",
        attack_family: "traversal-abuse",
        coverage_status: "partially_covered",
        command_keys: &[
            "traversal_tamper_replay",
            "traversal_wrong_signer",
            "traversal_netcheck_fail_closed",
            "traversal_nat_mismatch",
        ],
        live_validation_scripts: &["scripts/e2e/live_linux_endpoint_hijack_test.sh"],
        expected_secure_result: "Rustynet does not trust raw backend endpoint movement without signed, fresh traversal evidence.",
        sources: &["https://www.wireguard.com/known-limitations/"],
    },
];

pub fn validation_spec_by_mode(mode: &str) -> Option<&'static ValidationSpec> {
    LIVE_VALIDATION_SPECS.iter().find(|spec| spec.mode == mode)
}

pub fn validation_spec_by_key(key: &str) -> Option<&'static ValidationSpec> {
    LIVE_VALIDATION_SPECS.iter().find(|spec| spec.key == key)
}

pub fn sorted_validation_specs() -> Vec<&'static ValidationSpec> {
    let mut specs = LIVE_VALIDATION_SPECS.iter().collect::<Vec<_>>();
    specs.sort_by_key(|spec| spec.key);
    specs
}

pub fn validation_check_metadata(
    spec: &ValidationSpec,
    check_name: &str,
) -> Option<&'static CheckMetadata> {
    spec.check_metadata
        .iter()
        .find(|entry| entry.key == check_name)
        .map(|entry| &entry.metadata)
}

pub fn validation_arg_flag(arg_name: &str) -> Option<&'static str> {
    VALIDATION_ARG_FLAGS
        .iter()
        .find(|(name, _)| *name == arg_name)
        .map(|(_, flag)| *flag)
}

pub fn comparative_command_spec(key: &str) -> Option<&'static ComparativeCommandSpec> {
    COMPARATIVE_COMMAND_SPECS
        .iter()
        .find(|spec| spec.key == key)
}

pub fn comparative_status_order(status: &str) -> usize {
    COMPARATIVE_STATUS_ORDER
        .iter()
        .find(|(candidate, _)| *candidate == status)
        .map_or(usize::MAX, |(_, order)| *order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Repo-root-relative prefixes that are allowed to appear as filesystem
    /// references in the catalog. Anything matching one of these must exist on
    /// disk, so a moved or deleted file cannot linger as a stale reference.
    const REPO_PATH_PREFIXES: [&str; 5] = [
        "crates/",
        "scripts/",
        "documents/",
        "third_party/",
        ".github/",
    ];

    fn repo_path_candidates(value: &str) -> Option<&str> {
        REPO_PATH_PREFIXES
            .iter()
            .find_map(|prefix| value.strip_prefix(prefix).map(|_| value))
    }

    fn repo_root() -> std::path::PathBuf {
        // crates/rustynet-cli -> repo root is two levels up.
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .canonicalize()
            .expect("repo root resolves")
    }

    /// Closes the RSA-0049 defect class: every repo path the catalog names —
    /// whether in a ValidationSpec `affected_files` list or inside a
    /// ComparativeCommandSpec `argv` — must exist on disk. Fails with the
    /// offending reference so the fix is a one-line lookup.
    #[test]
    fn catalog_repo_path_references_exist_on_disk() {
        let root = repo_root();
        let mut stale: Vec<String> = Vec::new();

        for spec in LIVE_VALIDATION_SPECS {
            for path in spec.affected_files {
                if let Some(candidate) = repo_path_candidates(path)
                    && !root.join(candidate).exists()
                {
                    stale.push(format!("{} affected_files: {path}", spec.key));
                }
            }
        }

        for spec in COMPARATIVE_COMMAND_SPECS {
            for arg in spec.argv {
                if let Some(candidate) = repo_path_candidates(arg)
                    && !root.join(candidate).exists()
                {
                    stale.push(format!("{} argv: {arg}", spec.key));
                }
            }
        }

        assert!(
            stale.is_empty(),
            "catalog names repo paths that do not exist on disk: {stale:#?}"
        );
    }

    // ----- fail-closed source reading (RN-02 / review LOW-3, LOW-1) -----

    /// Collects every `*.rs` file under `dir`, returning (dir-relative path,
    /// content) pairs. FAILS CLOSED: every `read_dir` / directory-entry /
    /// `read_to_string` error is collected and returned, never skipped, so an
    /// unreadable source cannot silently drop out of a security scan.
    fn read_rs_tree(dir: &Path) -> Result<Vec<(String, String)>, String> {
        fn walk(
            dir: &Path,
            base: &Path,
            out: &mut Vec<(String, String)>,
            errors: &mut Vec<String>,
        ) {
            let entries = match std::fs::read_dir(dir) {
                Ok(entries) => entries,
                Err(err) => {
                    errors.push(format!("{}: read_dir failed: {err}", dir.display()));
                    return;
                }
            };
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(err) => {
                        errors.push(format!("{}: directory entry failed: {err}", dir.display()));
                        continue;
                    }
                };
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, base, out, errors);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let rel = path
                        .strip_prefix(base)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .into_owned();
                    match std::fs::read_to_string(&path) {
                        Ok(content) => out.push((rel, content)),
                        Err(err) => {
                            errors.push(format!("{}: read failed: {err}", path.display()));
                        }
                    }
                }
            }
        }
        let mut out = Vec::new();
        let mut errors = Vec::new();
        walk(dir, dir, &mut out, &mut errors);
        if errors.is_empty() {
            Ok(out)
        } else {
            Err(errors.join("; "))
        }
    }

    /// Collects every `*.rs` file under the named crate's directory, so
    /// catalog controls can be pinned against the crate sources on disk at
    /// test time. Fails closed on I/O errors (see `read_rs_tree`).
    fn crate_rs_sources(root: &Path, crate_name: &str) -> Result<Vec<(String, String)>, String> {
        read_rs_tree(&root.join("crates").join(crate_name))
    }

    // ----- token stream (RN-02 / review MEDIUM-1: full test paths) -----

    /// One token of a Rust source for structure scanning: identifiers and
    /// keywords (`r#raw` forms kept whole), single punctuation characters,
    /// and string literals with their content preserved (a `#[path = "..."]`
    /// value must survive tokenization, and brace characters inside strings
    /// or char literals must not corrupt brace matching). Comments are
    /// dropped.
    #[derive(Debug, Clone, PartialEq)]
    enum Tok {
        Ident(String),
        Punct(char),
        Str(String),
    }

    fn tokenize(source: &str) -> Vec<Tok> {
        fn scan_plain_string(chars: &[char], start_quote: usize, toks: &mut Vec<Tok>) -> usize {
            let mut content = String::new();
            let mut i = start_quote + 1;
            while i < chars.len() {
                match chars[i] {
                    '\\' => {
                        if let Some(escaped) = chars.get(i + 1) {
                            content.push(*escaped);
                        }
                        i += 2;
                    }
                    '"' => {
                        toks.push(Tok::Str(content));
                        return i + 1;
                    }
                    ch => {
                        content.push(ch);
                        i += 1;
                    }
                }
            }
            toks.push(Tok::Str(content));
            chars.len()
        }

        fn scan_raw_string(
            chars: &[char],
            hashes: usize,
            start_quote: usize,
            toks: &mut Vec<Tok>,
        ) -> usize {
            let mut content = String::new();
            let mut i = start_quote + 1;
            while i < chars.len() {
                if chars[i] == '"' {
                    let mut close_hashes = 0usize;
                    while close_hashes < hashes && chars.get(i + 1 + close_hashes) == Some(&'#') {
                        close_hashes += 1;
                    }
                    if close_hashes == hashes {
                        toks.push(Tok::Str(content));
                        return i + 1 + hashes;
                    }
                }
                content.push(chars[i]);
                i += 1;
            }
            toks.push(Tok::Str(content));
            chars.len()
        }

        let chars: Vec<char> = source.chars().collect();
        let n = chars.len();
        let mut toks = Vec::new();
        let ident_char = |ch: char| ch.is_alphanumeric() || ch == '_';
        let mut i = 0usize;
        while i < n {
            let ch = chars[i];
            if ch.is_whitespace() {
                i += 1;
                continue;
            }
            // Line and (nesting) block comments.
            if ch == '/' && chars.get(i + 1) == Some(&'/') {
                while i < n && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            if ch == '/' && chars.get(i + 1) == Some(&'*') {
                i += 2;
                let mut depth = 1usize;
                while depth > 0 && i < n {
                    if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        i += 2;
                    } else if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                        depth += 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            // Raw strings: r"…", r#"…"#, br"…", br#"…"#. A `r#` followed by
            // an identifier character is a raw IDENTIFIER, not a string: the
            // lookahead below distinguishes the two by the character after
            // the hash run.
            let raw_string_marker = if ch == 'r' {
                Some(i)
            } else if ch == 'b' && chars.get(i + 1) == Some(&'r') {
                Some(i + 1)
            } else {
                None
            };
            if let Some(marker) = raw_string_marker {
                let mut hashes = 0usize;
                let mut j = marker + 1;
                while chars.get(j) == Some(&'#') {
                    hashes += 1;
                    j += 1;
                }
                if chars.get(j) == Some(&'"') {
                    i = scan_raw_string(&chars, hashes, j, &mut toks);
                    continue;
                }
            }
            if ch == 'b' && chars.get(i + 1) == Some(&'"') {
                i = scan_plain_string(&chars, i + 1, &mut toks);
                continue;
            }
            if ch == '"' {
                i = scan_plain_string(&chars, i, &mut toks);
                continue;
            }
            // Char literals are skipped; a `'` that does not open one is a
            // lifetime tick and is dropped as well (same heuristic as
            // `strip_comments_and_strings`).
            if ch == '\'' {
                if chars.get(i + 1) == Some(&'\\') {
                    i += 2;
                    while i < n && chars[i] != '\'' && chars[i] != '\n' {
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
                if chars.get(i + 2) == Some(&'\'') {
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            if ident_char(ch) {
                // Raw identifier: r#ident stays one token.
                let start = if ch == 'r'
                    && chars.get(i + 1) == Some(&'#')
                    && chars.get(i + 2).is_some_and(|c| ident_char(*c))
                {
                    i += 2;
                    i
                } else {
                    i
                };
                i += 1;
                while i < n && ident_char(chars[i]) {
                    i += 1;
                }
                toks.push(Tok::Ident(chars[start..i].iter().collect()));
                continue;
            }
            toks.push(Tok::Punct(ch));
            i += 1;
        }
        toks
    }

    /// The colon-separated path an attribute is applied through, e.g.
    /// `tokio::test` or `test`; `r#` prefixes are stripped. Only the leading
    /// path of the attribute is read; its arguments are ignored.
    fn attribute_path(attr: &[Tok]) -> Option<Vec<String>> {
        let mut segs = Vec::new();
        let mut i = 0usize;
        while let Some(Tok::Ident(name)) = attr.get(i) {
            segs.push(name.strip_prefix("r#").unwrap_or(name).to_string());
            i += 1;
            if attr.get(i) == Some(&Tok::Punct(':')) && attr.get(i + 1) == Some(&Tok::Punct(':')) {
                i += 2;
            } else {
                break;
            }
        }
        if segs.is_empty() { None } else { Some(segs) }
    }

    /// The string literal of a `#[path = "…"]` attribute, when the value is
    /// exactly `= <string literal>`.
    fn path_attribute_value(attr: &[Tok]) -> Option<String> {
        let mut i = 0usize;
        while matches!(attr.get(i), Some(Tok::Ident(_))) {
            i += 1;
            if attr.get(i) == Some(&Tok::Punct(':')) && attr.get(i + 1) == Some(&Tok::Punct(':')) {
                i += 2;
            } else {
                break;
            }
        }
        if attr.get(i) != Some(&Tok::Punct('=')) {
            return None;
        }
        match attr.get(i + 1) {
            Some(Tok::Str(value)) => Some(value.clone()),
            _ => None,
        }
    }

    fn read_tokens(path: &Path) -> Result<Vec<Tok>, String> {
        let source = std::fs::read_to_string(path)
            .map_err(|err| format!("{}: read failed: {err}", path.display()))?;
        Ok(tokenize(&source))
    }

    /// Resolves a `#[path = "…"]` value relative to the directory containing
    /// the declaring file, exactly as rustc does: any relative path is
    /// allowed, including `..` segments (the real crates use them to reach
    /// across crate trees); an empty value or an absolute path is refused as
    /// a construct this walker does not follow.
    fn resolve_declared_path(base: &Path, declared: &str) -> Result<std::path::PathBuf, String> {
        if declared.is_empty() {
            return Err("empty #[path] value".to_string());
        }
        if declared.starts_with('/') {
            return Err("absolute #[path] value".to_string());
        }
        let mut target = base.to_path_buf();
        for segment in declared.split('/') {
            if segment.is_empty() {
                continue;
            }
            target.push(segment);
        }
        Ok(target)
    }

    /// RN-02 (a), review MEDIUM-1: resolve the FULL path
    /// (`module::chain::fn_name`) of every test function in the crate tree:
    /// crate roots are `src/lib.rs`, `src/main.rs`, every `src/bin/*.rs` and
    /// every top-level `tests/*.rs` (each is its own module tree); `mod x;`
    /// file modules follow the 2018 resolution rules; inline
    /// `mod x { … }` blocks are followed by brace matching on the token
    /// stream. Attributes are associated with the next fn item through the
    /// token stream, and a test attribute is any attribute whose last path
    /// segment is `test` (`#[test]`, `#[tokio::test(…)]`, …). Constructs the
    /// walker cannot follow (a `#[path]` value that is not a plain relative
    /// string literal, `#[path]` on an inline module, `include!`, a `mod`
    /// whose file does not exist, unreadable files) FAIL CLOSED: the crate
    /// scan errors with the file and the construct named.
    fn collect_full_test_paths(crate_dir: &Path) -> Result<Vec<String>, String> {
        let mut roots: Vec<std::path::PathBuf> = Vec::new();
        for rel in ["src/lib.rs", "src/main.rs"] {
            let candidate = crate_dir.join(rel);
            if candidate.is_file() {
                roots.push(candidate);
            }
        }
        for dir_rel in ["src/bin", "tests"] {
            let dir = crate_dir.join(dir_rel);
            if !dir.exists() {
                continue;
            }
            let entries = std::fs::read_dir(&dir)
                .map_err(|err| format!("{}: read_dir failed: {err}", dir.display()))?;
            for entry in entries {
                let entry = entry
                    .map_err(|err| format!("{}: directory entry failed: {err}", dir.display()))?;
                let path = entry.path();
                if path.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
                    roots.push(path);
                }
            }
        }
        if roots.is_empty() {
            return Err(format!(
                "{}: no module roots found (src/lib.rs, src/main.rs, src/bin/*.rs, tests/*.rs)",
                crate_dir.display()
            ));
        }
        let mut out = Vec::new();
        for root in &roots {
            let toks = read_tokens(root)?;
            let root_dir = root.parent().unwrap_or(crate_dir).to_path_buf();
            walk_module_scope(root, &root_dir, &root_dir, &[], &toks, &mut out)?;
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// The module-item keywords that end an attribute's association: an
    /// attribute followed by one of these is not a test function. `pub`,
    /// `async`, `unsafe`, `extern`, `const` and `default` are item
    /// MODIFIERS and keep the association (`#[tokio::test] async fn …`).
    const NON_FN_ITEM_KEYWORDS: [&str; 9] = [
        "struct",
        "enum",
        "union",
        "trait",
        "type",
        "impl",
        "use",
        "static",
        "macro_rules",
    ];
    const ITEM_MODIFIERS: [&str; 6] = ["pub", "async", "unsafe", "extern", "const", "default"];

    /// The module directory a module file owns, per 2018 resolution: a
    /// `mod.rs` file owns its parent directory; any other file `x.rs` owns
    /// a directory named `x/` beside it. (A crate-root file — `lib.rs`,
    /// `main.rs`, `src/bin/*.rs`, `tests/*.rs` — owns its parent directory
    /// too; the walker passes that directory in as the root's module dir.)
    fn module_directory_of(file: &Path) -> std::path::PathBuf {
        let parent = file.parent().unwrap_or(Path::new("."));
        let file_name = file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if file_name == "mod.rs" {
            parent.to_path_buf()
        } else {
            let stem = file_name.strip_suffix(".rs").unwrap_or(file_name);
            parent.join(stem)
        }
    }

    fn walk_module_scope(
        file: &Path,
        dir: &Path,
        attr_base: &Path,
        chain: &[String],
        toks: &[Tok],
        out: &mut Vec<String>,
    ) -> Result<(), String> {
        let fail = |what: &str| -> String {
            let module = if chain.is_empty() {
                "<crate root>".to_string()
            } else {
                chain.join("::")
            };
            format!("{} (module `{module}`): {what}", file.display())
        };
        let mut pending_test = false;
        let mut pending_path: Option<String> = None;
        let mut i = 0usize;
        while i < toks.len() {
            match &toks[i] {
                Tok::Punct('#') => {
                    let mut j = i + 1;
                    if toks.get(j) == Some(&Tok::Punct('!')) {
                        j += 1;
                    }
                    if toks.get(j) != Some(&Tok::Punct('[')) {
                        return Err(fail("`#` with no attribute bracket"));
                    }
                    let mut depth = 1usize;
                    let mut attr: Vec<Tok> = Vec::new();
                    j += 1;
                    while depth > 0 {
                        match toks.get(j) {
                            None => return Err(fail("unterminated attribute")),
                            Some(Tok::Punct('[')) => {
                                depth += 1;
                                attr.push(Tok::Punct('['));
                                j += 1;
                            }
                            Some(Tok::Punct(']')) => {
                                depth -= 1;
                                if depth > 0 {
                                    attr.push(Tok::Punct(']'));
                                }
                                j += 1;
                            }
                            Some(tok) => {
                                attr.push(tok.clone());
                                j += 1;
                            }
                        }
                    }
                    if let Some(segs) = attribute_path(&attr) {
                        if segs.last().map(String::as_str) == Some("test") {
                            pending_test = true;
                        }
                        if segs.as_slice() == ["path"] {
                            match path_attribute_value(&attr) {
                                Some(value) => pending_path = Some(value),
                                None => {
                                    return Err(fail(
                                        "`#[path …]` whose value is not a plain string literal",
                                    ));
                                }
                            }
                        }
                    }
                    i = j;
                }
                Tok::Punct(';') | Tok::Punct('{') | Tok::Punct('}') => {
                    pending_test = false;
                    pending_path = None;
                    i += 1;
                }
                Tok::Ident(name)
                    if name == "include" && toks.get(i + 1) == Some(&Tok::Punct('!')) =>
                {
                    return Err(fail("`include!` is a construct this walker cannot follow"));
                }
                Tok::Ident(name) if name == "mod" => {
                    let Some(Tok::Ident(mod_ident)) = toks.get(i + 1) else {
                        return Err(fail("`mod` without a name"));
                    };
                    let mod_name = mod_ident
                        .strip_prefix("r#")
                        .unwrap_or(mod_ident)
                        .to_string();
                    let mut child_chain = chain.to_vec();
                    child_chain.push(mod_name.clone());
                    match toks.get(i + 2) {
                        Some(Tok::Punct(';')) => {
                            let target = if let Some(declared) = pending_path.take() {
                                // A `#[path]` on a NON-inline `mod` is
                                // resolved relative to the DECLARING FILE's
                                // directory (rustc semantics), which is not
                                // always this file's module directory (`dir`).
                                let resolved = resolve_declared_path(attr_base, &declared)
                                    .map_err(|err| {
                                        fail(&format!(
                                            "`#[path = \"{declared}\"]` on `mod {mod_name}`: {err}"
                                        ))
                                    })?;
                                if !resolved.is_file() {
                                    return Err(fail(&format!(
                                        "`#[path = \"{declared}\"]` on `mod {mod_name}` names no \
                                         module file"
                                    )));
                                }
                                resolved
                            } else {
                                // `mod x;` resolves inside this file's
                                // module directory: `x.rs` or `x/mod.rs`.
                                let candidates: Vec<std::path::PathBuf> = vec![
                                    dir.join(format!("{mod_name}.rs")),
                                    dir.join(&mod_name).join("mod.rs"),
                                ];
                                match candidates.iter().find(|candidate| candidate.is_file()) {
                                    Some(candidate) => candidate.clone(),
                                    None => {
                                        let tried: Vec<String> = candidates
                                            .iter()
                                            .map(|candidate| candidate.display().to_string())
                                            .collect();
                                        return Err(fail(&format!(
                                            "`mod {mod_name};` names no module file (tried {})",
                                            tried.join(", ")
                                        )));
                                    }
                                }
                            };
                            let child_toks = read_tokens(&target).map_err(|err| fail(&err))?;
                            let child_dir = module_directory_of(&target);
                            let child_attr_base = target.parent().unwrap_or(Path::new("."));
                            walk_module_scope(
                                &target,
                                &child_dir,
                                child_attr_base,
                                &child_chain,
                                &child_toks,
                                out,
                            )?;
                            pending_test = false;
                            i += 3;
                        }
                        Some(Tok::Punct('{')) => {
                            if pending_path.take().is_some() {
                                return Err(fail(&format!(
                                    "`#[path …]` on inline `mod {mod_name}`"
                                )));
                            }
                            let mut depth = 1usize;
                            let mut j = i + 3;
                            while depth > 0 {
                                match toks.get(j) {
                                    None => return Err(fail("unterminated inline module")),
                                    Some(Tok::Punct('{')) => {
                                        depth += 1;
                                        j += 1;
                                    }
                                    Some(Tok::Punct('}')) => {
                                        depth -= 1;
                                        j += 1;
                                    }
                                    Some(_) => {
                                        j += 1;
                                    }
                                }
                            }
                            // An inline `mod x { … }` descends the module
                            // directory: `mod y;` inside it resolves in
                            // `<dir>/x/`.
                            let inline_dir = dir.join(&mod_name);
                            walk_module_scope(
                                file,
                                &inline_dir,
                                &inline_dir,
                                &child_chain,
                                &toks[i + 3..j - 1],
                                out,
                            )?;
                            pending_test = false;
                            i = j;
                        }
                        _ => {
                            return Err(fail(&format!("unsupported `mod {mod_name}` form")));
                        }
                    }
                }
                Tok::Ident(name) if name == "fn" => {
                    let Some(Tok::Ident(fn_ident)) = toks.get(i + 1) else {
                        // `fn` in TYPE position (a `fn(…) -> …` pointer,
                        // e.g. inside a tuple type) is not a function item;
                        // it owns no signature, so just move past the token.
                        i += 1;
                        continue;
                    };
                    let fn_name = fn_ident.strip_prefix("r#").unwrap_or(fn_ident);
                    if pending_test {
                        let mut full = chain.to_vec();
                        full.push(fn_name.to_string());
                        out.push(full.join("::"));
                    }
                    pending_test = false;
                    pending_path = None;
                    // Skip the signature and body: functions nested in a
                    // function body cannot be addressed by a cargo test
                    // filter path, and a module declared inside one is not a
                    // cargo-visible module either.
                    let mut j = i + 2;
                    let mut round = 0i32;
                    let mut square = 0i32;
                    loop {
                        match toks.get(j) {
                            None => {
                                return Err(fail(&format!(
                                    "`fn {fn_name}` item is unterminated on this walker's \
                                     token stream"
                                )));
                            }
                            Some(Tok::Punct('(')) => {
                                round += 1;
                                j += 1;
                            }
                            Some(Tok::Punct(')')) => {
                                round -= 1;
                                j += 1;
                            }
                            Some(Tok::Punct('[')) => {
                                square += 1;
                                j += 1;
                            }
                            Some(Tok::Punct(']')) => {
                                square -= 1;
                                j += 1;
                            }
                            Some(Tok::Punct('{')) if round == 0 && square == 0 => {
                                let mut depth = 1usize;
                                j += 1;
                                while depth > 0 {
                                    match toks.get(j) {
                                        None => {
                                            return Err(fail(&format!(
                                                "`fn {fn_name}` body is unterminated"
                                            )));
                                        }
                                        Some(Tok::Punct('{')) => {
                                            depth += 1;
                                            j += 1;
                                        }
                                        Some(Tok::Punct('}')) => {
                                            depth -= 1;
                                            j += 1;
                                        }
                                        Some(_) => {
                                            j += 1;
                                        }
                                    }
                                }
                                break;
                            }
                            Some(Tok::Punct(';')) if round == 0 && square == 0 => {
                                j += 1;
                                break;
                            }
                            Some(_) => {
                                j += 1;
                            }
                        }
                    }
                    i = j;
                }
                Tok::Ident(name) => {
                    // An item keyword ends any pending association; the
                    // fn-item modifiers keep it (`#[tokio::test] async fn`).
                    if NON_FN_ITEM_KEYWORDS.contains(&name.as_str())
                        || !ITEM_MODIFIERS.contains(&name.as_str())
                    {
                        pending_test = false;
                        pending_path = None;
                    }
                    i += 1;
                }
                Tok::Str(_) => {
                    i += 1;
                }
                Tok::Punct(_) => {
                    i += 1;
                }
            }
        }
        Ok(())
    }

    /// Cargo's filter semantics for one catalog argv filter against the
    /// resolved full test paths: with `--exact` the filter must EQUAL a full
    /// test path; without it the filter must be a SUBSTRING of at least one
    /// full test path.
    fn catalog_filter_matches(filter: &str, paths: &[String], exact: bool) -> bool {
        if exact {
            paths.iter().any(|path| path == filter)
        } else {
            paths.iter().any(|path| path.contains(filter))
        }
    }

    // ----- walker fixtures (RN-02 / review MEDIUM-1, test-time evidence) -----

    static NEXT_FIXTURE_TREE: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// A small crate tree in a unique directory under `std::env::temp_dir()`,
    /// removed on drop (also on assertion panic, via unwinding).
    struct FixtureTree {
        root: std::path::PathBuf,
    }

    impl FixtureTree {
        fn new() -> Self {
            let unique = format!(
                "rustynet-catalog-fixture-{}-{}",
                std::process::id(),
                NEXT_FIXTURE_TREE.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            );
            let root = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&root).expect("fixture tree root created");
            FixtureTree { root }
        }

        fn write(&self, rel: &str, content: &str) -> std::path::PathBuf {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("fixture parent dir created");
            }
            std::fs::write(&path, content).expect("fixture file written");
            path
        }

        fn paths(&self) -> Vec<String> {
            collect_full_test_paths(&self.root).expect("fixture tree walk succeeds")
        }
    }

    impl Drop for FixtureTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// Exercises the module-tree walker on real small crate trees: inline
    /// nesting, file modules (`x.rs` and `mod.rs` children), exact vs
    /// substring filter semantics, `#[tokio::test]`-style attributes, a test
    /// moved into a nested module failing an old exact path, `#[path]`
    /// handling, a missing module file and an unreadable file failing closed.
    #[test]
    fn catalog_walker_fixtures_match_move_and_fail_closed() {
        // Inline nesting and full-path collection.
        let tree = FixtureTree::new();
        tree.write(
            "src/lib.rs",
            "#[test]\nfn root_test() {}\n\nmod outer {\n    mod inner {\n        #[test]\n        fn deep_test() {}\n    }\n\n    #[test]\n    fn outer_test() {}\n}\n",
        );
        assert_eq!(
            tree.paths(),
            ["outer::inner::deep_test", "outer::outer_test", "root_test"],
            "inline nesting must produce full module paths"
        );

        // File modules: `mod x;` children of a plain file live in `x/`,
        // children of a `mod.rs` live alongside; `#[cfg(test)]` mod bodies
        // are walked.
        let tree = FixtureTree::new();
        tree.write(
            "src/lib.rs",
            "#[test]\nfn lib_only() {}\n\nmod sibling;\n\nmod container;\n",
        );
        tree.write(
            "src/sibling.rs",
            "#[test]\nfn sibling_test() {}\n\n#[cfg(test)]\nmod inner_tests {\n    #[test]\n    fn nested_in_file_module() {}\n}\n\nmod leaf;\n",
        );
        tree.write("src/sibling/leaf.rs", "#[test]\nfn leaf_test() {}\n");
        tree.write(
            "src/container/mod.rs",
            "#[test]\nfn container_test() {}\n\nmod util;\n",
        );
        tree.write("src/container/util.rs", "#[test]\nfn util_test() {}\n");
        assert_eq!(
            tree.paths(),
            [
                "container::container_test",
                "container::util::util_test",
                "lib_only",
                "sibling::inner_tests::nested_in_file_module",
                "sibling::leaf::leaf_test",
                "sibling::sibling_test",
            ],
            "file modules and mod.rs modules must resolve to full paths"
        );

        // Exact vs substring filter semantics.
        let tree = FixtureTree::new();
        tree.write(
            "src/lib.rs",
            "mod alpha {\n    mod tests {\n        #[test]\n        fn t_one() {}\n\n        #[test]\n        fn t_one_extra() {}\n    }\n}\n",
        );
        let paths = tree.paths();
        assert_eq!(
            paths,
            ["alpha::tests::t_one", "alpha::tests::t_one_extra"],
            "fixture paths"
        );
        assert!(
            catalog_filter_matches("alpha::tests::t_one", &paths, true),
            "--exact filter equal to a full path must match"
        );
        assert!(
            !catalog_filter_matches("alpha::tests::t", &paths, true),
            "--exact filter that is only a substring must NOT match"
        );
        assert!(
            catalog_filter_matches("alpha::tests::t", &paths, false),
            "substring filter must match a substring of a full path"
        );
        assert!(
            !catalog_filter_matches("alpha::tests::nope", &paths, false),
            "substring filter matching nothing must not match"
        );

        // #[tokio::test]-style attributes: any attribute whose last path
        // segment is `test` marks a test fn; other attribute names do not.
        let tree = FixtureTree::new();
        tree.write(
            "src/lib.rs",
            "mod t {\n    #[tokio::test(flavor = \"multi_thread\")]\n    async fn async_case() {}\n\n    #[core::prelude::v1::test]\n    fn v1_case() {}\n\n    #[test_case(1)]\n    fn generated_by_other_macro() {}\n}\n",
        );
        assert_eq!(
            tree.paths(),
            ["t::async_case", "t::v1_case"],
            "attributes whose LAST path segment is `test` mark test fns; others do not"
        );

        // A test moved into a nested module must fail an old exact path.
        let tree = FixtureTree::new();
        tree.write("src/lib.rs", "mod toplevel;\n");
        tree.write(
            "src/toplevel.rs",
            "mod tests {\n    mod moved_mod {\n        #[test]\n        fn target() {}\n    }\n}\n",
        );
        let paths = tree.paths();
        assert_eq!(paths, ["toplevel::tests::moved_mod::target"], "moved path");
        assert!(
            !catalog_filter_matches("toplevel::tests::target", &paths, true),
            "an old exact path must not match after the test moved into a nested module"
        );
        assert!(
            !catalog_filter_matches("toplevel::tests::target", &paths, false),
            "an old module-qualified filter must not substring-match after the move"
        );

        // A literal relative #[path] module is followed (it is followable);
        // a #[path] naming a missing file, and a non-literal value, fail
        // closed naming the file and the construct.
        let tree = FixtureTree::new();
        tree.write(
            "src/lib.rs",
            "#[path = \"renamed_module.rs\"]\nmod aliased;\n",
        );
        tree.write("src/renamed_module.rs", "#[test]\nfn aliased_test() {}\n");
        assert_eq!(
            tree.paths(),
            ["aliased::aliased_test"],
            "a plain relative #[path] is followed"
        );
        let tree = FixtureTree::new();
        tree.write(
            "src/lib.rs",
            "#[path = \"no_such_fixture_module.rs\"]\nmod ghost;\n",
        );
        let err = collect_full_test_paths(&tree.root)
            .expect_err("#[path] to a missing file must fail closed");
        assert!(
            err.contains("ghost") && err.contains("path"),
            "error must name the module and the construct: {err}"
        );
        let tree = FixtureTree::new();
        tree.write("src/lib.rs", "#[path]\nmod bare_path_attr;\n");
        let err = collect_full_test_paths(&tree.root)
            .expect_err("a #[path …] whose value is not a plain string literal must fail closed");
        assert!(
            err.contains("plain string literal"),
            "error must name the construct: {err}"
        );
        let tree = FixtureTree::new();
        tree.write(
            "src/lib.rs",
            "#[cfg_attr(feature = \"x\", path = \"y.rs\")]\nmod ghost;\n",
        );
        let err = collect_full_test_paths(&tree.root)
            .expect_err("a #[cfg_attr(…, path …)] mod without a resolvable file must fail closed");
        assert!(
            err.contains("lib.rs"),
            "error must name the declaring file: {err}"
        );

        // A `mod x;` whose file does not exist fails closed.
        let tree = FixtureTree::new();
        tree.write("src/lib.rs", "mod nothere;\n");
        let err = collect_full_test_paths(&tree.root)
            .expect_err("a mod without a module file must fail closed");
        assert!(
            err.contains("nothere") && err.contains("names no module file"),
            "error must name the file and the construct: {err}"
        );

        // An unreadable module file fails closed. chmod 000 is only a real
        // restriction for a non-root test process; skip this single fixture
        // when the file can still be read (root).
        let tree = FixtureTree::new();
        tree.write("src/lib.rs", "mod sealed;\n");
        let sealed_file = tree.write("src/sealed.rs", "#[test]\nfn hidden() {}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sealed_file, std::fs::Permissions::from_mode(0o000))
                .expect("fixture file mode set");
        }
        if std::fs::read_to_string(&sealed_file).is_err() {
            let err = collect_full_test_paths(&tree.root)
                .expect_err("an unreadable module file must fail closed");
            assert!(
                err.contains(&sealed_file.display().to_string()) || err.contains("sealed"),
                "error must name the unreadable file: {err}"
            );
            // The same reader is used for whole-crate scans: an unreadable
            // .rs file must fail that scan too, never drop the file.
            let err = read_rs_tree(&tree.root).expect_err("unreadable .rs must fail read_rs_tree");
            assert!(
                err.contains("read failed"),
                "error must name the read failure: {err}"
            );
        }

        // No module roots at all: fail closed, never silently return empty.
        let tree = FixtureTree::new();
        tree.write("src/only_loose.rs", "#[test]\nfn loose() {}\n");
        let err = collect_full_test_paths(&tree.root)
            .expect_err("a crate with no module roots must fail closed");
        assert!(
            err.contains("no module roots"),
            "error must name the missing roots: {err}"
        );

        // include! is a construct the walker cannot follow: fail closed.
        let tree = FixtureTree::new();
        tree.write("src/lib.rs", "include!(\"generated_tests.rs\");\n");
        let err = collect_full_test_paths(&tree.root).expect_err("include! must fail closed");
        assert!(
            err.contains("include!"),
            "error must name the construct: {err}"
        );
    }

    /// Removes comments, string literals and char literals so identifier
    /// scanning cannot be fooled by prose. Rust block comments nest; string
    /// escapes are honored; a `'` that does not open a char literal is a
    /// lifetime tick and is dropped.
    fn strip_comments_and_strings(source: &str) -> String {
        let mut out = String::with_capacity(source.len());
        let mut chars = source.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '/' if chars.peek() == Some(&'/') => {
                    chars.find(|&c| c == '\n');
                    out.push('\n');
                }
                '/' if chars.peek() == Some(&'*') => {
                    chars.next();
                    let mut depth = 1usize;
                    while depth > 0 {
                        match chars.next() {
                            Some('*') if chars.peek() == Some(&'/') => {
                                chars.next();
                                depth -= 1;
                            }
                            Some('/') if chars.peek() == Some(&'*') => {
                                chars.next();
                                depth += 1;
                            }
                            Some(_) => {}
                            None => break,
                        }
                    }
                    out.push(' ');
                }
                '"' => {
                    while let Some(c) = chars.next() {
                        if c == '\\' {
                            chars.next();
                        } else if c == '"' {
                            break;
                        }
                    }
                    out.push(' ');
                }
                '\'' => {
                    let mut probe = chars.clone();
                    let second = probe.next();
                    let third = probe.next();
                    if second == Some('\\') || third == Some('\'') {
                        while let Some(c) = chars.next() {
                            if c == '\\' {
                                chars.next();
                            } else if c == '\'' {
                                break;
                            }
                        }
                        out.push(' ');
                    }
                }
                other => out.push(other),
            }
        }
        out
    }

    /// Whole-identifier scan of a stripped source: returns every occurrence
    /// of a banned identifier whose preceding token is a definition keyword
    /// (`struct`/`enum`/`union`/`trait`/`type`/`fn`/`impl`/`mod`). A longer
    /// identifier that merely starts with a banned name (for example
    /// `LinuxDataplaneMode` vs `LinuxDataplane`) is a different token and
    /// never matches. A raw identifier (`r#Name`) counts too: the `r` and
    /// `#` are syntax, so the name is compared against the keyword that
    /// preceded the `r` (`struct r#HandshakeFloodGuard`).
    fn banned_definitions(source: &str, banned: &[&str]) -> Vec<String> {
        const DEFINITION_KEYWORDS: [&str; 8] = [
            "struct", "enum", "union", "trait", "type", "fn", "impl", "mod",
        ];
        let mut hits = Vec::new();
        let mut prev = String::new();
        let mut cur = String::new();
        let mut chars = source.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch.is_alphanumeric() || ch == '_' {
                cur.push(ch);
                continue;
            }
            // A raw-identifier marker swallows the `r` token and leaves
            // `prev` (the keyword before it) untouched, so the name that
            // follows the `#` is still compared against that keyword.
            let raw_marker = cur == "r"
                && ch == '#'
                && chars
                    .peek()
                    .is_some_and(|next| next.is_alphanumeric() || *next == '_');
            if !cur.is_empty() {
                if !raw_marker {
                    if banned.contains(&cur.as_str())
                        && DEFINITION_KEYWORDS.contains(&prev.as_str())
                    {
                        hits.push(cur.clone());
                    }
                    prev.clone_from(&cur);
                }
                cur.clear();
            }
        }
        if !cur.is_empty()
            && banned.contains(&cur.as_str())
            && DEFINITION_KEYWORDS.contains(&prev.as_str())
        {
            hits.push(cur);
        }
        hits
    }

    /// RN-02 (a), review MEDIUM-1: every catalog control whose runner argv
    /// runs `cargo test` must name a test that actually exists, at its FULL
    /// path (`module::chain::fn_name`), in the crate the argv selects. A
    /// control pointed at a renamed, moved or deleted test is a dead
    /// control: `cargo test <missing-name>` exits 0 with zero matches, so
    /// only a source-level check can fail it. The crate's module tree is
    /// walked here and every test-attributed function is recorded with its
    /// full path, so a filter no longer passes just because its LAST path
    /// segment names some test somewhere. With `--exact` the filter must
    /// equal a full path; without it the filter must be a substring of at
    /// least one full path — cargo's own filter semantics. Vacuity guards
    /// (review LOW-1): the number of argvs examined must equal the number
    /// of cargo-test entries in the catalog and reach a floor, and every
    /// crate tree resolved must hold at least one test path.
    #[test]
    fn catalog_cargo_test_argvs_resolve_to_real_test_functions() {
        let is_cargo_test =
            |argv: &[&str]| argv.first() == Some(&"cargo") && argv.get(1) == Some(&"test");
        let expected = COMPARATIVE_COMMAND_SPECS
            .iter()
            .filter(|spec| is_cargo_test(spec.argv))
            .count();
        assert!(
            expected >= 20,
            "the catalog holds {expected} cargo-test controls; the vacuity floor is 20"
        );

        let root = repo_root();
        let mut dead: Vec<String> = Vec::new();
        let mut examined = 0usize;
        let mut distinct: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

        for spec in COMPARATIVE_COMMAND_SPECS {
            if !is_cargo_test(spec.argv) {
                // Not a cargo-test control (for example the rg document
                // backstop); its argv names no test function.
                continue;
            }
            examined += 1;
            let Some(crate_pos) = spec.argv.iter().position(|arg| *arg == "-p") else {
                dead.push(format!("{}: cargo test argv names no -p crate", spec.key));
                continue;
            };
            let Some(crate_name) = spec.argv.get(crate_pos + 1).copied() else {
                dead.push(format!("{}: -p crate value missing", spec.key));
                continue;
            };
            let filters: Vec<&str> = spec.argv[crate_pos + 2..]
                .iter()
                .take_while(|arg| **arg != "--")
                .filter(|arg| !arg.starts_with('-'))
                .copied()
                .collect();
            if filters.is_empty() {
                dead.push(format!(
                    "{}: cargo test argv names no test filter",
                    spec.key
                ));
                continue;
            }
            let exact = spec.argv.contains(&"--exact");
            let paths = match collect_full_test_paths(&root.join("crates").join(crate_name)) {
                Ok(paths) => paths,
                Err(err) => {
                    dead.push(format!(
                        "{}: crate `{crate_name}` module-tree walk failed closed: {err}",
                        spec.key
                    ));
                    continue;
                }
            };
            if paths.is_empty() {
                dead.push(format!(
                    "{}: crate `{crate_name}` resolves to no #[test] functions at all",
                    spec.key
                ));
                continue;
            }
            distinct.extend(paths.iter().cloned());
            for filter in filters {
                if !catalog_filter_matches(filter, &paths, exact) {
                    dead.push(format!(
                        "{}: cargo test -p {crate_name}{} `{filter}` matches no full test \
                         path in the crate module tree",
                        spec.key,
                        if exact { " --exact" } else { "" },
                    ));
                }
            }
        }

        eprintln!(
            "catalog cargo-test controls examined: {examined}; \
             distinct full test paths resolved: {}",
            distinct.len()
        );
        assert_eq!(
            examined, expected,
            "walked {examined} cargo-test argvs but the catalog holds {expected}"
        );
        assert!(
            dead.is_empty(),
            "catalog cargo-test controls name tests that do not resolve to a full \
             test path: {dead:#?}"
        );
    }

    /// RN-02 (b): the audited Linux dataplane module (`dataplane.rs` with
    /// `LinuxDataplane` / `HandshakeFloodGuard`) was dead code whose catalog
    /// controls never ran; it was deleted in the fix. This guard fails the
    /// suite if the module file, or any definition of its types, is
    /// re-introduced. Whole-identifier matching only: `LinuxDataplaneMode`
    /// is a live, unrelated identifier in `phase10.rs`.
    #[test]
    fn removed_linux_dataplane_module_is_not_resurrected() {
        let root = repo_root();
        let module_path = root.join("crates/rustynetd/src/dataplane.rs");
        assert!(
            !module_path.exists(),
            "the removed dead dataplane module must stay removed: {} exists",
            module_path.display()
        );

        const BANNED: [&str; 2] = ["LinuxDataplane", "HandshakeFloodGuard"];
        let mut offenders: Vec<String> = Vec::new();
        let sources =
            crate_rs_sources(&root, "rustynetd").expect("rustynetd sources must be readable");
        assert!(
            !sources.is_empty(),
            "rustynetd must have readable sources for the resurrection scan"
        );
        for (path, source) in sources {
            let stripped = strip_comments_and_strings(&source);
            for hit in banned_definitions(&stripped, &BANNED) {
                offenders.push(format!("crates/rustynetd/{path}: defines {hit}"));
            }
        }

        // Raw identifiers used to evade this scanner (the `r` token replaced
        // the preceding keyword): pin the fix.
        let raw_hits = banned_definitions(
            &strip_comments_and_strings("pub struct r#HandshakeFloodGuard;\n"),
            &BANNED,
        );
        assert!(
            raw_hits.contains(&"HandshakeFloodGuard".to_string()),
            "a raw identifier `r#HandshakeFloodGuard` definition must hit the scanner: \
             {raw_hits:#?}"
        );
        assert!(
            banned_definitions(
                &strip_comments_and_strings("pub struct HandshakeFloodGuardWatch;\n"),
                &BANNED,
            )
            .is_empty(),
            "a longer identifier that merely starts with a banned name must not match"
        );

        assert!(
            offenders.is_empty(),
            "removed dataplane types re-defined in rustynetd: {offenders:#?}"
        );
    }

    /// The traversal stage gates on check KEYS it reads out of the reports.
    /// Each must resolve to catalog metadata: a key nothing else knows passes
    /// silently today (the lookup is by key, and a missing key in a report
    /// reads as "fail", which is safe but hides the drift). The CS4 aggregate
    /// is a critical finding, like the shipped listener checks.
    #[cfg(feature = "vm-lab")]
    #[test]
    fn every_check_the_traversal_stage_gates_on_has_catalog_metadata() {
        use crate::vm_lab::orchestrator::stage::cross_network::scenario::traversal_adversarial::{
            CONTROL_SURFACE_EXPECTED_SET_CHECKS, CONTROL_SURFACE_SHIPPED_CHECKS,
        };
        let spec = validation_spec_by_key("control_surface_exposure")
            .expect("control-surface exposure validation spec");
        for key in CONTROL_SURFACE_SHIPPED_CHECKS
            .iter()
            .copied()
            .chain(CONTROL_SURFACE_EXPECTED_SET_CHECKS.iter().copied())
        {
            let metadata = validation_check_metadata(spec, key).unwrap_or_else(|| {
                panic!("the stage gates on {key} but the catalog has no entry for it")
            });
            if key == crate::ops_control_surface_expected_set::EXPECTED_SET_AGGREGATE_KEY {
                assert_eq!(metadata.severity, "critical", "catalog severity for {key}");
            }
        }
    }
}
