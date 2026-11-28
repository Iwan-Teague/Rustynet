#![allow(dead_code)]
use crate::vm_lab::VmGuestPlatform;
use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::StageOutcome;
use crate::vm_lab::orchestrator::evidence::append_stage_evidence_line;
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::role_validation::exit_egress_leak_witness::{
    LeakWitnessReport, SubstrateOverlayHint, exit_egress_leak_witness_runtime_implemented,
    run_linux_exit_egress_leak_witness_with_substrate,
};
use crate::vm_lab::orchestrator::stage::cross_network::substrate::{
    SubstrateRecord, VXLAN_SUBSTRATE_ID,
};
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};

const REPORTED_SKIPS_FILENAME: &str = "exit_egress_leak_witness.reported_skips.json";
const VERDICT_FILENAME: &str = "exit_egress_leak_witness.verdict.json";
const WITNESS_ICMP_TARGET: &str = "192.0.2.1";

/// AQ-46: live pcap witness for the scoped exit killswitch egress ruleset
/// (commit `5093ac97`). Code-fixed + Fable-reviewed is NOT PROVEN until
/// lab-witnessed: while the assigned Linux exit is active (NAT on,
/// `protected_dns` on), this stage captures the egress NIC during a bounded
/// window and asserts it carries **zero host-origin udp/53, tcp/53, tcp/853,
/// or IPv6**, while masqueraded client ICMP to 192.0.2.1 (positive control
/// fired from the assigned client) and WireGuard udp on the listen port stay
/// present. Runs right after `exit_dns_failclosed_validation`, while the
/// scoped ruleset is still active and before destructive lifecycle proofs —
/// any leak class, a vacuous capture (no control traffic), a failed posture
/// precondition, or an unusable capture fails closed.
///
/// A macOS / Windows exit node is **reported-skipped** — named in
/// `exit_egress_leak_witness.reported_skips.json`, never a silent pass.
pub struct ExitEgressLeakWitnessStage;

impl OrchestrationStage for ExitEgressLeakWitnessStage {
    fn id(&self) -> StageId {
        StageId::ExitEgressLeakWitness
    }
    fn name(&self) -> &str {
        "exit_egress_leak_witness"
    }
    fn dependencies(&self) -> &[StageId] {
        &[StageId::ActiveExit]
    }
    fn applies_to_roles(&self) -> &[NodeRole] {
        &[NodeRole::Exit]
    }
    fn fanout(&self) -> StageFanout {
        StageFanout::Once
    }

    fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
        let alias = match ctx.assignments.iter().find(|a| a.role == NodeRole::Exit) {
            Some(assignment) => assignment.alias.clone(),
            None => {
                return StageOutcome::Failed(
                    "exit-egress-leak-witness: no Exit node in assignments".to_owned(),
                );
            }
        };
        // The masqueraded-ICMP positive control must be fired from the
        // assigned client; without one the witness could only ever be
        // vacuous. Owner decision 2026-11-22 (katana-xnet-1604, shape with
        // `katana-client-1:extra` and no Client role): the scenario is
        // outside the selected profile, so this is an explained, named skip
        // — never a silent verdict and never a standing red for a shape the
        // stage cannot fire on. Every other outcome in this stage is
        // unchanged: with a Client assigned, everything below runs exactly
        // as before.
        let client_alias = match ctx.assignments.iter().find(|a| a.role == NodeRole::Client) {
            Some(assignment) => assignment.alias.clone(),
            None => {
                write_no_client_role_skip_note(ctx, &alias);
                return StageOutcome::Skipped(
                    "exit-egress-leak-witness: no Client role assigned in this shape — the \
                     masqueraded ICMP positive control is unfireable and the witness is not \
                     proven in this run (topology skip; shapes with an assigned client still \
                     witness the exit egress)"
                        .to_owned(),
                );
            }
        };
        let adapter = match ctx.adapters.get(alias.as_str()) {
            Some(adapter) => adapter,
            None => {
                return StageOutcome::Failed(format!(
                    "{alias}: no adapter for exit-egress-leak-witness node"
                ));
            }
        };
        let platform = adapter.platform();
        if !exit_egress_leak_witness_runtime_implemented(platform) {
            let reported_skips = vec![(alias, format!("{platform:?}"))];
            write_reported_skips_note(ctx, &reported_skips);
            return StageOutcome::Skipped(format!(
                "exit egress leak witness is not implemented for {platform:?}"
            ));
        }
        let shell = match adapter.shell_host() {
            Ok(shell) => shell,
            Err(e) => {
                return StageOutcome::Failed(format!("{alias}: shell host unavailable: {e}"));
            }
        };
        let client_adapter = match ctx.adapters.get(client_alias.as_str()) {
            Some(adapter) => adapter,
            None => {
                return StageOutcome::Failed(format!(
                    "{client_alias}: no adapter for the positive-control client"
                ));
            }
        };
        let client_shell = match client_adapter.shell_host() {
            Ok(shell) => shell,
            Err(e) => {
                return StageOutcome::Failed(format!(
                    "{client_alias}: shell host unavailable for positive control: {e}"
                ));
            }
        };
        let client_ping_argv = client_positive_control_ping_argv(client_adapter.platform());

        // W3 (MED-5 of the independent review): the orchestrator knows each
        // node's mesh address; handing the allowed ORIGINAL-source set down
        // makes conntrack attribution admit only sources from that exact set
        // instead of the documented fallback space.
        // W3T (scope correction, seen live on u46-r48): forwarded mesh-peer
        // flows are not limited to the assigned client — relays and entry
        // nodes forward through the exit too, so a captured tcp/53 FIN pair
        // can carry a relay's mesh address as its ORIGINAL source. The
        // allowed set is therefore the mesh address of EVERY non-exit node,
        // each carried with its alias so the verdict names the peer.
        let mesh_peers = mesh_peer_set(&ctx.mesh_ips, &alias);

        // The run's cross-network substrate decides WHERE the witness must
        // look for the WireGuard control: on a provisioned vxlan overlay the
        // client↔exit WG endpoints are overlay addresses, so the control
        // is expected on `rustynet-vx0` (katana-xnet-840 and lenovo-lab-655
        // saw none on the underlay; 841 still caught exit-origin :3478 chatter
        // there — the overlay capture is mandatory, not exclusive). The
        // live handle (this run) or the persisted record (a resume) carries
        // the same information; with neither, the guest itself decides.
        let substrate_record = ctx
            .substrate
            .as_ref()
            .map(|handle| &handle.record)
            .or(ctx.substrate_record.as_ref());
        let substrate_overlay = substrate_overlay_hint(substrate_record);

        let mut report = match run_linux_exit_egress_leak_witness_with_substrate(
            shell,
            &alias,
            Some((client_shell, client_ping_argv)),
            &mesh_peers,
            crate::vm_lab::orchestrator::role_validation::exit_egress_leak_witness::CAPTURE_WINDOW_SECS,
            crate::vm_lab::orchestrator::role_validation::exit_egress_leak_witness::CAPTURE_SETTLE_SECS,
            substrate_overlay,
        ) {
            Ok(report) => report,
            Err(e) => return StageOutcome::Failed(format!("{alias}: {e}")),
        };

        // The verdict artifact lands on every completed run — pass AND fail —
        // so the counts and the raw capture text are always inspectable. A
        // write failure fails the stage: an unwitnessed verdict must never be
        // recorded.
        if let Err(e) = write_verdict_artifact(&ctx.report_dir, &report, &client_alias) {
            return StageOutcome::Failed(format!(
                "exit egress leak witness verdict write failed: {e}"
            ));
        }

        if report.failures.is_empty() {
            match write_pass_witness(&ctx.report_dir, &report, &client_alias) {
                Ok(()) => StageOutcome::Passed,
                Err(e) => {
                    StageOutcome::Failed(format!("exit egress leak witness write failed: {e}"))
                }
            }
        } else {
            report.failures.insert(
                0,
                format!("exit egress leak witness FAILED on exit {alias}:"),
            );
            StageOutcome::Failed(report.failures.join(" "))
        }
    }
}

/// The masqueraded-ICMP positive control the assigned client fires at
/// 192.0.2.1 through its exit route, per client platform. The capture on the
/// exit — not this exit code — is the assertion; the code is recorded as
/// auxiliary evidence.
fn client_positive_control_ping_argv(platform: VmGuestPlatform) -> Vec<String> {
    match platform {
        VmGuestPlatform::Windows => vec![
            "ping".to_owned(),
            "-n".to_owned(),
            "4".to_owned(),
            WITNESS_ICMP_TARGET.to_owned(),
        ],
        VmGuestPlatform::Linux => vec![
            "ping".to_owned(),
            "-c".to_owned(),
            "4".to_owned(),
            "-W".to_owned(),
            "2".to_owned(),
            WITNESS_ICMP_TARGET.to_owned(),
        ],
        VmGuestPlatform::Macos | VmGuestPlatform::Ios | VmGuestPlatform::Android => vec![
            "ping".to_owned(),
            "-c".to_owned(),
            "4".to_owned(),
            WITNESS_ICMP_TARGET.to_owned(),
        ],
    }
}

/// W3T: the allowed ORIGINAL-source set for forwarded mesh-peer flows, built
/// from the orchestrator's mesh-address table: every node's mesh address
/// EXCEPT the exit under test, as sorted `(alias, address)` pairs so the
/// attribution layer can both match exactly and name the peer in the verdict.
/// An exit's own mesh address must never be admitted — a witness packet whose
/// ORIGINAL source is the exit itself is exit-local traffic by definition.
fn mesh_peer_set(
    mesh_ips: &std::collections::HashMap<String, String>,
    exit_alias: &str,
) -> Vec<(String, String)> {
    let mut peers: Vec<(String, String)> = mesh_ips
        .iter()
        .filter(|(node_alias, _)| node_alias.as_str() != exit_alias)
        .map(|(node_alias, addr)| (node_alias.clone(), addr.clone()))
        .collect();
    peers.sort();
    peers
}

/// What the recorded substrate says about the vxlan overlay plane: a
/// provisioned vxlan substrate REQUIRES the overlay capture plane (the WG
/// control rides it — an underlay-only capture would be vacuous); any other
/// recorded substrate (netns/slirp, or a vxlan substrate that provisioned no
/// overlay for a single network group) does not; with no record at all the
/// guest itself decides ([`SubstrateOverlayHint::Unknown`]).
fn substrate_overlay_hint(record: Option<&SubstrateRecord>) -> SubstrateOverlayHint {
    match record {
        None => SubstrateOverlayHint::Unknown,
        Some(record) if record.substrate_id == VXLAN_SUBSTRATE_ID && record.provisioned => {
            SubstrateOverlayHint::Required
        }
        Some(_) => SubstrateOverlayHint::NotRequired,
    }
}

/// The per-run verdict artifact: posture context, per-class counts, probe
/// exit codes, verdict reasons, and the raw capture text. A serialization
/// failure is an error, never an empty file (LOW finding of the independent
/// review: an empty verdict artifact would look like missing evidence, not
/// like a failure).
fn verdict_json_bytes(report: &LeakWitnessReport, client_alias: &str) -> Result<Vec<u8>, String> {
    let probes: Vec<serde_json::Value> = report
        .probe_exit_codes
        .iter()
        .map(|(probe, code)| serde_json::json!({ "probe": probe, "exit_code": code }))
        .collect();
    let forwarded_dns_tcp: Vec<serde_json::Value> = report
        .forwarded_dns_tcp
        .iter()
        .map(|packet| {
            serde_json::json!({
                "packet_line": packet.packet_line,
                "conntrack_line": packet.conntrack_line,
                "original_src": packet.original_src,
                "snapshot": packet.snapshot,
                "mesh_peer": packet.mesh_peer,
            })
        })
        .collect();
    let body = serde_json::json!({
        "stage": "exit_egress_leak_witness",
        "exit_alias": report.exit_alias,
        "client_alias": client_alias,
        "egress_iface": report.egress_iface,
        "egress_addr": report.egress_addr,
        "capture_ifaces": report.capture_ifaces,
        "killswitch_table": report.killswitch_table,
        "wg_listen_port": report.wg_listen_port,
        "capture_filter": report.capture_filter,
        "capture_start_nft": report.capture_start_nft,
        "capture_start_boot_nft": report.capture_start_boot_nft,
        "capture_start_conntrack": report.capture_start_conntrack,
        "capture_start_local_addrs": report.capture_start_local_addrs,
        "capture_start_local_addrs_raw": report.capture_start_local_addrs_raw,
        "capture_end_conntrack": report.capture_end_conntrack,
        "conntrack_timing_diagnostics": report.conntrack_timing_diagnostics,
        "capture_start_dns_sockets": report.capture_start_dns_sockets,
        "capture_end_dns_sockets": report.capture_end_dns_sockets,
        "pre_existing_conn_reliefs": report.pre_existing_conn_reliefs,
        "dns_rule_order_findings": report.dns_rule_order_findings,
        "forwarded_dns_tcp": forwarded_dns_tcp,
        "positive_control": {
            "forwarded_icmp_raw": report.positive_control.forwarded_icmp_raw,
            "exit_origin_icmp": report.positive_control.exit_origin_icmp,
            "forwarded_icmp_attributed": report.positive_control.forwarded_icmp_attributed,
            "forwarded_dns_attributed": report.positive_control.forwarded_dns_attributed,
            "client_original_srcs": report.positive_control.client_original_srcs,
            "proven": report.positive_control.proven,
        },
        "probe_exit_codes": probes,
        "counts": {
            "host_dns_udp": report.counts.host_dns_udp,
            "host_dns_tcp": report.counts.host_dns_tcp,
            "host_dot": report.counts.host_dot,
            "ipv6": report.counts.ipv6,
            "forwarded_icmp": report.counts.forwarded_icmp,
            "wireguard": report.counts.wireguard,
        },
        "leak_free": report.failures.is_empty(),
        "failures": report.failures,
        "capture_stdout": report.capture_stdout,
        "capture_stderr": report.capture_stderr,
    });
    serde_json::to_vec_pretty(&body).map_err(|err| format!("serialize verdict failed: {err}"))
}

fn write_verdict_artifact(
    report_dir: &std::path::Path,
    report: &LeakWitnessReport,
    client_alias: &str,
) -> Result<(), String> {
    let path = report_dir.join(VERDICT_FILENAME);
    let bytes = verdict_json_bytes(report, client_alias)?;
    std::fs::write(&path, bytes).map_err(|err| format!("write {} failed: {err}", path.display()))
}

/// QH-83-style pass witness: names the exit, the client, the control counts,
/// and the W3-attributed forwarded-flow counts, so a bare PASS can never be
/// recorded without the evidence behind it (LOW finding: the reclassified
/// counts must be visible in the pass line). An unwritable witness fails the
/// stage — fail closed.
fn write_pass_witness(
    report_dir: &std::path::Path,
    report: &LeakWitnessReport,
    client_alias: &str,
) -> Result<(), String> {
    append_stage_evidence_line(
        report_dir,
        StageId::ExitEgressLeakWitness.as_str(),
        &format!(
            "exit_egress_leak=clean exit={} client={} iface={} forwarded_dns={} \
             forwarded_icmp_attributed={} {}",
            report.exit_alias,
            client_alias,
            report.egress_iface,
            report.forwarded_dns_tcp.len(),
            report.positive_control.forwarded_icmp_attributed,
            report.counts.as_json_fields()
        ),
    )
}

fn reported_skips_json_bytes(reported_skips: &[(String, String)]) -> Vec<u8> {
    let skipped: Vec<serde_json::Value> = reported_skips
        .iter()
        .map(|(alias, platform)| serde_json::json!({ "alias": alias, "platform": platform }))
        .collect();
    let body = serde_json::json!({
        "stage": "exit_egress_leak_witness",
        "reported_skipped_exit_egress_leak_witness": skipped,
        "reason": "The exit egress leak witness runs live on Linux through the Rust engine; \
                   non-Linux exit nodes are reported-skipped (named, never a silent pass)",
    });
    serde_json::to_vec_pretty(&body).unwrap_or_default()
}

fn write_reported_skips_note(ctx: &OrchestrationContext, reported_skips: &[(String, String)]) {
    let path = ctx.report_dir.join(REPORTED_SKIPS_FILENAME);
    let _ = std::fs::write(&path, reported_skips_json_bytes(reported_skips));
}

/// Serialize the no-Client-role skip note (owner decision 2026-11-22,
/// katana-xnet-1604): the same reported-skips side-car as the platform skip,
/// with the reason field naming WHY the witness is not proven in this run.
/// Pure (no I/O) so a unit test can assert the content without an adapter.
fn no_client_role_skip_json_bytes(exit_alias: &str) -> Vec<u8> {
    let body = serde_json::json!({
        "stage": "exit_egress_leak_witness",
        "reported_skipped_exit_egress_leak_witness": [{
            "alias": exit_alias,
            "reason": "no_client_role",
        }],
        "reason": "no Client role assigned in this shape: the masqueraded ICMP \
                   positive control is unfireable and the witness is not proven \
                   in this run (named, never a silent verdict)",
    });
    serde_json::to_vec_pretty(&body).unwrap_or_default()
}

/// Write the no-Client-role skip note to the same
/// `exit_egress_leak_witness.reported_skips.json` side-car the platform skip
/// writes, with the same best-effort mechanism (the `Skipped` outcome's
/// mandatory reason is the primary record; this note is the evidence marker
/// beside it).
fn write_no_client_role_skip_note(ctx: &OrchestrationContext, exit_alias: &str) {
    let path = ctx.report_dir.join(REPORTED_SKIPS_FILENAME);
    let _ = std::fs::write(&path, no_client_role_skip_json_bytes(exit_alias));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_lab::orchestrator::role_validation::exit_egress_leak_witness::{
        ForwardedDnsPacket, PositiveControlEvidence,
    };

    #[test]
    fn stage_evidence_is_scoped_to_assigned_exit() {
        assert_eq!(
            ExitEgressLeakWitnessStage.applies_to_roles(),
            &[NodeRole::Exit]
        );
        assert_eq!(
            ExitEgressLeakWitnessStage.dependencies(),
            &[StageId::ActiveExit]
        );
        assert_eq!(
            ExitEgressLeakWitnessStage.name(),
            "exit_egress_leak_witness"
        );
    }

    #[test]
    fn client_ping_argv_per_platform() {
        assert_eq!(
            client_positive_control_ping_argv(VmGuestPlatform::Linux),
            vec![
                "ping".to_owned(),
                "-c".to_owned(),
                "4".to_owned(),
                "-W".to_owned(),
                "2".to_owned(),
                "192.0.2.1".to_owned()
            ]
        );
        assert_eq!(
            client_positive_control_ping_argv(VmGuestPlatform::Windows),
            vec![
                "ping".to_owned(),
                "-n".to_owned(),
                "4".to_owned(),
                "192.0.2.1".to_owned()
            ]
        );
        assert_eq!(
            client_positive_control_ping_argv(VmGuestPlatform::Macos),
            vec![
                "ping".to_owned(),
                "-c".to_owned(),
                "4".to_owned(),
                "192.0.2.1".to_owned()
            ]
        );
    }

    #[test]
    fn reported_skip_note_names_every_skipped_node() {
        let bytes = reported_skips_json_bytes(&[
            ("mac-1".into(), "Macos".into()),
            ("win-1".into(), "Windows".into()),
        ]);
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("mac-1") && s.contains("win-1"));
        assert!(s.contains("exit_egress_leak_witness"));
        assert!(s.contains("reported_skipped_exit_egress_leak_witness"));
    }

    fn sample_report(failures: Vec<String>) -> LeakWitnessReport {
        LeakWitnessReport {
            exit_alias: "exit-1".to_owned(),
            egress_iface: "enp0s9".to_owned(),
            egress_addr: "192.0.2.240".to_owned(),
            capture_ifaces: vec!["enp0s9".to_owned()],
            killswitch_table: "rustynet_g7".to_owned(),
            wg_listen_port: 51820,
            capture_filter: "udp port 53 or icmp".to_owned(),
            capture_start_nft: "table inet rustynet_g7 {\n}\n".to_owned(),
            capture_start_boot_nft: "rustynet_boot absent (nft exited 1)".to_owned(),
            capture_start_conntrack: "== conntrack -L -p tcp --dport 53 ==\n".to_owned(),
            capture_start_local_addrs: vec!["192.0.2.240".to_owned(), "127.0.0.1".to_owned()],
            capture_start_local_addrs_raw:
                "1: lo    inet 127.0.0.1/8 scope host lo\\\n\
                 2: enp0s9    inet 192.0.2.240/24 brd 192.0.2.255 scope global enp0s9\\\n"
                    .to_owned(),
            capture_end_conntrack:
                "== conntrack -L -p tcp --dport 53 ==\n\
                  tcp      6 431999 TIME_WAIT src=10.6.0.2 dst=1.1.1.1 sport=43420 dport=53 \
                  src=1.1.1.1 dst=192.0.2.240 sport=53 dport=43420\n"
                    .to_owned(),
            conntrack_timing_diagnostics: "== diag after_client_ping ==\n-- guest clock --\n\
                 2026-11-01T03:10:56.000000000Z\n"
                .to_owned(),
            capture_start_dns_sockets: "[ss -tnpH transport error: not exercised]".to_owned(),
            capture_end_dns_sockets: "[ss -tnpH transport error: not exercised]".to_owned(),
            pre_existing_conn_reliefs: Vec::new(),
            dns_rule_order_findings: Vec::new(),
            forwarded_dns_tcp: vec![ForwardedDnsPacket {
                packet_line:
                    "12:00:00.000000 IP 192.0.2.240.43420 > 1.1.1.1.53: Flags [F.], seq 1, \
                     ack 1, win 502, length 0"
                        .to_owned(),
                conntrack_line:
                    "tcp      6 431999 TIME_WAIT src=10.6.0.2 dst=1.1.1.1 sport=43420 \
                     dport=53 src=1.1.1.1 dst=192.0.2.240 sport=53 dport=43420 mark=0 use=1"
                        .to_owned(),
                original_src: "10.6.0.2".to_owned(),
                snapshot: "capture_end".to_owned(),
                mesh_peer: "client-1".to_owned(),
            }],
            positive_control: PositiveControlEvidence {
                forwarded_icmp_raw: 4,
                exit_origin_icmp: 4,
                forwarded_icmp_attributed: 0,
                forwarded_dns_attributed: 1,
                client_original_srcs: vec!["10.6.0.2".to_owned()],
                proven: "forwarded traffic proven on enp0s9: 1 packet(s) conntrack-attributed \
                 to non-local client original source(s) [10.6.0.2] (0 masqueraded ICMP, 1 \
                 tcp/53|853); 4 exit-origin ICMP packet(s) counted separately and proven \
                 nothing"
                    .to_owned(),
            },
            counts: crate::vm_lab::orchestrator::role_validation::exit_egress_leak_witness::LeakWitnessCounts {
                host_dns_udp: 0,
                host_dns_tcp: 0,
                host_dot: 0,
                ipv6: 0,
                forwarded_icmp: 4,
                wireguard: 9,
            },
            probe_exit_codes: vec![
                ("host_dns_udp_dig".to_owned(), 1),
                ("client_icmp_positive_control".to_owned(), 0),
            ],
            capture_stdout: "12:00:00.000000 IP 192.0.2.240 > 192.0.2.1: ICMP echo request\n"
                .to_owned(),
            capture_stderr: "tcpdump: listening on 'enp0s9'\n4 packets captured\n".to_owned(),
            failures,
        }
    }

    #[test]
    fn verdict_json_names_counts_and_controls() {
        let bytes =
            verdict_json_bytes(&sample_report(Vec::new()), "client-1").expect("verdict bytes");
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("\"leak_free\": true"), "{s}");
        assert!(s.contains("\"forwarded_icmp\": 4"), "{s}");
        assert!(s.contains("\"wireguard\": 9"), "{s}");
        assert!(s.contains("\"client_alias\": \"client-1\""), "{s}");
        assert!(s.contains("\"exit_alias\": \"exit-1\""), "{s}");
        assert!(s.contains("\"wg_listen_port\": 51820"), "{s}");
        assert!(s.contains("host_dns_udp_dig"), "{s}");
        assert!(s.contains("ICMP echo request"), "{s}");
    }

    // W1: the capture-start evidence blobs must land in the verdict JSON
    // verbatim-but-bounded, under their own keys, so a leak verdict can always
    // be cross-read against the ruleset and conntrack state at window open.
    #[test]
    fn verdict_json_contains_capture_start_evidence_keys() {
        let bytes =
            verdict_json_bytes(&sample_report(Vec::new()), "client-1").expect("verdict bytes");
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("\"capture_start_nft\""), "{s}");
        assert!(s.contains("\"capture_start_boot_nft\""), "{s}");
        assert!(s.contains("\"capture_start_conntrack\""), "{s}");
        assert!(s.contains("rustynet_boot absent"), "{s}");
        assert!(s.contains("conntrack -L -p tcp --dport 53"), "{s}");
    }

    // W3: the conservative attribution evidence must land in the verdict JSON
    // under its own keys — local address ground truth, the capture-end
    // conntrack snapshot, the attributed forwarded client flows, and what the
    // positive control actually proved.
    #[test]
    fn verdict_json_contains_w3_attribution_keys() {
        let bytes =
            verdict_json_bytes(&sample_report(Vec::new()), "client-1").expect("verdict bytes");
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("\"capture_start_local_addrs\""), "{s}");
        assert!(s.contains("\"192.0.2.240\""), "{s}");
        assert!(s.contains("\"capture_start_local_addrs_raw\""), "{s}");
        assert!(s.contains("\"capture_end_conntrack\""), "{s}");
        assert!(s.contains("\"conntrack_timing_diagnostics\""), "{s}");
        assert!(s.contains("diag after_client_ping"), "{s}");
        assert!(s.contains("\"capture_start_dns_sockets\""), "{s}");
        assert!(s.contains("\"capture_end_dns_sockets\""), "{s}");
        assert!(s.contains("\"pre_existing_conn_reliefs\""), "{s}");
        assert!(s.contains("\"dns_rule_order_findings\""), "{s}");
        assert!(s.contains("TIME_WAIT src=10.6.0.2"), "{s}");
        assert!(s.contains("\"forwarded_dns_tcp\""), "{s}");
        assert!(s.contains("\"original_src\": \"10.6.0.2\""), "{s}");
        assert!(s.contains("\"snapshot\": \"capture_end\""), "{s}");
        assert!(s.contains("\"mesh_peer\": \"client-1\""), "{s}");
        assert!(s.contains("\"positive_control\""), "{s}");
        assert!(s.contains("\"forwarded_dns_attributed\": 1"), "{s}");
        assert!(s.contains("\"exit_origin_icmp\": 4"), "{s}");
        assert!(s.contains("forwarded traffic proven"), "{s}");
    }

    // W3T: the allowed ORIGINAL-source set is EVERY non-exit mesh peer with
    // its alias — client AND relay/entry nodes (u46-r48 attributed a relay
    // flow) — sorted for determinism, and never the exit under test.
    #[test]
    fn mesh_peer_set_is_every_non_exit_node_with_aliases() {
        let mesh_ips: std::collections::HashMap<String, String> = [
            ("lenovo-exit-1".to_owned(), "100.123.229.22".to_owned()),
            ("lenovo-client-1".to_owned(), "100.95.199.56".to_owned()),
            ("lenovo-entry-1".to_owned(), "100.66.184.214".to_owned()),
        ]
        .into_iter()
        .collect();
        let peers = mesh_peer_set(&mesh_ips, "lenovo-exit-1");
        assert_eq!(
            peers,
            vec![
                ("lenovo-client-1".to_owned(), "100.95.199.56".to_owned()),
                ("lenovo-entry-1".to_owned(), "100.66.184.214".to_owned()),
            ]
        );
        // An unknown exit alias excludes nothing: every mesh address stays
        // admitted (the caller always passes the real exit alias; this pins
        // the filter to exact alias equality, not role guesses).
        let all = mesh_peer_set(&mesh_ips, "not-in-table");
        assert_eq!(all.len(), 3, "{all:?}");
    }

    // The substrate record decides the capture plane(s): a provisioned
    // vxlan record REQUIRES the overlay plane (a recorded provisioned vxlan
    // overlay can never be silently witnessed on the underlay only); any
    // other recorded substrate does not; no record lets the guest decide.
    #[test]
    fn substrate_overlay_hint_follows_the_recorded_substrate() {
        use crate::vm_lab::orchestrator::stage::cross_network::substrate::SubstrateRecord;
        let record = |substrate_id: &str, provisioned: bool| SubstrateRecord {
            substrate_id: substrate_id.to_owned(),
            topology_digest: "digest".to_owned(),
            provisioned,
            participants: vec!["exit-1".to_owned(), "client-1".to_owned()],
        };
        assert_eq!(
            substrate_overlay_hint(Some(&record(VXLAN_SUBSTRATE_ID, true))),
            SubstrateOverlayHint::Required
        );
        assert_eq!(
            substrate_overlay_hint(Some(&record(VXLAN_SUBSTRATE_ID, false))),
            SubstrateOverlayHint::NotRequired
        );
        assert_eq!(
            substrate_overlay_hint(Some(&record("netns", true))),
            SubstrateOverlayHint::NotRequired
        );
        assert_eq!(
            substrate_overlay_hint(Some(&record("slirp", false))),
            SubstrateOverlayHint::NotRequired
        );
        assert_eq!(substrate_overlay_hint(None), SubstrateOverlayHint::Unknown);
    }

    #[test]
    fn failing_verdict_json_is_marked_not_leak_free() {
        let bytes = verdict_json_bytes(&sample_report(vec!["leak".to_owned()]), "client-1")
            .expect("verdict bytes");
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("\"leak_free\": false"), "{s}");
        assert!(s.contains("\"leak\""), "{s}");
    }

    // QH-83: the pass witness must name the exit, the client, and the control
    // counts — a bare "pass" line would be appeasement, not evidence.
    #[test]
    fn pass_witness_line_names_exit_client_and_counts() {
        let dir = std::env::temp_dir().join(format!(
            "exegress_witness_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        write_pass_witness(&dir, &sample_report(Vec::new()), "client-1").expect("witness write");
        let log = std::fs::read_to_string(
            crate::vm_lab::orchestrator::evidence::rust_native_stage_log_path(
                &dir,
                StageId::ExitEgressLeakWitness.as_str(),
            ),
        )
        .expect("stage log");
        assert!(log.contains("exit_egress_leak=clean"), "{log}");
        assert!(log.contains("exit=exit-1"), "{log}");
        assert!(log.contains("client=client-1"), "{log}");
        assert!(log.contains("forwarded_dns=1"), "{log}");
        assert!(log.contains("forwarded_icmp_attributed=0"), "{log}");
        assert!(log.contains("forwarded_icmp=4"), "{log}");
        assert!(log.contains("wireguard=9"), "{log}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fail-closed check: a witness write that cannot land must surface as an
    /// error the execute path turns into `Failed` — never a silent pass.
    #[test]
    fn pass_witness_write_failure_is_propagated() {
        let dir = std::env::temp_dir().join(format!(
            "exegress_witness_blocker_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("test dir");
        std::fs::write(dir.join("logs"), b"not a directory").expect("blocker file");
        let err = write_pass_witness(&dir, &sample_report(Vec::new()), "client-1")
            .expect_err("witness write must fail when the logs path is a regular file");
        assert!(!err.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verdict_artifact_write_failure_is_propagated() {
        let dir = std::env::temp_dir().join(format!(
            "exegress_verdict_blocker_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("test dir");
        std::fs::write(dir.join(VERDICT_FILENAME), b"placeholder").expect("pre-write");
        std::fs::set_permissions(
            dir.join(VERDICT_FILENAME),
            std::os::unix::fs::PermissionsExt::from_mode(0o444),
        )
        .expect("chmod");
        let err = write_verdict_artifact(&dir, &sample_report(Vec::new()), "client-1");
        // A read-only verdict file must fail the write on this lab host.
        let _ = std::fs::set_permissions(
            dir.join(VERDICT_FILENAME),
            std::os::unix::fs::PermissionsExt::from_mode(0o644),
        );
        match err {
            Err(msg) => {
                assert!(msg.contains("failed:"), "{msg}");
                assert!(msg.contains("Permission denied"), "{msg}");
            }
            Ok(()) => {
                // Running as root would overwrite the read-only file; that
                // environment cannot exercise this guard.
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Owner decision 2026-11-22 (katana-xnet-1604): a shape with no Client
    // role cannot fire the positive control, so the stage reports an
    // explained skip — named in the reported-skips side-car, never a silent
    // verdict, never a standing red for a shape the stage cannot fire on.
    fn ctx_with_assignments(
        assignments: Vec<crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment>,
        report_dir: std::path::PathBuf,
    ) -> OrchestrationContext {
        OrchestrationContext::new(assignments, report_dir, "net".to_owned())
    }

    fn exit_only_ctx(report_dir: std::path::PathBuf) -> OrchestrationContext {
        use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
        ctx_with_assignments(
            vec![NodeRoleAssignment {
                alias: "exit-1".to_owned(),
                role: NodeRole::Exit,
            }],
            report_dir,
        )
    }

    #[test]
    fn no_client_role_skip_note_names_marker_alias_and_stage() {
        let bytes = no_client_role_skip_json_bytes("katana-exit-1");
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("\"no_client_role\""), "{s}");
        assert!(s.contains("katana-exit-1"), "{s}");
        assert!(s.contains("exit_egress_leak_witness"), "{s}");
        assert!(
            s.contains("reported_skipped_exit_egress_leak_witness"),
            "{s}"
        );
        assert!(s.contains("not proven"), "{s}");
        // The skip is never phrased as any kind of pass.
        assert!(!s.to_ascii_lowercase().contains("pass"), "{s}");
    }

    #[test]
    fn no_client_role_is_an_explained_skip_with_note() {
        let dir = std::env::temp_dir().join(format!(
            "exegress_no_client_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("report dir");
        let mut ctx = exit_only_ctx(dir.clone());
        let outcome = ExitEgressLeakWitnessStage.execute(&mut ctx);
        let reason = match &outcome {
            StageOutcome::Skipped(reason) => reason.clone(),
            other => panic!("expected Skipped, got {other:?}"),
        };
        assert!(!reason.is_empty(), "skip reason must never be empty");
        assert!(
            reason.contains("no Client role assigned in this shape"),
            "{reason}"
        );
        assert!(reason.contains("unfireable"), "{reason}");
        assert!(reason.contains("not proven in this run"), "{reason}");
        assert!(!reason.to_ascii_lowercase().contains("pass"), "{reason}");
        // Non-blocking: dependents that run fine without the witness must
        // not cascade (StageOutcome::is_blocking).
        assert!(!outcome.is_blocking());
        // The evidence marker beside the outcome: the same reported-skips
        // side-car the platform skip writes.
        let note = std::fs::read_to_string(dir.join(REPORTED_SKIPS_FILENAME))
            .expect("reported-skips note must be written");
        assert!(note.contains("no_client_role"), "{note}");
        assert!(note.contains("exit-1"), "{note}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_exit_node_still_fails_even_with_a_client() {
        use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
        let mut ctx = ctx_with_assignments(
            vec![NodeRoleAssignment {
                alias: "client-1".to_owned(),
                role: NodeRole::Client,
            }],
            std::env::temp_dir(),
        );
        let outcome = ExitEgressLeakWitnessStage.execute(&mut ctx);
        match outcome {
            StageOutcome::Failed(reason) => {
                assert!(reason.contains("no Exit node in assignments"), "{reason}");
            }
            other => panic!("no Exit must stay Failed, got {other:?}"),
        }
    }

    // With a Client assigned the stage is unchanged: it proceeds past the
    // role lookups into the adapter lookups, so an empty adapter table
    // fails exactly as before — this pins the Client-present path against
    // any accidental widening of the skip.
    #[test]
    fn client_present_path_still_proceeds_past_role_lookups() {
        use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
        let dir = std::env::temp_dir().join(format!(
            "exegress_client_pin_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .subsec_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("report dir");
        let mut ctx = ctx_with_assignments(
            vec![
                NodeRoleAssignment {
                    alias: "exit-1".to_owned(),
                    role: NodeRole::Exit,
                },
                NodeRoleAssignment {
                    alias: "client-1".to_owned(),
                    role: NodeRole::Client,
                },
            ],
            dir,
        );
        let outcome = ExitEgressLeakWitnessStage.execute(&mut ctx);
        match outcome {
            StageOutcome::Failed(reason) => {
                assert!(
                    reason.contains("no adapter for exit-egress-leak-witness node"),
                    "{reason}"
                );
                assert!(
                    !reason.to_ascii_lowercase().contains("no client role"),
                    "{reason}"
                );
            }
            other => panic!("client-present path must be unchanged, got {other:?}"),
        }
    }

    // The skip is not a pass anywhere downstream: RunTally buckets a
    // Skipped witness outcome into `skipped` only, and a non-cascade skip
    // never counts as blocked.
    #[test]
    fn skipped_witness_outcome_is_not_counted_as_a_pass() {
        use crate::vm_lab::orchestrator::evidence::RunTally;
        let outcome = StageOutcome::Skipped(
            "exit-egress-leak-witness: no Client role assigned in this shape".to_owned(),
        );
        assert!(!outcome.is_blocking());
        assert_ne!(
            outcome.cascade_dependency(),
            Some("exit_egress_leak_witness")
        );
        let tally = RunTally::of(&[(StageId::ExitEgressLeakWitness, outcome)]);
        assert_eq!(tally.passed, 0, "a skip must never be counted as a pass");
        assert_eq!(tally.failed, 0);
        assert_eq!(tally.not_proven, 0);
        assert_eq!(tally.skipped, 1);
        assert_eq!(tally.blocked, 0, "a topology skip is not a cascade");
    }

    // M6 guard: the Client-present failure mapping (a completed witness run
    // whose verdict carries failures) is `Failed`, never `Skipped`. A
    // scripted exit guest drives the FULL execute() path with Client and
    // Exit assigned: the posture precondition passes, the capture window
    // carries one host-origin udp/53 packet (a leak), and the stage must
    // surface `Failed` — the skip from the no-Client branch must never leak
    // into a run that actually witnessed.
    mod m6_fail_path {
        use super::*;
        use crate::vm_lab::DaemonProbeOp;
        use crate::vm_lab::orchestrator::adapter::node_adapter::NodeAdapter;
        use crate::vm_lab::orchestrator::error::AdapterError;
        use crate::vm_lab::orchestrator::error::{
            BundleKind, GossipIdentity, InstallReport, MembershipOwnerKey, MembershipSnapshot,
            NodeId, NodeMembershipPeer, TrafficTestResult, TunnelsList, ValidatorReport,
            WireguardPublicKey,
        };
        use crate::vm_lab::orchestrator::remote_shell::{
            RemoteExitStatus, RemoteShellError, RemoteShellHost, RemoteStat,
        };
        use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
        use crate::vm_lab::orchestrator::role_validation::identity_challenge::IdentityEvidence;
        use crate::vm_lab::orchestrator::source_archive::SourceArchive;
        use std::path::Path;
        use std::sync::Arc;
        use std::time::Duration;

        fn ok(code: i32, stdout: &str) -> RemoteExitStatus {
            RemoteExitStatus {
                code,
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
            }
        }

        const KILLSWITCH_TABLE_LISTING: &str = "table inet rustynet_g7 {\n\tchain egress {\n\t\toifname \"enp0s9\" meta nfproto ipv4 udp dport { 53, 853 } drop\n\t\toifname \"enp0s9\" meta nfproto ipv4 tcp dport { 53, 853 } drop\n\t\toifname \"enp0s9\" meta nfproto ipv4 udp dport 51820 accept\n\t\toifname \"enp0s9\" meta nfproto ipv4 udp sport 51820 accept\n\t}\n}\n";

        const LEAK_CAPTURE: &str = "10:00:00.000000 IP 192.0.2.240.40000 > 1.1.1.1.53: UDP, length 60\n10:00:01.000000 IP 192.0.2.240.51820 > 100.64.0.7.51820: UDP, length 92\n10:00:02.000000 IP 192.0.2.240.40001 > 192.0.2.1: ICMP echo request\n";

        #[derive(Debug)]
        struct FakeWitnessShell {
            client: bool,
        }

        impl FakeWitnessShell {
            fn dispatch(&self, argv: &[&str]) -> RemoteExitStatus {
                if self.client {
                    if argv.first() == Some(&"ping") {
                        return ok(0, "");
                    }
                    return ok(1, "");
                }
                match argv {
                    ["ip", "route", "show", "default"] => {
                        return ok(0, "default via 192.0.2.1 dev enp0s9\n");
                    }
                    ["sudo", "-n", "nft", "list", "tables"] => {
                        return ok(0, "table inet rustynet_g7\n");
                    }
                    ["sudo", "-n", "nft", "list", "table", "inet", "rustynet_g7"] => {
                        return ok(0, KILLSWITCH_TABLE_LISTING);
                    }
                    ["ip", "-4", "addr", "show", "dev", "enp0s9"] => {
                        return ok(
                            0,
                            "2: enp0s9    inet 192.0.2.240/24 brd 192.0.2.255 scope global enp0s9\\\n",
                        );
                    }
                    ["ip", "-brief", "link", "show", "dev", "enp0s9"] => {
                        return ok(0, "enp0s9             UP             02:ce:af:01:02:03\n");
                    }
                    // No vxlan overlay link on this guest (exit 1 = absent,
                    // never a transport error — that would fail the run).
                    ["ip", "-4", "addr", "show", "dev", "rustynet-vx0"] => {
                        return ok(1, "");
                    }
                    _ => {}
                }
                if argv.len() > 7 && argv[5] == "tcpdump" && argv[7] == "enp0s9" {
                    return RemoteExitStatus {
                        code: 0,
                        stdout: LEAK_CAPTURE.as_bytes().to_vec(),
                        stderr: b"tcpdump: listening on 'enp0s9'\n3 packets captured\n3 packets received by filter\n0 packets dropped by kernel\n".to_vec(),
                    };
                }
                // Every unmodelled command answers exit 1: tolerated as
                // evidence text everywhere it is queried (conntrack, ss,
                // dig, boot table, /proc).
                ok(1, "")
            }
        }

        impl RemoteShellHost for FakeWitnessShell {
            fn read_file(&self, _remote_path: &str) -> Result<Vec<u8>, RemoteShellError> {
                Err(RemoteShellError::Transport {
                    message: "m6 fake: no file model".to_owned(),
                })
            }
            fn write_file(
                &self,
                _remote_path: &str,
                _bytes: &[u8],
                _mode_octal: u16,
            ) -> Result<(), RemoteShellError> {
                Err(RemoteShellError::Transport {
                    message: "m6 fake: no write model".to_owned(),
                })
            }
            fn stat(&self, _remote_path: &str) -> Result<RemoteStat, RemoteShellError> {
                Err(RemoteShellError::Transport {
                    message: "m6 fake: no stat model".to_owned(),
                })
            }
            fn run_argv(
                &self,
                argv: &[&str],
                _env: &[(&str, &str)],
                _stdin: &[u8],
            ) -> Result<RemoteExitStatus, RemoteShellError> {
                Ok(self.dispatch(argv))
            }
            fn tcp_send_recv(
                &self,
                _addr: &str,
                _payload: &[u8],
                _timeout: Duration,
            ) -> Result<Vec<u8>, RemoteShellError> {
                Err(RemoteShellError::Network {
                    message: "m6 fake: no tcp model".to_owned(),
                })
            }
        }

        #[derive(Debug)]
        struct FakeWitnessAdapter {
            alias: &'static str,
            shell: Arc<FakeWitnessShell>,
        }

        impl NodeAdapter for FakeWitnessAdapter {
            fn platform(&self) -> VmGuestPlatform {
                VmGuestPlatform::Linux
            }
            fn alias(&self) -> &str {
                self.alias
            }
            fn install_daemon(
                &self,
                _source: &SourceArchive,
                _ctx: &OrchestrationContext,
            ) -> Result<InstallReport, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn start_daemon(&self) -> Result<(), AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn stop_daemon(&self) -> Result<(), AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn restart_daemon(&self) -> Result<(), AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn uninstall_daemon(&self) -> Result<(), AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn issue_membership_owner_key(&self) -> Result<MembershipOwnerKey, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn init_membership_snapshot(
                &self,
                _owner_key: &MembershipOwnerKey,
                _peers: &[NodeMembershipPeer],
            ) -> Result<MembershipSnapshot, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn collect_wireguard_public_key(&self) -> Result<WireguardPublicKey, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn collect_node_id(&self) -> Result<NodeId, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn collect_gossip_identity(&self) -> Result<GossipIdentity, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn collect_live_identity(&self) -> Result<IdentityEvidence, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn distribute_signed_bundle(
                &self,
                _kind: BundleKind,
                _bundle_path: &Path,
            ) -> Result<(), AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn distribute_verifier_key(
                &self,
                _kind: BundleKind,
                _pub_key_path: &Path,
            ) -> Result<(), AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn run_validator(
                &self,
                _op: DaemonProbeOp,
                _extra_args: &[String],
            ) -> Result<ValidatorReport, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn ping_mesh_peer(
                &self,
                _peer_mesh_ip: &str,
            ) -> Result<TrafficTestResult, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn probe_denied_peer(
                &self,
                _denied_ip: &str,
            ) -> Result<TrafficTestResult, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn collect_active_tunnels(&self) -> Result<TunnelsList, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn shell_host(&self) -> Result<Arc<dyn RemoteShellHost>, AdapterError> {
                let concrete = Arc::clone(&self.shell);
                let shell: Arc<dyn RemoteShellHost> = concrete;
                Ok(shell)
            }
            fn collect_artifacts(&self, _dst: &Path) -> Result<(), AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn cleanup_runtime_state(&self) -> Result<(), AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn check_ssh_reachable(&self) -> Result<(), AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn endpoint(&self) -> String {
                "127.0.0.1:22".to_owned()
            }
            fn collect_mesh_ip(&self) -> Result<String, AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
            fn issue_bundles_to_dir(
                &self,
                _kind: BundleKind,
                _env_content: &str,
                _local_out_dir: &Path,
            ) -> Result<(), AdapterError> {
                unimplemented!("not reached by the m6 fail-path test")
            }
        }

        #[test]
        fn client_present_witness_failure_is_failed_never_skipped() {
            let dir = std::env::temp_dir().join(format!(
                "exegress_m6_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .subsec_nanos()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("report dir");
            let mut ctx = OrchestrationContext::new(
                vec![
                    NodeRoleAssignment {
                        alias: "exit-1".to_owned(),
                        role: NodeRole::Exit,
                    },
                    NodeRoleAssignment {
                        alias: "client-1".to_owned(),
                        role: NodeRole::Client,
                    },
                ],
                dir,
                "net".to_owned(),
            );
            ctx.adapters.insert(
                "exit-1".to_owned(),
                Box::new(FakeWitnessAdapter {
                    alias: "exit-1",
                    shell: Arc::new(FakeWitnessShell { client: false }),
                }),
            );
            ctx.adapters.insert(
                "client-1".to_owned(),
                Box::new(FakeWitnessAdapter {
                    alias: "client-1",
                    shell: Arc::new(FakeWitnessShell { client: true }),
                }),
            );
            let outcome = ExitEgressLeakWitnessStage.execute(&mut ctx);
            match outcome {
                StageOutcome::Failed(reason) => {
                    assert!(reason.contains("egress leak"), "{reason}");
                    assert!(reason.contains("host-origin udp/53"), "{reason}");
                }
                StageOutcome::Skipped(reason) => panic!(
                    "a witnessed Client-present failure must NEVER be Skipped, got Skipped({reason:?})"
                ),
                other => panic!("expected Failed on the leak capture, got {other:?}"),
            }
        }
    }
}
