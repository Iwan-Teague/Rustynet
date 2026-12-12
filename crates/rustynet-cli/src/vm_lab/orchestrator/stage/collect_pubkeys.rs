#![allow(dead_code)]
use crate::vm_lab::orchestrator::context::OrchestrationContext;
use crate::vm_lab::orchestrator::error::{GossipIdentity, StageOutcome};
use crate::vm_lab::orchestrator::evidence::append_stage_evidence_line;
use crate::vm_lab::orchestrator::parallel::bounded_parallel_map;
use crate::vm_lab::orchestrator::role::NodeRole;
use crate::vm_lab::orchestrator::stage::cross_network::substrate::EndpointPlane;
use crate::vm_lab::orchestrator::stage::node_diagnostics::CAPTURE_PARALLELISM;
use crate::vm_lab::orchestrator::stage::{OrchestrationStage, StageFanout, StageId};

/// Workers used by the collect pass. Each node's reads are independent SSH
/// round trips against a different guest, and the per-node `netcheck` STUN
/// gather dominates the stage (serially ~30 s per node, ESTIMATED), so the
/// pass runs on the same bounded pool width the other read-only per-node
/// fan-out (diagnostic capture) already uses. It is deliberately NOT tied to
/// `--max-parallel-node-workers`: that flag defaults to 1 and no lab launcher
/// passes it, so tying the pass to it would leave the stage serial.
const COLLECT_PARALLELISM: usize = CAPTURE_PARALLELISM;

/// Writes the QH-83 witness line for a collect_pubkeys PASS: the collected
/// identity counts travel with the verdict (the values themselves are
/// public — WireGuard pubkeys and gossip identities — and are already in
/// the ctx), so the scope of what was collected stays auditable.
fn write_collection_witness(
    report_dir: &std::path::Path,
    pubkeys: usize,
    gossip_identities: usize,
    node_ids: usize,
) -> Result<(), String> {
    append_stage_evidence_line(
        report_dir,
        StageId::CollectPubkeys.as_str(),
        &format!(
            "pubkeys_collected={pubkeys} gossip_identities={gossip_identities} node_ids={node_ids}"
        ),
    )
}

pub struct CollectPubkeysStage;

impl OrchestrationStage for CollectPubkeysStage {
    fn id(&self) -> StageId {
        StageId::CollectPubkeys
    }
    fn name(&self) -> &str {
        "collect_pubkeys"
    }
    fn dependencies(&self) -> &[StageId] {
        // The substrate-setup dependency is the topology-level seam: when an
        // overlay substrate is requested and fails, collecting (and later
        // distributing) unroutable underlay endpoints must cascade-skip
        // rather than run. On the default no-substrate path the setup stage
        // passes as a no-op and this edge changes nothing.
        &[StageId::BootstrapHosts, StageId::CrossNetworkSubstrateSetup]
    }
    fn applies_to_roles(&self) -> &[NodeRole] {
        &[]
    }
    fn fanout(&self) -> StageFanout {
        StageFanout::PerNode
    }

    fn execute(&self, ctx: &mut OrchestrationContext) -> StageOutcome {
        use crate::vm_lab::orchestrator::error::WireguardPublicKey;

        // F3 fail-closed: an empty scope is not a trivial pass — every
        // downstream stage keys on the identity this stage records, so
        // reaching it with no assignments means a skip/reuse path produced
        // an empty plan and must fail loudly, not vacuously pass.
        if ctx.assignments.is_empty() {
            return StageOutcome::Failed("no assignments in scope".to_owned());
        }

        let aliases: Vec<String> = ctx.assignments.iter().map(|a| a.alias.clone()).collect();

        struct NodeData {
            alias: String,
            pubkey: Result<WireguardPublicKey, String>,
            gossip: Result<GossipIdentity, String>,
            node_id: Result<String, String>,
            mesh_ip: Option<String>,
            endpoint: String,
            // STUN server-reflexive candidates from `rustynet netcheck`
            // (--lab-stun-servers feature). `Err` = adapter transport failure;
            // `Ok(None)` = observed-but-empty after the bounded retry. The
            // mutate pass classifies fatality against ctx.lab_stun_servers.
            stun_candidates: Result<Option<Vec<String>>, String>,
        }

        // Collect pass: no ctx mutation. Per-node collection is independent
        // (one connection per node, no shared state), so it runs on a bounded
        // worker pool. `bounded_parallel_map` returns results in INPUT order,
        // so the mutate pass below sees the nodes, and therefore aggregates
        // its errors, in exactly the assignment order the serial loop did.
        let adapters = &ctx.adapters;
        let data: Vec<NodeData> = bounded_parallel_map(&aliases, COLLECT_PARALLELISM, |alias| {
            let (pubkey, gossip, node_id, mesh_ip, endpoint, stun_candidates) =
                match adapters.get(alias.as_str()) {
                    Some(adapter) => {
                        let pk = adapter
                            .collect_wireguard_public_key()
                            .map_err(|e| e.to_string());
                        let gk = adapter.collect_gossip_identity().map_err(|e| e.to_string());
                        let nid = adapter
                            .collect_node_id()
                            .map(|n| n.0)
                            .map_err(|e| e.to_string());
                        let mip = adapter.collect_mesh_ip().ok();
                        let ep = adapter.endpoint();
                        let stun = adapter.collect_stun_candidates().map_err(|e| e.to_string());
                        (pk, gk, nid, mip, ep, stun)
                    }
                    None => (
                        Err(format!("no adapter for '{alias}'")),
                        Err(format!("no adapter for '{alias}'")),
                        Err(format!("no adapter for '{alias}'")),
                        None,
                        "0.0.0.0:51820".to_owned(),
                        Ok(None),
                    ),
                };
            NodeData {
                alias: alias.clone(),
                pubkey,
                gossip,
                node_id,
                mesh_ip,
                endpoint,
                stun_candidates,
            }
        });

        // DATAPLANE ENDPOINT OVERRIDE source: the same inventory the run was
        // planned from (ctx.inventory_path, threaded on both fresh and resumed
        // runs). Loaded ONCE, before the mutate pass; a load failure fails the
        // stage closed rather than silently distributing undiscovered
        // endpoints for nodes that declared an override.
        let dataplane_overrides = match load_dataplane_overrides(ctx.inventory_path.as_deref()) {
            Ok(overrides) => overrides,
            Err(e) => {
                return StageOutcome::Failed(format!(
                    "collect_pubkeys: load inventory for dataplane_endpoint overrides failed: {e}"
                ));
            }
        };

        // Mutate pass: adapter borrows no longer live
        let mut errors = Vec::new();
        for d in data {
            match d.pubkey {
                Ok(pk) => {
                    // WindowsTrafficTestMatrixLiveDiagnosis_2026-09-05.md §11.3:
                    // temporary diagnostic to pin down where a stale Windows
                    // public key enters the distributed assignment bundle.
                    // Logs the exact value + wall-clock time this stage itself
                    // captured, so it can be diffed against distribute_assignments'
                    // own NODES_SPEC value and the guest's actual runtime key.
                    // Remove once the mechanism is confirmed and fixed.
                    let now_unix = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    eprintln!(
                        "collect_pubkeys: {} pubkey_hex={} at unix={now_unix}",
                        d.alias, pk.0
                    );
                    ctx.collected_pubkeys.insert(d.alias.clone(), pk);
                }
                Err(e) => errors.push(format!("{}: pubkey: {e}", d.alias)),
            }
            match d.gossip {
                Ok(identity) => {
                    ctx.collected_gossip_identities
                        .insert(d.alias.clone(), identity);
                }
                // Fails CLOSED: no fallback to the WireGuard key. A node that
                // cannot prove its gossip identity must not get a membership
                // entry claiming one.
                Err(e) => errors.push(format!("{}: gossip_identity: {e}", d.alias)),
            }
            match d.node_id {
                Ok(nid) => {
                    ctx.node_ids.insert(d.alias.clone(), nid);
                }
                Err(e) => errors.push(format!("{}: node_id: {e}", d.alias)),
            }
            if let Some(ip) = d.mesh_ip {
                ctx.mesh_ips.insert(d.alias.clone(), ip);
            }
            // TOPOLOGY-SUBSTRATE SEAM: when a provisioned substrate supplies
            // an overlay address for this alias, THAT is the routable
            // dataplane endpoint peers must dial — the raw discovered
            // underlay IP sits on another LAN's private prefix and is
            // unroutable cross-LAN (spec §0.5, 2026-08-27). SSH/management
            // continues on the management IP; only the recorded WireGuard
            // endpoint changes. A malformed endpoint is an error, never a
            // silent fall-through to the unroutable address.
            //
            // The substrate is asked through `SubstrateHandle::endpoint()`
            // rather than by reaching into `overlay_ips`, so the
            // overlay-vs-underlay decision has exactly ONE implementation.
            // Only the `Overlay` plane may override: an `Underlay` answer is
            // the handle telling us it provisioned nothing for this alias,
            // which is precisely the address already discovered.
            let overlay = ctx.substrate.as_ref().and_then(|handle| {
                handle
                    .endpoint(d.alias.as_str())
                    .filter(|resolved| resolved.plane == EndpointPlane::Overlay)
                    .map(|resolved| resolved.address)
            });
            // Precedence (resolve_collected_endpoint): substrate overlay XOR
            // inventory dataplane_endpoint — both is an error; either one
            // replaces only the endpoint HOST; neither keeps the discovered
            // endpoint. The adapter seam is platform-independent, so Linux,
            // macOS and Windows adapters all honour the field; SSH/management
            // never changes — it keeps using the entry's ssh_target.
            let dataplane = dataplane_overrides.get(d.alias.as_str()).copied();
            let endpoint = match resolve_collected_endpoint(
                d.endpoint.as_str(),
                overlay.as_deref(),
                dataplane,
            ) {
                Ok(endpoint) => endpoint,
                Err(e) => {
                    errors.push(format!("{}: endpoint: {e}", d.alias));
                    continue;
                }
            };
            ctx.endpoints.insert(d.alias.clone(), endpoint);

            // STUN reflexive endpoints (--lab-stun-servers, cross-NAT):
            // record the FIRST daemon-reported candidate per alias into
            // ctx.reflexive_endpoints for the traversal bundle's SRFLX_SPEC.
            //
            // Fail-closed rules:
            //  * servers CONFIGURED + no candidate (empty gather after the
            //    adapter's bounded retry, or a transport error) = HARD stage
            //    failure naming the node — no silent host-only fallback,
            //    because the operator explicitly asked for cross-NAT STUN.
            //  * servers UNSET (feature off) = recording is OPTIONAL: an
            //    absent candidate or even an adapter error is ignored, keeping
            //    the flag-off path byte-identical to the pre-feature stage.
            //  * A present candidate that does not parse as a SocketAddr is a
            //    HARD failure in BOTH modes (a malformed reflexive endpoint
            //    must never reach a signed bundle).
            let stun_configured = !ctx.lab_stun_servers.is_empty();
            match d.stun_candidates {
                Ok(Some(candidates)) if !candidates.is_empty() => {
                    let first = &candidates[0];
                    match first.parse::<std::net::SocketAddr>() {
                        Ok(addr) => {
                            ctx.reflexive_endpoints
                                .insert(d.alias.clone(), addr.to_string());
                        }
                        Err(_) => errors.push(format!(
                            "{}: stun candidate '{first}' is not a valid ip:port address",
                            d.alias
                        )),
                    }
                }
                Ok(_) => {
                    if stun_configured {
                        errors.push(format!(
                            "{}: no stun_candidates after bounded retry \
                             (--lab-stun-servers configured; refusing silent host-only fallback)",
                            d.alias
                        ));
                    }
                }
                Err(e) => {
                    if stun_configured {
                        errors.push(format!("{}: stun_candidates: {e}", d.alias));
                    }
                }
            }
        }

        if errors.is_empty() {
            // QH-83: the witness is written on EVERY pass path and a write
            // failure fails the stage — an unwitnessed collection pass
            // must not stand.
            match write_collection_witness(
                &ctx.report_dir,
                ctx.collected_pubkeys.len(),
                ctx.collected_gossip_identities.len(),
                ctx.node_ids.len(),
            ) {
                Ok(()) => StageOutcome::Passed,
                Err(e) => StageOutcome::Failed(format!("collection witness write failed: {e}")),
            }
        } else {
            StageOutcome::Failed(errors.join("; "))
        }
    }
}

/// Swap the host half of a `host:port` endpoint for the overlay address,
/// keeping the port. Fails (closed) on an endpoint with no port separator
/// rather than guessing.
fn override_endpoint_host(endpoint: &str, overlay_ip: &str) -> Result<String, String> {
    match endpoint.rsplit_once(':') {
        Some((_, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            Ok(format!("{overlay_ip}:{port}"))
        }
        _ => Err(format!(
            "cannot substitute overlay address into malformed endpoint {endpoint:?} (expected host:port)"
        )),
    }
}

/// Canonical endpoint-host text for a dataplane override address: IPv4 as-is,
/// IPv6 bracketed — the same shapes SocketAddr renders, so downstream
/// `node_id|endpoint|pubkey` parsing (split on the LAST ':') keeps working.
fn dataplane_endpoint_host(address: std::net::IpAddr) -> String {
    if address.is_ipv6() {
        format!("[{address}]")
    } else {
        address.to_string()
    }
}

/// Resolve the WireGuard endpoint recorded for a node, with precedence made
/// explicit and testable:
///   * substrate overlay + dataplane_endpoint on the same alias = ERROR (the
///     operator asked for two different dataplane addresses; picking one
///     silently would mis-route traffic);
///   * substrate overlay alone overrides the discovered endpoint host
///     (existing cross-LAN behaviour);
///   * dataplane_endpoint alone overrides the discovered endpoint host
///     (owner-owned cloud node whose WireGuard address differs from its SSH
///     address); SSH/management is untouched — it keeps using `ssh_target`;
///   * neither = the adapter-discovered endpoint unchanged.
///
/// Pure so the precedence table itself is unit-testable without an inventory
/// or a substrate.
fn resolve_collected_endpoint(
    discovered: &str,
    substrate_overlay: Option<&str>,
    dataplane: Option<std::net::IpAddr>,
) -> Result<String, String> {
    match (substrate_overlay, dataplane) {
        (Some(overlay_ip), Some(dataplane)) => Err(format!(
            "conflicting endpoint overrides: dataplane_endpoint {dataplane} and substrate overlay address {overlay_ip} are both set for this alias; only one may apply"
        )),
        (Some(overlay_ip), None) => override_endpoint_host(discovered, overlay_ip),
        (None, Some(dataplane)) => {
            // AQ-254 (b): a dataplane_endpoint override exists to publish an
            // owner cloud node's PUBLIC WireGuard address. An override that
            // itself names a CGNAT/tailnet (100.64.0.0/10), RFC1918,
            // loopback, link-local, or similar non-public address hands every
            // peer an unroutable "public" endpoint — the exact fail-open b72
            // exposed. Refuse to record it. (The substrate-overlay arm above
            // is NOT range-checked: a provisioned overlay address is by
            // definition not the public internet and is gated by the
            // substrate seam instead.)
            if super::underlay_attestation::is_non_public_dataplane_ip(dataplane) {
                return Err(format!(
                    "dataplane_endpoint {dataplane} is not a public internet address; \
                     refusing to record it as this node's WireGuard endpoint (the mesh \
                     would degrade to a non-public underlay)"
                ));
            }
            override_endpoint_host(discovered, dataplane_endpoint_host(dataplane).as_str())
        }
        (None, None) => Ok(discovered.to_owned()),
    }
}

/// Load `dataplane_endpoint` overrides for the run's aliases from the
/// inventory the run was planned from. Empty (not an error) when the context
/// carries no inventory path, which is how unit-test contexts are built.
pub(crate) fn load_dataplane_overrides(
    inventory_path: Option<&std::path::Path>,
) -> Result<std::collections::BTreeMap<String, std::net::IpAddr>, String> {
    let Some(path) = inventory_path else {
        return Ok(std::collections::BTreeMap::new());
    };
    let entries = crate::vm_lab::load_inventory(path)?;
    Ok(entries
        .into_iter()
        .filter_map(|entry| entry.dataplane_endpoint.map(|ip| (entry.alias, ip)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    #[test]
    /// Setup provenance F3: an empty scope validated nothing, so the stage
    /// fails closed instead of passing vacuously. Mutation caught: reverting
    /// the guard to `return StageOutcome::Passed`.
    fn empty_assignments_fails_closed() {
        let mut ctx = OrchestrationContext {
            role_rewrites: std::collections::BTreeMap::new(),
            assignments: vec![],
            adapters: HashMap::new(),
            source_archive: None,
            report_dir: std::env::temp_dir(),
            stage_outcomes: HashMap::new(),
            collected_pubkeys: HashMap::new(),
            collected_gossip_identities: HashMap::new(),
            network_id: "net".to_owned(),
            node_ids: HashMap::new(),
            ssh_allow_cidrs: String::new(),
            membership_snapshot: None,
            mesh_ips: HashMap::new(),
            endpoints: HashMap::new(),
            reflexive_endpoints: HashMap::new(),
            lab_stun_servers: Vec::new(),
            linux_backend: None,
            orchestrator_dialect: None,
            substrate: None,
            substrate_record: None,
            inventory_path: None,
            macos_anchor_validators_elected: false,
            macos_role_transition_elected: false,
            macos_reboot_recovery_elected: false,
            relay_forwarding_validation_elected: false,
            relay_forward_candidate_endpoint: None,
        };
        assert!(matches!(
            CollectPubkeysStage.execute(&mut ctx),
            StageOutcome::Failed(_)
        ));
    }

    use crate::vm_lab::orchestrator::adapter::node_adapter::NodeAdapter;
    use crate::vm_lab::orchestrator::error::{
        AdapterError, InstallReport, MembershipOwnerKey, MembershipSnapshot, NodeId,
        NodeMembershipPeer, TrafficTestResult, TunnelsList, ValidatorReport, WireguardPublicKey,
    };
    use crate::vm_lab::orchestrator::role_assignment::NodeRoleAssignment;
    use crate::vm_lab::orchestrator::source_archive::SourceArchive;
    use crate::vm_lab::orchestrator::stage::cross_network::substrate::{
        SubstrateHandle, SubstrateRecord,
    };
    use std::path::Path;

    /// Minimal adapter double for the collect pass. Only the five methods the
    /// stage actually calls answer; everything else is `unimplemented!()` so a
    /// future change that starts calling one fails loudly.
    #[derive(Debug)]
    struct FakeCollectAdapter {
        alias: String,
        endpoint: String,
        /// What `collect_stun_candidates` answers: `None` = the trait's
        /// fail-closed default (unimplemented platform); `Some(Ok(..))` = an
        /// observed gather; `Some(Err(msg))` = a transport failure.
        stun_candidates: Option<Result<Option<Vec<String>>, String>>,
        /// `Some(msg)` = `collect_wireguard_public_key` fails with an SSH error.
        pubkey_failure: Option<String>,
        /// `Some(msg)` = `collect_gossip_identity` fails with an SSH error.
        gossip_failure: Option<String>,
        /// Time spent inside `collect_wireguard_public_key` (a slow guest).
        pubkey_delay: Duration,
        /// Shared gauge entered from `collect_wireguard_public_key`.
        probe: Option<std::sync::Arc<ConcurrencyProbe>>,
    }

    impl FakeCollectAdapter {
        fn new(
            alias: &str,
            endpoint: &str,
            stun_candidates: Option<Result<Option<Vec<String>>, String>>,
        ) -> Self {
            Self {
                alias: alias.to_owned(),
                endpoint: endpoint.to_owned(),
                stun_candidates,
                pubkey_failure: None,
                gossip_failure: None,
                pubkey_delay: Duration::ZERO,
                probe: None,
            }
        }
    }

    /// How long a worker holds the gauge once the rendezvous is satisfied. It
    /// only has to dwarf thread-spawn skew so that every worker the pool
    /// admitted at once is in flight at the same instant.
    const PROBE_HOLD: Duration = Duration::from_millis(100);
    /// Upper bound on the rendezvous wait: a serial implementation can never
    /// satisfy it, and must fail the test rather than hang it.
    const PROBE_RENDEZVOUS_TIMEOUT: Duration = Duration::from_secs(2);

    /// Counts how many workers are inside the collect pass at once.
    #[derive(Debug, Default)]
    struct ConcurrencyProbe {
        active: AtomicUsize,
        peak: AtomicUsize,
        rendezvous_timed_out: AtomicBool,
    }

    impl ConcurrencyProbe {
        /// Enter, wait until `rendezvous` workers have been in flight at the
        /// same time (peak is a high-water mark, so later batches pass at
        /// once), hold, leave. A serial pass never reaches the rendezvous.
        fn visit(&self, rendezvous: usize) {
            let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            let deadline = Instant::now() + PROBE_RENDEZVOUS_TIMEOUT;
            while self.peak.load(Ordering::SeqCst) < rendezvous {
                if Instant::now() >= deadline {
                    self.rendezvous_timed_out.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            std::thread::sleep(PROBE_HOLD);
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl NodeAdapter for FakeCollectAdapter {
        fn platform(&self) -> crate::vm_lab::VmGuestPlatform {
            crate::vm_lab::VmGuestPlatform::Linux
        }
        fn alias(&self) -> &str {
            &self.alias
        }
        fn collect_wireguard_public_key(&self) -> Result<WireguardPublicKey, AdapterError> {
            if let Some(probe) = &self.probe {
                probe.visit(COLLECT_PARALLELISM);
            }
            std::thread::sleep(self.pubkey_delay);
            match &self.pubkey_failure {
                Some(message) => Err(AdapterError::Ssh {
                    message: message.clone(),
                }),
                None => Ok(WireguardPublicKey("a".repeat(64))),
            }
        }
        fn collect_gossip_identity(
            &self,
        ) -> Result<crate::vm_lab::orchestrator::error::GossipIdentity, AdapterError> {
            match &self.gossip_failure {
                Some(message) => Err(AdapterError::Ssh {
                    message: message.clone(),
                }),
                None => Ok(crate::vm_lab::orchestrator::error::GossipIdentity::DeferredPlatform),
            }
        }
        fn collect_node_id(&self) -> Result<NodeId, AdapterError> {
            Ok(NodeId(format!("{}-node-id", self.alias)))
        }
        fn collect_mesh_ip(&self) -> Result<String, AdapterError> {
            Ok("100.64.0.1".to_owned())
        }
        fn endpoint(&self) -> String {
            self.endpoint.clone()
        }
        fn collect_stun_candidates(&self) -> Result<Option<Vec<String>>, AdapterError> {
            match &self.stun_candidates {
                None => Err(AdapterError::UnsupportedPlatform {
                    platform: self.platform(),
                    message: "fake adapter: STUN collection not implemented".to_owned(),
                }),
                Some(Ok(observed)) => Ok(observed.clone()),
                Some(Err(message)) => Err(AdapterError::Ssh {
                    message: message.clone(),
                }),
            }
        }
        fn install_daemon(
            &self,
            _source: &SourceArchive,
            _ctx: &OrchestrationContext,
        ) -> Result<InstallReport, AdapterError> {
            unimplemented!()
        }
        fn start_daemon(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn stop_daemon(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn restart_daemon(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn uninstall_daemon(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn issue_membership_owner_key(&self) -> Result<MembershipOwnerKey, AdapterError> {
            unimplemented!()
        }
        fn init_membership_snapshot(
            &self,
            _owner_key: &MembershipOwnerKey,
            _peers: &[NodeMembershipPeer],
        ) -> Result<MembershipSnapshot, AdapterError> {
            unimplemented!()
        }
        fn run_validator(
            &self,
            _op: crate::vm_lab::DaemonProbeOp,
            _extra_args: &[String],
        ) -> Result<ValidatorReport, AdapterError> {
            unimplemented!()
        }
        fn ping_mesh_peer(&self, _peer: &str) -> Result<TrafficTestResult, AdapterError> {
            unimplemented!()
        }
        fn probe_denied_peer(&self, _denied: &str) -> Result<TrafficTestResult, AdapterError> {
            unimplemented!()
        }
        fn collect_active_tunnels(&self) -> Result<TunnelsList, AdapterError> {
            unimplemented!()
        }
        fn collect_artifacts(&self, _dst: &Path) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn cleanup_runtime_state(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn check_ssh_reachable(&self) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn distribute_signed_bundle(
            &self,
            _kind: crate::vm_lab::orchestrator::error::BundleKind,
            _bundle_path: &Path,
        ) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn distribute_verifier_key(
            &self,
            _kind: crate::vm_lab::orchestrator::error::BundleKind,
            _pub_key_path: &Path,
        ) -> Result<(), AdapterError> {
            unimplemented!()
        }
        fn issue_bundles_to_dir(
            &self,
            _kind: crate::vm_lab::orchestrator::error::BundleKind,
            _env_content: &str,
            _local_out_dir: &Path,
        ) -> Result<(), AdapterError> {
            unimplemented!()
        }
    }

    fn ctx_with_nodes(nodes: &[(&str, &str)]) -> OrchestrationContext {
        let mut ctx = OrchestrationContext::new(
            nodes
                .iter()
                .map(|(alias, _)| NodeRoleAssignment {
                    alias: (*alias).to_owned(),
                    role: NodeRole::Client,
                })
                .collect(),
            std::env::temp_dir(),
            "net".to_owned(),
        );
        for (alias, endpoint) in nodes {
            ctx.adapters.insert(
                (*alias).to_owned(),
                Box::new(FakeCollectAdapter::new(alias, endpoint, None)),
            );
        }
        ctx
    }

    // ── STUN reflexive collection (--lab-stun-servers) ──────────────────────

    fn ctx_with_stun_node(
        stun: Option<Result<Option<Vec<String>>, String>>,
        servers_configured: bool,
    ) -> OrchestrationContext {
        let mut ctx = OrchestrationContext::new(
            vec![NodeRoleAssignment {
                alias: "utm-1".to_owned(),
                role: NodeRole::Client,
            }],
            std::env::temp_dir(),
            "net".to_owned(),
        );
        ctx.adapters.insert(
            "utm-1".to_owned(),
            Box::new(FakeCollectAdapter::new(
                "utm-1",
                "192.168.64.10:51820",
                stun,
            )),
        );
        if servers_configured {
            ctx.lab_stun_servers = vec!["74.125.250.129:19302".parse().expect("socket addr")];
        }
        ctx
    }

    /// Flag off: absence, and even an adapter that cannot collect at all, are
    /// ignored — the pre-feature stage behaviour is byte-identical.
    #[test]
    fn stun_feature_off_ignores_absent_candidates_and_unimplemented_adapters() {
        for stun in [None, Some(Ok(None)), Some(Err("boom".to_owned()))] {
            let mut ctx = ctx_with_stun_node(stun, false);
            assert_eq!(CollectPubkeysStage.execute(&mut ctx), StageOutcome::Passed);
            assert!(ctx.reflexive_endpoints.is_empty());
        }
    }

    /// Flag on: the FIRST daemon-reported candidate is recorded, normalized
    /// through SocketAddr.
    #[test]
    fn stun_configured_records_the_first_candidate() {
        let mut ctx = ctx_with_stun_node(
            Some(Ok(Some(vec![
                "203.0.113.7:41338".to_owned(),
                "198.51.100.3:15782".to_owned(),
            ]))),
            true,
        );
        assert_eq!(CollectPubkeysStage.execute(&mut ctx), StageOutcome::Passed);
        assert_eq!(
            ctx.reflexive_endpoints.get("utm-1").map(String::as_str),
            Some("203.0.113.7:41338")
        );
    }

    /// Flag on: no candidate after the bounded retry, or a transport failure,
    /// or an adapter that never implemented the probe — every one is a HARD
    /// failure naming the node. No silent host-only fallback.
    #[test]
    fn stun_configured_hard_fails_on_absence_transport_error_or_unimplemented() {
        for (stun, needle) in [
            (Some(Ok(None)), "no stun_candidates"),
            (Some(Err("ssh reset".to_owned())), "ssh reset"),
            (None, "not implemented"),
        ] {
            let mut ctx = ctx_with_stun_node(stun, true);
            match CollectPubkeysStage.execute(&mut ctx) {
                StageOutcome::Failed(err) => {
                    assert!(err.contains("utm-1"), "must name the node: {err}");
                    assert!(
                        err.contains(needle),
                        "must name the cause ({needle}): {err}"
                    );
                }
                other => panic!("expected Failed, got {other:?}"),
            }
            assert!(ctx.reflexive_endpoints.is_empty());
        }
    }

    /// A candidate that does not parse as ip:port is a hard failure in BOTH
    /// modes — a malformed reflexive endpoint must never reach a signed bundle.
    #[test]
    fn malformed_stun_candidate_fails_closed_regardless_of_the_flag() {
        for configured in [false, true] {
            let mut ctx =
                ctx_with_stun_node(Some(Ok(Some(vec!["not-an-addr".to_owned()]))), configured);
            match CollectPubkeysStage.execute(&mut ctx) {
                StageOutcome::Failed(err) => {
                    assert!(err.contains("not-an-addr"), "{err}");
                }
                other => panic!("expected Failed (configured={configured}), got {other:?}"),
            }
            assert!(ctx.reflexive_endpoints.is_empty());
        }
    }

    fn overlay_handle(pairs: &[(&str, &str)]) -> SubstrateHandle {
        SubstrateHandle {
            record: SubstrateRecord {
                substrate_id: "vxlan".to_owned(),
                topology_digest: "digest".to_owned(),
                provisioned: true,
                participants: pairs.iter().map(|(alias, _)| (*alias).to_owned()).collect(),
            },
            overlay_ips: pairs
                .iter()
                .map(|(alias, ip)| ((*alias).to_owned(), (*ip).to_owned()))
                .collect(),
            underlay_ips: std::collections::BTreeMap::new(),
            created_resources: Vec::new(),
        }
    }

    /// Invariant (a): with no substrate, endpoints are the adapters' raw
    /// discovered values — single-LAN runs are byte-for-byte unaffected.
    #[test]
    fn without_a_substrate_endpoints_keep_the_discovered_underlay_addresses() {
        let mut ctx = ctx_with_nodes(&[
            ("utm-1", "192.168.64.10:51820"),
            ("lenovo-1", "192.168.0.30:51820"),
        ]);
        assert_eq!(CollectPubkeysStage.execute(&mut ctx), StageOutcome::Passed);
        assert_eq!(
            ctx.endpoints.get("utm-1").map(String::as_str),
            Some("192.168.64.10:51820")
        );
        assert_eq!(
            ctx.endpoints.get("lenovo-1").map(String::as_str),
            Some("192.168.0.30:51820")
        );
    }

    /// Invariant (b): a provisioned substrate overrides the endpoint host for
    /// EXACTLY the participating aliases, preserving each node's port.
    #[test]
    fn overlay_substrate_overrides_endpoints_for_exactly_the_participating_aliases() {
        let mut ctx = ctx_with_nodes(&[
            ("utm-1", "192.168.64.10:51820"),
            ("lenovo-1", "192.168.0.30:51821"),
            ("outsider", "192.168.64.11:51822"),
        ]);
        ctx.substrate = Some(overlay_handle(&[
            ("utm-1", "172.20.20.2"),
            ("lenovo-1", "172.20.10.2"),
        ]));
        assert_eq!(CollectPubkeysStage.execute(&mut ctx), StageOutcome::Passed);
        assert_eq!(
            ctx.endpoints.get("utm-1").map(String::as_str),
            Some("172.20.20.2:51820"),
            "participant gets the overlay address with its own port"
        );
        assert_eq!(
            ctx.endpoints.get("lenovo-1").map(String::as_str),
            Some("172.20.10.2:51821")
        );
        assert_eq!(
            ctx.endpoints.get("outsider").map(String::as_str),
            Some("192.168.64.11:51822"),
            "a non-participating alias keeps its discovered endpoint"
        );
    }

    /// Negative path for the accessor seam: a handle that KNOWS the alias but
    /// only on the underlay plane must not override anything. This is the
    /// exact shape a non-overlay substrate (netns) produces — it provisions a
    /// simulator inside one guest, no cross-LAN overlay address for any lab
    /// alias — and a plane-blind implementation would silently rewrite every
    /// endpoint to the address it already had, or worse, to another node's.
    #[test]
    fn an_underlay_plane_answer_never_overrides_the_discovered_endpoint() {
        let mut ctx = ctx_with_nodes(&[("utm-1", "192.168.64.10:51820")]);
        let mut handle = overlay_handle(&[]);
        handle
            .underlay_ips
            .insert("utm-1".to_owned(), "192.168.64.10".to_owned());
        // The handle resolves the alias, but on the underlay plane.
        assert_eq!(
            handle.endpoint("utm-1").map(|resolved| resolved.plane),
            Some(EndpointPlane::Underlay)
        );
        ctx.substrate = Some(handle);
        assert_eq!(CollectPubkeysStage.execute(&mut ctx), StageOutcome::Passed);
        assert_eq!(
            ctx.endpoints.get("utm-1").map(String::as_str),
            Some("192.168.64.10:51820"),
            "an underlay-plane answer is not an overlay override"
        );
    }

    /// A malformed endpoint under an overlay must fail the stage, never fall
    /// through silently to the unroutable underlay address.
    #[test]
    fn overlay_substrate_with_malformed_endpoint_fails_closed() {
        let mut ctx = ctx_with_nodes(&[("utm-1", "no-port-here")]);
        ctx.substrate = Some(overlay_handle(&[("utm-1", "172.20.20.2")]));
        let outcome = CollectPubkeysStage.execute(&mut ctx);
        assert!(
            matches!(outcome, StageOutcome::Failed(ref msg) if msg.contains("malformed endpoint")),
            "{outcome:?}"
        );
        assert!(
            !ctx.endpoints.contains_key("utm-1"),
            "no endpoint may be recorded for the failed alias"
        );
    }

    #[test]
    fn override_endpoint_host_swaps_host_and_keeps_port() {
        assert_eq!(
            override_endpoint_host("192.168.64.10:51820", "172.20.20.2").unwrap(),
            "172.20.20.2:51820"
        );
        assert!(override_endpoint_host("192.168.64.10", "172.20.20.2").is_err());
        assert!(override_endpoint_host("host:", "172.20.20.2").is_err());
    }

    // QH-83: a PASS verdict must leave a durable stage-log line naming the
    // collected identity counts (vacuity auditable). Mutation caught:
    // dropping the witness write or demoting it to best-effort.
    #[test]
    fn collection_witness_line_names_the_collected_counts() {
        let dir = std::env::temp_dir().join(format!(
            "collect_pubkeys_witness_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);

        write_collection_witness(&dir, 2, 2, 2).expect("witness write");

        let log = std::fs::read_to_string(
            crate::vm_lab::orchestrator::evidence::rust_native_stage_log_path(
                &dir,
                StageId::CollectPubkeys.as_str(),
            ),
        )
        .expect("stage log readable");
        assert!(
            log.contains("pubkeys_collected=2 gossip_identities=2 node_ids=2"),
            "{log}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Fail-closed check: a witness write that cannot land must surface as
    /// an error the stage turns into a failure (never a silent pass).
    #[test]
    fn collection_witness_write_failure_is_propagated() {
        let blocker = std::env::temp_dir().join(format!(
            "collect_pubkeys_witness_blocker_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&blocker);
        std::fs::write(&blocker, b"not a directory").expect("blocker file");

        let err = write_collection_witness(&blocker, 1, 1, 1)
            .expect_err("write into a regular file path must fail");
        assert!(!err.is_empty());

        let _ = std::fs::remove_file(&blocker);
    }

    /// Dataplane-endpoint precedence table, exercised without an inventory or
    /// a substrate so each rule is pinned in isolation. Mutation caught:
    /// reordering the arms (e.g. dataplane silently winning over a substrate
    /// overlay, or vice versa) instead of refusing the combination.
    #[test]
    fn resolve_collected_endpoint_precedence_table() {
        let v4: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let v6: std::net::IpAddr = "2001:db8::7".parse().unwrap();

        // Neither override: discovered endpoint byte-for-byte.
        assert_eq!(
            resolve_collected_endpoint("10.0.0.1:51820", None, None).unwrap(),
            "10.0.0.1:51820"
        );
        // Substrate overlay alone (existing behaviour, port preserved).
        assert_eq!(
            resolve_collected_endpoint("10.0.0.1:51820", Some("100.64.0.9"), None).unwrap(),
            "100.64.0.9:51820"
        );
        // Dataplane alone, IPv4: host swapped, port preserved.
        assert_eq!(
            resolve_collected_endpoint("10.0.0.1:51820", None, Some(v4)).unwrap(),
            "203.0.113.7:51820"
        );
        // Dataplane alone, IPv6: bracketed host, port preserved.
        assert_eq!(
            resolve_collected_endpoint("10.0.0.1:51820", None, Some(v6)).unwrap(),
            "[2001:db8::7]:51820"
        );
        // Both overrides: an ERROR naming both addresses, never a silent pick.
        let err = resolve_collected_endpoint("10.0.0.1:51820", Some("100.64.0.9"), Some(v4))
            .expect_err("substrate + dataplane must conflict");
        assert!(err.contains("100.64.0.9"), "{err}");
        assert!(err.contains("203.0.113.7"), "{err}");
    }

    /// AQ-254 (b): a dataplane_endpoint override that names a NON-public
    /// address is refused — the exact fail-open b72 exposed (a tailscale/
    /// CGNAT 100.x address recorded as a node's "public" endpoint). Every
    /// non-public class is rejected; the public classes still record.
    #[test]
    fn non_public_dataplane_endpoint_is_refused_and_public_still_records() {
        let discovered = "10.0.0.1:51820";
        for bad in [
            "100.64.0.1",    // CGNAT low edge
            "100.100.5.5",   // tailnet (b72's live endpoint class)
            "100.127.255.9", // CGNAT high edge
            "10.0.0.5",
            "172.16.5.5",
            "192.168.1.5",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "fe80::1",
            "ff02::1",
        ] {
            let addr: std::net::IpAddr = bad.parse().expect("test ip");
            let err = resolve_collected_endpoint(discovered, None, Some(addr))
                .expect_err("non-public dataplane_endpoint must be refused");
            assert!(err.contains(bad), "refusal must name {bad}: {err}");
            assert!(
                err.contains("not a public internet address"),
                "refusal must state the reason: {err}"
            );
        }
        for good in ["203.0.113.7", "198.51.100.5", "2001:db8::7"] {
            let addr: std::net::IpAddr = good.parse().expect("test ip");
            assert!(
                resolve_collected_endpoint(discovered, None, Some(addr)).is_ok(),
                "{good} is a public-class address and must still record"
            );
        }
        // The substrate-overlay arm is deliberately NOT range-checked: a
        // provisioned overlay address (100.64.0.9 above) is not the public
        // internet by design and stays gated by the substrate seam.
        assert!(
            resolve_collected_endpoint(discovered, Some("100.64.0.9"), None).is_ok(),
            "overlay override must remain out of scope of the range check"
        );
    }

    /// AQ-254 (b), stage level: an inventory whose dataplane_endpoint is a
    /// tailnet/CGNAT address fails the stage and records NO endpoint for the
    /// alias — the mesh must never receive a non-public "public" endpoint.
    #[test]
    fn stage_rejects_tailnet_dataplane_endpoint_without_recording_an_endpoint() {
        let dir =
            std::env::temp_dir().join(format!("collect_pubkeys_dp_tailnet_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let inventory = dir.join("vm_lab_inventory.json");
        std::fs::write(
            inventory.as_path(),
            r#"{
              "version": 1,
              "entries": [
                {
                  "alias": "cloud-node-1",
                  "ssh_target": "100.64.15.9",
                  "dataplane_endpoint": "100.100.5.5",
                  "platform": "linux"
                }
              ]
            }"#,
        )
        .expect("write inventory");

        let mut ctx = ctx_with_nodes(&[("cloud-node-1", "10.0.0.1:51820")]);
        ctx.inventory_path = Some(inventory);
        match CollectPubkeysStage.execute(&mut ctx) {
            StageOutcome::Failed(message) => {
                assert!(message.contains("cloud-node-1"), "{message}");
                assert!(message.contains("100.100.5.5"), "{message}");
                assert!(
                    message.contains("not a public internet address"),
                    "must state the reason: {message}"
                );
            }
            other => panic!("expected Failed (non-public dataplane_endpoint), got {other:?}"),
        }
        assert!(
            !ctx.endpoints.contains_key("cloud-node-1"),
            "a refused dataplane_endpoint must not record an endpoint"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An inventory `dataplane_endpoint` reaches ctx.endpoints through the
    /// stage, while the entry's `ssh_target` is untouched (SSH/management
    /// keeps its own address) and the inventory file is never written back.
    #[test]
    fn dataplane_endpoint_overrides_wireguard_endpoint_but_not_ssh() {
        let dir = std::env::temp_dir().join(format!("collect_pubkeys_dp_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let inventory = dir.join("vm_lab_inventory.json");
        std::fs::write(
            inventory.as_path(),
            r#"{
              "version": 1,
              "entries": [
                {
                  "alias": "cloud-node-1",
                  "ssh_target": "100.64.15.9",
                  "dataplane_endpoint": "203.0.113.7",
                  "platform": "linux"
                }
              ]
            }"#,
        )
        .expect("write inventory");
        let before = std::fs::read_to_string(inventory.as_path()).unwrap();

        let mut ctx = ctx_with_nodes(&[("cloud-node-1", "10.0.0.1:51820")]);
        ctx.inventory_path = Some(inventory.clone());
        assert_eq!(
            CollectPubkeysStage.execute(&mut ctx),
            StageOutcome::Passed,
            "dataplane override must not fail the stage"
        );
        assert_eq!(
            ctx.endpoints.get("cloud-node-1").map(String::as_str),
            Some("203.0.113.7:51820"),
            "WireGuard endpoint host must be the dataplane_endpoint"
        );
        assert_eq!(
            std::fs::read_to_string(inventory.as_path()).unwrap(),
            before,
            "the stage must never write the inventory back"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A substrate overlay AND an inventory dataplane_endpoint on the same
    /// alias must FAIL the stage (naming both), not silently pick one.
    #[test]
    fn substrate_overlay_and_dataplane_endpoint_conflict_fails_the_stage() {
        let dir = std::env::temp_dir().join(format!(
            "collect_pubkeys_dp_conflict_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let inventory = dir.join("vm_lab_inventory.json");
        std::fs::write(
            inventory.as_path(),
            r#"{
              "version": 1,
              "entries": [
                {
                  "alias": "cloud-node-1",
                  "ssh_target": "100.64.15.9",
                  "dataplane_endpoint": "203.0.113.7",
                  "platform": "linux"
                }
              ]
            }"#,
        )
        .expect("write inventory");

        let mut ctx = ctx_with_nodes(&[("cloud-node-1", "10.0.0.1:51820")]);
        ctx.inventory_path = Some(inventory);
        ctx.substrate = Some(overlay_handle(&[("cloud-node-1", "100.64.0.9")]));
        match CollectPubkeysStage.execute(&mut ctx) {
            StageOutcome::Failed(message) => {
                assert!(message.contains("cloud-node-1"), "{message}");
                assert!(message.contains("100.64.0.9"), "{message}");
                assert!(message.contains("203.0.113.7"), "{message}");
            }
            other => panic!("expected Failed (conflict), got {other:?}"),
        }
        assert!(
            !ctx.endpoints.contains_key("cloud-node-1"),
            "a conflicted alias must not get an endpoint"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An inventory that cannot be loaded while overrides are configured must
    /// fail the stage closed, not distribute undiscovered endpoints.
    #[test]
    fn unloadable_inventory_with_dataplane_overrides_fails_the_stage() {
        let dir =
            std::env::temp_dir().join(format!("collect_pubkeys_dp_badinv_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let inventory = dir.join("vm_lab_inventory.json");
        std::fs::write(inventory.as_path(), "{ not json").expect("write junk inventory");

        let mut ctx = ctx_with_nodes(&[("cloud-node-1", "10.0.0.1:51820")]);
        ctx.inventory_path = Some(inventory);
        match CollectPubkeysStage.execute(&mut ctx) {
            StageOutcome::Failed(message) => {
                assert!(message.contains("dataplane_endpoint"), "{message}");
            }
            other => panic!("expected Failed (bad inventory), got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Parallel collect pass (B2 patch 0301) ───────────────────────────────
    //
    // The collect pass used to be a serial `.map`. It now runs on a bounded
    // worker pool; these tests pin what must not change: bounded concurrency,
    // one failing node still fails the stage with the same error text, and the
    // aggregated error order is the assignment order (not completion order).

    fn ctx_with_adapters(adapters: Vec<FakeCollectAdapter>) -> OrchestrationContext {
        let mut ctx = OrchestrationContext::new(
            adapters
                .iter()
                .map(|adapter| NodeRoleAssignment {
                    alias: adapter.alias.clone(),
                    role: NodeRole::Client,
                })
                .collect(),
            std::env::temp_dir(),
            "net".to_owned(),
        );
        for adapter in adapters {
            ctx.adapters
                .insert(adapter.alias.clone(), Box::new(adapter));
        }
        ctx
    }

    /// The pool is wide enough to matter and bounded. Mutation caught: a width
    /// of 1 (serial pass) or an unbounded width.
    #[test]
    fn collect_parallelism_is_a_small_bounded_pool() {
        // `black_box`: a plain `assert!` on a constant is a compile-time truth
        // that clippy rejects (assertions_on_constants), and a runtime read
        // keeps this a real failing test for a mutated constant.
        let width = std::hint::black_box(COLLECT_PARALLELISM);
        assert!(width > 1, "a width of 1 is the serial pass");
        assert!(
            width <= 8,
            "the pool must stay bounded (SSH fan-out to one hypervisor host)"
        );
    }

    /// More nodes than workers: exactly `COLLECT_PARALLELISM` collections are
    /// in flight at once, and never fewer than two whatever the constant is
    /// (the absolute floor keeps this test from adapting to a serial width).
    /// A serial pass never reaches the rendezvous (timeout flag) and an
    /// unbounded pass overshoots the peak. Mutations caught: width 1; width =
    /// node count.
    #[test]
    fn collect_pass_runs_nodes_concurrently_and_stays_bounded() {
        let probe = std::sync::Arc::new(ConcurrencyProbe::default());
        let adapters: Vec<FakeCollectAdapter> = (0..COLLECT_PARALLELISM + 2)
            .map(|index| {
                let mut adapter = FakeCollectAdapter::new(
                    format!("node-{index}").as_str(),
                    "192.168.64.10:51820",
                    None,
                );
                adapter.probe = Some(std::sync::Arc::clone(&probe));
                adapter
            })
            .collect();
        let mut ctx = ctx_with_adapters(adapters);
        assert_eq!(CollectPubkeysStage.execute(&mut ctx), StageOutcome::Passed);
        assert!(
            !probe.rendezvous_timed_out.load(Ordering::SeqCst),
            "the collect pass never had COLLECT_PARALLELISM nodes in flight at once"
        );
        assert!(
            probe.peak.load(Ordering::SeqCst) >= 2,
            "the collect pass must be concurrent at all, whatever the configured width"
        );
        assert_eq!(
            probe.peak.load(Ordering::SeqCst),
            COLLECT_PARALLELISM,
            "peak concurrency must equal the pool width"
        );
        assert_eq!(ctx.collected_pubkeys.len(), COLLECT_PARALLELISM + 2);
    }

    /// One failing node among healthy ones still fails the stage, names that
    /// node with the unchanged error text, and every other node is still
    /// collected. Mutation caught: dropping the failure from the aggregation.
    #[test]
    fn one_failing_node_still_fails_the_stage_with_the_same_error_text() {
        let mut adapters: Vec<FakeCollectAdapter> = ["n1", "n2", "n3", "n4"]
            .iter()
            .map(|alias| FakeCollectAdapter::new(alias, "192.168.64.10:51820", None))
            .collect();
        adapters[1].pubkey_failure = Some("ssh reset by peer".to_owned());
        let mut ctx = ctx_with_adapters(adapters);
        let expected = format!(
            "n2: pubkey: {}",
            AdapterError::Ssh {
                message: "ssh reset by peer".to_owned()
            }
        );
        assert_eq!(
            CollectPubkeysStage.execute(&mut ctx),
            StageOutcome::Failed(expected)
        );
        for healthy in ["n1", "n3", "n4"] {
            assert!(
                ctx.collected_pubkeys.contains_key(healthy),
                "{healthy} must still be collected"
            );
        }
        assert!(!ctx.collected_pubkeys.contains_key("n2"));
    }

    /// Several failures aggregate in ASSIGNMENT order even when the earlier
    /// node finishes last. Mutations caught: aggregating in completion order,
    /// reversing the results.
    #[test]
    fn failures_aggregate_in_assignment_order_not_completion_order() {
        let mut adapters: Vec<FakeCollectAdapter> = ["slow-first", "healthy", "fast-last"]
            .iter()
            .map(|alias| FakeCollectAdapter::new(alias, "192.168.64.10:51820", None))
            .collect();
        adapters[0].pubkey_failure = Some("first failed".to_owned());
        adapters[0].pubkey_delay = Duration::from_millis(300);
        adapters[2].gossip_failure = Some("last failed".to_owned());
        let mut ctx = ctx_with_adapters(adapters);
        let first = AdapterError::Ssh {
            message: "first failed".to_owned(),
        };
        let last = AdapterError::Ssh {
            message: "last failed".to_owned(),
        };
        assert_eq!(
            CollectPubkeysStage.execute(&mut ctx),
            StageOutcome::Failed(format!(
                "slow-first: pubkey: {first}; fast-last: gossip_identity: {last}"
            ))
        );
    }

    /// An alias with no adapter still fails closed with the same text.
    #[test]
    fn a_node_without_an_adapter_still_fails_closed() {
        let mut ctx = ctx_with_nodes(&[("have", "192.168.64.10:51820")]);
        ctx.assignments.push(NodeRoleAssignment {
            alias: "missing".to_owned(),
            role: NodeRole::Client,
        });
        match CollectPubkeysStage.execute(&mut ctx) {
            StageOutcome::Failed(message) => {
                assert!(
                    message.contains("missing: pubkey: no adapter for 'missing'"),
                    "{message}"
                );
                assert!(
                    message.contains("missing: gossip_identity: no adapter for 'missing'"),
                    "{message}"
                );
                assert!(
                    message.contains("missing: node_id: no adapter for 'missing'"),
                    "{message}"
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }
}
