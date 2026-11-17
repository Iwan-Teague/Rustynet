//! Daemon wiring for the relay-observed public address (design
//! `udp-rendezvous-design-v0.2-2026-11-16.md`, joint J1; the design is kept
//! in the suite's charter under `charter/design/`, outside this repository).
//!
//! A child module of `daemon` so it can reach the runtime's private state
//! without widening anything; the rules themselves are in
//! `crate::observed_address` and know nothing about the daemon.
//!
//! What happens, and only when `RUSTYNET_PEER_RENDEZVOUS=augment`: each
//! time the daemon holds a live relay session it may ask that relay, over
//! the same WireGuard-socket round trip the hello used, which public
//! address and port the request arrived from. A reply that passes rules V1
//! to V4 is kept for 120 s. With the setting `off` (the default) no request
//! is sent, nothing is stored and nothing is advertised.
//!
//! With the setting on, a live observation that the advertise rules allow
//! joins the node's reflexive candidates (`reflexive_candidates`): it is
//! stated in the node's own signed gossip bundle and offered as a local
//! candidate, exactly where a STUN result would be. With the setting off
//! that list is the STUN results and nothing else.
//!
//! Without a verified relay fleet bundle nothing is requested: the only
//! observers this feature trusts are the enabled relays of that fleet.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use rustynet_backend_api::NodeId;

use super::{
    DaemonRuntime, MembershipStatus, ProbeCandidateSource, ProbeTraversalCandidate, SocketEndpoint,
    TraversalCandidate, TraversalCandidateType, parse_cidr, unix_now,
    validate_traversal_candidate_ip,
};
use crate::observed_address::{
    AddressRange, Advertisement, MappingLabel, ObservationContext, ObservationRefusal,
    ObservationStore, PeerRendezvousMode, accept_observation, encode_observed_address_request,
};
use crate::peer_signed_candidates::{
    PeerSignedInput, PeerSignedStats, select_peer_signed_candidates,
};

pub(super) const PEER_RENDEZVOUS_ENV: &str = "RUSTYNET_PEER_RENDEZVOUS";
/// A live session renews its observation this often: twice within the
/// 120 s life of an observation, and six times slower than the relay's own
/// floor of one answer per session per 10 s.
const REQUEST_INTERVAL_SECS: u64 = 60;
/// A relay that did not answer (an older relay drops the request as an
/// unknown type) is not asked again for this long. The request runs on the
/// daemon's reconcile thread, so an unanswered one costs a full timeout.
const NO_ANSWER_BACKOFF_SECS: u64 = 600;
const ROUND_TRIP_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct ObservedAddressClientStats {
    pub(super) requests_sent: u64,
    pub(super) accepted: u64,
    pub(super) no_answer: u64,
    pub(super) refused_malformed: u64,
    pub(super) refused_not_from_relay: u64,
    pub(super) refused_relay_not_in_fleet: u64,
    pub(super) refused_session_or_nonce: u64,
    pub(super) refused_mesh_address: u64,
    pub(super) refused_relay_address: u64,
    pub(super) refused_not_public: u64,
}

pub(super) struct ObservedAddressRuntime {
    pub(super) mode: PeerRendezvousMode,
    store: ObservationStore,
    next_request_unix: BTreeMap<SocketAddr, u64>,
    /// The mesh's overlay range from the last VERIFIED assignment bundle
    /// (design review M-1). Empty until one was verified, and then nothing
    /// is requested: without it a request that went through the tunnel
    /// could not be told from one that went over the public path.
    mesh_ranges: Vec<AddressRange>,
    /// Relays whose last reply showed a mesh address: the request reached
    /// them through the tunnel, not over the underlay (design review M-4).
    /// A run that gets no observation for this reason lacks the underlay
    /// pin for the relay; it does not show that the rules are wrong.
    relays_reached_through_tunnel: BTreeSet<SocketAddr>,
    pub(super) stats: ObservedAddressClientStats,
    /// What the puncher did with peers' own signed candidates (joint J2).
    pub(super) peer_candidates: PeerSignedStats,
    last_reported: Option<String>,
    /// The last inert reason a line was logged for (augment on but unable
    /// to do anything): the report-if-changed memory for that line.
    last_inert_reason: Option<&'static str>,
}

impl ObservedAddressRuntime {
    pub(super) fn from_env() -> Self {
        Self::with_mode(Self::mode_from(
            std::env::var(PEER_RENDEZVOUS_ENV).ok().as_deref(),
        ))
    }

    pub(super) fn with_mode(mode: PeerRendezvousMode) -> Self {
        Self {
            mode,
            store: ObservationStore::new(),
            next_request_unix: BTreeMap::new(),
            mesh_ranges: Vec::new(),
            relays_reached_through_tunnel: BTreeSet::new(),
            stats: ObservedAddressClientStats::default(),
            peer_candidates: PeerSignedStats::default(),
            last_reported: None,
            last_inert_reason: None,
        }
    }

    /// Unset is `off`. A value that is neither `off` nor `augment` is
    /// reported as an error and treated as `off`: the feature stays shut,
    /// and the journal says why.
    fn mode_from(value: Option<&str>) -> PeerRendezvousMode {
        match value.map(PeerRendezvousMode::parse) {
            None => PeerRendezvousMode::Off,
            Some(Ok(mode)) => mode,
            Some(Err(err)) => {
                log::error!(
                    "rustynetd: {PEER_RENDEZVOUS_ENV} ignored, peer rendezvous stays off: {err}"
                );
                PeerRendezvousMode::Off
            }
        }
    }

    /// Record the overlay range of a verified assignment bundle. A range
    /// that does not parse clears what was known: no range, no request.
    pub(super) fn note_verified_mesh_cidr(&mut self, mesh_cidr: &str) {
        self.mesh_ranges = parse_cidr(mesh_cidr)
            .and_then(|(network, prefix_len)| AddressRange::new(network, prefix_len))
            .into_iter()
            .collect();
    }

    pub(super) fn request_due(&self, relay: SocketAddr, now_unix: u64) -> bool {
        self.mode == PeerRendezvousMode::Augment
            && !self.mesh_ranges.is_empty()
            && self
                .next_request_unix
                .get(&relay)
                .is_none_or(|next| now_unix >= *next)
    }

    /// Drop what expired and what came from a relay that is no longer an
    /// enabled member of the verified fleet (an empty fleet drops all).
    pub(super) fn tick(&mut self, now_unix: u64, fleet_relay_endpoints: &[SocketAddr]) {
        self.store.retain_fleet(fleet_relay_endpoints);
        self.store.expire(now_unix);
        self.next_request_unix
            .retain(|relay, _| fleet_relay_endpoints.contains(relay));
        self.relays_reached_through_tunnel
            .retain(|relay| fleet_relay_endpoints.contains(relay));
    }

    /// The session with `relay` ended: drop its stored observation at
    /// once instead of letting the tuple run out its own 120 s TTL (a
    /// relay that can no longer observe this node must not stay
    /// advertisable).
    pub(super) fn drop_relay(&mut self, relay: SocketAddr) {
        self.store.drop_relay(relay);
    }

    /// Ask `relay` once, if a request is due, and judge the reply.
    /// `round_trip` must be the WireGuard-socket round trip: rule V3 is
    /// satisfied by construction here and nowhere else. The pair is the
    /// session id and this request's fresh nonce.
    pub(super) fn observe(
        &mut self,
        relay: SocketAddr,
        (session_id, client_nonce): ([u8; 16], [u8; 16]),
        now_unix: u64,
        fleet_relay_endpoints: &[SocketAddr],
        round_trip: impl FnOnce(SocketAddr, &[u8], Duration) -> Result<(Vec<u8>, SocketAddr), String>,
        reflexive_class_ok: impl FnOnce(IpAddr) -> bool,
    ) {
        self.tick(now_unix, fleet_relay_endpoints);
        if !self.request_due(relay, now_unix) {
            return;
        }
        self.next_request_unix
            .insert(relay, now_unix.saturating_add(REQUEST_INTERVAL_SECS));
        self.stats.requests_sent += 1;
        let request = encode_observed_address_request(&session_id, &client_nonce);
        let (reply, reply_from) = match round_trip(relay, &request, ROUND_TRIP_TIMEOUT) {
            Ok(answer) => answer,
            Err(_) => {
                self.stats.no_answer += 1;
                self.next_request_unix
                    .insert(relay, now_unix.saturating_add(NO_ANSWER_BACKOFF_SECS));
                return;
            }
        };
        let context = ObservationContext {
            request_sent_to: relay,
            reply_from,
            fleet_relay_endpoints,
            session_id,
            client_nonce,
            sent_from_wireguard_socket: true,
            mesh_ranges: &self.mesh_ranges,
            // No lab allowance is wired: it comes with the lab stage, under
            // its own attested flag.
            lab_allowed_ranges: &[],
        };
        match accept_observation(&reply, &context, reflexive_class_ok) {
            Ok(observed) => {
                self.store.record(relay, observed, now_unix);
                self.stats.accepted += 1;
                self.relays_reached_through_tunnel.remove(&relay);
            }
            Err(refusal) => {
                // A refused reply renews nothing: an earlier observation
                // from this relay runs out its own 120 s.
                match refusal {
                    ObservationRefusal::Malformed => self.stats.refused_malformed += 1,
                    ObservationRefusal::NotFromTheRelayAsked => {
                        self.stats.refused_not_from_relay += 1;
                    }
                    ObservationRefusal::RelayNotInVerifiedFleet => {
                        self.stats.refused_relay_not_in_fleet += 1;
                    }
                    ObservationRefusal::SessionMismatch
                    | ObservationRefusal::NonceMismatch
                    | ObservationRefusal::NotSentFromWireguardSocket => {
                        self.stats.refused_session_or_nonce += 1;
                    }
                    ObservationRefusal::MeshAddress => {
                        self.stats.refused_mesh_address += 1;
                        self.relays_reached_through_tunnel.insert(relay);
                    }
                    ObservationRefusal::RelayAddress => self.stats.refused_relay_address += 1,
                    ObservationRefusal::NotAPublicAddress => self.stats.refused_not_public += 1,
                }
            }
        }
    }

    /// What the node may state as its own reflexive address now. Nothing
    /// with the setting `off`, whatever the store holds.
    pub(super) fn advertisement(&self, now_unix: u64, local_wireguard_port: u16) -> Advertisement {
        if self.mode != PeerRendezvousMode::Augment {
            return Advertisement {
                candidates: Vec::new(),
                label: MappingLabel::Unknown,
            };
        }
        self.store.advertisement(now_unix, local_wireguard_port)
    }

    /// One line for the journal. `tunnel_path_relays` above zero means a
    /// relay was reached through the tunnel (missing underlay pin).
    pub(super) fn status_token(&self, now_unix: u64, local_wireguard_port: u16) -> String {
        let advertisement = self.advertisement(now_unix, local_wireguard_port);
        let label = match advertisement.label {
            MappingLabel::Unknown => "unknown",
            MappingLabel::PortPreserved => "port_preserved",
            MappingLabel::EndpointIndependent => "endpoint_independent",
            MappingLabel::PerDestination => "per_destination",
        };
        let s = &self.stats;
        let p = &self.peer_candidates;
        format!(
            "mode={} observations={} advertised={} mapping={label} tunnel_path_relays={} sent={} accepted={} no_answer={} refused=malformed:{},not_from_relay:{},not_in_fleet:{},session_or_nonce:{},mesh_address:{},relay_address:{},not_public:{} peer_candidates=used:{},peer_not_active:{},stale:{},host_entry:{},wrong_class:{},relay_address:{},own_address:{},duplicate:{},over_cap:{}",
            if self.mode == PeerRendezvousMode::Augment {
                "augment"
            } else {
                "off"
            },
            self.store.live_count(now_unix),
            advertisement.candidates.len(),
            self.relays_reached_through_tunnel.len(),
            s.requests_sent,
            s.accepted,
            s.no_answer,
            s.refused_malformed,
            s.refused_not_from_relay,
            s.refused_relay_not_in_fleet,
            s.refused_session_or_nonce,
            s.refused_mesh_address,
            s.refused_relay_address,
            s.refused_not_public,
            p.used,
            p.peer_not_active,
            p.stale,
            p.host_entry,
            p.wrong_class,
            p.relay_address,
            p.own_address,
            p.duplicate,
            p.over_cap,
        )
    }

    /// For tests of the readers: place an observation as if `relay` had
    /// answered at `now_unix`.
    #[cfg(test)]
    pub(super) fn record_for_test(
        &mut self,
        relay: SocketAddr,
        observed: SocketAddr,
        now_unix: u64,
    ) {
        self.store.record(relay, observed, now_unix);
    }

    /// Test-only: how many entries the store holds, live or stale.
    #[cfg(test)]
    pub(super) fn stored_len_for_test(&self) -> usize {
        self.store.stored_len_for_test()
    }

    /// Test-only: the observed address `relay`'s entry holds, if any —
    /// how a test reads the store directly.
    #[cfg(test)]
    pub(super) fn stored_observation_for_test(&self, relay: SocketAddr) -> Option<SocketAddr> {
        self.store.stored_observation_for_test(relay)
    }

    /// Log the status line when it changed (never on every tick).
    fn report_if_changed(&mut self, now_unix: u64, local_wireguard_port: u16) {
        let token = self.status_token(now_unix, local_wireguard_port);
        if self.last_reported.as_deref() != Some(token.as_str()) {
            log::info!("rustynetd: peer rendezvous {token}");
            self.last_reported = Some(token);
        }
    }

    /// Why peer rendezvous with `augment` cannot currently do anything, if
    /// it is on: the feature needs a verified relay fleet bundle to trust
    /// and the mesh range of a verified assignment to tell a tunnel-path
    /// request from a public-path one. `None` means the setting is `off`
    /// (silent, exactly as before) or it is fully armed. No addresses: the
    /// reason is structural.
    fn inert_reason(&self, has_verified_fleet: bool) -> Option<&'static str> {
        if self.mode != PeerRendezvousMode::Augment {
            return None;
        }
        if !has_verified_fleet {
            Some("no_verified_relay_fleet_bundle")
        } else if self.mesh_ranges.is_empty() {
            Some("no_mesh_range_from_a_verified_assignment")
        } else {
            None
        }
    }

    /// The one fail-visible line for augment-on-but-inert: logged once at
    /// startup and once per later change of the reason (armed reports
    /// nothing and clears the memory, so a later regression is reported
    /// again). Never per tick. Returns whether a line was logged, so tests
    /// can pin the report-if-changed pattern without capturing the log.
    pub(super) fn report_inert_status_if_changed(&mut self, has_verified_fleet: bool) -> bool {
        let reason = self.inert_reason(has_verified_fleet);
        if reason == self.last_inert_reason {
            return false;
        }
        self.last_inert_reason = reason;
        match reason {
            Some(reason) => {
                log::info!("rustynetd: peer rendezvous augment is on but inert: {reason}");
                true
            }
            None => false,
        }
    }
}

impl DaemonRuntime {
    /// This node's reflexive candidates: the STUN results and, with peer
    /// rendezvous on, the relay-observed address the advertise rules allow
    /// (at most one, never a duplicate). With the setting off this is the
    /// STUN list unchanged, so every reader behaves exactly as before.
    pub(super) fn reflexive_candidates(&self) -> Vec<SocketAddr> {
        let mut candidates = self.local_stun_candidates.clone();
        for observed in self
            .observed_address
            .advertisement(unix_now(), self.wg_listen_port)
            .candidates
        {
            if !candidates.contains(&observed) {
                candidates.push(observed);
            }
        }
        candidates
    }

    /// Joint J2: with peer rendezvous on, append the peer's own signed
    /// reflexive candidates after the centrally signed ones. The central
    /// candidates come back untouched and first; with the setting off the
    /// list comes back exactly as it went in. The rules are in
    /// `crate::peer_signed_candidates`; this supplies their inputs from the
    /// state the daemon holds at the moment the list is built (membership,
    /// the revoked set, the clock), which is the same tick the probe runs in.
    pub(super) fn augment_direct_candidates(
        &mut self,
        remote_node_id: &NodeId,
        mut central: Vec<ProbeTraversalCandidate>,
        central_bundle_candidates: &[TraversalCandidate],
        now_unix: u64,
    ) -> Vec<ProbeTraversalCandidate> {
        if self.observed_address.mode != PeerRendezvousMode::Augment {
            return central;
        }
        let Some((endpoints, bundle_timestamp_unix, peer_revoked)) = self
            .gossip_node
            .as_ref()
            .and_then(|node| node.accepted_endpoints_for_member(remote_node_id.as_str()))
        else {
            return central;
        };
        let mut relay_ips: Vec<IpAddr> = self
            .verified_fleet_relay_endpoints()
            .iter()
            .map(SocketAddr::ip)
            .collect();
        relay_ips.extend(
            central_bundle_candidates
                .iter()
                .filter(|candidate| {
                    matches!(candidate.candidate_type, TraversalCandidateType::Relay)
                })
                .map(|candidate| candidate.endpoint.ip()),
        );
        let mut local_ips: Vec<IpAddr> = self
            .local_host_candidates
            .values()
            .flatten()
            .copied()
            .collect();
        local_ips.extend(self.reflexive_candidates().iter().map(SocketAddr::ip));
        let central_endpoints: Vec<SocketAddr> = central
            .iter()
            .map(|candidate| SocketAddr::new(candidate.endpoint.addr, candidate.endpoint.port))
            .collect();
        let (accepted, stats) = select_peer_signed_candidates(
            &PeerSignedInput {
                endpoints,
                bundle_timestamp_unix,
                now_unix,
                freshness_secs: crate::peer_gossip::DEFAULT_FRESHNESS_WINDOW_SECS,
                peer_active: self
                    .membership_directory
                    .node_status(remote_node_id.as_str())
                    == MembershipStatus::Active,
                peer_revoked,
                relay_ips: &relay_ips,
                local_ips: &local_ips,
                central: &central_endpoints,
            },
            |ip| {
                validate_traversal_candidate_ip(TraversalCandidateType::ServerReflexive, ip, 0)
                    .is_ok()
            },
        );
        self.observed_address.peer_candidates.add(&stats);
        // Below every central candidate, so the central ones are tried first.
        let priority = central
            .iter()
            .map(|candidate| candidate.priority)
            .min()
            .map_or(50, |lowest| lowest.saturating_sub(1).min(50));
        for endpoint in accepted {
            central.push(ProbeTraversalCandidate {
                endpoint: SocketEndpoint {
                    addr: endpoint.ip(),
                    port: endpoint.port(),
                },
                source: ProbeCandidateSource::ServerReflexive,
                priority,
                observed_at_unix: bundle_timestamp_unix,
            });
        }
        central
    }

    /// Enabled relays of the verified signed relay fleet, as addresses.
    pub(super) fn verified_fleet_relay_endpoints(&self) -> Vec<SocketAddr> {
        self.relay_fleet
            .iter()
            .flat_map(|fleet| fleet.relays.iter())
            .filter(|relay| relay.enabled)
            .filter_map(|relay| relay.endpoint.parse::<SocketAddr>().ok())
            .collect()
    }

    /// Called where the daemon holds a live relay session for
    /// `remote_node_id` with `relay`. Does nothing with the setting `off`.
    pub(super) fn maybe_observe_public_address(
        &mut self,
        remote_node_id: &NodeId,
        relay: SocketAddr,
        now_unix: u64,
    ) {
        if !self.observed_address.request_due(relay, now_unix) {
            return;
        }
        let Some(session_id) = self
            .relay_client
            .as_ref()
            .and_then(|client| client.session_for_peer(remote_node_id))
            .filter(|session| session.relay_addr == relay)
            .map(|session| *session.session_id.as_bytes())
        else {
            return;
        };
        let fleet = self.verified_fleet_relay_endpoints();
        if !fleet.contains(&relay) {
            // Not an enabled relay of a verified fleet (or no fleet bundle
            // at all): its answer could not be accepted, so do not ask.
            return;
        }
        let client_nonce = rand::random::<[u8; 16]>();
        let local_port = self.wg_listen_port;
        let controller = &mut self.controller;
        self.observed_address.observe(
            relay,
            (session_id, client_nonce),
            now_unix,
            &fleet,
            |remote_addr, payload, timeout| {
                controller
                    .authoritative_transport_round_trip(remote_addr, payload, timeout)
                    .map(|response| (response.payload, response.remote_addr))
                    .map_err(|err| err.to_string())
            },
            |ip| {
                validate_traversal_candidate_ip(TraversalCandidateType::ServerReflexive, ip, 0)
                    .is_ok()
            },
        );
        self.observed_address
            .report_if_changed(now_unix, local_port);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observed_address::OBSERVATION_TTL_SECS;

    const RELAY: &str = "198.51.100.1:7000";
    const SESSION: [u8; 16] = [0x11; 16];
    const NONCE: [u8; 16] = [0x22; 16];

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("socket address")
    }

    fn reply(session: [u8; 16], nonce: [u8; 16], observed: &str) -> Vec<u8> {
        let observed = addr(observed);
        let mut out = vec![0x0c];
        out.extend_from_slice(&session);
        out.extend_from_slice(&nonce);
        match observed.ip() {
            IpAddr::V4(v4) => {
                out.push(4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(6);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&observed.port().to_be_bytes());
        out
    }

    fn augmenting() -> ObservedAddressRuntime {
        let mut runtime = ObservedAddressRuntime::with_mode(PeerRendezvousMode::Augment);
        runtime.note_verified_mesh_cidr("100.64.0.0/10");
        runtime
    }

    fn public(ip: IpAddr) -> bool {
        validate_traversal_candidate_ip(TraversalCandidateType::ServerReflexive, ip, 0).is_ok()
    }

    /// One `observe` whose relay answers with `observed` from `from`.
    /// Returns the request the runtime sent, if it sent one.
    fn observe_once(
        runtime: &mut ObservedAddressRuntime,
        now_unix: u64,
        answer: Result<(&str, &str), ()>,
    ) -> Option<Vec<u8>> {
        let fleet = [addr(RELAY)];
        let mut sent = None;
        runtime.observe(
            addr(RELAY),
            (SESSION, NONCE),
            now_unix,
            &fleet,
            |to, payload, timeout| {
                assert_eq!(to, addr(RELAY));
                assert_eq!(timeout, ROUND_TRIP_TIMEOUT);
                sent = Some(payload.to_vec());
                answer
                    .map(|(observed, from)| (reply(SESSION, NONCE, observed), addr(from)))
                    .map_err(|()| "timed out".to_owned())
            },
            public,
        );
        sent
    }

    #[test]
    fn the_setting_off_sends_nothing_stores_nothing_and_advertises_nothing() {
        let mut runtime = ObservedAddressRuntime::with_mode(PeerRendezvousMode::Off);
        runtime.note_verified_mesh_cidr("100.64.0.0/10");
        assert!(!runtime.request_due(addr(RELAY), 1000));
        assert_eq!(
            observe_once(&mut runtime, 1000, Ok(("8.8.4.4:51820", RELAY))),
            None
        );
        assert_eq!(runtime.stats, ObservedAddressClientStats::default());
        // Even if the store held something, `off` advertises nothing.
        runtime
            .store
            .record(addr(RELAY), addr("8.8.4.4:51820"), 1000);
        assert!(runtime.advertisement(1000, 51820).candidates.is_empty());
        assert!(runtime.status_token(1000, 51820).starts_with("mode=off "));
    }

    /// The rule this module really passes to `accept_observation` is the
    /// daemon's ServerReflexive class rule (the Relay class of the same
    /// function accepts documentation space). Shown with addresses that are
    /// truly global, through the real rule, not a model of it.
    #[test]
    fn the_real_reflexive_rule_accepts_global_addresses_and_refuses_the_rest() {
        let mut runtime = augmenting();
        observe_once(&mut runtime, 1000, Ok(("8.8.8.8:51820", RELAY)));
        assert_eq!(runtime.stats.accepted, 1);
        observe_once(&mut runtime, 2000, Ok(("[2602:fc::1]:51820", RELAY)));
        assert_eq!(runtime.stats.accepted, 2);
        // Documentation, benchmark and shared space; IPv6 documentation and
        // unique-local space. (198.51.100.1 is the relay itself; another
        // address of that documentation net is used.)
        for (step, not_global) in [
            "203.0.113.7:51820",
            "198.51.100.200:51820",
            "192.0.2.9:51820",
            "198.18.10.2:51820",
            "172.20.10.2:51820",
            "[2001:db8::7]:51820",
            "[fd00::7]:51820",
        ]
        .iter()
        .enumerate()
        {
            let refused_before = runtime.stats.refused_not_public;
            observe_once(
                &mut runtime,
                3000 + 1000 * step as u64,
                Ok((not_global, RELAY)),
            );
            assert_eq!(
                runtime.stats.refused_not_public,
                refused_before + 1,
                "{not_global}"
            );
        }
        assert_eq!(runtime.stats.accepted, 2);
        // The Relay class of the same function would have let documentation
        // space through: that is why the class matters.
        let documentation: IpAddr = "203.0.113.7".parse().expect("ip");
        assert!(
            validate_traversal_candidate_ip(TraversalCandidateType::Relay, documentation, 0)
                .is_ok()
        );
        assert!(!public(documentation));
    }

    #[test]
    fn the_setting_is_read_strictly() {
        use PeerRendezvousMode::{Augment, Off};
        assert_eq!(ObservedAddressRuntime::mode_from(None), Off);
        assert_eq!(ObservedAddressRuntime::mode_from(Some("off")), Off);
        assert_eq!(ObservedAddressRuntime::mode_from(Some("augment")), Augment);
        // Not a value: the feature stays shut.
        assert_eq!(ObservedAddressRuntime::mode_from(Some("yes")), Off);
        assert_eq!(ObservedAddressRuntime::mode_from(Some("")), Off);
    }

    #[test]
    fn nothing_is_requested_before_a_verified_mesh_range_is_known() {
        let mut runtime = ObservedAddressRuntime::with_mode(PeerRendezvousMode::Augment);
        assert_eq!(
            observe_once(&mut runtime, 1000, Ok(("8.8.4.4:51820", RELAY))),
            None
        );
        runtime.note_verified_mesh_cidr("not-a-range");
        assert_eq!(
            observe_once(&mut runtime, 1000, Ok(("8.8.4.4:51820", RELAY))),
            None
        );
        runtime.note_verified_mesh_cidr("100.64.0.0/10");
        assert!(observe_once(&mut runtime, 1000, Ok(("8.8.4.4:51820", RELAY))).is_some());
        // A later bundle whose range does not parse takes the range away.
        runtime.note_verified_mesh_cidr("");
        assert!(!runtime.request_due(addr(RELAY), 5000));
    }

    #[test]
    fn an_accepted_reply_is_stored_and_renewed_once_a_minute() {
        let mut runtime = augmenting();
        let request = observe_once(&mut runtime, 1000, Ok(("8.8.4.4:51820", RELAY)))
            .expect("a request is sent");
        assert_eq!(
            request,
            encode_observed_address_request(&SESSION, &NONCE).to_vec()
        );
        assert_eq!(runtime.stats.requests_sent, 1);
        assert_eq!(runtime.stats.accepted, 1);
        assert_eq!(
            runtime.advertisement(1000, 51820).candidates,
            vec![addr("8.8.4.4:51820")]
        );
        // Not due again until the interval has passed.
        assert_eq!(
            observe_once(
                &mut runtime,
                1000 + REQUEST_INTERVAL_SECS - 1,
                Ok(("8.8.4.4:51820", RELAY))
            ),
            None
        );
        assert!(
            observe_once(
                &mut runtime,
                1000 + REQUEST_INTERVAL_SECS,
                Ok(("8.8.4.4:40000", RELAY))
            )
            .is_some()
        );
        assert_eq!(
            runtime
                .advertisement(1000 + REQUEST_INTERVAL_SECS, 51820)
                .candidates,
            vec![addr("8.8.4.4:40000")],
            "the newest observation replaces the older one"
        );
        assert!(
            runtime
                .status_token(1060, 51820)
                .contains("observations=1 advertised=1")
        );
    }

    #[test]
    fn a_relay_that_does_not_answer_is_left_alone_for_the_backoff() {
        let mut runtime = augmenting();
        assert!(observe_once(&mut runtime, 1000, Err(())).is_some());
        assert_eq!(runtime.stats.no_answer, 1);
        assert_eq!(
            observe_once(&mut runtime, 1000 + NO_ANSWER_BACKOFF_SECS - 1, Err(())),
            None
        );
        assert!(observe_once(&mut runtime, 1000 + NO_ANSWER_BACKOFF_SECS, Err(())).is_some());
        assert_eq!(runtime.stats.requests_sent, 2);
        assert!(runtime.advertisement(2000, 51820).candidates.is_empty());
    }

    #[test]
    fn refused_replies_are_counted_by_reason_and_store_nothing() {
        let mut runtime = augmenting();
        // From another host than the relay asked.
        observe_once(
            &mut runtime,
            1000,
            Ok(("8.8.4.4:51820", "198.51.100.9:7000")),
        );
        assert_eq!(runtime.stats.refused_not_from_relay, 1);
        // A private address.
        observe_once(&mut runtime, 2000, Ok(("10.1.2.3:51820", RELAY)));
        assert_eq!(runtime.stats.refused_not_public, 1);
        // The relay's own address.
        observe_once(&mut runtime, 3000, Ok(("198.51.100.1:51820", RELAY)));
        assert_eq!(runtime.stats.refused_relay_address, 1);
        assert_eq!(runtime.stats.accepted, 0);
        assert!(runtime.advertisement(3000, 51820).candidates.is_empty());
        // The relay is not in the verified fleet (the fleet passed is empty).
        let mut sent = false;
        runtime.observe(
            addr(RELAY),
            (SESSION, NONCE),
            4000,
            &[],
            |_, _, _| {
                sent = true;
                Ok((reply(SESSION, NONCE, "8.8.4.4:51820"), addr(RELAY)))
            },
            public,
        );
        assert!(sent);
        assert_eq!(runtime.stats.refused_relay_not_in_fleet, 1);
    }

    /// Design review M-4: a reply that shows a mesh address means the
    /// request reached the relay through the tunnel. It is refused, and the
    /// relay is remembered as reached through the tunnel until a reply
    /// over the public path arrives.
    #[test]
    fn a_mesh_address_is_refused_and_recorded_as_the_tunnel_path() {
        let mut runtime = augmenting();
        observe_once(&mut runtime, 1000, Ok(("100.95.3.4:51820", RELAY)));
        assert_eq!(runtime.stats.refused_mesh_address, 1);
        assert!(
            runtime
                .status_token(1000, 51820)
                .contains("tunnel_path_relays=1")
        );
        assert!(runtime.advertisement(1000, 51820).candidates.is_empty());
        observe_once(&mut runtime, 1060, Ok(("8.8.4.4:51820", RELAY)));
        assert!(
            runtime
                .status_token(1060, 51820)
                .contains("tunnel_path_relays=0")
        );
    }

    /// The pacing pinned as BEHAVIOUR on a fixed injected clock: the two
    /// boundaries below are literal seconds, never derived from the
    /// constants, so changing a constant without changing the behaviour
    /// fails here instead of moving with the test.
    #[test]
    fn a_second_request_inside_sixty_seconds_is_not_sent_one_at_sixty_seconds_is() {
        let mut runtime = augmenting();
        assert!(observe_once(&mut runtime, 1000, Ok(("8.8.4.4:51820", RELAY))).is_some());
        // Literal second 59 after the first request: still inside the minute.
        assert_eq!(
            observe_once(&mut runtime, 1059, Ok(("8.8.4.4:51820", RELAY))),
            None
        );
        // Literal second 60: due again.
        assert!(observe_once(&mut runtime, 1060, Ok(("8.8.4.4:40000", RELAY))).is_some());
    }

    #[test]
    fn after_a_no_answer_the_relay_is_left_alone_for_ten_minutes() {
        let mut runtime = augmenting();
        assert!(observe_once(&mut runtime, 1000, Err(())).is_some());
        // Literal second 599 after the unanswered attempt: still backed off.
        assert_eq!(observe_once(&mut runtime, 1599, Err(())), None);
        // Literal second 600: asked again.
        assert!(observe_once(&mut runtime, 1600, Err(())).is_some());
        assert_eq!(runtime.stats.requests_sent, 2);
    }

    /// One `tick` past the TTL, with no other call, removes the expired
    /// entry from the store (not only from the reads, which ignore stale
    /// entries anyway). Pins that the tick really calls `expire`.
    #[test]
    fn a_tick_expires_an_observation_past_its_ttl() {
        let mut runtime = augmenting();
        runtime.record_for_test(addr(RELAY), addr("8.8.4.4:51820"), 1000);
        assert_eq!(runtime.stored_len_for_test(), 1);
        runtime.tick(1000 + OBSERVATION_TTL_SECS, &[addr(RELAY)]);
        assert_eq!(
            runtime.stored_len_for_test(),
            0,
            "one tick past the TTL must remove the entry"
        );
    }

    /// Augment on but inert is fail-visible: one line per reason and per
    /// later change, nothing when armed, nothing at all when off. The
    /// reason is returned (and remembered) without any address.
    #[test]
    fn augment_on_but_inert_is_reported_once_per_reason_and_armed_reports_nothing() {
        let mut runtime = ObservedAddressRuntime::with_mode(PeerRendezvousMode::Augment);
        // No verified fleet bundle: inert for that reason.
        assert_eq!(
            runtime.inert_reason(false),
            Some("no_verified_relay_fleet_bundle")
        );
        assert!(
            runtime.report_inert_status_if_changed(false),
            "the first inert reason is reported"
        );
        assert!(
            !runtime.report_inert_status_if_changed(false),
            "the same reason is not reported again"
        );
        // A fleet arrives, but no mesh range from a verified assignment:
        // still inert, for the other reason, reported once.
        assert_eq!(
            runtime.inert_reason(true),
            Some("no_mesh_range_from_a_verified_assignment")
        );
        assert!(
            runtime.report_inert_status_if_changed(true),
            "the new reason is reported"
        );
        assert!(!runtime.report_inert_status_if_changed(true));
        // The verified assignment's mesh range arrives: armed, silent —
        // and the memory clears so a later regression is reported again.
        runtime.note_verified_mesh_cidr("100.64.0.0/10");
        assert_eq!(runtime.inert_reason(true), None);
        assert!(!runtime.report_inert_status_if_changed(true));
        runtime.note_verified_mesh_cidr("");
        assert_eq!(
            runtime.inert_reason(true),
            Some("no_mesh_range_from_a_verified_assignment")
        );
        assert!(
            runtime.report_inert_status_if_changed(true),
            "the regression to inert is reported"
        );
        // With the setting off: silent whatever is missing, no reasons.
        let mut off = ObservedAddressRuntime::with_mode(PeerRendezvousMode::Off);
        assert_eq!(off.inert_reason(false), None);
        assert_eq!(off.inert_reason(true), None);
        assert!(!off.report_inert_status_if_changed(false));
        assert!(!off.report_inert_status_if_changed(true));
    }

    #[test]
    fn an_observation_ends_with_its_relay_and_with_its_time() {
        let mut runtime = augmenting();
        observe_once(&mut runtime, 1000, Ok(("8.8.4.4:51820", RELAY)));
        assert_eq!(runtime.store.live_count(1000), 1);
        // The relay left the verified fleet.
        runtime.tick(1001, &[addr("198.51.100.2:7000")]);
        assert_eq!(runtime.store.live_count(1001), 0);
        assert!(runtime.next_request_unix.is_empty());
        // Time: no renewal for two minutes.
        observe_once(&mut runtime, 2000, Ok(("8.8.4.4:51820", RELAY)));
        assert_eq!(runtime.advertisement(2119, 51820).candidates.len(), 1);
        assert!(runtime.advertisement(2120, 51820).candidates.is_empty());
        // A refused reply does not renew an earlier observation.
        observe_once(&mut runtime, 3000, Ok(("8.8.4.4:51820", RELAY)));
        observe_once(&mut runtime, 3060, Ok(("10.1.2.3:51820", RELAY)));
        assert_eq!(runtime.advertisement(3119, 51820).candidates.len(), 1);
        assert!(runtime.advertisement(3120, 51820).candidates.is_empty());
    }
}
