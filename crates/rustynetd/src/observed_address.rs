//! The node's side of the relay observed-address pair: the request, the
//! rules a reply must pass before it counts as an observation of this
//! node's own public address, the short-lived store, and what the node may
//! advertise from it.
//!
//! Everything here is pure (no socket, no clock, no file): the daemon
//! supplies the inputs and acts on the results. Design:
//! `udp-rendezvous-design-v0.2-2026-11-16.md` (kept in the suite's charter
//! under `charter/design/`, outside this repository), joint J1,
//! rules V1 to V6, with findings M-1 and L-3 of its review.
//!
//! Trust: the reply is unsigned input from an operator-owned relay to this
//! node about this node. It never leaves the node except as the node's own
//! claim in its own signed bundle. So a hostile relay, or someone on the
//! path to it, can at most make this node advertise a wrong address for
//! itself; nobody can make it advertise anything for another node.
//!
//! The wire format is the relay's (`rustynet-relay/src/observed_address.rs`).
//! The two crates do not share code, so both pin the same byte vectors.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const RELAY_OBSERVED_ADDR_REQUEST_MSG_TYPE: u8 = 0x0b;
pub const RELAY_OBSERVED_ADDR_REPLY_MSG_TYPE: u8 = 0x0c;
pub const OBSERVED_ADDR_REQUEST_LEN: usize = 33;
const REPLY_V4_LEN: usize = 40;
const REPLY_V6_LEN: usize = 52;

/// V6: an observation is used for this long after it was received and is
/// renewed only by a new request and reply. A peer may go on using the
/// bundle that carried it for the gossip freshness window (300 s) after
/// that, so an address can stay in use about seven minutes after the relay
/// last confirmed it.
pub const OBSERVATION_TTL_SECS: u64 = 120;
/// V5: observations are kept from at most this many relays (the two most
/// recently heard), one per relay.
pub const MAX_OBSERVING_RELAYS: usize = 2;

/// The setting. `Off` is the default and must leave every candidate list,
/// every probe and every minted bundle exactly as without this feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PeerRendezvousMode {
    #[default]
    Off,
    Augment,
}

impl PeerRendezvousMode {
    /// Parse the configured value. An unknown value is an error, never a
    /// silent `Off` or a silent `Augment`.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim() {
            "off" => Ok(Self::Off),
            "augment" => Ok(Self::Augment),
            other => Err(format!(
                "peer rendezvous mode must be \"off\" or \"augment\", got {other:?}"
            )),
        }
    }
}

pub fn encode_observed_address_request(
    session_id: &[u8; 16],
    client_nonce: &[u8; 16],
) -> [u8; OBSERVED_ADDR_REQUEST_LEN] {
    let mut out = [0u8; OBSERVED_ADDR_REQUEST_LEN];
    out[0] = RELAY_OBSERVED_ADDR_REQUEST_MSG_TYPE;
    out[1..17].copy_from_slice(session_id);
    out[17..33].copy_from_slice(client_nonce);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedAddressReply {
    pub session_id: [u8; 16],
    pub client_nonce: [u8; 16],
    pub observed: SocketAddr,
}

/// Parse a reply. `None` for anything but one of the two exact frames, for
/// a zero port, and for an IPv6 frame that carries an IPv4 address in
/// either embedded spelling: IPv4-mapped (`::ffff:a.b.c.d`, which the relay
/// reports as IPv4) or the deprecated IPv4-compatible form (`::a.b.c.d`).
/// A second spelling of an address must not get past the address rules:
/// `::203.0.113.7` is, to every "is it public" test, an unremarkable IPv6
/// address.
pub fn parse_observed_address_reply(data: &[u8]) -> Option<ObservedAddressReply> {
    if data.first().copied() != Some(RELAY_OBSERVED_ADDR_REPLY_MSG_TYPE) {
        return None;
    }
    let session_id: [u8; 16] = data.get(1..17)?.try_into().ok()?;
    let client_nonce: [u8; 16] = data.get(17..33)?.try_into().ok()?;
    let (ip, port_at) = match (data.get(33).copied()?, data.len()) {
        (4, REPLY_V4_LEN) => {
            let octets: [u8; 4] = data.get(34..38)?.try_into().ok()?;
            (IpAddr::V4(Ipv4Addr::from(octets)), 38)
        }
        (6, REPLY_V6_LEN) => {
            let octets: [u8; 16] = data.get(34..50)?.try_into().ok()?;
            let v6 = Ipv6Addr::from(octets);
            // `to_ipv4` is `Some` for both embedded forms (and for `::` and
            // `::1`, which are never an observation either).
            if v6.to_ipv4().is_some() {
                return None;
            }
            (IpAddr::V6(v6), 50)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(data.get(port_at..port_at + 2)?.try_into().ok()?);
    if port == 0 {
        return None;
    }
    Some(ObservedAddressReply {
        session_id,
        client_nonce,
        observed: SocketAddr::new(ip, port),
    })
}

/// An address range, as `address/prefix_len`, held in canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressRange {
    network: IpAddr,
    prefix_len: u8,
}

impl AddressRange {
    /// `None` for a prefix longer than the address. A range written as an
    /// IPv4-mapped IPv6 net (`::ffff:a.b.c.d/N`) is the IPv4 range
    /// `a.b.c.d/(N-96)`; with `N` below 96 it is not an IPv4 range at all and
    /// is refused, because kept as IPv6 it would silently match nothing
    /// (every address is compared in canonical form).
    pub fn new(network: IpAddr, prefix_len: u8) -> Option<Self> {
        match network {
            IpAddr::V4(_) => (prefix_len <= 32).then_some(Self {
                network,
                prefix_len,
            }),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => (96..=128).contains(&prefix_len).then(|| Self {
                    network: IpAddr::V4(v4),
                    prefix_len: prefix_len - 96,
                }),
                None => (prefix_len <= 128).then_some(Self {
                    network,
                    prefix_len,
                }),
            },
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        fn bits(ip: IpAddr) -> (u128, u8) {
            match ip {
                IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
                IpAddr::V6(v6) => (u128::from(v6), 128),
            }
        }
        let ((network, width), (candidate, candidate_width)) = (bits(self.network), bits(ip));
        if width != candidate_width || self.prefix_len > width {
            return false;
        }
        if self.prefix_len == 0 {
            return true;
        }
        let shift = u32::from(width - self.prefix_len);
        (network >> shift) == (candidate >> shift)
    }
}

/// What the daemon knows when a reply arrives.
pub struct ObservationContext<'a> {
    /// The relay endpoint the request was sent to.
    pub request_sent_to: SocketAddr,
    /// The source of the reply datagram.
    pub reply_from: SocketAddr,
    /// Endpoints of the ENABLED relays in the currently verified signed
    /// relay fleet. Empty when no fleet is verified.
    pub fleet_relay_endpoints: &'a [SocketAddr],
    /// This node's live session with that relay, and the nonce of the
    /// request this reply answers.
    pub session_id: [u8; 16],
    pub client_nonce: [u8; 16],
    /// True only when the request left through the WireGuard socket (the
    /// authoritative round trip), so the mapping seen is the mapping of the
    /// socket that will punch.
    pub sent_from_wireguard_socket: bool,
    /// The mesh's overlay ranges, taken from the signed assignment or
    /// membership state, NOT from this node's own prefix (review M-1). A
    /// request that travelled through the tunnel shows a mesh address, also
    /// on a mesh whose overlay range is public address space.
    pub mesh_ranges: &'a [AddressRange],
    /// Ranges an attested lab run allows although they are not public
    /// (owner decision 3, 2026-11-16). Empty in every product run; the
    /// daemon fills it only under the explicit lab flag and records that.
    pub lab_allowed_ranges: &'a [AddressRange],
}

/// Why a reply did not become an observation. Counted, never "used anyway".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationRefusal {
    Malformed,
    /// V1: the reply did not come from the address the request went to.
    NotFromTheRelayAsked,
    /// V1: that address is not an enabled relay of the verified fleet.
    RelayNotInVerifiedFleet,
    /// V2.
    SessionMismatch,
    NonceMismatch,
    /// V3.
    NotSentFromWireguardSocket,
    /// V4.
    MeshAddress,
    RelayAddress,
    NotAPublicAddress,
}

/// Rules V1 to V4 for one reply. `reflexive_class_ok` is the daemon's
/// existing rule for a reflexive candidate address
/// (`validate_traversal_candidate_ip`); it is consulted last and only for
/// an address outside the lab allowance.
pub fn accept_observation(
    reply: &[u8],
    ctx: &ObservationContext<'_>,
    reflexive_class_ok: impl FnOnce(IpAddr) -> bool,
) -> Result<SocketAddr, ObservationRefusal> {
    let parsed = parse_observed_address_reply(reply).ok_or(ObservationRefusal::Malformed)?;
    if ctx.reply_from != ctx.request_sent_to {
        return Err(ObservationRefusal::NotFromTheRelayAsked);
    }
    if !ctx.fleet_relay_endpoints.contains(&ctx.request_sent_to) {
        return Err(ObservationRefusal::RelayNotInVerifiedFleet);
    }
    if parsed.session_id != ctx.session_id {
        return Err(ObservationRefusal::SessionMismatch);
    }
    if parsed.client_nonce != ctx.client_nonce {
        return Err(ObservationRefusal::NonceMismatch);
    }
    if !ctx.sent_from_wireguard_socket {
        return Err(ObservationRefusal::NotSentFromWireguardSocket);
    }
    let ip = parsed.observed.ip();
    if ctx.mesh_ranges.iter().any(|range| range.contains(ip)) {
        return Err(ObservationRefusal::MeshAddress);
    }
    if ctx
        .fleet_relay_endpoints
        .iter()
        .any(|relay| relay.ip() == ip)
    {
        return Err(ObservationRefusal::RelayAddress);
    }
    // Never an observation, lab or not. Reserved IPv4 space (240.0.0.0/4)
    // is refused here as well as by the daemon's reflexive rule, so that a
    // lab allowance (which stands in for that rule) cannot admit it.
    let reserved_v4 = matches!(ip, IpAddr::V4(v4) if v4.octets()[0] >= 240);
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || reserved_v4 {
        return Err(ObservationRefusal::NotAPublicAddress);
    }
    let lab_allowed = ctx
        .lab_allowed_ranges
        .iter()
        .any(|range| range.contains(ip));
    if !lab_allowed && !reflexive_class_ok(ip) {
        return Err(ObservationRefusal::NotAPublicAddress);
    }
    Ok(parsed.observed)
}

/// What the live observations say about this node's NAT. Local, advisory,
/// in memory only, recomputed from live observations each time: it is gone
/// when they expire and never enters a signed record. It decides only
/// whether the node advertises a reflexive candidate, never whether the
/// node probes a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingLabel {
    /// No live observation, or one whose port is not the local port.
    Unknown,
    /// One relay, and the port it saw is the local WireGuard port.
    PortPreserved,
    /// Two relays saw the same address and port.
    EndpointIndependent,
    /// Two relays saw different tuples: the mapping depends on the
    /// destination, so neither tuple is what a peer would see.
    PerDestination,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    /// The reflexive candidates the node may state as its own (0 or 1).
    pub candidates: Vec<SocketAddr>,
    pub label: MappingLabel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Observation {
    relay: SocketAddr,
    observed: SocketAddr,
    received_unix: u64,
}

/// V5 and V6: at most one observation per relay, from at most
/// [`MAX_OBSERVING_RELAYS`] relays, each used for [`OBSERVATION_TTL_SECS`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ObservationStore {
    entries: Vec<Observation>,
}

impl ObservationStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn is_live(entry: &Observation, now_unix: u64) -> bool {
        // An observation dated in the future (the clock went back) is not
        // live: it could otherwise outlive its time-to-live.
        entry.received_unix <= now_unix && now_unix - entry.received_unix < OBSERVATION_TTL_SECS
    }

    /// Record an accepted observation. The newest per relay wins; with a
    /// relay beyond the cap, the relay heard from longest ago is dropped.
    pub fn record(&mut self, relay: SocketAddr, observed: SocketAddr, now_unix: u64) {
        self.entries.retain(|entry| entry.relay != relay);
        self.entries.push(Observation {
            relay,
            observed,
            received_unix: now_unix,
        });
        while self.entries.len() > MAX_OBSERVING_RELAYS {
            let oldest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.received_unix)
                .map(|(index, _)| index);
            match oldest {
                Some(index) => {
                    self.entries.remove(index);
                }
                None => break,
            }
        }
    }

    /// The session with `relay` ended.
    pub fn drop_relay(&mut self, relay: SocketAddr) {
        self.entries.retain(|entry| entry.relay != relay);
    }

    /// The verified fleet changed: keep only observations from relays that
    /// are still enabled members of it. Pass an empty slice when the fleet
    /// bundle failed verification.
    pub fn retain_fleet(&mut self, fleet_relay_endpoints: &[SocketAddr]) {
        self.entries
            .retain(|entry| fleet_relay_endpoints.contains(&entry.relay));
    }

    /// Drop what has expired. Reads below ignore expired entries anyway;
    /// this keeps the store from holding them.
    pub fn expire(&mut self, now_unix: u64) {
        self.entries.retain(|entry| Self::is_live(entry, now_unix));
    }

    /// How many entries the store holds, live or stale. Test-only: the
    /// reads ignore stale entries, so this is how a test sees that
    /// [`Self::expire`] really removed one instead of only hiding it.
    #[cfg(test)]
    pub fn stored_len_for_test(&self) -> usize {
        self.entries.len()
    }

    /// The observed address `relay`'s entry holds, if any — live or stale.
    /// Test-only: the advertisement read cannot address one relay's entry,
    /// so this is how a test reads the store directly (how a test sees that
    /// a drop removed exactly that relay's entry, and no other).
    #[cfg(test)]
    pub fn stored_observation_for_test(&self, relay: SocketAddr) -> Option<SocketAddr> {
        self.entries
            .iter()
            .find(|entry| entry.relay == relay)
            .map(|entry| entry.observed)
    }

    pub fn live_count(&self, now_unix: u64) -> usize {
        self.entries
            .iter()
            .filter(|entry| Self::is_live(entry, now_unix))
            .count()
    }

    /// What the node may advertise now, and why.
    pub fn advertisement(&self, now_unix: u64, local_wireguard_port: u16) -> Advertisement {
        let live: Vec<&Observation> = self
            .entries
            .iter()
            .filter(|entry| Self::is_live(entry, now_unix))
            .collect();
        match live.as_slice() {
            [] => Advertisement {
                candidates: Vec::new(),
                label: MappingLabel::Unknown,
            },
            // One relay cannot show whether the mapping depends on the
            // destination. A kept port is strong evidence that it does not.
            // Without it the tuple is still advertised: it may be right,
            // and a wrong one costs a peer a few paced handshake starts.
            [only] => Advertisement {
                candidates: vec![only.observed],
                label: if only.observed.port() == local_wireguard_port {
                    MappingLabel::PortPreserved
                } else {
                    MappingLabel::Unknown
                },
            },
            [first, rest @ ..] => {
                if rest.iter().all(|entry| entry.observed == first.observed) {
                    Advertisement {
                        candidates: vec![first.observed],
                        label: MappingLabel::EndpointIndependent,
                    }
                } else {
                    Advertisement {
                        candidates: Vec::new(),
                        label: MappingLabel::PerDestination,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: [u8; 16] = [0x11; 16];
    const NONCE: [u8; 16] = [0x22; 16];

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("socket address")
    }

    fn range(text: &str) -> AddressRange {
        let (network, prefix) = text.split_once('/').expect("a/b");
        AddressRange::new(
            network.parse().expect("ip"),
            prefix.parse().expect("prefix"),
        )
        .expect("a valid range")
    }

    fn reply(session: [u8; 16], nonce: [u8; 16], observed: &str) -> Vec<u8> {
        let observed = addr(observed);
        let mut out = vec![RELAY_OBSERVED_ADDR_REPLY_MSG_TYPE];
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

    const RELAY_A: &str = "198.51.100.1:7000";
    const RELAY_B: &str = "198.51.100.2:7000";

    fn fleet() -> Vec<SocketAddr> {
        vec![addr(RELAY_A), addr(RELAY_B)]
    }

    fn mesh() -> Vec<AddressRange> {
        vec![range("100.64.0.0/10")]
    }

    fn context<'a>(
        fleet: &'a [SocketAddr],
        mesh: &'a [AddressRange],
        lab: &'a [AddressRange],
    ) -> ObservationContext<'a> {
        ObservationContext {
            request_sent_to: addr(RELAY_A),
            reply_from: addr(RELAY_A),
            fleet_relay_endpoints: fleet,
            session_id: SESSION,
            client_nonce: NONCE,
            sent_from_wireguard_socket: true,
            mesh_ranges: mesh,
            lab_allowed_ranges: lab,
        }
    }

    /// The daemon's reflexive rule, modelled: documentation ranges count as
    /// public here; private, shared and benchmark ranges do not.
    fn public(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                !(v4.is_private()
                    || v4.is_link_local()
                    || (o[0] == 100 && (64..128).contains(&o[1]))
                    || (o[0] == 198 && (18..20).contains(&o[1])))
            }
            IpAddr::V6(v6) => {
                (v6.segments()[0] & 0xfe00) != 0xfc00 && (v6.segments()[0] & 0xffc0) != 0xfe80
            }
        }
    }

    #[test]
    fn the_wire_format_is_pinned_byte_for_byte() {
        // The same vectors as in the relay crate's test of the same name.
        let request = encode_observed_address_request(&SESSION, &NONCE);
        let mut expected = vec![0x0b];
        expected.extend_from_slice(&SESSION);
        expected.extend_from_slice(&NONCE);
        assert_eq!(request.as_slice(), expected.as_slice());

        let mut v4 = vec![0x0c];
        v4.extend_from_slice(&SESSION);
        v4.extend_from_slice(&NONCE);
        v4.extend_from_slice(&[4, 203, 0, 113, 7, 0xca, 0x6c]);
        assert_eq!(
            parse_observed_address_reply(&v4),
            Some(ObservedAddressReply {
                session_id: SESSION,
                client_nonce: NONCE,
                observed: addr("203.0.113.7:51820"),
            })
        );
        let v6 = reply(SESSION, NONCE, "[2001:db8::7]:40000");
        assert_eq!(v6.len(), 52);
        assert_eq!(
            parse_observed_address_reply(&v6).map(|parsed| parsed.observed),
            Some(addr("[2001:db8::7]:40000"))
        );
    }

    #[test]
    fn only_the_two_exact_reply_frames_parse() {
        let good = reply(SESSION, NONCE, "203.0.113.7:51820");
        for cut in [0, 1, 33, 34, 39] {
            assert_eq!(
                parse_observed_address_reply(&good[..cut]),
                None,
                "cut {cut}"
            );
        }
        let mut long = good.clone();
        long.push(0);
        assert_eq!(parse_observed_address_reply(&long), None);
        let mut wrong_type = good.clone();
        wrong_type[0] = RELAY_OBSERVED_ADDR_REQUEST_MSG_TYPE;
        assert_eq!(parse_observed_address_reply(&wrong_type), None);
        // A family byte that does not match the frame length.
        let mut wrong_family = good.clone();
        wrong_family[33] = 6;
        assert_eq!(parse_observed_address_reply(&wrong_family), None);
        let mut v6 = reply(SESSION, NONCE, "[2001:db8::7]:40000");
        v6[33] = 4;
        assert_eq!(parse_observed_address_reply(&v6), None);
        v6[33] = 9;
        assert_eq!(parse_observed_address_reply(&v6), None);
        // Port zero, and an IPv4 address spelled as IPv6.
        assert_eq!(
            parse_observed_address_reply(&reply(SESSION, NONCE, "203.0.113.7:0")),
            None
        );
        assert_eq!(
            parse_observed_address_reply(&reply(SESSION, NONCE, "[::ffff:203.0.113.7]:51820")),
            None
        );
    }

    #[test]
    fn an_address_range_contains_exactly_its_addresses() {
        let cgnat = range("100.64.0.0/10");
        assert!(cgnat.contains("100.64.0.1".parse().expect("ip")));
        assert!(cgnat.contains("100.127.255.255".parse().expect("ip")));
        assert!(!cgnat.contains("100.128.0.0".parse().expect("ip")));
        assert!(!cgnat.contains("100.63.255.255".parse().expect("ip")));
        // The IPv4-mapped spelling of an address in the range is in the range.
        assert!(cgnat.contains("::ffff:100.64.0.1".parse().expect("ip")));
        let v6 = range("fd00:1234::/32");
        assert!(v6.contains("fd00:1234:ffff::1".parse().expect("ip")));
        assert!(!v6.contains("fd00:1235::1".parse().expect("ip")));
        assert!(!v6.contains("10.0.0.1".parse().expect("ip")));
        assert!(range("0.0.0.0/0").contains("8.8.8.8".parse().expect("ip")));
        assert!(!range("0.0.0.0/0").contains("::1".parse().expect("ip")));
        assert!(range("203.0.113.7/32").contains("203.0.113.7".parse().expect("ip")));
        assert!(!range("203.0.113.7/32").contains("203.0.113.6".parse().expect("ip")));
        // A prefix longer than the address is not a range.
        assert_eq!(
            AddressRange::new("203.0.113.7".parse().expect("ip"), 33),
            None
        );
        assert_eq!(AddressRange::new("fd00::".parse().expect("ip"), 129), None);
    }

    /// A range written as an IPv4-mapped IPv6 net is the IPv4 range it
    /// means, and an address is matched whichever way it is spelled. Kept as
    /// written, such a range would match nothing, and a mesh range that
    /// matches nothing is the hole rule V4 exists to close.
    #[test]
    fn a_range_spelled_as_ipv4_mapped_ipv6_is_the_ipv4_range() {
        let mapped = range("::ffff:100.64.0.0/106");
        assert_eq!(mapped, range("100.64.0.0/10"));
        assert!(mapped.contains("100.95.3.4".parse().expect("ip")));
        assert!(mapped.contains("::ffff:100.95.3.4".parse().expect("ip")));
        assert!(!mapped.contains("100.128.0.1".parse().expect("ip")));
        assert!(range("100.64.0.0/10").contains("::ffff:100.95.3.4".parse().expect("ip")));
        assert_eq!(range("::ffff:203.0.113.7/128"), range("203.0.113.7/32"));
        // Shorter than the mapped prefix: not an IPv4 range, refused.
        for prefix in [0u8, 64, 95] {
            assert_eq!(
                AddressRange::new("::ffff:100.64.0.0".parse().expect("ip"), prefix),
                None,
                "/{prefix}"
            );
        }
        // As a mesh range it refuses the observation it is there to refuse.
        let fleet = fleet();
        let mesh = [range("::ffff:100.64.0.0/106")];
        assert_eq!(
            accept_observation(
                &reply(SESSION, NONCE, "100.95.3.4:51820"),
                &context(&fleet, &mesh, &[]),
                |_| true
            ),
            Err(ObservationRefusal::MeshAddress)
        );
    }

    /// An IPv4 address spelled as IPv4-compatible IPv6 (`::a.b.c.d`) is not
    /// a reply, whatever the address rules would have said about it.
    #[test]
    fn an_ipv4_compatible_ipv6_address_is_not_a_reply() {
        let (fleet, mesh) = (fleet(), mesh());
        for spelled in [
            "[::203.0.113.7]:51820",
            "[::8.8.8.8]:51820",
            "[::10.1.2.3]:51820",
        ] {
            let bytes = reply(SESSION, NONCE, spelled);
            assert_eq!(bytes.len(), 52);
            assert_eq!(parse_observed_address_reply(&bytes), None, "{spelled}");
            assert_eq!(
                accept_observation(&bytes, &context(&fleet, &mesh, &[]), |_| true),
                Err(ObservationRefusal::Malformed),
                "{spelled}"
            );
        }
        // A real IPv6 address still parses.
        assert!(
            parse_observed_address_reply(&reply(SESSION, NONCE, "[2602:fc::1]:51820")).is_some()
        );
    }

    /// Reserved IPv4 space is never an observation, even when the rule
    /// passed in would accept it and even inside a lab allowance.
    #[test]
    fn reserved_ipv4_space_is_never_an_observation() {
        let (fleet, mesh) = (fleet(), mesh());
        let lab = [range("240.0.0.0/4")];
        for reserved in [
            "240.0.0.1:51820",
            "250.1.2.3:51820",
            "255.255.255.254:51820",
        ] {
            assert_eq!(
                accept_observation(
                    &reply(SESSION, NONCE, reserved),
                    &context(&fleet, &mesh, &lab),
                    |_| true
                ),
                Err(ObservationRefusal::NotAPublicAddress),
                "{reserved}"
            );
        }
        assert_eq!(
            accept_observation(
                &reply(SESSION, NONCE, "239.255.255.255:51820"),
                &context(&fleet, &mesh, &[]),
                |_| true
            ),
            Err(ObservationRefusal::NotAPublicAddress),
            "multicast"
        );
        assert!(
            accept_observation(
                &reply(SESSION, NONCE, "223.255.255.1:51820"),
                &context(&fleet, &mesh, &[]),
                |_| true
            )
            .is_ok()
        );
    }

    #[test]
    fn a_reply_that_passes_every_rule_is_the_observation() {
        let (fleet, mesh) = (fleet(), mesh());
        assert_eq!(
            accept_observation(
                &reply(SESSION, NONCE, "203.0.113.7:51820"),
                &context(&fleet, &mesh, &[]),
                public
            ),
            Ok(addr("203.0.113.7:51820"))
        );
    }

    #[test]
    fn each_rule_refuses_on_its_own() {
        let (fleet, mesh) = (fleet(), mesh());
        let good = reply(SESSION, NONCE, "203.0.113.7:51820");
        let check = |edit: &dyn Fn(&mut ObservationContext<'_>), bytes: &[u8], expected| {
            let mut ctx = context(&fleet, &mesh, &[]);
            edit(&mut ctx);
            assert_eq!(
                accept_observation(bytes, &ctx, public),
                Err(expected),
                "{expected:?}"
            );
        };
        check(&|_| {}, &good[..39], ObservationRefusal::Malformed);
        // `::1` carries an "IPv4 address" (0.0.0.1) in the compatible form.
        check(
            &|_| {},
            &reply(SESSION, NONCE, "[::1]:51820"),
            ObservationRefusal::Malformed,
        );
        // V1: another host answers, or the same host from another port.
        check(
            &|ctx| ctx.reply_from = addr("198.51.100.9:7000"),
            &good,
            ObservationRefusal::NotFromTheRelayAsked,
        );
        check(
            &|ctx| ctx.reply_from = addr("198.51.100.1:7001"),
            &good,
            ObservationRefusal::NotFromTheRelayAsked,
        );
        // V1: the relay is not (or no longer) in the verified fleet.
        check(
            &|ctx| ctx.fleet_relay_endpoints = &[],
            &good,
            ObservationRefusal::RelayNotInVerifiedFleet,
        );
        // V2.
        check(
            &|ctx| ctx.session_id = [0x12; 16],
            &good,
            ObservationRefusal::SessionMismatch,
        );
        check(
            &|ctx| ctx.client_nonce = [0x23; 16],
            &good,
            ObservationRefusal::NonceMismatch,
        );
        // V3.
        check(
            &|ctx| ctx.sent_from_wireguard_socket = false,
            &good,
            ObservationRefusal::NotSentFromWireguardSocket,
        );
        // V4.
        check(
            &|_| {},
            &reply(SESSION, NONCE, "100.95.3.4:51820"),
            ObservationRefusal::MeshAddress,
        );
        check(
            &|_| {},
            &reply(SESSION, NONCE, "198.51.100.2:51820"),
            ObservationRefusal::RelayAddress,
        );
        for not_public in [
            "10.1.2.3:51820",
            "192.168.1.9:51820",
            "127.0.0.1:51820",
            "0.0.0.0:51820",
            "224.0.0.9:51820",
            "172.20.10.2:51820",
            "198.18.10.2:51820",
            "[fd00::1]:51820",
            "[fe80::1]:51820",
        ] {
            check(
                &|_| {},
                &reply(SESSION, NONCE, not_public),
                ObservationRefusal::NotAPublicAddress,
            );
        }
    }

    /// Review finding M-1: on a mesh whose overlay range is public address
    /// space, a request that travelled through the tunnel shows a mesh
    /// address that every "is it public" rule accepts. Only the mesh range
    /// from the signed state can refuse it, and it must cover the whole
    /// overlay, not this node's own prefix.
    #[test]
    fn a_public_looking_mesh_address_is_refused_by_the_signed_mesh_range() {
        let fleet = fleet();
        let observed = reply(SESSION, NONCE, "203.0.113.77:51820");
        assert!(public("203.0.113.77".parse().expect("ip")));
        let whole_overlay = [range("203.0.113.0/24")];
        assert_eq!(
            accept_observation(&observed, &context(&fleet, &whole_overlay, &[]), public),
            Err(ObservationRefusal::MeshAddress)
        );
        // The wrong implementation: only this node's own address as the range.
        let own_prefix_only = [range("203.0.113.5/32")];
        assert_eq!(
            accept_observation(&observed, &context(&fleet, &own_prefix_only, &[]), public),
            Ok(addr("203.0.113.77:51820")),
            "this is the hole: the caller must pass the overlay range, not its own prefix"
        );
    }

    #[test]
    fn the_lab_allowance_admits_only_its_ranges_and_bypasses_no_other_rule() {
        let (fleet, mesh) = (fleet(), mesh());
        let lab = [range("172.20.0.0/16"), range("198.18.0.0/15")];
        let site = reply(SESSION, NONCE, "172.20.10.2:51820");
        assert_eq!(
            accept_observation(&site, &context(&fleet, &mesh, &[]), public),
            Err(ObservationRefusal::NotAPublicAddress)
        );
        assert_eq!(
            accept_observation(&site, &context(&fleet, &mesh, &lab), public),
            Ok(addr("172.20.10.2:51820"))
        );
        // Outside the allowance the normal rule still decides.
        assert_eq!(
            accept_observation(
                &reply(SESSION, NONCE, "10.1.2.3:51820"),
                &context(&fleet, &mesh, &lab),
                public
            ),
            Err(ObservationRefusal::NotAPublicAddress)
        );
        // Inside it, the mesh, relay and never-valid rules still apply.
        let lab_and_mesh = [
            range("172.20.0.0/16"),
            range("100.64.0.0/10"),
            range("127.0.0.0/8"),
        ];
        assert_eq!(
            accept_observation(
                &reply(SESSION, NONCE, "100.95.3.4:51820"),
                &context(&fleet, &mesh, &lab_and_mesh),
                public
            ),
            Err(ObservationRefusal::MeshAddress)
        );
        assert_eq!(
            accept_observation(
                &reply(SESSION, NONCE, "127.0.0.1:51820"),
                &context(&fleet, &mesh, &lab_and_mesh),
                public
            ),
            Err(ObservationRefusal::NotAPublicAddress)
        );
        let lab_fleet = vec![addr("172.20.30.4:7000")];
        let mut ctx = context(&lab_fleet, &mesh, &lab);
        ctx.request_sent_to = addr("172.20.30.4:7000");
        ctx.reply_from = addr("172.20.30.4:7000");
        assert_eq!(
            accept_observation(&reply(SESSION, NONCE, "172.20.30.4:51820"), &ctx, public),
            Err(ObservationRefusal::RelayAddress)
        );
    }

    #[test]
    fn the_setting_parses_strictly_and_defaults_to_off() {
        assert_eq!(PeerRendezvousMode::default(), PeerRendezvousMode::Off);
        assert_eq!(
            PeerRendezvousMode::parse("off"),
            Ok(PeerRendezvousMode::Off)
        );
        assert_eq!(
            PeerRendezvousMode::parse(" augment\n"),
            Ok(PeerRendezvousMode::Augment)
        );
        for bad in ["", "on", "Augment", "OFF", "1", "true", "augment,off"] {
            assert!(PeerRendezvousMode::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_store_keeps_one_observation_per_relay_from_at_most_two_relays() {
        let mut store = ObservationStore::new();
        let relay_c = addr("198.51.100.3:7000");
        store.record(addr(RELAY_A), addr("203.0.113.7:51820"), 1000);
        store.record(addr(RELAY_A), addr("203.0.113.7:40000"), 1010);
        assert_eq!(store.live_count(1010), 1);
        assert_eq!(
            store.advertisement(1010, 51820).candidates,
            vec![addr("203.0.113.7:40000")]
        );
        store.record(addr(RELAY_B), addr("203.0.113.7:40000"), 1020);
        assert_eq!(store.live_count(1020), 2);
        // A third relay displaces the one heard from longest ago (A).
        store.record(relay_c, addr("203.0.113.7:40000"), 1030);
        assert_eq!(store.live_count(1030), 2);
        store.drop_relay(addr(RELAY_B));
        store.drop_relay(relay_c);
        assert_eq!(
            store.live_count(1030),
            0,
            "relay A's entry must already be gone"
        );
    }

    #[test]
    fn an_observation_lives_for_its_time_to_live_and_no_longer() {
        let mut store = ObservationStore::new();
        store.record(addr(RELAY_A), addr("203.0.113.7:51820"), 1000);
        assert_eq!(store.live_count(1000 + OBSERVATION_TTL_SECS - 1), 1);
        assert_eq!(store.live_count(1000 + OBSERVATION_TTL_SECS), 0);
        assert!(
            store
                .advertisement(1000 + OBSERVATION_TTL_SECS, 51820)
                .candidates
                .is_empty()
        );
        // The clock went back: not live, so it cannot outlive its time.
        assert_eq!(store.live_count(999), 0);
        // A renewal starts a new life.
        store.record(addr(RELAY_A), addr("203.0.113.7:51820"), 1100);
        assert_eq!(store.live_count(1000 + OBSERVATION_TTL_SECS), 1);
        store.expire(1100 + OBSERVATION_TTL_SECS);
        assert_eq!(store, ObservationStore::new());
    }

    #[test]
    fn a_relay_that_leaves_the_fleet_takes_its_observation_with_it() {
        let mut store = ObservationStore::new();
        store.record(addr(RELAY_A), addr("203.0.113.7:51820"), 1000);
        store.record(addr(RELAY_B), addr("203.0.113.7:51820"), 1000);
        store.retain_fleet(&[addr(RELAY_B)]);
        assert_eq!(store.live_count(1000), 1);
        assert_eq!(
            store.advertisement(1000, 51820).label,
            MappingLabel::PortPreserved
        );
        // The fleet bundle failed verification: nothing is kept.
        store.retain_fleet(&[]);
        assert_eq!(store, ObservationStore::new());
    }

    #[test]
    fn what_is_advertised_follows_what_the_relays_agree_on() {
        let empty = ObservationStore::new();
        assert_eq!(
            empty.advertisement(1000, 51820),
            Advertisement {
                candidates: Vec::new(),
                label: MappingLabel::Unknown
            }
        );
        // One relay, port kept.
        let mut store = ObservationStore::new();
        store.record(addr(RELAY_A), addr("203.0.113.7:51820"), 1000);
        assert_eq!(
            store.advertisement(1000, 51820),
            Advertisement {
                candidates: vec![addr("203.0.113.7:51820")],
                label: MappingLabel::PortPreserved
            }
        );
        // One relay, port not kept: advertised, but nothing is claimed.
        assert_eq!(
            store.advertisement(1000, 51821),
            Advertisement {
                candidates: vec![addr("203.0.113.7:51820")],
                label: MappingLabel::Unknown
            }
        );
        // Two relays agree, on a port that is not the local one.
        let mut store = ObservationStore::new();
        store.record(addr(RELAY_A), addr("203.0.113.7:40000"), 1000);
        store.record(addr(RELAY_B), addr("203.0.113.7:40000"), 1005);
        assert_eq!(
            store.advertisement(1005, 51820),
            Advertisement {
                candidates: vec![addr("203.0.113.7:40000")],
                label: MappingLabel::EndpointIndependent
            }
        );
        // Two relays disagree on the port, or on the address: nothing is
        // advertised.
        for other in ["203.0.113.7:40001", "203.0.113.8:40000"] {
            let mut store = ObservationStore::new();
            store.record(addr(RELAY_A), addr("203.0.113.7:40000"), 1000);
            store.record(addr(RELAY_B), addr(other), 1005);
            assert_eq!(
                store.advertisement(1005, 40000),
                Advertisement {
                    candidates: Vec::new(),
                    label: MappingLabel::PerDestination
                },
                "{other}"
            );
            // The label lasts only as long as both observations do (L-3):
            // when the older one expires, the newer stands alone again.
            let later = 1000 + OBSERVATION_TTL_SECS;
            assert_eq!(
                store.advertisement(later, 40000).candidates,
                vec![addr(other)]
            );
            assert_ne!(
                store.advertisement(later, 40000).label,
                MappingLabel::PerDestination
            );
        }
    }
}
