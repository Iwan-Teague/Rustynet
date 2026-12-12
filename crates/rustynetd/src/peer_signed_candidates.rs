//! Which of a peer's own signed reflexive candidates may be probed (peer
//! rendezvous, joint J2 of
//! `udp-rendezvous-design-v0.2-2026-11-16.md`, kept in the suite's charter
//! under `charter/design/`, outside this repository).
//!
//! Pure: the daemon supplies what it knows and appends what comes back
//! after the centrally signed candidates. Nothing here can replace, remove
//! or reorder a central candidate, name a relay, or change the path policy.
//!
//! The input is what a peer stated about ITSELF in its own signed gossip
//! bundle, which the gossip layer has already verified (signature by the
//! member's key, sequence, freshness at accept, membership epoch). This
//! module adds the rules for USING it:
//!
//! - the peer must be Active in the verified membership now and not in the
//!   revoked set, whatever was true when the bundle was accepted;
//! - the bundle's signed timestamp must be within the freshness window of
//!   the local clock at the moment the list is built, in either direction.
//!   The gossip layer checks freshness once, at accept, and then keeps the
//!   addresses for as long as the process lives; the puncher must not
//!   inherit that. (A peer whose clock runs ahead by up to the window can
//!   so be used for up to twice the window after it signed; nothing older.)
//! - only reflexive entries are used. A host entry has port 0 on the gossip
//!   wire and says nothing about the peer's listen port, so peer-signed
//!   host candidates are not probed at all; that also settles the design
//!   review's point M-3 (a hostile member aiming probes at private
//!   addresses) in the strict direction;
//! - each address must pass the daemon's existing rule for a reflexive
//!   candidate, must not be the address of a relay (of the verified fleet or
//!   named in the peer's central bundle), and must not be one of this
//!   node's own addresses;
//! - a tuple the central list already has is not added again;
//! - at most [`MAX_PEER_SIGNED_CANDIDATES`] per peer, in the order the peer
//!   signed them.
//!
//! Every skip is counted under its reason.

use std::net::{IpAddr, SocketAddr};

/// At most this many peer-signed candidates are added for one peer.
pub const MAX_PEER_SIGNED_CANDIDATES: usize = 4;

pub struct PeerSignedInput<'a> {
    /// The endpoints of the peer's newest accepted bundle, in signed order.
    pub endpoints: &'a [SocketAddr],
    /// That bundle's signed timestamp.
    pub bundle_timestamp_unix: u64,
    pub now_unix: u64,
    /// The gossip freshness window.
    pub freshness_secs: u64,
    /// The peer is Active in the verified membership now.
    pub peer_active: bool,
    /// The peer is in the gossip layer's revoked set now.
    pub peer_revoked: bool,
    /// Addresses of relays: the verified fleet's, and any relay candidate
    /// of the peer's central bundle.
    pub relay_ips: &'a [IpAddr],
    /// This node's own interface and reflexive addresses.
    pub local_ips: &'a [IpAddr],
    /// The centrally signed direct candidates for this peer.
    pub central: &'a [SocketAddr],
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PeerSignedStats {
    pub used: u64,
    pub peer_not_active: u64,
    pub stale: u64,
    pub host_entry: u64,
    pub wrong_class: u64,
    pub relay_address: u64,
    pub own_address: u64,
    pub duplicate: u64,
    pub over_cap: u64,
}

impl PeerSignedStats {
    pub fn add(&mut self, other: &PeerSignedStats) {
        self.used += other.used;
        self.peer_not_active += other.peer_not_active;
        self.stale += other.stale;
        self.host_entry += other.host_entry;
        self.wrong_class += other.wrong_class;
        self.relay_address += other.relay_address;
        self.own_address += other.own_address;
        self.duplicate += other.duplicate;
        self.over_cap += other.over_cap;
    }
}

/// The peer-signed candidates to append for one peer, and the count of
/// what was used and skipped. `reflexive_class_ok` is the daemon's rule for
/// a reflexive candidate address.
pub fn select_peer_signed_candidates(
    input: &PeerSignedInput<'_>,
    reflexive_class_ok: impl Fn(IpAddr) -> bool,
) -> (Vec<SocketAddr>, PeerSignedStats) {
    let mut stats = PeerSignedStats::default();
    let mut accepted: Vec<SocketAddr> = Vec::new();
    if !input.peer_active || input.peer_revoked {
        stats.peer_not_active += 1;
        return (accepted, stats);
    }
    if input.now_unix.abs_diff(input.bundle_timestamp_unix) > input.freshness_secs {
        stats.stale += 1;
        return (accepted, stats);
    }
    for endpoint in input.endpoints {
        let ip = endpoint.ip().to_canonical();
        let candidate = SocketAddr::new(ip, endpoint.port());
        if candidate.port() == 0 {
            stats.host_entry += 1;
        } else if !reflexive_class_ok(ip) {
            stats.wrong_class += 1;
        } else if input
            .relay_ips
            .iter()
            .any(|relay| relay.to_canonical() == ip)
        {
            stats.relay_address += 1;
        } else if input
            .local_ips
            .iter()
            .any(|local| local.to_canonical() == ip)
        {
            stats.own_address += 1;
        } else if accepted.contains(&candidate)
            || input.central.iter().any(|central| {
                SocketAddr::new(central.ip().to_canonical(), central.port()) == candidate
            })
        {
            stats.duplicate += 1;
        } else if accepted.len() >= MAX_PEER_SIGNED_CANDIDATES {
            stats.over_cap += 1;
        } else {
            accepted.push(candidate);
            stats.used += 1;
        }
    }
    (accepted, stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("socket address")
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip address")
    }

    /// The daemon's reflexive rule, modelled: private, shared and loopback
    /// addresses are not public.
    fn public(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                !(v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || (o[0] == 100 && (64..128).contains(&o[1])))
            }
            IpAddr::V6(v6) => !v6.is_loopback() && (v6.segments()[0] & 0xfe00) != 0xfc00,
        }
    }

    fn input<'a>(endpoints: &'a [SocketAddr], central: &'a [SocketAddr]) -> PeerSignedInput<'a> {
        PeerSignedInput {
            endpoints,
            bundle_timestamp_unix: 10_000,
            now_unix: 10_050,
            freshness_secs: 300,
            peer_active: true,
            peer_revoked: false,
            relay_ips: &[],
            local_ips: &[],
            central,
        }
    }

    #[test]
    fn a_fresh_reflexive_candidate_of_an_active_peer_is_used() {
        let endpoints = [addr("8.8.4.4:40123")];
        let (accepted, stats) = select_peer_signed_candidates(&input(&endpoints, &[]), public);
        assert_eq!(accepted, vec![addr("8.8.4.4:40123")]);
        assert_eq!(
            stats,
            PeerSignedStats {
                used: 1,
                ..PeerSignedStats::default()
            }
        );
    }

    #[test]
    fn a_peer_that_is_not_active_now_contributes_nothing() {
        let endpoints = [addr("8.8.4.4:40123")];
        for (active, revoked) in [(false, false), (true, true), (false, true)] {
            let mut input = input(&endpoints, &[]);
            input.peer_active = active;
            input.peer_revoked = revoked;
            let (accepted, stats) = select_peer_signed_candidates(&input, public);
            assert!(accepted.is_empty(), "active={active} revoked={revoked}");
            assert_eq!(stats.peer_not_active, 1);
            assert_eq!(stats.used, 0);
        }
    }

    #[test]
    fn freshness_is_judged_when_the_list_is_built_in_both_directions() {
        let endpoints = [addr("8.8.4.4:40123")];
        let at = |timestamp: u64, now: u64| {
            let mut input = input(&endpoints, &[]);
            input.bundle_timestamp_unix = timestamp;
            input.now_unix = now;
            select_peer_signed_candidates(&input, public)
        };
        assert_eq!(at(10_000, 10_300).0.len(), 1, "exactly at the window");
        let (accepted, stats) = at(10_000, 10_301);
        assert!(accepted.is_empty(), "one second past the window");
        assert_eq!(stats.stale, 1);
        // A bundle dated ahead of the local clock: inside the window it is
        // used, beyond it it is not (a far-future date must not stay "fresh").
        assert_eq!(at(10_300, 10_000).0.len(), 1);
        assert!(at(10_301, 10_000).0.is_empty());
        assert!(at(u64::MAX, 10_000).0.is_empty());
        assert!(at(0, u64::MAX).0.is_empty());
    }

    #[test]
    fn each_address_rule_skips_under_its_own_reason() {
        let relay = [ip("198.51.100.1")];
        let local = [ip("9.9.9.9")];
        let central = [addr("8.8.8.8:51820")];
        let endpoints = [
            addr("8.8.4.4:0"),          // a host entry
            addr("10.1.2.3:51820"),     // not a public address
            addr("198.51.100.1:51820"), // a relay's address, any port
            addr("9.9.9.9:51820"),      // this node's own address
            addr("8.8.8.8:51820"),      // already central
            addr("1.1.1.1:40000"),
            addr("1.1.1.1:40000"), // stated twice
        ];
        let mut input = input(&endpoints, &central);
        input.relay_ips = &relay;
        input.local_ips = &local;
        let (accepted, stats) = select_peer_signed_candidates(&input, public);
        assert_eq!(accepted, vec![addr("1.1.1.1:40000")]);
        assert_eq!(
            stats,
            PeerSignedStats {
                used: 1,
                host_entry: 1,
                wrong_class: 1,
                relay_address: 1,
                own_address: 1,
                duplicate: 2,
                ..PeerSignedStats::default()
            }
        );
        // The same central address on another port is a different tuple.
        let other_port = [addr("8.8.8.8:40000")];
        let (accepted, _) =
            select_peer_signed_candidates(&self::input(&other_port, &central), public);
        assert_eq!(accepted, vec![addr("8.8.8.8:40000")]);
    }

    #[test]
    fn an_ipv4_address_spelled_as_ipv6_is_judged_as_the_ipv4_address() {
        let relay = [ip("198.51.100.1")];
        let central = [addr("8.8.8.8:51820")];
        let endpoints = [
            addr("[::ffff:10.1.2.3]:51820"),
            addr("[::ffff:198.51.100.1]:51820"),
            addr("[::ffff:8.8.8.8]:51820"),
            addr("[::ffff:1.1.1.1]:40000"),
        ];
        let mut input = input(&endpoints, &central);
        input.relay_ips = &relay;
        let (accepted, stats) = select_peer_signed_candidates(&input, public);
        assert_eq!(
            accepted,
            vec![addr("1.1.1.1:40000")],
            "stored in canonical form"
        );
        assert_eq!(
            (stats.wrong_class, stats.relay_address, stats.duplicate),
            (1, 1, 1)
        );
    }

    #[test]
    fn at_most_four_are_added_in_signed_order() {
        let endpoints: Vec<SocketAddr> =
            (1..=7).map(|n| addr(&format!("8.8.4.{n}:40000"))).collect();
        let (accepted, stats) = select_peer_signed_candidates(&input(&endpoints, &[]), public);
        assert_eq!(accepted, endpoints[..MAX_PEER_SIGNED_CANDIDATES].to_vec());
        assert_eq!(stats.used, 4);
        assert_eq!(stats.over_cap, 3);
        // Skipped entries do not use up the cap.
        let mut mixed = vec![addr("10.0.0.1:1"), addr("8.8.4.9:0")];
        mixed.extend_from_slice(&endpoints[..4]);
        let (accepted, _) = select_peer_signed_candidates(&input(&mixed, &[]), public);
        assert_eq!(accepted, endpoints[..4].to_vec());
    }

    #[test]
    fn the_counters_add_up() {
        let mut total = PeerSignedStats::default();
        let one = PeerSignedStats {
            used: 1,
            peer_not_active: 2,
            stale: 3,
            host_entry: 4,
            wrong_class: 5,
            relay_address: 6,
            own_address: 7,
            duplicate: 8,
            over_cap: 9,
        };
        total.add(&one);
        total.add(&one);
        assert_eq!(
            total,
            PeerSignedStats {
                used: 2,
                peer_not_active: 4,
                stale: 6,
                host_entry: 8,
                wrong_class: 10,
                relay_address: 12,
                own_address: 14,
                duplicate: 16,
                over_cap: 18,
            }
        );
    }
}
