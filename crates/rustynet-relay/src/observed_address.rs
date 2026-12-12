//! Observed-address request and reply: the relay tells a node which public
//! address and port that node's own packets arrive from.
//!
//! A node behind a NAT cannot see its own public mapping, and the daemon's
//! data-plane engine never learns a peer's address from the wire. The relay
//! does see it: the hello and everything after it arrive on the relay's
//! control socket from the node's data-plane socket, through the node's NAT.
//! This module lets the node ask for that tuple.
//!
//! What the relay gives away: to the holder of a live session, the source
//! address of that holder's own request packet. Nothing about any other
//! node, and nothing it did not already have to know to answer at all. The
//! relay stays blind to payload.
//!
//! Wire (all integers big endian):
//!
//! ```text
//! request: [0x0b] session_id[16] client_nonce[16]                 = 33 bytes
//! reply  : [0x0c] session_id[16] client_nonce[16] family[1] address[4|16] port[2]
//!                                                           = 40 or 52 bytes
//! ```
//!
//! `family` is 4 or 6. An IPv4-mapped IPv6 source is reported as IPv4. The
//! reply is never more than 19 bytes longer than the request, so the pair is
//! no amplifier.
//!
//! Refusals are answered with silence. In order:
//!
//! 1. every datagram of this type is charged to its source prefix (/24 for
//!    IPv4, /56 for IPv6) before anything is parsed; over the budget it is
//!    dropped;
//! 2. anything but exactly 33 bytes is dropped;
//! 3. the session must be live;
//! 4. the request must come from the IP address the session's hello came
//!    from (the port may differ: a NAT may have re-bound it, and reporting
//!    that is the point);
//! 5. one answer per session per [`OBSERVED_ADDR_MIN_INTERVAL_PER_SESSION`].
//!
//! The session id is a 128-bit random value known to the node and the relay
//! (and to anyone on the path between them, who can read the node's source
//! address anyway). The client echoes its own fresh nonce so a reply cannot
//! be replayed to it later.
//!
//! An old relay drops the request as an unknown message type and keeps the
//! session; an old client never sends it. Type 0x09 is deliberately left
//! unallocated (a regression test pins that it stays refused). The other
//! first-byte allocations of the control socket are pinned in
//! `transport.rs` (`RELAY_HELLO_MSG_TYPE` 0x01 to `RELAY_HELLO_V2_MSG_TYPE`
//! 0x08) and in the daemon module of `main.rs` (0x02 to 0x05); 0x0c is a
//! reply type only, and a 0x0c sent TO the relay is an unknown type.
//!
//! Known limits of the two limiters, accepted and stated:
//!
//! - **The prefix budget can be spent by someone else.** It is charged
//!   before anything is parsed, so 8 datagrams a second with a forged source
//!   in a node's /24 (or /56) shed that node's own requests. The alternative
//!   (still answering a live session when its prefix is over budget) needs a
//!   parse and a session lookup for every flooded datagram, which is exactly
//!   the work this limiter exists to bound, so it is not done. The cost is
//!   availability of this one feature: a node that gets no answer keeps its
//!   relay path, the same outcome as a relay that stays silent.
//! - **Nodes behind one carrier-grade NAT share an address, and so one
//!   prefix budget.** With each node asking once a minute, 8 a second is
//!   room for some hundreds of nodes behind one /24.
//! - **The window is fixed, not sliding**: up to twice the budget can pass
//!   in a short span that straddles a window boundary.
//! - **A session's row in the answer table outlives the session** until the
//!   table is full and the next request prunes rows older than the
//!   interval. The table is bounded; a stale row holds 40 bytes and decides
//!   nothing.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub const RELAY_OBSERVED_ADDR_REQUEST_MSG_TYPE: u8 = 0x0b;
pub const RELAY_OBSERVED_ADDR_REPLY_MSG_TYPE: u8 = 0x0c;
pub const OBSERVED_ADDR_REQUEST_LEN: usize = 33;
pub const OBSERVED_ADDR_REPLY_V4_LEN: usize = 40;
pub const OBSERVED_ADDR_REPLY_V6_LEN: usize = 52;
/// At most one answer per session in this interval.
pub const OBSERVED_ADDR_MIN_INTERVAL_PER_SESSION: Duration = Duration::from_secs(10);
/// Requests accepted for parsing per source prefix per second.
pub const OBSERVED_ADDR_MAX_REQUESTS_PER_PREFIX_PER_SEC: u32 = 8;
/// Bounds on the two tables. A full table refuses new keys (after dropping
/// expired ones): under pressure the feature degrades to silence.
const MAX_TRACKED_SESSIONS: usize = 8192;
const MAX_TRACKED_PREFIXES: usize = 8192;
const PREFIX_WINDOW: Duration = Duration::from_secs(1);
// The reply is never more than 19 bytes longer than the request.
const _: () = assert!(OBSERVED_ADDR_REPLY_V6_LEN - OBSERVED_ADDR_REQUEST_LEN <= 19);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedAddressRequest {
    pub session_id: [u8; 16],
    pub client_nonce: [u8; 16],
}

/// Parse a request. `None` for anything but the exact frame.
pub fn parse_observed_address_request(data: &[u8]) -> Option<ObservedAddressRequest> {
    if data.len() != OBSERVED_ADDR_REQUEST_LEN
        || data.first().copied() != Some(RELAY_OBSERVED_ADDR_REQUEST_MSG_TYPE)
    {
        return None;
    }
    let session_id: [u8; 16] = data.get(1..17)?.try_into().ok()?;
    let client_nonce: [u8; 16] = data.get(17..33)?.try_into().ok()?;
    Some(ObservedAddressRequest {
        session_id,
        client_nonce,
    })
}

/// The address a source is charged under: its canonical form, with a NAT64
/// well-known-prefix source (`64:ff9b::/96`) unwrapped to the IPv4 address
/// it carries. Without the unwrap every NAT64 client on the internet shares
/// the one /56 `64:ff9b::/56` and so one budget. The SAME rule as the
/// relay's pre-auth hello limiter key: both call this one helper, so the
/// two limiters can never drift apart. Only the exact /96 unwraps — the
/// well-known prefix is `64:ff9b::/96`, so segments 4 and 5 must be zero
/// too (`64:ff9b:0:1::/...` is some other translator's prefix and keys by
/// its own /64 like any other IPv6 source). Used for the limiters only:
/// the reply reports the address as it was seen.
pub fn limiter_ip(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let embedded = (u32::from(seg[6]) << 16) | u32::from(seg[7]);
                IpAddr::V4(std::net::Ipv4Addr::from(embedded))
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// An IPv4-mapped IPv6 address is the IPv4 address it carries.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

pub fn encode_observed_address_reply(
    request: &ObservedAddressRequest,
    observed: SocketAddr,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(OBSERVED_ADDR_REPLY_V6_LEN);
    out.push(RELAY_OBSERVED_ADDR_REPLY_MSG_TYPE);
    out.extend_from_slice(&request.session_id);
    out.extend_from_slice(&request.client_nonce);
    match canonical_ip(observed.ip()) {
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

/// Why a request got no answer. Never sent on the wire; counted only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedAddressRefusal {
    PrefixRateLimited,
    Malformed,
    UnknownSession,
    SourceMismatch,
    SessionRateLimited,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ObservedAddressStats {
    pub answered: u64,
    pub prefix_rate_limited: u64,
    pub malformed: u64,
    pub unknown_session: u64,
    pub source_mismatch: u64,
    pub session_rate_limited: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SourcePrefix {
    V4([u8; 3]),
    V6([u8; 7]),
}

fn source_prefix(ip: IpAddr) -> SourcePrefix {
    match limiter_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            SourcePrefix::V4([o[0], o[1], o[2]])
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            SourcePrefix::V6([o[0], o[1], o[2], o[3], o[4], o[5], o[6]])
        }
    }
}

/// The relay's whole decision for one observed-address request, with the
/// two limiters it needs. Holds no socket and no session table: the caller
/// passes a lookup for the session's hello source address.
#[derive(Debug, Default)]
pub struct ObservedAddressGate {
    per_prefix: HashMap<SourcePrefix, (u32, Instant)>,
    last_answer: HashMap<[u8; 16], Instant>,
    stats: ObservedAddressStats,
}

impl ObservedAddressGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stats(&self) -> ObservedAddressStats {
        self.stats
    }

    /// Decide one datagram whose first byte is the request type.
    ///
    /// `session_hello_source` returns the hello source address of a LIVE
    /// session and `None` otherwise. `Ok` carries the reply to send back to
    /// `from`; `Err` means send nothing.
    pub fn handle(
        &mut self,
        data: &[u8],
        from: SocketAddr,
        now: Instant,
        session_hello_source: impl FnOnce(&[u8; 16]) -> Option<SocketAddr>,
    ) -> Result<Vec<u8>, ObservedAddressRefusal> {
        let outcome = self.decide(data, from, now, session_hello_source);
        match &outcome {
            Ok(_) => self.stats.answered += 1,
            Err(ObservedAddressRefusal::PrefixRateLimited) => self.stats.prefix_rate_limited += 1,
            Err(ObservedAddressRefusal::Malformed) => self.stats.malformed += 1,
            Err(ObservedAddressRefusal::UnknownSession) => self.stats.unknown_session += 1,
            Err(ObservedAddressRefusal::SourceMismatch) => self.stats.source_mismatch += 1,
            Err(ObservedAddressRefusal::SessionRateLimited) => {
                self.stats.session_rate_limited += 1;
            }
        }
        outcome
    }

    fn decide(
        &mut self,
        data: &[u8],
        from: SocketAddr,
        now: Instant,
        session_hello_source: impl FnOnce(&[u8; 16]) -> Option<SocketAddr>,
    ) -> Result<Vec<u8>, ObservedAddressRefusal> {
        // 1. Charged before any parse, whatever the datagram turns out to be.
        if !self.charge_prefix(from.ip(), now) {
            return Err(ObservedAddressRefusal::PrefixRateLimited);
        }
        // 2.
        let request =
            parse_observed_address_request(data).ok_or(ObservedAddressRefusal::Malformed)?;
        // 3.
        let hello_source = session_hello_source(&request.session_id)
            .ok_or(ObservedAddressRefusal::UnknownSession)?;
        // 4.
        if canonical_ip(hello_source.ip()) != canonical_ip(from.ip()) {
            return Err(ObservedAddressRefusal::SourceMismatch);
        }
        // 5. A refused request does not move the session's timer.
        if let Some(last) = self.last_answer.get(&request.session_id)
            && now.saturating_duration_since(*last) < OBSERVED_ADDR_MIN_INTERVAL_PER_SESSION
        {
            return Err(ObservedAddressRefusal::SessionRateLimited);
        }
        if !self.last_answer.contains_key(&request.session_id)
            && self.last_answer.len() >= MAX_TRACKED_SESSIONS
        {
            self.last_answer.retain(|_, last| {
                now.saturating_duration_since(*last) < OBSERVED_ADDR_MIN_INTERVAL_PER_SESSION
            });
            if self.last_answer.len() >= MAX_TRACKED_SESSIONS {
                return Err(ObservedAddressRefusal::SessionRateLimited);
            }
        }
        self.last_answer.insert(request.session_id, now);
        Ok(encode_observed_address_reply(&request, from))
    }

    fn charge_prefix(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = source_prefix(ip);
        if !self.per_prefix.contains_key(&key) && self.per_prefix.len() >= MAX_TRACKED_PREFIXES {
            self.per_prefix
                .retain(|_, (_, start)| now.saturating_duration_since(*start) < PREFIX_WINDOW);
            if self.per_prefix.len() >= MAX_TRACKED_PREFIXES {
                return false;
            }
        }
        let entry = self.per_prefix.entry(key).or_insert((0, now));
        if now.saturating_duration_since(entry.1) >= PREFIX_WINDOW {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(1);
        entry.0 <= OBSERVED_ADDR_MAX_REQUESTS_PER_PREFIX_PER_SEC
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: [u8; 16] = [0x11; 16];
    const NONCE: [u8; 16] = [0x22; 16];

    fn request(session: [u8; 16], nonce: [u8; 16]) -> Vec<u8> {
        let mut out = vec![RELAY_OBSERVED_ADDR_REQUEST_MSG_TYPE];
        out.extend_from_slice(&session);
        out.extend_from_slice(&nonce);
        out
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("socket address")
    }

    /// A lookup that knows one session, whose hello came from `hello`.
    fn knows(hello: &str) -> impl FnOnce(&[u8; 16]) -> Option<SocketAddr> + '_ {
        move |id| (*id == SESSION).then(|| addr(hello))
    }

    #[test]
    fn the_wire_format_is_pinned_byte_for_byte() {
        // The client in `rustynetd` carries its own copy of this format and
        // pins the same vectors.
        let req = request(SESSION, NONCE);
        assert_eq!(req.len(), OBSERVED_ADDR_REQUEST_LEN);
        let parsed = parse_observed_address_request(&req).expect("request parses");
        assert_eq!(parsed.session_id, SESSION);
        assert_eq!(parsed.client_nonce, NONCE);

        let v4 = encode_observed_address_reply(&parsed, addr("203.0.113.7:51820"));
        let mut expected = vec![0x0c];
        expected.extend_from_slice(&SESSION);
        expected.extend_from_slice(&NONCE);
        expected.extend_from_slice(&[4, 203, 0, 113, 7, 0xca, 0x6c]);
        assert_eq!(v4, expected);
        assert_eq!(v4.len(), OBSERVED_ADDR_REPLY_V4_LEN);

        let v6 = encode_observed_address_reply(&parsed, addr("[2001:db8::7]:40000"));
        assert_eq!(v6.len(), OBSERVED_ADDR_REPLY_V6_LEN);
        assert_eq!(v6[33], 6);
        let v6_addr: std::net::Ipv6Addr = "2001:db8::7".parse().expect("v6 address");
        assert_eq!(&v6[34..50], &v6_addr.octets());
        assert_eq!(&v6[50..52], &40000u16.to_be_bytes());

        // A v4-mapped source is reported as the IPv4 address it is.
        let mapped = encode_observed_address_reply(&parsed, addr("[::ffff:203.0.113.7]:51820"));
        assert_eq!(mapped, v4);
    }

    #[test]
    fn only_the_exact_request_frame_parses() {
        let good = request(SESSION, NONCE);
        assert!(parse_observed_address_request(&good).is_some());
        assert!(parse_observed_address_request(&good[..32]).is_none());
        let mut long = good.clone();
        long.push(0);
        assert!(parse_observed_address_request(&long).is_none());
        let mut wrong_type = good.clone();
        wrong_type[0] = RELAY_OBSERVED_ADDR_REPLY_MSG_TYPE;
        assert!(parse_observed_address_request(&wrong_type).is_none());
        assert!(parse_observed_address_request(&[]).is_none());
    }

    #[test]
    fn a_live_session_is_told_the_tuple_this_request_came_from() {
        let mut gate = ObservedAddressGate::new();
        let now = Instant::now();
        // The hello came from port 51820; the NAT has since re-bound to 40001.
        let reply = gate
            .handle(
                &request(SESSION, NONCE),
                addr("203.0.113.7:40001"),
                now,
                knows("203.0.113.7:51820"),
            )
            .expect("answered");
        let parsed = parse_observed_address_request(&request(SESSION, NONCE)).expect("parses");
        assert_eq!(
            reply,
            encode_observed_address_reply(&parsed, addr("203.0.113.7:40001"))
        );
        assert_eq!(gate.stats().answered, 1);
    }

    #[test]
    fn every_refusal_is_silent_and_counted_under_its_own_reason() {
        let mut gate = ObservedAddressGate::new();
        let now = Instant::now();
        let from = addr("203.0.113.7:51820");
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE)[..20],
                from,
                now,
                knows("203.0.113.7:51820")
            ),
            Err(ObservedAddressRefusal::Malformed)
        );
        assert_eq!(
            gate.handle(
                &request([0x99; 16], NONCE),
                from,
                now,
                knows("203.0.113.7:51820")
            ),
            Err(ObservedAddressRefusal::UnknownSession)
        );
        // Right session id, wrong host: someone who learned the id.
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("198.51.100.9:51820"),
                now,
                knows("203.0.113.7:51820")
            ),
            Err(ObservedAddressRefusal::SourceMismatch)
        );
        let stats = gate.stats();
        assert_eq!(
            (
                stats.answered,
                stats.malformed,
                stats.unknown_session,
                stats.source_mismatch
            ),
            (0, 1, 1, 1)
        );
        // None of the refusals above started the session's timer.
        assert!(
            gate.handle(
                &request(SESSION, NONCE),
                from,
                now,
                knows("203.0.113.7:51820")
            )
            .is_ok()
        );
    }

    #[test]
    fn one_answer_per_session_per_interval() {
        let mut gate = ObservedAddressGate::new();
        let start = Instant::now();
        let from = addr("203.0.113.7:51820");
        assert!(
            gate.handle(
                &request(SESSION, NONCE),
                from,
                start,
                knows("203.0.113.7:51820")
            )
            .is_ok()
        );
        let just_before = start + OBSERVED_ADDR_MIN_INTERVAL_PER_SESSION - Duration::from_millis(1);
        assert_eq!(
            gate.handle(
                &request(SESSION, [0x33; 16]),
                from,
                just_before,
                knows("203.0.113.7:51820")
            ),
            Err(ObservedAddressRefusal::SessionRateLimited)
        );
        // The refused request did not push the next allowed moment out.
        let at = start + OBSERVED_ADDR_MIN_INTERVAL_PER_SESSION;
        assert!(
            gate.handle(
                &request(SESSION, [0x44; 16]),
                from,
                at,
                knows("203.0.113.7:51820")
            )
            .is_ok()
        );
        assert_eq!(gate.stats().answered, 2);
        assert_eq!(gate.stats().session_rate_limited, 1);
        // Another session is not held back by this one.
        let other = [0x55; 16];
        assert!(
            gate.handle(&request(other, NONCE), from, at, |id| (*id == other)
                .then_some(from))
                .is_ok()
        );
    }

    #[test]
    fn a_source_prefix_is_charged_before_parsing_and_shed_over_its_budget() {
        let mut gate = ObservedAddressGate::new();
        let now = Instant::now();
        let budget = OBSERVED_ADDR_MAX_REQUESTS_PER_PREFIX_PER_SEC;
        // Garbage from many hosts of one /24 spends the prefix's budget.
        for host in 0..budget {
            let from = addr(&format!("203.0.113.{}:5000", host + 1));
            assert_eq!(
                gate.handle(
                    &[RELAY_OBSERVED_ADDR_REQUEST_MSG_TYPE, 0],
                    from,
                    now,
                    |_| None
                ),
                Err(ObservedAddressRefusal::Malformed)
            );
        }
        // A good request from that prefix is now shed without a lookup.
        let mut looked_up = false;
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("203.0.113.7:51820"),
                now,
                |_| {
                    looked_up = true;
                    Some(addr("203.0.113.7:51820"))
                }
            ),
            Err(ObservedAddressRefusal::PrefixRateLimited)
        );
        assert!(!looked_up, "a shed request must cost no session lookup");
        assert_eq!(gate.stats().prefix_rate_limited, 1);
        // Another prefix is unaffected, and so is this one a second later.
        assert!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("198.51.100.7:51820"),
                now,
                knows("198.51.100.7:1")
            )
            .is_ok()
        );
        let later = now + PREFIX_WINDOW;
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("203.0.113.7:51820"),
                later,
                knows("203.0.113.7:51820")
            ),
            Err(ObservedAddressRefusal::SessionRateLimited),
            "past the prefix limiter again; the session answered a moment ago"
        );
        // IPv6: the prefix is the /56.
        let mut gate = ObservedAddressGate::new();
        for host in 0..budget {
            let from = addr(&format!("[2001:db8:0:aa00::{:x}]:5000", host + 1));
            let _ = gate.handle(&[RELAY_OBSERVED_ADDR_REQUEST_MSG_TYPE], from, now, |_| None);
        }
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("[2001:db8:0:aaff::1]:5000"),
                now,
                |_| None
            ),
            Err(ObservedAddressRefusal::PrefixRateLimited)
        );
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("[2001:db8:0:ab00::1]:5000"),
                now,
                |_| None
            ),
            Err(ObservedAddressRefusal::UnknownSession)
        );
    }

    /// Only the exact well-known /96 unwraps: `64:ff9b::1:0:0:1` (segment
    /// 4 non-zero) is some other translator's prefix, not NAT64's, and keys
    /// by its own /64 like any other IPv6 source — otherwise one budget
    /// would leak across translator prefixes. The real /96 still unwraps.
    #[test]
    fn limiter_ip_unwraps_only_the_well_known_nat64_prefix() {
        let unwrap = |text: &str| limiter_ip(text.parse().expect("ip"));
        assert_eq!(
            unwrap("64:ff9b::198.51.100.7"),
            IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7)),
            "the real 64:ff9b::/96 carries the IPv4 address in its last 32 bits"
        );
        assert_eq!(
            unwrap("64:ff9b::1:0:0:1"),
            IpAddr::V6("64:ff9b::1:0:0:1".parse().expect("ip")),
            "segment 4 non-zero: outside the well-known /96, so never unwrapped"
        );
        assert_eq!(
            unwrap("64:ff9b:0:1::5"),
            IpAddr::V6("64:ff9b:0:1::5".parse().expect("ip")),
            "segment 3 non-zero: some other translator's prefix, never unwrapped; \
             it keys by its own /64"
        );
        assert_eq!(
            unwrap("64:ff9b::1:198.51.100.7"),
            IpAddr::V6("64:ff9b::1:198.51.100.7".parse().expect("ip")),
            "segment 5 non-zero (64:ff9b:0:0:0:1:c633:6407): never unwrapped; \
             it keys by its own full address"
        );
    }

    /// NAT64 clients arrive from `64:ff9b::/96` plus their IPv4 address.
    /// They are charged under that IPv4 address's /24, not all together
    /// under the one /56 the well-known prefix lies in.
    #[test]
    fn nat64_sources_are_charged_under_the_ipv4_address_they_carry() {
        let mut gate = ObservedAddressGate::new();
        let now = Instant::now();
        let budget = OBSERVED_ADDR_MAX_REQUESTS_PER_PREFIX_PER_SEC;
        // One datagram each from many NAT64 clients in DIFFERENT IPv4 /24s:
        // far more than one budget, and none is shed.
        for third in 0..(budget * 4) {
            let from = addr(&format!("[64:ff9b::c633:{third:02x}07]:5000"));
            assert_eq!(
                gate.handle(&request(SESSION, NONCE), from, now, |_| None),
                Err(ObservedAddressRefusal::UnknownSession),
                "client {third} must not be shed by the others"
            );
        }
        // Clients that share an embedded /24 share its budget, with the
        // plain IPv4 spelling of the same /24 too.
        let mut gate = ObservedAddressGate::new();
        for host in 0..budget {
            let from = addr(&format!("[64:ff9b::cb00:71{:02x}]:5000", host + 1));
            let _ = gate.handle(&[RELAY_OBSERVED_ADDR_REQUEST_MSG_TYPE], from, now, |_| None);
        }
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("203.0.113.200:5000"),
                now,
                |_| None
            ),
            Err(ObservedAddressRefusal::PrefixRateLimited)
        );
        // Only the well-known /96 is unwrapped. `64:ff9b:1::/48` (the
        // local-use NAT64 prefix) and anything else under `64:ff9b::/32`
        // stay IPv6 and are charged by their own /56.
        let mut gate = ObservedAddressGate::new();
        for host in 0..budget {
            let from = addr(&format!("[64:ff9b:1:aa00::cb00:71{:02x}]:5000", host + 1));
            let _ = gate.handle(&[RELAY_OBSERVED_ADDR_REQUEST_MSG_TYPE], from, now, |_| None);
        }
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("[64:ff9b:1:ab00::cb00:7101]:5000"),
                now,
                |_| None
            ),
            Err(ObservedAddressRefusal::UnknownSession),
            "another /56 outside the well-known /96 has its own budget"
        );
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("[64:ff9b:1:aa00::1]:5000"),
                now,
                |_| None
            ),
            Err(ObservedAddressRefusal::PrefixRateLimited)
        );
        // The reply still reports the address as the relay saw it.
        let parsed = parse_observed_address_request(&request(SESSION, NONCE)).expect("parses");
        let reply = encode_observed_address_reply(&parsed, addr("[64:ff9b::cb00:7107]:5000"));
        assert_eq!(reply.len(), OBSERVED_ADDR_REPLY_V6_LEN);
    }

    #[test]
    fn full_tables_refuse_new_keys_instead_of_growing() {
        let mut gate = ObservedAddressGate::new();
        let now = Instant::now();
        for index in 0..MAX_TRACKED_PREFIXES {
            let key = SourcePrefix::V4([10, (index >> 8) as u8, index as u8]);
            gate.per_prefix.insert(key, (1, now));
        }
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("203.0.113.7:51820"),
                now,
                knows("203.0.113.7:51820")
            ),
            Err(ObservedAddressRefusal::PrefixRateLimited)
        );
        // Once the entries have aged out the table is reclaimed.
        assert!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("203.0.113.7:51820"),
                now + PREFIX_WINDOW,
                knows("203.0.113.7:51820")
            )
            .is_ok()
        );
        assert!(gate.per_prefix.len() <= 1);

        let mut gate = ObservedAddressGate::new();
        for index in 0..MAX_TRACKED_SESSIONS {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            id[15] = 1;
            gate.last_answer.insert(id, now);
        }
        assert_eq!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("203.0.113.7:51820"),
                now,
                knows("203.0.113.7:51820")
            ),
            Err(ObservedAddressRefusal::SessionRateLimited)
        );
        let later = now + OBSERVED_ADDR_MIN_INTERVAL_PER_SESSION;
        assert!(
            gate.handle(
                &request(SESSION, NONCE),
                addr("203.0.113.7:51820"),
                later,
                knows("203.0.113.7:51820")
            )
            .is_ok()
        );
        assert_eq!(gate.last_answer.len(), 1);
    }
}
