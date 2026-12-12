//! Per-source failure budget for the anchor's TCP listeners (bundle pull
//! and enrollment).
//!
//! Before this, a connected peer could fail as often as it liked: each try
//! cost the anchor a TLS handshake, a bounded line read and a constant-time
//! compare, and nothing remembered the source. This module remembers, in
//! memory only, how often a source failed recently, and tells the accept
//! loop to close a locked-out source's connection before any handshake or
//! read.
//!
//! Rules:
//!
//! - **Key.** The source address in canonical form: an IPv4 address exactly,
//!   an IPv6 address by its /64. An IPv4-mapped IPv6 source and a NAT64
//!   source (`64:ff9b::/96`) are the IPv4 address they carry; otherwise all
//!   NAT64 clients on the internet would be one source.
//! - **Failure.** The caller reports one for a failed TLS handshake, a
//!   malformed or over-long line, a refused token, a refused enrollment
//!   request. [`FAILURES_PER_WINDOW`] failures inside
//!   [`FAILURE_WINDOW_SECS`] lock the source out.
//! - **Lockout.** [`FIRST_LOCKOUT_SECS`] the first time, doubling each time
//!   after, up to [`MAX_LOCKOUT_SECS`]. A source with no failure for
//!   [`FORGET_AFTER_SECS`] is forgotten, lockout history included.
//! - **Success** takes one failure off. It does not reset the count and
//!   does not end a lockout, so one valid request cannot wash a run of bad
//!   ones.
//! - **Loopback is counted, never locked out.** A local process can already
//!   stall the one-connection accept loop; a lockout there would only give
//!   an unprivileged local user a way to block the administrator's own pull.
//! - **Bounded.** At most [`MAX_TRACKED_SOURCES`] sources are tracked. When
//!   the table is full and a new source fails, room is made first by
//!   forgetting quiet sources, then by evicting the one idle source that
//!   failed longest ago (idle: not locked out, and its failure window has
//!   passed or its count is zero). An evicted source loses its lockout
//!   history. Only when neither frees a slot is the failure charged to ONE
//!   budget shared by every source the table has no room for.
//! - **What the shared budget guarantees, and what it does not.** It keeps
//!   a full table from switching the limiter off. Each of its lockouts lasts
//!   [`FIRST_LOCKOUT_SECS`] and it never doubles, so one trigger never keeps
//!   unknown sources out for longer than that. It does NOT stop an attacker
//!   who can keep the whole table busy (thousands of sources, each failing
//!   at least once a minute) and also spend the shared budget every minute:
//!   that attacker can keep sources that are not in the table locked out
//!   for as long as the attack lasts. Sources already in the table keep
//!   their own budgets throughout, and loopback is never refused.
//!
//! Privacy: nothing here is logged or stored per source. The only outputs
//! are aggregate counters and one identity-free warning line, at most once
//! per [`WARNING_INTERVAL_SECS`], when lockouts have begun.
//!
//! No clock is read here: the caller passes a monotonic `Instant`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

pub const FAILURES_PER_WINDOW: u32 = 5;
pub const FAILURE_WINDOW_SECS: u64 = 60;
pub const FIRST_LOCKOUT_SECS: u64 = 60;
pub const MAX_LOCKOUT_SECS: u64 = 15 * 60;
pub const FORGET_AFTER_SECS: u64 = 60 * 60;
pub const MAX_TRACKED_SOURCES: usize = 4096;
pub const WARNING_INTERVAL_SECS: u64 = 60;

/// What the accept loop does with a new connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Admit,
    /// Close now: no handshake, no read, no answer.
    Refuse,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SourceLimiterStats {
    /// Failures reported, loopback included.
    pub failures: u64,
    /// Lockouts begun (a source locked twice counts twice).
    pub lockouts_begun: u64,
    /// Connections closed at accept because their source was locked out.
    pub refused_while_locked: u64,
    /// Failures charged to the shared budget because the table was full.
    pub charged_to_shared_budget: u64,
    /// Idle sources evicted from a full table to make room.
    pub evicted_idle: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SourceKey {
    V4(Ipv4Addr),
    V6Prefix([u8; 8]),
}

/// The key a source is tracked under, or `None` for loopback.
fn source_key(ip: IpAddr) -> Option<SourceKey> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => (!v4.is_loopback()).then_some(SourceKey::V4(v4)),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return None;
            }
            let seg = v6.segments();
            // The well-known prefix is a /96: segments 2 to 5 are all zero.
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let embedded = Ipv4Addr::from((u32::from(seg[6]) << 16) | u32::from(seg[7]));
                return (!embedded.is_loopback()).then_some(SourceKey::V4(embedded));
            }
            let octets = v6.octets();
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(octets.get(..8)?);
            Some(SourceKey::V6Prefix(prefix))
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Budget {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
    lockouts: u32,
    last_failure: Instant,
}

impl Budget {
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            window_start: now,
            locked_until: None,
            lockouts: 0,
            last_failure: now,
        }
    }

    fn is_locked(&self, now: Instant) -> bool {
        self.locked_until.is_some_and(|until| now < until)
    }

    fn forgettable(&self, now: Instant) -> bool {
        !self.is_locked(now)
            && now.saturating_duration_since(self.last_failure)
                >= Duration::from_secs(FORGET_AFTER_SECS)
    }

    /// Not locked out, and nothing recent held against it: its failure
    /// window has passed, or its count is zero. Such an entry may be evicted
    /// from a full table to make room for a source that is failing now.
    fn idle(&self, now: Instant) -> bool {
        !self.is_locked(now)
            && (self.failures == 0
                || now.saturating_duration_since(self.window_start)
                    >= Duration::from_secs(FAILURE_WINDOW_SECS))
    }

    /// Count one failure. `true` when this failure begins a lockout.
    /// `doubling` is false for the shared budget, whose lockouts all last
    /// [`FIRST_LOCKOUT_SECS`].
    fn fail(&mut self, now: Instant, doubling: bool) -> bool {
        if self.forgettable(now) {
            *self = Self::new(now);
        }
        self.last_failure = now;
        if self.is_locked(now) {
            // Still locked (a failure reported for a connection admitted
            // just before the lockout began): nothing more to count.
            return false;
        }
        if now.saturating_duration_since(self.window_start)
            >= Duration::from_secs(FAILURE_WINDOW_SECS)
        {
            self.failures = 0;
            self.window_start = now;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures < FAILURES_PER_WINDOW {
            return false;
        }
        let mut lockout_secs = FIRST_LOCKOUT_SECS;
        if doubling {
            // Doubled once per earlier lockout, the cap applied before each
            // step so the value never passes it.
            for _ in 0..self.lockouts {
                if lockout_secs >= MAX_LOCKOUT_SECS {
                    break;
                }
                lockout_secs = lockout_secs.saturating_mul(2).min(MAX_LOCKOUT_SECS);
            }
            self.lockouts = self.lockouts.saturating_add(1);
        }
        self.locked_until = Some(now + Duration::from_secs(lockout_secs));
        self.failures = 0;
        self.window_start = now;
        true
    }

    fn succeed(&mut self) {
        self.failures = self.failures.saturating_sub(1);
    }
}

/// See the module documentation.
#[derive(Debug, Default)]
pub struct SourceLimiter {
    sources: HashMap<SourceKey, Budget>,
    /// The one budget of every source the full table has no room for.
    shared: Option<Budget>,
    stats: SourceLimiterStats,
    lockouts_since_warning: u64,
    refusals_since_warning: u64,
    last_warning: Option<Instant>,
}

impl SourceLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stats(&self) -> SourceLimiterStats {
        self.stats
    }

    pub fn tracked_sources(&self) -> usize {
        self.sources.len()
    }

    fn table_is_full(&self) -> bool {
        self.sources.len() >= MAX_TRACKED_SOURCES
    }

    /// Called at accept, before anything is read from the connection.
    pub fn admit(&mut self, source: IpAddr, now: Instant) -> Admission {
        let Some(key) = source_key(source) else {
            return Admission::Admit;
        };
        let locked = match self.sources.get(&key) {
            Some(budget) => budget.is_locked(now),
            None => self.table_is_full() && self.shared.is_some_and(|shared| shared.is_locked(now)),
        };
        if locked {
            self.stats.refused_while_locked += 1;
            self.refusals_since_warning += 1;
            Admission::Refuse
        } else {
            Admission::Admit
        }
    }

    /// The connection from `source` failed (see the module documentation
    /// for what counts).
    pub fn record_failure(&mut self, source: IpAddr, now: Instant) {
        self.stats.failures += 1;
        let Some(key) = source_key(source) else {
            return;
        };
        if !self.sources.contains_key(&key) && self.table_is_full() {
            self.sources.retain(|_, budget| !budget.forgettable(now));
        }
        if !self.sources.contains_key(&key) && self.table_is_full() {
            // Still full: evict the idle source that failed longest ago, if
            // there is one, so a source failing NOW is tracked on its own.
            let evict = self
                .sources
                .iter()
                .filter(|(_, budget)| budget.idle(now))
                .min_by_key(|(_, budget)| budget.last_failure)
                .map(|(key, _)| *key);
            if let Some(evict) = evict {
                self.sources.remove(&evict);
                self.stats.evicted_idle += 1;
            }
        }
        let began_lockout = if self.sources.contains_key(&key) || !self.table_is_full() {
            self.sources
                .entry(key)
                .or_insert_with(|| Budget::new(now))
                .fail(now, true)
        } else {
            self.stats.charged_to_shared_budget += 1;
            self.shared
                .get_or_insert_with(|| Budget::new(now))
                .fail(now, false)
        };
        if began_lockout {
            self.stats.lockouts_begun += 1;
            self.lockouts_since_warning += 1;
        }
    }

    /// A request from `source` was served.
    pub fn record_success(&mut self, source: IpAddr) {
        if let Some(budget) = source_key(source).and_then(|key| self.sources.get_mut(&key)) {
            budget.succeed();
        }
    }

    /// The identity-free warning line, when lockouts began since the last
    /// one and the interval has passed. The caller logs it.
    pub fn take_warning(&mut self, now: Instant) -> Option<String> {
        if self.lockouts_since_warning == 0 {
            return None;
        }
        if self.last_warning.is_some_and(|last| {
            now.saturating_duration_since(last) < Duration::from_secs(WARNING_INTERVAL_SECS)
        }) {
            return None;
        }
        let line = format!(
            "{} source lockout(s) began after repeated failures; {} connection(s) closed while locked out",
            self.lockouts_since_warning, self.refusals_since_warning
        );
        self.lockouts_since_warning = 0;
        self.refusals_since_warning = 0;
        self.last_warning = Some(now);
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip address")
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Fail `source` `n` times at `now`.
    fn fail(limiter: &mut SourceLimiter, source: &str, n: u32, now: Instant) {
        for _ in 0..n {
            limiter.record_failure(ip(source), now);
        }
    }

    #[test]
    fn the_fifth_failure_inside_a_minute_locks_the_source_out_for_a_minute() {
        let mut limiter = SourceLimiter::new();
        let t0 = Instant::now();
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW - 1, t0);
        assert_eq!(limiter.admit(ip("203.0.113.7"), t0), Admission::Admit);
        fail(&mut limiter, "203.0.113.7", 1, t0 + secs(59));
        assert_eq!(
            limiter.admit(ip("203.0.113.7"), t0 + secs(59)),
            Admission::Refuse
        );
        // Locked for the first lockout time, counted from the fifth failure.
        let locked_at = t0 + secs(59);
        assert_eq!(
            limiter.admit(
                ip("203.0.113.7"),
                locked_at + secs(FIRST_LOCKOUT_SECS) - Duration::from_millis(1)
            ),
            Admission::Refuse
        );
        assert_eq!(
            limiter.admit(ip("203.0.113.7"), locked_at + secs(FIRST_LOCKOUT_SECS)),
            Admission::Admit
        );
        let stats = limiter.stats();
        assert_eq!(
            (
                stats.failures,
                stats.lockouts_begun,
                stats.refused_while_locked
            ),
            (5, 1, 2)
        );
    }

    #[test]
    fn failures_spread_over_more_than_a_minute_do_not_lock() {
        let mut limiter = SourceLimiter::new();
        let t0 = Instant::now();
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW - 1, t0);
        // The window has passed: the count starts again.
        fail(
            &mut limiter,
            "203.0.113.7",
            FAILURES_PER_WINDOW - 1,
            t0 + secs(FAILURE_WINDOW_SECS),
        );
        assert_eq!(
            limiter.admit(ip("203.0.113.7"), t0 + secs(FAILURE_WINDOW_SECS)),
            Admission::Admit
        );
        assert_eq!(limiter.stats().lockouts_begun, 0);
    }

    #[test]
    fn each_further_lockout_doubles_up_to_the_cap() {
        let mut limiter = SourceLimiter::new();
        let mut now = Instant::now();
        let mut expected = FIRST_LOCKOUT_SECS;
        for round in 0..8 {
            fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW, now);
            assert_eq!(
                limiter.admit(
                    ip("203.0.113.7"),
                    now + secs(expected) - Duration::from_millis(1)
                ),
                Admission::Refuse,
                "round {round}: still locked just before {expected} s"
            );
            assert_eq!(
                limiter.admit(ip("203.0.113.7"), now + secs(expected)),
                Admission::Admit,
                "round {round}: free again at {expected} s"
            );
            now += secs(expected);
            expected = (expected * 2).min(MAX_LOCKOUT_SECS);
        }
        assert_eq!(
            expected, MAX_LOCKOUT_SECS,
            "the cap was reached in the loop"
        );
        assert_eq!(limiter.stats().lockouts_begun, 8);
    }

    #[test]
    fn a_success_takes_one_failure_off_and_neither_resets_nor_unlocks() {
        let mut limiter = SourceLimiter::new();
        let t0 = Instant::now();
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW - 1, t0);
        limiter.record_success(ip("203.0.113.7"));
        // One was taken off: one more failure does not lock, two do.
        fail(&mut limiter, "203.0.113.7", 1, t0);
        assert_eq!(limiter.admit(ip("203.0.113.7"), t0), Admission::Admit);
        fail(&mut limiter, "203.0.113.7", 1, t0);
        assert_eq!(limiter.admit(ip("203.0.113.7"), t0), Admission::Refuse);
        // A success during the lockout does not end it.
        limiter.record_success(ip("203.0.113.7"));
        assert_eq!(
            limiter.admit(ip("203.0.113.7"), t0 + secs(1)),
            Admission::Refuse
        );
        // A success from a source that never failed creates no entry.
        limiter.record_success(ip("198.51.100.9"));
        assert_eq!(limiter.tracked_sources(), 1);
    }

    #[test]
    fn one_source_does_not_lock_another() {
        let mut limiter = SourceLimiter::new();
        let t0 = Instant::now();
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW, t0);
        assert_eq!(limiter.admit(ip("203.0.113.7"), t0), Admission::Refuse);
        for other in ["203.0.113.8", "198.51.100.7", "2001:db8:1::7"] {
            assert_eq!(limiter.admit(ip(other), t0), Admission::Admit, "{other}");
        }
    }

    #[test]
    fn the_key_is_the_ipv4_address_or_the_ipv6_slash_64() {
        let mut limiter = SourceLimiter::new();
        let t0 = Instant::now();
        // Many hosts of one /64 are one source.
        for host in 1..=FAILURES_PER_WINDOW {
            limiter.record_failure(ip(&format!("2001:db8:1:2::{host:x}")), t0);
        }
        assert_eq!(
            limiter.admit(ip("2001:db8:1:2:ffff::9"), t0),
            Admission::Refuse
        );
        assert_eq!(limiter.admit(ip("2001:db8:1:3::1"), t0), Admission::Admit);
        // An IPv4 address is the same source in the mapped and the NAT64
        // spelling.
        fail(&mut limiter, "198.51.100.7", 2, t0);
        fail(&mut limiter, "::ffff:198.51.100.7", 2, t0);
        fail(&mut limiter, "64:ff9b::c633:6407", 1, t0);
        for spelled in ["198.51.100.7", "::ffff:198.51.100.7", "64:ff9b::c633:6407"] {
            assert_eq!(
                limiter.admit(ip(spelled), t0),
                Admission::Refuse,
                "{spelled}"
            );
        }
        // NAT64 clients carrying different IPv4 addresses are different
        // sources; `64:ff9b:1::/48` is not the well-known prefix.
        assert_eq!(
            limiter.admit(ip("64:ff9b::c633:6408"), t0),
            Admission::Admit
        );
        assert_eq!(
            source_key(ip("64:ff9b:1::c633:6407")),
            source_key(ip("64:ff9b:1::1"))
        );
        assert_ne!(
            source_key(ip("64:ff9b:1::c633:6407")),
            source_key(ip("198.51.100.7"))
        );
        assert_eq!(limiter.tracked_sources(), 2);
        // The well-known prefix is a /96, not a /64: an address in
        // 64:ff9b::/64 with a non-zero segment 4 or 5 is an ordinary IPv6
        // address, keyed by its /64, not the IPv4 address its tail spells.
        for not_nat64 in ["64:ff9b::1:c633:6407", "64:ff9b::1:0:c633:6407"] {
            assert_ne!(
                source_key(ip(not_nat64)),
                source_key(ip("198.51.100.7")),
                "{not_nat64}"
            );
            assert_eq!(
                source_key(ip(not_nat64)),
                source_key(ip("64:ff9b::9:9:9:9")),
                "{not_nat64}"
            );
        }
    }

    #[test]
    fn loopback_is_counted_and_never_locked_out() {
        let mut limiter = SourceLimiter::new();
        let t0 = Instant::now();
        for local in [
            "127.0.0.1",
            "127.9.9.9",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
        ] {
            fail(&mut limiter, local, FAILURES_PER_WINDOW * 3, t0);
            assert_eq!(limiter.admit(ip(local), t0), Admission::Admit, "{local}");
        }
        let stats = limiter.stats();
        assert_eq!(stats.failures, u64::from(FAILURES_PER_WINDOW) * 15);
        assert_eq!((stats.lockouts_begun, stats.refused_while_locked), (0, 0));
        assert_eq!(limiter.tracked_sources(), 0);
    }

    #[test]
    fn a_quiet_source_is_forgotten_with_its_lockout_history() {
        let mut limiter = SourceLimiter::new();
        let t0 = Instant::now();
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW, t0);
        // Second lockout a little later is twice as long...
        let t1 = t0 + secs(FIRST_LOCKOUT_SECS);
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW, t1);
        assert_eq!(
            limiter.admit(
                ip("203.0.113.7"),
                t1 + secs(2 * FIRST_LOCKOUT_SECS) - Duration::from_millis(1)
            ),
            Admission::Refuse
        );
        // ...but after an hour without a failure the history is gone.
        let t2 = t1 + secs(FORGET_AFTER_SECS);
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW, t2);
        assert_eq!(
            limiter.admit(ip("203.0.113.7"), t2 + secs(FIRST_LOCKOUT_SECS)),
            Admission::Admit
        );
        // One second short of the hour it is not.
        let mut limiter = SourceLimiter::new();
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW, t0);
        let almost = t0 + secs(FORGET_AFTER_SECS - 1);
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW, almost);
        assert_eq!(
            limiter.admit(ip("203.0.113.7"), almost + secs(FIRST_LOCKOUT_SECS)),
            Admission::Refuse,
            "the second lockout is the doubled one"
        );
    }

    /// Fill the table with `MAX_TRACKED_SOURCES` sources that each failed
    /// once at `now`.
    fn full_table(now: Instant) -> SourceLimiter {
        let mut limiter = SourceLimiter::new();
        for index in 0..MAX_TRACKED_SOURCES as u32 {
            let source = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index));
            limiter.record_failure(source, now);
        }
        assert_eq!(limiter.tracked_sources(), MAX_TRACKED_SOURCES);
        limiter
    }

    #[test]
    fn a_full_table_gives_unknown_sources_one_shared_budget() {
        let t0 = Instant::now();
        let mut limiter = full_table(t0);
        // Unknown sources are admitted while the shared budget is not spent,
        for index in 0..FAILURES_PER_WINDOW - 1 {
            limiter.record_failure(ip(&format!("203.0.113.{}", index + 1)), t0);
        }
        assert_eq!(limiter.admit(ip("198.51.100.200"), t0), Admission::Admit);
        // and all of them are refused once it is, whoever spent it.
        limiter.record_failure(ip("203.0.113.99"), t0);
        assert_eq!(limiter.admit(ip("198.51.100.200"), t0), Admission::Refuse);
        assert_eq!(limiter.admit(ip("2001:db8:9::1"), t0), Admission::Refuse);
        assert_eq!(
            limiter.tracked_sources(),
            MAX_TRACKED_SOURCES,
            "the table did not grow"
        );
        assert_eq!(
            limiter.stats().charged_to_shared_budget,
            u64::from(FAILURES_PER_WINDOW)
        );
        // A source that IS in the table keeps its own budget,
        assert_eq!(limiter.admit(ip("10.0.0.5"), t0), Admission::Admit);
        // loopback is still never refused,
        assert_eq!(limiter.admit(ip("127.0.0.1"), t0), Admission::Admit);
        // and the collateral lockout ends like any other.
        assert_eq!(
            limiter.admit(ip("198.51.100.200"), t0 + secs(FIRST_LOCKOUT_SECS)),
            Admission::Admit
        );
    }

    #[test]
    fn a_full_table_makes_room_by_forgetting_and_by_evicting_idle_sources() {
        let t0 = Instant::now();
        // Every entry failed once at t0. Inside that minute none is idle, so
        // a newcomer's failure goes to the shared budget.
        let mut limiter = full_table(t0);
        limiter.record_failure(ip("203.0.113.7"), t0 + secs(FAILURE_WINDOW_SECS - 1));
        assert_eq!(limiter.tracked_sources(), MAX_TRACKED_SOURCES);
        assert_eq!(limiter.stats().charged_to_shared_budget, 1);
        assert_eq!(limiter.stats().evicted_idle, 0);
        // Once their failure window has passed they are idle: ONE is evicted
        // (the table stays full) and the newcomer is tracked on its own.
        limiter.record_failure(ip("203.0.113.8"), t0 + secs(FAILURE_WINDOW_SECS));
        assert_eq!(limiter.tracked_sources(), MAX_TRACKED_SOURCES);
        assert_eq!(limiter.stats().evicted_idle, 1);
        assert_eq!(limiter.stats().charged_to_shared_budget, 1);
        assert!(
            limiter
                .sources
                .contains_key(&source_key(ip("203.0.113.8")).expect("key"))
        );
        // An hour after their last failure the old entries are forgotten
        // outright, with no eviction needed.
        limiter.record_failure(ip("203.0.113.9"), t0 + secs(FORGET_AFTER_SECS));
        assert_eq!(
            limiter.tracked_sources(),
            2,
            "the newcomer of a minute in, and this one"
        );
        assert_eq!(limiter.stats().evicted_idle, 1);
        // With room in the table the shared budget is not consulted, even if
        // it is locked.
        let mut limiter = full_table(t0);
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW, t0);
        assert_eq!(limiter.admit(ip("198.51.100.200"), t0), Admission::Refuse);
        limiter.sources.clear();
        assert_eq!(limiter.admit(ip("198.51.100.200"), t0), Admission::Admit);
    }

    #[test]
    fn eviction_takes_the_idle_source_that_failed_longest_ago_and_never_a_locked_one() {
        let t0 = Instant::now();
        let mut limiter = full_table(t0);
        let oldest = ip("10.0.0.0");
        let locked = ip("10.0.0.1");
        // Everyone but `oldest` fails again a minute later, so `oldest` is
        // the least recently failed.
        let later = t0 + secs(FAILURE_WINDOW_SECS);
        for index in 1..MAX_TRACKED_SOURCES as u32 {
            limiter.record_failure(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index)), later);
        }
        // Another minute on everyone is idle; then `locked` is locked out.
        let now = later + secs(FAILURE_WINDOW_SECS);
        fail(&mut limiter, "10.0.0.1", FAILURES_PER_WINDOW, now);
        assert_eq!(limiter.admit(locked, now), Admission::Refuse, "fixture");
        assert_eq!(limiter.tracked_sources(), MAX_TRACKED_SOURCES);
        // A newcomer evicts `oldest`, and only it.
        limiter.record_failure(ip("203.0.113.8"), now);
        assert_eq!(limiter.stats().evicted_idle, 1);
        assert_eq!(limiter.tracked_sources(), MAX_TRACKED_SOURCES);
        assert!(
            !limiter
                .sources
                .contains_key(&source_key(oldest).expect("key"))
        );
        assert!(
            limiter
                .sources
                .contains_key(&source_key(locked).expect("key"))
        );
        assert_eq!(
            limiter.admit(locked, now),
            Admission::Refuse,
            "its lockout survived"
        );
        // A table in which nobody is idle evicts nobody.
        let mut limiter = full_table(t0);
        limiter.record_failure(ip("203.0.113.8"), t0);
        assert_eq!(limiter.stats().evicted_idle, 0);
        assert_eq!(limiter.stats().charged_to_shared_budget, 1);
        // A table in which the only idle entry is the locked one's neighbour
        // with a zero count: a success brought it to zero, so it is idle
        // inside its window.
        let mut limiter = full_table(t0);
        limiter.record_success(ip("10.0.0.9"));
        limiter.record_failure(ip("203.0.113.8"), t0);
        assert_eq!(limiter.stats().evicted_idle, 1);
        assert!(
            !limiter
                .sources
                .contains_key(&source_key(ip("10.0.0.9")).expect("key"))
        );
    }

    /// The shared budget never doubles: however often it is spent, each of
    /// its lockouts lasts the first lockout time.
    #[test]
    fn the_shared_budget_locks_for_one_window_each_time_and_never_doubles() {
        let t0 = Instant::now();
        let mut limiter = full_table(t0);
        let mut now = t0;
        for round in 0..6 {
            // Keep the table busy so nobody is idle, then spend the budget.
            for index in 0..MAX_TRACKED_SOURCES as u32 {
                limiter.record_failure(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index)), now);
            }
            assert_eq!(limiter.tracked_sources(), MAX_TRACKED_SOURCES);
            assert_eq!(
                limiter.admit(ip("198.51.100.200"), now),
                Admission::Admit,
                "round {round}"
            );
            fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW, now);
            assert_eq!(
                limiter.admit(
                    ip("198.51.100.200"),
                    now + secs(FIRST_LOCKOUT_SECS) - Duration::from_millis(1)
                ),
                Admission::Refuse,
                "round {round}"
            );
            assert_eq!(
                limiter.admit(ip("198.51.100.200"), now + secs(FIRST_LOCKOUT_SECS)),
                Admission::Admit,
                "round {round}: the shared lockout is one window, never longer"
            );
            now += secs(FIRST_LOCKOUT_SECS);
        }
        assert_eq!(
            limiter.stats().evicted_idle,
            0,
            "fixture: the table stayed busy"
        );
    }

    #[test]
    fn the_warning_names_no_source_and_comes_at_most_once_a_minute() {
        let mut limiter = SourceLimiter::new();
        let t0 = Instant::now();
        assert_eq!(limiter.take_warning(t0), None);
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW - 1, t0);
        assert_eq!(
            limiter.take_warning(t0),
            None,
            "failures alone are not a warning"
        );
        fail(&mut limiter, "203.0.113.7", 1, t0);
        let _ = limiter.admit(ip("203.0.113.7"), t0);
        let _ = limiter.admit(ip("203.0.113.7"), t0);
        let line = limiter.take_warning(t0).expect("a lockout began");
        assert_eq!(
            line,
            "1 source lockout(s) began after repeated failures; 2 connection(s) closed while locked out"
        );
        assert!(
            !line.contains("203.0.113"),
            "no source identity in the line"
        );
        assert_eq!(limiter.take_warning(t0), None, "taken once");
        // With nothing new, the passing of the interval alone brings no line.
        let t1 = t0 + secs(WARNING_INTERVAL_SECS);
        assert_eq!(limiter.take_warning(t1), None);
        // A new lockout after the interval is reported at once...
        fail(&mut limiter, "198.51.100.7", FAILURES_PER_WINDOW, t1);
        assert!(limiter.take_warning(t1).is_some());
        // ...and the next one inside the interval waits for it.
        fail(
            &mut limiter,
            "198.51.100.8",
            FAILURES_PER_WINDOW,
            t1 + secs(1),
        );
        assert_eq!(
            limiter.take_warning(t1 + secs(WARNING_INTERVAL_SECS) - Duration::from_millis(1)),
            None
        );
        assert_eq!(
            limiter.take_warning(t1 + secs(WARNING_INTERVAL_SECS)),
            Some(
                "1 source lockout(s) began after repeated failures; 0 connection(s) closed while locked out"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_failure_reported_while_locked_changes_nothing() {
        let mut limiter = SourceLimiter::new();
        let t0 = Instant::now();
        fail(&mut limiter, "203.0.113.7", FAILURES_PER_WINDOW, t0);
        // Connections admitted just before the lockout report their failures.
        fail(
            &mut limiter,
            "203.0.113.7",
            FAILURES_PER_WINDOW * 2,
            t0 + secs(1),
        );
        assert_eq!(limiter.stats().lockouts_begun, 1);
        assert_eq!(
            limiter.admit(ip("203.0.113.7"), t0 + secs(FIRST_LOCKOUT_SECS)),
            Admission::Admit,
            "the lockout was neither extended nor doubled"
        );
    }
}
