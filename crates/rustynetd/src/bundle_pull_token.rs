//! One-use tokens for the anchor bundle-pull listener.
//!
//! The listener used to compare the presented line with a file's content:
//! the same bytes worked forever, for anyone who had seen them once. Now
//! the file's content is a KEY that never crosses the wire, and each pull
//! presents a short-lived token minted from it:
//!
//! ```text
//! v1.<token id, 32 lower-case hex>.<issued_at>.<expires_at>.<tag, 64 lower-case hex>
//! tag = HMAC-SHA-256(key, "rustynet:bundle-pull:v1" | id[16] | issued_at u64 BE | expires_at u64 BE)
//! ```
//!
//! Times are unix seconds in plain decimal. The MAC input is the raw 16-byte
//! id and the two times as big-endian u64, the same encoding the enrollment
//! token uses, under its own domain string so neither kind of token can be
//! presented as the other. The longest token is 142 bytes: 3 (`v1.`) + 32
//! id hex + 1 + 20 + 1 + 20 + 1 + 64 tag hex — the 20-digit times are the
//! u64 worst case (a real 10-digit unix second gives 122). That is inside
//! the listener's 256-byte line cap.
//!
//! One timing note: "valid at most 120 s" is the token's LIFETIME, not the
//! window in which the server accepts it. A token may be minted up to
//! [`PULL_TOKEN_FUTURE_TOLERANCE_SECS`] (30 s) ahead of the anchor's
//! clock, and such a token stays acceptable for up to tolerance + lifetime
//! = 30 + 120 = 150 s counted from the moment it is presented, because the
//! server judges the times against its own clock whenever the token
//! arrives, not against the moment it was minted.
//!
//! The server accepts a token once. In this order, and the order matters:
//!
//! 1. the format, exactly;
//! 2. the tag, in constant time. Nothing below is decided, and nothing is
//!    recorded, for a token whose tag is wrong: a flood of forged tokens
//!    cannot fill the consumed set or burn a real token's id;
//! 3. the times: `expires_at` after `issued_at` by at most
//!    [`MAX_PULL_TOKEN_LIFETIME_SECS`]; `issued_at` at most
//!    [`PULL_TOKEN_FUTURE_TOLERANCE_SECS`] ahead of the server's clock; not
//!    expired;
//! 4. `issued_at` not before this daemon process started. The consumed set
//!    is in memory, so a restart forgets it; in the ordinary case this rule
//!    is what keeps a token used before the restart from being used again
//!    after it: every token minted before the old process ended is older
//!    than the new process's start moment. The rule is NOT airtight across
//!    a restart. The start moment is read from the same wall clock the
//!    tokens are minted against, so a wall clock that stepped backwards
//!    between the mint and the restart, or a holder of the key who minted
//!    ahead of it (check 3 admits an `issued_at` up to
//!    [`PULL_TOKEN_FUTURE_TOLERANCE_SECS`] ahead of the server's clock),
//!    can put the new start moment BEFORE a token's `issued_at`. A token
//!    consumed before such a restart is then admitted again by the fresh,
//!    empty consumed set, and it stays valid there until its own
//!    `expires_at` — up to [`MAX_PULL_TOKEN_LIFETIME_SECS`] of life, 60 s
//!    for a token as minted. The residual replay window is therefore a
//!    restart inside the tolerance window around the token's issue, and a
//!    replay before `issued_at + 60` (or its own expiry, whichever the
//!    token carries). This is an accepted residual: whoever holds the key
//!    can mint fresh valid tokens at will, so replaying one used token
//!    across such a restart grants nothing the key does not already grant;
//! 5. the id not consumed before. Then it is recorded until its own expiry.
//!
//! The consumed set holds an id until that token has expired; expired ids
//! are dropped before the size is judged and do not count toward
//! [`MAX_CONSUMED_PULL_TOKEN_IDS`]. A full set refuses (it never evicts a
//! live id): with a 120 s longest life that takes more than 34 valid pulls a
//! second, which only a holder of the key can produce.
//!
//! Nothing here touches the disk, so the listener's accept path gains no
//! write and no lock shared with enrollment. Every refusal is one answer on
//! the wire, the listener's existing `ERR unauthorized`; the reasons below
//! are for counters and tests.

use std::collections::HashMap;

use hmac::{Hmac, Mac};
use rand::TryRngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const PULL_TOKEN_DOMAIN: &[u8] = b"rustynet:bundle-pull:v1";
const PULL_TOKEN_VERSION: &str = "v1";
const TOKEN_ID_LEN: usize = 16;
const TAG_LEN: usize = 32;

/// The life of a token the client mints.
pub const PULL_TOKEN_TTL_SECS: u64 = 60;
/// The longest life the server accepts.
pub const MAX_PULL_TOKEN_LIFETIME_SECS: u64 = 120;
/// How far ahead of the server's clock `issued_at` may be.
pub const PULL_TOKEN_FUTURE_TOLERANCE_SECS: u64 = 30;
/// Live consumed ids held at once.
pub const MAX_CONSUMED_PULL_TOKEN_IDS: usize = 4096;

/// Why a presented token was not accepted. Never sent on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullTokenRefusal {
    Malformed,
    BadTag,
    LifetimeOutOfRange,
    IssuedInTheFuture,
    Expired,
    IssuedBeforeDaemonStart,
    AlreadyUsed,
    ConsumedSetFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullTokenMintError {
    /// The kernel random source could not supply a token id. There is no
    /// fallback to a weaker source.
    RngUnavailable,
}

fn compute_tag(
    key: &[u8],
    token_id: &[u8; TOKEN_ID_LEN],
    issued_at_unix: u64,
    expires_at_unix: u64,
) -> [u8; TAG_LEN] {
    // HMAC-SHA-256 is defined for a key of any length (RFC 2104), so
    // `new_from_slice` cannot fail.
    #[allow(clippy::expect_used)]
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(PULL_TOKEN_DOMAIN);
    mac.update(token_id);
    mac.update(&issued_at_unix.to_be_bytes());
    mac.update(&expires_at_unix.to_be_bytes());
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&mac.finalize().into_bytes());
    tag
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Exactly `N` bytes from exactly `2 * N` lower-case hex digits.
fn parse_hex_lower<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let [high, low] = pair else {
            return None;
        };
        *slot = (digit(*high)? << 4) | digit(*low)?;
    }
    Some(out)
}

/// A unix time in plain decimal: digits only, no sign, no leading zero
/// (except the number zero), so every value has one spelling.
fn parse_decimal_u64(text: &str) -> Option<u64> {
    if text.is_empty()
        || text.len() > 20
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

fn encode(
    token_id: &[u8; TOKEN_ID_LEN],
    issued_at_unix: u64,
    expires_at_unix: u64,
    tag: &[u8; TAG_LEN],
) -> String {
    format!(
        "{PULL_TOKEN_VERSION}.{}.{issued_at_unix}.{expires_at_unix}.{}",
        hex_lower(token_id),
        hex_lower(tag)
    )
}

/// Mint a token with an explicit id (the id must come from a CSPRNG).
pub fn mint_pull_token_with_id(
    key: &[u8],
    token_id: [u8; TOKEN_ID_LEN],
    issued_at_unix: u64,
) -> String {
    let expires_at_unix = issued_at_unix.saturating_add(PULL_TOKEN_TTL_SECS);
    let tag = compute_tag(key, &token_id, issued_at_unix, expires_at_unix);
    encode(&token_id, issued_at_unix, expires_at_unix, &tag)
}

/// Mint a token for one pull, valid for [`PULL_TOKEN_TTL_SECS`] from
/// `now_unix`. The id is drawn from the kernel random source.
pub fn mint_pull_token(key: &[u8], now_unix: u64) -> Result<String, PullTokenMintError> {
    let mut token_id = [0u8; TOKEN_ID_LEN];
    rand::rngs::OsRng
        .try_fill_bytes(&mut token_id)
        .map_err(|_| PullTokenMintError::RngUnavailable)?;
    Ok(mint_pull_token_with_id(key, token_id, now_unix))
}

struct ParsedToken {
    token_id: [u8; TOKEN_ID_LEN],
    issued_at_unix: u64,
    expires_at_unix: u64,
    tag: [u8; TAG_LEN],
}

fn parse(presented: &str) -> Option<ParsedToken> {
    let mut parts = presented.split('.');
    let (version, id, issued, expires, tag) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    if parts.next().is_some() || version != PULL_TOKEN_VERSION {
        return None;
    }
    Some(ParsedToken {
        token_id: parse_hex_lower(id)?,
        issued_at_unix: parse_decimal_u64(issued)?,
        expires_at_unix: parse_decimal_u64(expires)?,
        tag: parse_hex_lower(tag)?,
    })
}

/// The ids of the tokens this daemon process has accepted and that have
/// not yet expired, and the moment the process started.
///
/// No `Debug`: the keys are token ids, and the workspace's secret-log audit
/// lists this type so that none is added without a review.
pub struct ConsumedPullTokens {
    started_at_unix: u64,
    /// Token id to that token's `expires_at`.
    consumed: HashMap<[u8; TOKEN_ID_LEN], u64>,
}

impl ConsumedPullTokens {
    /// `started_at_unix` is the daemon's start time; a token issued before
    /// it is never accepted.
    pub fn new(started_at_unix: u64) -> Self {
        Self {
            started_at_unix,
            consumed: HashMap::new(),
        }
    }

    /// The moment before which no token is accepted.
    pub fn started_at_unix(&self) -> u64 {
        self.started_at_unix
    }

    /// Live ids held (expired ones may still be counted until the next
    /// accept drops them).
    pub fn len(&self) -> usize {
        self.consumed.len()
    }

    pub fn is_empty(&self) -> bool {
        self.consumed.is_empty()
    }

    /// Accept `presented` once. See the module documentation for the order
    /// of the checks. `key` is the content of the bundle-pull key file.
    pub fn verify_and_consume(
        &mut self,
        key: &[u8],
        presented: &str,
        now_unix: u64,
    ) -> Result<(), PullTokenRefusal> {
        let token = parse(presented).ok_or(PullTokenRefusal::Malformed)?;
        let expected = compute_tag(
            key,
            &token.token_id,
            token.issued_at_unix,
            token.expires_at_unix,
        );
        if expected.ct_eq(&token.tag).unwrap_u8() != 1 {
            return Err(PullTokenRefusal::BadTag);
        }
        // From here on the token was minted by a holder of the key.
        let lifetime = token.expires_at_unix.checked_sub(token.issued_at_unix);
        if !lifetime.is_some_and(|secs| secs > 0 && secs <= MAX_PULL_TOKEN_LIFETIME_SECS) {
            return Err(PullTokenRefusal::LifetimeOutOfRange);
        }
        if token.issued_at_unix > now_unix.saturating_add(PULL_TOKEN_FUTURE_TOLERANCE_SECS) {
            return Err(PullTokenRefusal::IssuedInTheFuture);
        }
        if now_unix >= token.expires_at_unix {
            return Err(PullTokenRefusal::Expired);
        }
        if token.issued_at_unix < self.started_at_unix {
            return Err(PullTokenRefusal::IssuedBeforeDaemonStart);
        }
        // Expired ids are dropped before the set is consulted or measured.
        self.consumed
            .retain(|_, expires_at_unix| *expires_at_unix > now_unix);
        if self.consumed.contains_key(&token.token_id) {
            return Err(PullTokenRefusal::AlreadyUsed);
        }
        if self.consumed.len() >= MAX_CONSUMED_PULL_TOKEN_IDS {
            return Err(PullTokenRefusal::ConsumedSetFull);
        }
        self.consumed.insert(token.token_id, token.expires_at_unix);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"abcdefghijklmnopqrstuvwxyz012345";
    const OTHER_KEY: &[u8] = b"abcdefghijklmnopqrstuvwxyz012346";
    const START: u64 = 1_800_000_000;

    fn id(n: u8) -> [u8; TOKEN_ID_LEN] {
        [n; TOKEN_ID_LEN]
    }

    /// A token with chosen times, signed with `key`.
    fn token(key: &[u8], token_id: [u8; TOKEN_ID_LEN], issued: u64, expires: u64) -> String {
        encode(
            &token_id,
            issued,
            expires,
            &compute_tag(key, &token_id, issued, expires),
        )
    }

    fn set() -> ConsumedPullTokens {
        ConsumedPullTokens::new(START)
    }

    #[test]
    fn the_token_format_and_the_mac_input_are_pinned() {
        let minted = mint_pull_token_with_id(KEY, id(0xab), START);
        // Independent computation of the tag over the documented input.
        let mut mac = HmacSha256::new_from_slice(KEY).expect("key");
        mac.update(b"rustynet:bundle-pull:v1");
        mac.update(&[0xab; 16]);
        mac.update(&START.to_be_bytes());
        mac.update(&(START + PULL_TOKEN_TTL_SECS).to_be_bytes());
        let tag = hex_lower(&mac.finalize().into_bytes());
        assert_eq!(
            minted,
            format!(
                "v1.{}.{START}.{}.{tag}",
                "ab".repeat(16),
                START + PULL_TOKEN_TTL_SECS
            )
        );
        assert_eq!(tag.len(), 64);
        // The longest token fits the listener's 256-byte line.
        let longest = token(KEY, id(0xff), u64::MAX - 60, u64::MAX);
        assert_eq!(longest.len(), 3 + 32 + 1 + 20 + 1 + 20 + 1 + 64);
        assert!(longest.len() <= 256);
        // Two mints differ (fresh ids) and both verify.
        let first = mint_pull_token(KEY, START).expect("mint");
        let second = mint_pull_token(KEY, START).expect("mint");
        assert_ne!(first, second);
        let mut consumed = set();
        assert_eq!(consumed.verify_and_consume(KEY, &first, START), Ok(()));
        assert_eq!(consumed.verify_and_consume(KEY, &second, START), Ok(()));
    }

    #[test]
    fn a_token_is_accepted_once_and_refused_the_second_time() {
        let mut consumed = set();
        let minted = mint_pull_token_with_id(KEY, id(1), START);
        assert_eq!(consumed.verify_and_consume(KEY, &minted, START + 1), Ok(()));
        assert_eq!(
            consumed.verify_and_consume(KEY, &minted, START + 1),
            Err(PullTokenRefusal::AlreadyUsed),
            "byte-identical second presentation"
        );
        assert_eq!(
            consumed.verify_and_consume(KEY, &minted, START + PULL_TOKEN_TTL_SECS - 1),
            Err(PullTokenRefusal::AlreadyUsed)
        );
        assert_eq!(consumed.len(), 1);
    }

    #[test]
    fn a_wrong_tag_is_refused_before_anything_is_recorded() {
        let mut consumed = set();
        let good = mint_pull_token_with_id(KEY, id(2), START);
        // Signed with another key; one hex digit of the tag changed; one
        // field changed under the same tag.
        let forged = mint_pull_token_with_id(OTHER_KEY, id(2), START);
        let mut flipped = good.clone().into_bytes();
        let last = flipped.len() - 1;
        flipped[last] = if flipped[last] == b'0' { b'1' } else { b'0' };
        let flipped = String::from_utf8(flipped).expect("ascii");
        let moved = good.replacen(&START.to_string(), &(START + 1).to_string(), 1);
        for bad in [&forged, &flipped, &moved] {
            assert_eq!(
                consumed.verify_and_consume(KEY, bad, START),
                Err(PullTokenRefusal::BadTag),
                "{bad}"
            );
        }
        assert!(consumed.is_empty(), "a refused tag must record nothing");
        // The real token with the same id is still accepted afterwards.
        assert_eq!(consumed.verify_and_consume(KEY, &good, START), Ok(()));
    }

    /// Byte coverage of the tag compare: a token whose tag differs from
    /// the correct tag in its FIRST byte only (the first two hex digits)
    /// and one that differs in its LAST byte only (the last two hex
    /// digits) are both refused with the bad-tag reason, before anything
    /// is recorded, and the real token still works afterwards. A compare
    /// that skipped either end of the tag would admit one of these.
    #[test]
    fn a_tag_differing_only_in_its_first_or_last_byte_is_refused() {
        let minted = mint_pull_token_with_id(KEY, id(21), START);
        let parts: Vec<&str> = minted.split('.').collect();
        let rebuild = |tag_hex: &str| format!("{}.{}", parts[..4].join("."), tag_hex);
        let tag = parts[4].to_owned();
        let flip_digit = |hex: &str, at: usize| {
            let mut bytes = hex.as_bytes().to_vec();
            bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
            String::from_utf8(bytes).expect("ascii")
        };
        let first_byte_changed = rebuild(&flip_digit(&tag, 0));
        let last_byte_changed = rebuild(&flip_digit(&tag, tag.len() - 1));
        assert_ne!(first_byte_changed, last_byte_changed);
        let mut consumed = set();
        for forged in [&first_byte_changed, &last_byte_changed] {
            assert_eq!(
                consumed.verify_and_consume(KEY, forged, START),
                Err(PullTokenRefusal::BadTag),
                "{forged}"
            );
        }
        assert!(consumed.is_empty(), "a refused tag must record nothing");
        let good = rebuild(&tag);
        assert_eq!(consumed.verify_and_consume(KEY, &good, START), Ok(()));
    }

    /// The consumed-set cap is pinned by VALUE: exactly 4096 distinct
    /// valid tokens are accepted, the 4097th NEW one is refused as set
    /// full, and every one of the first 4096 is still refused as
    /// already-used while the set is full. The literal 4096 is deliberate:
    /// a test that derives its expectation from
    /// [`MAX_CONSUMED_PULL_TOKEN_IDS`] would drift together with the
    /// constant instead of pinning it.
    #[test]
    fn the_consumed_set_cap_is_pinned_at_4096_live_ids_by_value() {
        let minted: Vec<String> = (0..4096u64)
            .map(|n| {
                let mut token_id = [0u8; TOKEN_ID_LEN];
                token_id[..8].copy_from_slice(&n.to_be_bytes());
                mint_pull_token_with_id(KEY, token_id, START)
            })
            .collect();
        let mut consumed = set();
        for (n, token) in minted.iter().enumerate() {
            assert_eq!(
                consumed.verify_and_consume(KEY, token, START),
                Ok(()),
                "token {n} of 4096 must be accepted"
            );
        }
        assert_eq!(consumed.len(), 4096);
        // The 4097th NEW valid token is refused as set full; nothing is
        // evicted to make room for it.
        let mut token_id = [0u8; TOKEN_ID_LEN];
        token_id[..8].copy_from_slice(&4096u64.to_be_bytes());
        let overflow = mint_pull_token_with_id(KEY, token_id, START);
        assert_eq!(
            consumed.verify_and_consume(KEY, &overflow, START),
            Err(PullTokenRefusal::ConsumedSetFull)
        );
        assert_eq!(consumed.len(), 4096);
        // While the set is full, the first 4096 are each still refused as
        // already-used — the first, a middle one, and the last.
        for n in [0u64, 2048, 4095] {
            let mut token_id = [0u8; TOKEN_ID_LEN];
            token_id[..8].copy_from_slice(&n.to_be_bytes());
            let replay = mint_pull_token_with_id(KEY, token_id, START);
            let replay = match consumed.verify_and_consume(KEY, &replay, START) {
                Err(PullTokenRefusal::AlreadyUsed) => replay,
                other => panic!("token {n} replay must be already-used, got {other:?}"),
            };
            assert_eq!(
                consumed.verify_and_consume(KEY, &replay, START),
                Err(PullTokenRefusal::AlreadyUsed),
                "token {n} replay"
            );
        }
        assert_eq!(consumed.len(), 4096);
    }

    /// The ordering witness: a flood of forged tokens, each with a fresh id
    /// and plausible times, neither fills the consumed set nor stops a
    /// legitimate token; and a wrong tag is reported as a wrong tag even
    /// when the token is also expired, replayed or out of range.
    #[test]
    fn forged_tokens_cannot_fill_the_set_or_reach_the_later_checks() {
        let mut consumed = set();
        for n in 0..(MAX_CONSUMED_PULL_TOKEN_IDS as u64 + 50) {
            let mut token_id = [0u8; TOKEN_ID_LEN];
            token_id[..8].copy_from_slice(&n.to_be_bytes());
            let forged = mint_pull_token_with_id(OTHER_KEY, token_id, START);
            assert_eq!(
                consumed.verify_and_consume(KEY, &forged, START),
                Err(PullTokenRefusal::BadTag)
            );
        }
        assert!(consumed.is_empty());
        let good = mint_pull_token_with_id(KEY, id(3), START);
        assert_eq!(consumed.verify_and_consume(KEY, &good, START), Ok(()));
        // Wrong tag AND: already used / expired / before start / bad lifetime.
        for forged in [
            mint_pull_token_with_id(OTHER_KEY, id(3), START),
            token(OTHER_KEY, id(4), START, START + 1),
            token(OTHER_KEY, id(5), START - 100, START - 40),
            token(OTHER_KEY, id(6), START, START + 100_000),
        ] {
            assert_eq!(
                consumed.verify_and_consume(KEY, &forged, START + 10),
                Err(PullTokenRefusal::BadTag),
                "{forged}"
            );
        }
        assert_eq!(consumed.len(), 1);
    }

    #[test]
    fn the_times_are_judged_to_the_second() {
        let check = |issued: u64, expires: u64, now: u64| {
            set().verify_and_consume(KEY, &token(KEY, id(7), issued, expires), now)
        };
        // Lifetime: more than zero, at most the maximum.
        assert_eq!(
            check(START, START + MAX_PULL_TOKEN_LIFETIME_SECS, START),
            Ok(())
        );
        assert_eq!(
            check(START, START + MAX_PULL_TOKEN_LIFETIME_SECS + 1, START),
            Err(PullTokenRefusal::LifetimeOutOfRange)
        );
        assert_eq!(
            check(START, START, START),
            Err(PullTokenRefusal::LifetimeOutOfRange)
        );
        assert_eq!(
            check(START + 10, START, START),
            Err(PullTokenRefusal::LifetimeOutOfRange)
        );
        // Issued ahead of the server's clock: inside the tolerance only.
        let ahead = START + 100 + PULL_TOKEN_FUTURE_TOLERANCE_SECS;
        assert_eq!(check(ahead, ahead + 60, START + 100), Ok(()));
        assert_eq!(
            check(ahead + 1, ahead + 61, START + 100),
            Err(PullTokenRefusal::IssuedInTheFuture)
        );
        // Expiry: the last valid second is the one before `expires_at`.
        assert_eq!(check(START, START + 60, START + 59), Ok(()));
        assert_eq!(
            check(START, START + 60, START + 60),
            Err(PullTokenRefusal::Expired)
        );
        assert_eq!(
            check(START, START + 60, u64::MAX),
            Err(PullTokenRefusal::Expired)
        );
    }

    /// The bounds are pinned with literal numbers, not with the constants
    /// they pin: a test that derives its expectation from
    /// [`MAX_PULL_TOKEN_LIFETIME_SECS`] or
    /// [`PULL_TOKEN_FUTURE_TOLERANCE_SECS`] drifts together with the
    /// constant and would not notice a one-second change. These
    /// assertions fail if the maximum accepted lifetime moves off 120 s
    /// or the future tolerance moves off 30 s.
    #[test]
    fn the_literal_lifetime_and_future_bounds_are_pinned() {
        let check = |issued: u64, expires: u64, now: u64| {
            set().verify_and_consume(KEY, &token(KEY, id(20), issued, expires), now)
        };
        // A life of exactly 120 s is accepted; 121 s is out of range.
        assert_eq!(check(START, START + 120, START), Ok(()));
        assert_eq!(
            check(START, START + 121, START),
            Err(PullTokenRefusal::LifetimeOutOfRange)
        );
        // A life of zero is out of range, not "expired".
        assert_eq!(
            check(START, START, START),
            Err(PullTokenRefusal::LifetimeOutOfRange)
        );
        // Issued exactly 30 s ahead of the server's clock is accepted;
        // 31 s ahead is refused as issued in the future.
        assert_eq!(check(START + 30, START + 90, START), Ok(()));
        assert_eq!(
            check(START + 31, START + 91, START),
            Err(PullTokenRefusal::IssuedInTheFuture)
        );
    }

    /// A restart forgets the consumed set. A token minted before the
    /// restart, used or not, is refused by the daemon that started after it.
    #[test]
    fn a_token_minted_before_the_daemon_started_is_refused() {
        let minted = mint_pull_token_with_id(KEY, id(8), START - 1);
        assert_eq!(
            set().verify_and_consume(KEY, &minted, START),
            Err(PullTokenRefusal::IssuedBeforeDaemonStart)
        );
        // The same second as the start is accepted.
        let minted = mint_pull_token_with_id(KEY, id(8), START);
        assert_eq!(set().verify_and_consume(KEY, &minted, START), Ok(()));
        // The replay across a restart, end to end.
        let mut before_restart = ConsumedPullTokens::new(START);
        let used = mint_pull_token_with_id(KEY, id(9), START + 5);
        assert_eq!(
            before_restart.verify_and_consume(KEY, &used, START + 5),
            Ok(())
        );
        let mut after_restart = ConsumedPullTokens::new(START + 10);
        assert_eq!(
            after_restart.verify_and_consume(KEY, &used, START + 10),
            Err(PullTokenRefusal::IssuedBeforeDaemonStart)
        );
    }

    /// This documents a known residual, and pins it as the current
    /// behaviour: the "issued before this process started" rule does not
    /// stop a replay across a restart when the token was minted ahead of
    /// the server's clock (or the clock stepped backwards between the mint
    /// and the restart), because the restart's start moment comes from the
    /// same wall clock. A token issued at START + 25, consumed by a daemon
    /// started at START, is admitted again by a fresh set whose start
    /// moment is START + 10 — inside the
    /// [`PULL_TOKEN_FUTURE_TOLERANCE_SECS`] window — and stays valid there
    /// until its own expiry. Revisit this test if the rule changes (for
    /// example a persisted watermark); the owner decides whether to close
    /// the corner.
    #[test]
    fn a_future_issued_token_consumed_before_a_restart_is_admitted_again_inside_the_tolerance_window()
     {
        // Minted 25 s ahead of the first daemon's clock, and used by it.
        let issued = START + 25;
        let used = mint_pull_token_with_id(KEY, id(13), issued);
        let mut before_restart = ConsumedPullTokens::new(START);
        assert_eq!(
            before_restart.verify_and_consume(KEY, &used, issued),
            Ok(())
        );
        // The restart's start moment (START + 10) is BEFORE the token's
        // issue, so the before-start rule does not refuse it, and the fresh
        // consumed set has never seen the id: it is admitted again.
        let mut after_restart = ConsumedPullTokens::new(START + 10);
        assert_eq!(
            after_restart.verify_and_consume(KEY, &used, START + 10),
            Ok(()),
            "the known residual: admitted again inside the tolerance window"
        );
        // It is one-use in the new process too, and it stays valid there
        // until its own expiry (issued + 60).
        assert_eq!(
            after_restart.verify_and_consume(KEY, &used, START + 11),
            Err(PullTokenRefusal::AlreadyUsed)
        );
        assert_eq!(
            after_restart.verify_and_consume(KEY, &used, issued + 60),
            Err(PullTokenRefusal::Expired)
        );
    }

    #[test]
    fn only_the_exact_format_parses() {
        let good = mint_pull_token_with_id(KEY, id(10), START);
        let parts: Vec<&str> = good.split('.').collect();
        assert_eq!(parts.len(), 5);
        let with = |index: usize, value: &str| {
            let mut parts: Vec<String> = parts.iter().map(|part| (*part).to_owned()).collect();
            parts[index] = value.to_owned();
            parts.join(".")
        };
        let upper_id = parts[1].to_uppercase();
        let short_id = &parts[1][..30];
        let spaced_time = format!(" {}", parts[2]);
        let padded_time = format!("0{}", parts[2]);
        let signed_time = format!("+{}", parts[2]);
        let upper_tag = parts[4].to_uppercase();
        let long_tag = format!("{}00", parts[4]);
        let extra_field = format!("{good}.x");
        let trailing_newline = format!("{good}\n");
        for malformed in [
            String::new(),
            "abcdefghijklmnopqrstuvwxyz012345".to_owned(),
            parts[..4].join("."),
            extra_field,
            trailing_newline,
            with(0, "v2"),
            with(0, "V1"),
            with(1, &upper_id),
            with(1, short_id),
            with(1, &"g".repeat(32)),
            with(2, ""),
            with(2, &spaced_time),
            with(2, &padded_time),
            with(2, &signed_time),
            with(2, "18446744073709551616"),
            with(3, "-1"),
            with(4, &upper_tag),
            with(4, &long_tag),
        ] {
            assert_eq!(
                set().verify_and_consume(KEY, &malformed, START),
                Err(PullTokenRefusal::Malformed),
                "{malformed:?}"
            );
        }
        // Zero is spelled "0", and only so.
        assert_eq!(parse_decimal_u64("0"), Some(0));
        assert_eq!(parse_decimal_u64("00"), None);
        assert_eq!(parse_decimal_u64("18446744073709551615"), Some(u64::MAX));
    }

    #[test]
    fn expired_ids_leave_the_set_and_do_not_count_toward_its_size() {
        let mut consumed = set();
        // Fill the set with tokens that all expire at START + 60.
        for n in 0..MAX_CONSUMED_PULL_TOKEN_IDS as u64 {
            let mut token_id = [0u8; TOKEN_ID_LEN];
            token_id[..8].copy_from_slice(&n.to_be_bytes());
            let minted = mint_pull_token_with_id(KEY, token_id, START);
            assert_eq!(consumed.verify_and_consume(KEY, &minted, START), Ok(()));
        }
        assert_eq!(consumed.len(), MAX_CONSUMED_PULL_TOKEN_IDS);
        // Full of live ids: a new valid token is refused, nothing is evicted.
        let late = mint_pull_token_with_id(KEY, id(0xee), START + 30);
        assert_eq!(
            consumed.verify_and_consume(KEY, &late, START + 30),
            Err(PullTokenRefusal::ConsumedSetFull)
        );
        assert_eq!(consumed.len(), MAX_CONSUMED_PULL_TOKEN_IDS);
        // A consumed id is still "already used" while the set is full.
        let first = mint_pull_token_with_id(KEY, [0u8; TOKEN_ID_LEN], START);
        assert_eq!(
            consumed.verify_and_consume(KEY, &first, START + 30),
            Err(PullTokenRefusal::AlreadyUsed)
        );
        // Once they have expired they are dropped and the token is accepted.
        assert_eq!(consumed.verify_and_consume(KEY, &late, START + 60), Ok(()));
        assert_eq!(consumed.len(), 1);
    }

    #[test]
    fn a_token_of_another_kind_or_another_key_is_not_a_pull_token() {
        // The same id and times under the enrollment token's REAL domain
        // string (crate::enrollment_token::ENROLLMENT_TOKEN_DOMAIN, the
        // same crate): a pull-token line whose tag was computed there is
        // not a pull token.
        let mut mac = HmacSha256::new_from_slice(KEY).expect("key");
        mac.update(crate::enrollment_token::ENROLLMENT_TOKEN_DOMAIN);
        mac.update(&id(11));
        mac.update(&START.to_be_bytes());
        mac.update(&(START + 60).to_be_bytes());
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&mac.finalize().into_bytes());
        let other_domain = encode(&id(11), START, START + 60, &tag);
        assert_eq!(
            set().verify_and_consume(KEY, &other_domain, START),
            Err(PullTokenRefusal::BadTag)
        );
        // The key itself, presented as the old static token was.
        assert_eq!(
            set().verify_and_consume(KEY, "abcdefghijklmnopqrstuvwxyz012345", START),
            Err(PullTokenRefusal::Malformed)
        );
        // An empty key still yields a well-defined tag (the key file's own
        // rules, at least 32 bytes, are the listener's, not this module's).
        let minted = mint_pull_token_with_id(b"", id(12), START);
        assert_eq!(set().verify_and_consume(b"", &minted, START), Ok(()));
        assert_eq!(
            set().verify_and_consume(KEY, &minted, START),
            Err(PullTokenRefusal::BadTag)
        );
    }
}
