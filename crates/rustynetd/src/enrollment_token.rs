#![forbid(unsafe_code)]
// AQ-08 step 3b: deny the panic-family lints in this module's non-test
// code. The crate-wide Cargo.toml [lints] table replaces this at the end
// of AQ-08 step 3.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! D2.7 — Enrollment tokens.
//!
//! Per the dataplane execution plan §D2.7, a new device joins the
//! rustynet by presenting a one-time HMAC-authenticated enrollment
//! token. The token is minted by an operator (via the rustynet CLI)
//! and handed to the device out-of-band (QR code, file copy, paste).
//! No accounts, no SaaS-mediated identity, no third-party trust.
//!
//! Token shape (URL-safe base64 of the binary):
//!
//! ```text
//! +-----------+----------+--------------+----------+
//! | token_id  | issued_at| expires_at   | hmac_tag |
//! | 16 bytes  | u64 BE   | u64 BE       | 32 bytes |
//! +-----------+----------+--------------+----------+
//! ```
//!
//! The HMAC tag is computed over `b"rustynet:enrollment:v1" || token_id
//! || issued_at || expires_at` using HMAC-SHA256 keyed with the
//! daemon's enrollment secret (a 32-byte random key stored alongside
//! the runtime WireGuard key). The secret never leaves the daemon
//! host.
//!
//! Verification + consume is a single atomic operation: the consumer
//! looks up the token_id in its consumed-set, refuses if already
//! seen, recomputes the HMAC tag, compares constant-time, then checks
//! `expires_at > now()`. Single-use guarantee comes from the
//! consumed-set tracking — the daemon persists it across restarts
//! using the same watermark pattern as membership and trust.
//!
//! Security framing:
//!
//! * Domain separation via the `"rustynet:enrollment:v1"` prefix
//!   prevents a relay-session or peer-gossip HMAC from being misused
//!   as an enrollment token.
//! * Constant-time tag comparison via `subtle::ConstantTimeEq` so a
//!   timing oracle cannot leak the secret.
//! * The TTL is the second line of defence: even if the consumed-set
//!   is corrupted or rolled back, an old token cannot be replayed
//!   beyond its expiry.
//! * The token does NOT carry the enrollee's identity. The enrollee
//!   sends its public key + the token in a separate enrollment
//!   message; the daemon validates the token and, on success, adds
//!   the enrollee's public key to the membership snapshot. The
//!   token is opaque to the enrollee.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::TryRngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Domain separation prefix mixed into every enrollment HMAC.
pub const ENROLLMENT_TOKEN_DOMAIN: &[u8] = b"rustynet:enrollment:v1";

/// Default TTL for a freshly-minted token. The operator can override
/// via the CLI flag, but 30 minutes is the strict-secure-practical
/// default — long enough to walk a device through setup, short
/// enough that a token left on a shared screen doesn't outlive the
/// operator's attention.
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 30 * 60;

/// Maximum TTL the daemon will accept on mint. Tokens with a longer
/// requested TTL are rejected at mint time; the cap is "if you're
/// expecting an enrollment to take more than a day there's a process
/// problem". Operators can request a fresh token instead of a
/// long-lived one.
pub const MAX_TOKEN_TTL_SECS: u64 = 24 * 60 * 60;

/// Length of the random token identifier. 128 bits is more than enough
/// collision resistance for a single-use, TTL-bounded token.
pub const TOKEN_ID_LEN: usize = 16;

/// Length of the HMAC tag. SHA-256 → 32 bytes.
pub const TOKEN_TAG_LEN: usize = 32;

/// Binary token size: 16 token_id + 8 issued + 8 expires + 32 tag.
pub const TOKEN_BINARY_LEN: usize = TOKEN_ID_LEN + 8 + 8 + TOKEN_TAG_LEN;

/// Length of the daemon's enrollment secret key.
pub const ENROLLMENT_SECRET_LEN: usize = 32;

/// One enrollment token, decoded into its component fields. The
/// binary on-wire form is the URL-safe base64 of this struct's
/// canonical layout.
///
/// **Security**: the `tag` field IS the bearer credential — anyone
/// holding the (token_id, issued_at, expires_at, tag) tuple can
/// redeem the token. The custom `Debug` impl redacts the tag so a
/// stray `log::debug!("{:?}", token)` cannot leak it. `Drop` zeroises
/// both the tag and the token_id so a freed token does not leave the
/// credential floating in heap-reused memory.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollmentToken {
    pub token_id: [u8; TOKEN_ID_LEN],
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub tag: [u8; TOKEN_TAG_LEN],
}

impl std::fmt::Debug for EnrollmentToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentToken")
            .field("token_id", &"<redacted>")
            .field("issued_at_unix", &self.issued_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("tag", &"<redacted>")
            .finish()
    }
}

impl Drop for EnrollmentToken {
    fn drop(&mut self) {
        self.token_id.zeroize();
        self.tag.zeroize();
    }
}

#[derive(Debug)]
pub enum EnrollmentTokenError {
    /// Requested TTL is zero or exceeds [`MAX_TOKEN_TTL_SECS`].
    TtlOutOfRange { requested: u64, max: u64 },
    /// Local clock is before UNIX_EPOCH.
    TimestampUnavailable,
    /// Kernel CSPRNG (`OsRng`) refused to provide entropy. Fail closed
    /// — we never fall back to a non-CSPRNG source for token material.
    RngUnavailable,
    /// Couldn't decode the token (bad base64, wrong byte length,
    /// invalid layout).
    Malformed(String),
    /// The HMAC tag did not match the recomputed value under the
    /// daemon's enrollment secret. Either the secret is wrong (peer
    /// presenting a token from a different daemon) or the token was
    /// tampered with.
    TagMismatch,
    /// The token has expired.
    Expired { expired_secs_ago: u64 },
    /// The token has already been redeemed.
    AlreadyConsumed,
    /// The token's claimed issued_at is in the future relative to
    /// our clock by more than a tolerable skew. Rejected to stop a
    /// time-shifted attacker minting tokens with extended lifetime.
    IssuedInFuture { drift_secs: u64 },
    /// The token id is in the daemon's revocation set (S2) and its
    /// retention window has not elapsed. Revocation outlives expiry:
    /// an expired-but-revoked id still refuses.
    Revoked,
}

impl std::fmt::Display for EnrollmentTokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnrollmentTokenError::TtlOutOfRange { requested, max } => write!(
                f,
                "requested enrollment TTL {requested}s out of range (max {max}s)"
            ),
            EnrollmentTokenError::TimestampUnavailable => {
                write!(f, "local clock is before UNIX_EPOCH")
            }
            EnrollmentTokenError::RngUnavailable => write!(
                f,
                "kernel CSPRNG (OsRng) refused to provide entropy; refusing to mint with weak randomness"
            ),
            EnrollmentTokenError::Malformed(msg) => write!(f, "malformed enrollment token: {msg}"),
            EnrollmentTokenError::TagMismatch => write!(f, "enrollment token HMAC tag mismatch"),
            EnrollmentTokenError::Expired { expired_secs_ago } => {
                write!(f, "enrollment token expired {expired_secs_ago}s ago")
            }
            EnrollmentTokenError::AlreadyConsumed => {
                write!(f, "enrollment token has already been redeemed")
            }
            EnrollmentTokenError::IssuedInFuture { drift_secs } => write!(
                f,
                "enrollment token issued_at is {drift_secs}s in the future; rejecting"
            ),
            EnrollmentTokenError::Revoked => {
                write!(f, "enrollment token has been revoked")
            }
        }
    }
}

impl std::error::Error for EnrollmentTokenError {}

/// Maximum allowed issued_at drift into the future before we treat the
/// token as a clock-skew attack. Symmetric with the gossip freshness
/// window — 5 minutes is generous for clock drift but tight enough
/// that a token issued an hour from now is clearly malicious.
pub const ISSUED_AT_FUTURE_TOLERANCE_SECS: u64 = 300;

/// Generate a fresh enrollment secret. Used once at daemon bring-up
/// and persisted under the daemon's state directory.
///
/// Uses `rand::rngs::OsRng` directly (not the threaded `rand::rng()`)
/// so the secret is drawn from the kernel CSPRNG with no intermediate
/// reseeded state. Returns a `Zeroizing<[u8; …]>` wrapper so the
/// secret is wiped on drop and can be passed through the daemon's
/// state-loading code paths without inadvertently leaving copies in
/// heap-reused memory.
///
/// Returns `None` if the kernel RNG is unavailable (e.g. very early
/// boot before the entropy pool is initialised); callers must NOT
/// fall back to a non-CSPRNG source.
pub fn generate_enrollment_secret() -> Option<Zeroizing<[u8; ENROLLMENT_SECRET_LEN]>> {
    let mut out = Zeroizing::new([0u8; ENROLLMENT_SECRET_LEN]);
    rand::rngs::OsRng.try_fill_bytes(out.as_mut_slice()).ok()?;
    Some(out)
}

fn current_unix_seconds() -> Result<u64, EnrollmentTokenError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| EnrollmentTokenError::TimestampUnavailable)
}

fn compute_tag(
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    token_id: &[u8; TOKEN_ID_LEN],
    issued_at_unix: u64,
    expires_at_unix: u64,
) -> [u8; TOKEN_TAG_LEN] {
    // HMAC-SHA256 is defined over keys of ANY length (RFC 2104), so
    // `new_from_slice` cannot fail for the `&[u8; ENROLLMENT_SECRET_LEN]`
    // key argument: failure is impossible by construction (AQ-08 step 3b).
    #[allow(clippy::expect_used)]
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(ENROLLMENT_TOKEN_DOMAIN);
    mac.update(token_id);
    mac.update(&issued_at_unix.to_be_bytes());
    mac.update(&expires_at_unix.to_be_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut tag = [0u8; TOKEN_TAG_LEN];
    tag.copy_from_slice(&bytes);
    tag
}

/// Mint a fresh enrollment token under the daemon's secret. Returns
/// the URL-safe-base64 encoding suitable for handing to an operator
/// (printable, QR-encodable).
pub fn mint_token(
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ttl_secs: u64,
) -> Result<(EnrollmentToken, String), EnrollmentTokenError> {
    if ttl_secs == 0 || ttl_secs > MAX_TOKEN_TTL_SECS {
        return Err(EnrollmentTokenError::TtlOutOfRange {
            requested: ttl_secs,
            max: MAX_TOKEN_TTL_SECS,
        });
    }
    let issued_at_unix = current_unix_seconds()?;
    mint_token_with_clock(secret, ttl_secs, issued_at_unix)
}

/// Test-friendly variant taking an explicit issued_at clock.
pub fn mint_token_with_clock(
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ttl_secs: u64,
    issued_at_unix: u64,
) -> Result<(EnrollmentToken, String), EnrollmentTokenError> {
    if ttl_secs == 0 || ttl_secs > MAX_TOKEN_TTL_SECS {
        return Err(EnrollmentTokenError::TtlOutOfRange {
            requested: ttl_secs,
            max: MAX_TOKEN_TTL_SECS,
        });
    }
    // OsRng directly so a one-time token_id is drawn straight from the
    // kernel CSPRNG. ThreadRng would also be CSPRNG-grade but the
    // direct call closes one extra layer of "what if the thread RNG
    // is misconfigured" defence-in-depth concern. If the kernel RNG
    // fails (very early boot, no entropy pool), we MUST not fall
    // back to a non-CSPRNG.
    let mut token_id = [0u8; TOKEN_ID_LEN];
    rand::rngs::OsRng
        .try_fill_bytes(&mut token_id)
        .map_err(|_| EnrollmentTokenError::RngUnavailable)?;
    let expires_at_unix = issued_at_unix.saturating_add(ttl_secs);
    let tag = compute_tag(secret, &token_id, issued_at_unix, expires_at_unix);
    let token = EnrollmentToken {
        token_id,
        issued_at_unix,
        expires_at_unix,
        tag,
    };
    let encoded = encode_token(&token);
    Ok((token, encoded))
}

/// Test-only: mint with a FIXED token id and the real tag derivation.
/// Used by consume-path tests to exercise ids that share an 8-hex
/// display prefix (review fix F2 sibling tests).
#[cfg(test)]
pub(crate) fn mint_token_with_fixed_id_for_tests(
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    token_id: [u8; TOKEN_ID_LEN],
    issued_at_unix: u64,
    expires_at_unix: u64,
) -> EnrollmentToken {
    EnrollmentToken {
        token_id,
        issued_at_unix,
        expires_at_unix,
        tag: compute_tag(secret, &token_id, issued_at_unix, expires_at_unix),
    }
}

/// Encode a token as URL-safe base64 (no padding).
pub fn encode_token(token: &EnrollmentToken) -> String {
    let mut buf = Vec::with_capacity(TOKEN_BINARY_LEN);
    buf.extend_from_slice(&token.token_id);
    buf.extend_from_slice(&token.issued_at_unix.to_be_bytes());
    buf.extend_from_slice(&token.expires_at_unix.to_be_bytes());
    buf.extend_from_slice(&token.tag);
    URL_SAFE_NO_PAD.encode(&buf)
}

/// Pre-decode length cap on the URL-safe-base64 token string. A
/// valid token is exactly `TOKEN_BINARY_LEN` (64) bytes, which
/// base64-no-pad encodes to `ceil(64 * 4 / 3) = 86` ASCII chars.
/// We add a small slack (the operator might paste with leading/
/// trailing whitespace) and reject anything substantially larger
/// without spending memory on the decode. Stops a hostile peer
/// from forcing us to allocate ~750 KB of plaintext for a 1 MB
/// junk input.
const MAX_ENCODED_TOKEN_LEN: usize = 128;

/// Decode a URL-safe-base64 token back into its component fields.
/// Pure parser — does not validate the HMAC tag or the expiry.
///
/// **Security**:
/// * Rejects inputs longer than [`MAX_ENCODED_TOKEN_LEN`] BEFORE
///   the base64 decode allocates, so a 1 MB hostile input fails
///   in O(1) rather than O(input_len).
/// * The intermediate `Vec<u8>` from the base64 decode carries the
///   HMAC tag (bearer credential). We wrap it in
///   `Zeroizing<Vec<u8>>` so the buffer is wiped before its
///   allocation returns to the heap allocator — otherwise the tag
///   would briefly reside in heap-reused memory between the decode
///   and the field copies completing.
pub fn decode_token(encoded: &str) -> Result<EnrollmentToken, EnrollmentTokenError> {
    let trimmed = encoded.trim();
    if trimmed.len() > MAX_ENCODED_TOKEN_LEN {
        return Err(EnrollmentTokenError::Malformed(format!(
            "encoded token exceeds {MAX_ENCODED_TOKEN_LEN}-byte cap ({} bytes); refusing to decode",
            trimmed.len()
        )));
    }
    let bytes: Zeroizing<Vec<u8>> = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(trimmed)
            .map_err(|e| EnrollmentTokenError::Malformed(format!("base64 decode: {e}")))?,
    );
    // Same refutable condition and error text as the
    // `len() != TOKEN_BINARY_LEN` gate it replaces: try_from fails
    // exactly when the decoded length differs.
    let raw: [u8; TOKEN_BINARY_LEN] = <[u8; TOKEN_BINARY_LEN]>::try_from(bytes.as_slice())
        .map_err(|_| {
            EnrollmentTokenError::Malformed(format!(
                "expected {TOKEN_BINARY_LEN} bytes after base64 decode, got {}",
                bytes.len()
            ))
        })?;
    let mut token_id = [0u8; TOKEN_ID_LEN];
    token_id.copy_from_slice(&raw[..TOKEN_ID_LEN]);
    let mut issued_at_bytes = [0u8; 8];
    issued_at_bytes.copy_from_slice(&raw[TOKEN_ID_LEN..TOKEN_ID_LEN + 8]);
    let issued_at_unix = u64::from_be_bytes(issued_at_bytes);
    let mut expires_at_bytes = [0u8; 8];
    expires_at_bytes.copy_from_slice(&raw[TOKEN_ID_LEN + 8..TOKEN_ID_LEN + 16]);
    let expires_at_unix = u64::from_be_bytes(expires_at_bytes);
    let mut tag = [0u8; TOKEN_TAG_LEN];
    tag.copy_from_slice(&raw[TOKEN_ID_LEN + 16..]);
    Ok(EnrollmentToken {
        token_id,
        issued_at_unix,
        expires_at_unix,
        tag,
    })
}

/// Bookkeeping for already-consumed token IDs, keyed to each token's
/// expiry so expired entries can be pruned instead of growing forever.
/// Persisted via the daemon's watermark spool pattern so single-use
/// survives restart.
#[derive(Default, Clone)]
pub struct ConsumedTokenLedger {
    inner: HashMap<[u8; TOKEN_ID_LEN], u64>,
}

// AQ-115/F3: the ledger keys are consumed EnrollmentToken token ids —
// bearer halves of an enrollment secret — so the blanket `Debug` derive is
// replaced by a redacting impl that exposes only the entry count. The type
// is pinned on FORBIDDEN_DEBUG_SECRET_TYPES in secret_log_audit, so a
// future re-derive fails the X3 no-secret-leakage gate. There are no
// `{:?}` call sites for this type in the workspace.
impl std::fmt::Debug for ConsumedTokenLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsumedTokenLedger")
            .field("consumed_count", &self.inner.len())
            .finish()
    }
}

/// Expiry recorded for entries migrated from ledger format v1, which
/// stored bare token ids with no expiry. They are never auto-pruned —
/// conservative, since pruning an entry that is still unexpired would
/// let a replayed token be consumed twice.
pub(crate) const NO_EXPIRY_RECORDED: u64 = u64::MAX;

impl ConsumedTokenLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn was_consumed(&self, token_id: &[u8; TOKEN_ID_LEN]) -> bool {
        self.inner.contains_key(token_id)
    }

    /// Record a consumption together with the token's expiry instant so
    /// [`purge_expired_against`] can retire it once it no longer matters.
    pub fn record_consumed(&mut self, token_id: [u8; TOKEN_ID_LEN], expires_at_unix: u64) {
        self.inner.entry(token_id).or_insert(expires_at_unix);
    }

    pub fn consumed_count(&self) -> usize {
        self.inner.len()
    }

    /// Drop entries whose expiry has passed. Safe because an expired
    /// token is rejected by the expiry check before the ledger is ever
    /// consulted — once a token is expired we do not need to remember
    /// having seen it. Returns how many entries were removed.
    pub fn purge_expired_against(&mut self, now_unix: u64) -> usize {
        let before = self.inner.len();
        self.inner.retain(|_, expires_at| *expires_at > now_unix);
        before - self.inner.len()
    }

    /// Iterate every consumed (token_id, expiry) pair. Used by the spool
    /// writer. Order is unspecified — callers that need a deterministic
    /// on-disk layout should sort the result.
    pub fn iter_consumed_with_expiry(
        &self,
    ) -> impl Iterator<Item = ([u8; TOKEN_ID_LEN], u64)> + '_ {
        self.inner.iter().map(|(id, exp)| (*id, *exp))
    }
}

/// Errors surfaced by the ledger and secret spool helpers.
#[derive(Debug)]
pub enum EnrollmentSpoolError {
    /// File I/O failure (read/write/rename). Carries a sanitised
    /// message — the actual path is NOT included so a leaked daemon
    /// log cannot reveal the spool layout to a reader who shouldn't
    /// have it.
    Io(String),
    /// File structure is malformed: wrong version byte, truncated
    /// length, non-hex token id, etc. Fail-closed.
    Corrupt(&'static str),
}

impl std::fmt::Display for EnrollmentSpoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnrollmentSpoolError::Io(msg) => write!(f, "enrollment spool i/o: {msg}"),
            EnrollmentSpoolError::Corrupt(reason) => {
                write!(f, "enrollment spool corrupt: {reason}")
            }
        }
    }
}

impl std::error::Error for EnrollmentSpoolError {}

/// Wire-format version byte for the on-disk ledger spool. Bumped
/// only on schema change; an older daemon reading a newer file
/// rejects fail-closed.
const LEDGER_WIRE_VERSION: u8 = 2;

/// Ledger format written by the previous schema: bare hex token ids
/// under `consumed=` with no expiry recorded. Still readable — such
/// entries are loaded with [`NO_EXPIRY_RECORDED`] so they are never
/// auto-pruned (conservative: pruning an unexpired entry would let a
/// replayed token be consumed twice).
const LEGACY_LEDGER_WIRE_VERSION: u8 = 1;

/// Upper bound on the on-disk single-use ledger (ENR-08), enforced on **both**
/// read and write so the daemon can never persist a ledger it will later refuse
/// to load.
///
/// Each consumed entry is a 16-byte token id rendered as 32 hex characters plus
/// its expiry and separators (~50 bytes), so this admits ~20k live entries.
///
/// The write-side check stays as defense-in-depth now that expired entries are
/// pruned on every redemption (`purge_expired_against`): it guarantees the daemon
/// can never persist a file its own reader would refuse. A read cap alone would
/// eventually reject a file the daemon itself wrote, aborting every subsequent
/// redemption — failing at write time instead keeps the failure actionable and
/// never produces an unreadable file. Legacy v1 entries carry no expiry and are
/// never pruned, so a long-lived upgrade from v1 can still fill the spool; that
/// failure remains actionable (delete the spool after confirming no unexpired
/// tokens are outstanding).
const MAX_LEDGER_FILE_BYTES: u64 = 1024 * 1024;

/// Fail-closed file-type gate for every state file this module reads.
/// The path must be a regular file and must NOT be a symlink. The check
/// runs on `symlink_metadata` — the link itself — so the verdict can never
/// be influenced by what the link points at. A symlinked credential or
/// ledger path would let a local attacker who can plant a link in the
/// state directory redirect the daemon's read at an arbitrary target file
/// (same control as `key_material::validate_secret_file_security` and the
/// macOS runtime ACL evaluator).
pub(crate) fn ensure_regular_file_no_symlink(path: &Path) -> Result<(), EnrollmentSpoolError> {
    let meta =
        std::fs::symlink_metadata(path).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(EnrollmentSpoolError::Corrupt(
            "enrollment state file must not be a symlink",
        ));
    }
    if !meta.file_type().is_file() {
        return Err(EnrollmentSpoolError::Corrupt(
            "enrollment state file must be a regular file",
        ));
    }
    Ok(())
}

/// Read a consumed-token ledger from disk. Returns `Ok(default)`
/// when the file is absent (fresh daemon). Returns
/// `Err(Corrupt)` on any structural mismatch.
pub fn load_ledger(path: &std::path::Path) -> Result<ConsumedTokenLedger, EnrollmentSpoolError> {
    use std::fs;
    // `Path::exists()` is false not only for ENOENT but also for a dangling
    // symlink and for EACCES/ENOTDIR anywhere on the path; reading the
    // ledger as EMPTY in those cases would forget consumed tokens and
    // admit a replay. Only a PROVABLY absent path (ENOENT on the link
    // itself, seen through symlink_metadata) returns the empty ledger;
    // anything else refuses (review fix B2, consumed-token ledger).
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ConsumedTokenLedger::new());
        }
        Err(_) => {
            return Err(EnrollmentSpoolError::Corrupt(
                "enrollment state file path cannot be inspected; refusing to treat it as absent",
            ));
        }
        Ok(_) => {}
    }
    // ENR-08: gate permissions and size before reading, mirroring `load_secret`.
    //
    // `load_secret` rejects any group/world bit and caps the size in O(1); this
    // function did neither, despite the ledger being the single-use enforcement
    // state — its integrity matters as much as the secret's confidentiality. A
    // world-writable ledger was previously read without complaint, and an
    // oversized one was read entirely into memory before any validation.
    // `write_ledger` always writes 0o600, so a looser mode means something else
    // touched the file: fail closed so the operator notices.
    //
    // The permission half is `cfg(unix)` only, at exact parity with `load_secret`.
    // That parity is deliberate, but it is also the same shape as CRY-05 /
    // AUDIT-027 (a `cfg(not(unix))` path that validates nothing), and rustynetd
    // ships a Windows service — so on Windows only the size bound below applies.
    // Tracked with that finding rather than diverging from `load_secret` here.
    ensure_regular_file_no_symlink(path)?;
    let metadata = fs::metadata(path).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    if metadata.len() > MAX_LEDGER_FILE_BYTES {
        return Err(EnrollmentSpoolError::Corrupt(
            "enrollment ledger file is larger than the supported maximum",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(EnrollmentSpoolError::Corrupt(
                "enrollment ledger file has group/world permission bits set",
            ));
        }
    }
    let content =
        fs::read_to_string(path).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    let mut version: Option<u8> = None;
    let mut saw_consumed_exp = false;
    let mut legacy_consumed_nonempty = false;
    let mut ledger = ConsumedTokenLedger::new();
    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(EnrollmentSpoolError::Corrupt(
                "ledger line missing key/value separator",
            ));
        };
        match key {
            "version" => {
                version = value.parse::<u8>().ok();
            }
            "consumed" => {
                // v1: consumed=<hex32>,<hex32>,... (32 hex chars per id
                // because TOKEN_ID_LEN is 16 bytes). Entries carry no
                // expiry; they load with NO_EXPIRY_RECORDED so they are
                // never auto-pruned.
                if value.is_empty() {
                    continue;
                }
                legacy_consumed_nonempty = true;
                for entry in value.split(',') {
                    if entry.len() != TOKEN_ID_LEN * 2 {
                        return Err(EnrollmentSpoolError::Corrupt(
                            "ledger consumed entry has wrong hex length",
                        ));
                    }
                    let mut id = [0u8; TOKEN_ID_LEN];
                    // The wrong-hex-length gate above makes chunks(2) yield
                    // exactly TOKEN_ID_LEN chunks, so the zip covers every slot.
                    for (chunk, slot) in entry.as_bytes().chunks(2).zip(id.iter_mut()) {
                        let hex = std::str::from_utf8(chunk).map_err(|_| {
                            EnrollmentSpoolError::Corrupt("ledger consumed entry is not ASCII")
                        })?;
                        *slot = u8::from_str_radix(hex, 16).map_err(|_| {
                            EnrollmentSpoolError::Corrupt("ledger consumed entry is not valid hex")
                        })?;
                    }
                    ledger.record_consumed(id, NO_EXPIRY_RECORDED);
                }
            }
            "consumed_exp" => {
                // v2: consumed_exp=<hex32>:<unix-secs>,<hex32>:<unix-secs>,...
                // The expiry is what lets purge_expired_against retire the
                // entry once it can no longer matter.
                saw_consumed_exp = true;
                if value.is_empty() {
                    continue;
                }
                for entry in value.split(',') {
                    let Some((id_hex, exp)) = entry.split_once(':') else {
                        return Err(EnrollmentSpoolError::Corrupt(
                            "ledger consumed_exp entry missing expiry",
                        ));
                    };
                    if id_hex.len() != TOKEN_ID_LEN * 2 {
                        return Err(EnrollmentSpoolError::Corrupt(
                            "ledger consumed_exp entry has wrong hex length",
                        ));
                    }
                    let mut id = [0u8; TOKEN_ID_LEN];
                    // The wrong-hex-length gate above makes chunks(2) yield
                    // exactly TOKEN_ID_LEN chunks, so the zip covers every slot.
                    for (chunk, slot) in id_hex.as_bytes().chunks(2).zip(id.iter_mut()) {
                        let hex = std::str::from_utf8(chunk).map_err(|_| {
                            EnrollmentSpoolError::Corrupt("ledger consumed_exp entry is not ASCII")
                        })?;
                        *slot = u8::from_str_radix(hex, 16).map_err(|_| {
                            EnrollmentSpoolError::Corrupt(
                                "ledger consumed_exp entry is not valid hex",
                            )
                        })?;
                    }
                    let expires_at_unix = exp.parse::<u64>().map_err(|_| {
                        EnrollmentSpoolError::Corrupt(
                            "ledger consumed_exp entry has invalid expiry",
                        )
                    })?;
                    ledger.record_consumed(id, expires_at_unix);
                }
            }
            _ => {
                return Err(EnrollmentSpoolError::Corrupt(
                    "ledger file contains unknown key",
                ));
            }
        }
    }
    match version {
        Some(LEDGER_WIRE_VERSION) => {
            // v2 carries expiries in `consumed_exp=`; a bare `consumed=`
            // list would silently lose the pruning contract.
            if legacy_consumed_nonempty || !saw_consumed_exp {
                return Err(EnrollmentSpoolError::Corrupt(
                    "v2 ledger must carry expiries via consumed_exp",
                ));
            }
        }
        Some(LEGACY_LEDGER_WIRE_VERSION) => {
            // v1 never had expiries; a `consumed_exp=` key there is an
            // unknown-key-shaped mismatch.
            if saw_consumed_exp {
                return Err(EnrollmentSpoolError::Corrupt(
                    "v1 ledger cannot carry consumed_exp entries",
                ));
            }
        }
        _ => {
            return Err(EnrollmentSpoolError::Corrupt(
                "ledger file version mismatch",
            ));
        }
    }
    Ok(ledger)
}

/// Atomically write the consumed-token ledger. Mirrors the membership
/// watermark spool pattern: write to a temp file, fsync, rename. The
/// parent directory is locked to 0o700 on Unix; the file itself is
/// 0o600.
pub fn write_ledger(
    path: &std::path::Path,
    ledger: &ConsumedTokenLedger,
) -> Result<(), EnrollmentSpoolError> {
    use std::fs;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let mut payload = String::new();
    payload.push_str(&format!("version={LEDGER_WIRE_VERSION}\n"));
    payload.push_str("consumed_exp=");
    let mut entries: Vec<([u8; TOKEN_ID_LEN], u64)> = ledger.iter_consumed_with_expiry().collect();
    entries.sort();
    let mut first = true;
    for (id, expires_at_unix) in entries {
        if !first {
            payload.push(',');
        }
        first = false;
        for byte in id {
            payload.push_str(&format!("{byte:02x}"));
        }
        payload.push(':');
        payload.push_str(&expires_at_unix.to_string());
    }
    payload.push('\n');
    // ENR-08: refuse to persist a ledger larger than `load_ledger` will accept.
    // Without this the daemon writes a file it then permanently refuses to read
    // (see the constant's doc for why that is worse than failing here).
    if payload.len() as u64 > MAX_LEDGER_FILE_BYTES {
        return Err(EnrollmentSpoolError::Corrupt(
            "enrollment ledger is full; expired entries should have been \
             purged — delete the spool only after confirming no unexpired \
             tokens are outstanding, then retry",
        ));
    }
    let temp_path = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut temp = options
        .open(&temp_path)
        .map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    if let Err(err) = temp.write_all(payload.as_bytes()) {
        let _ = fs::remove_file(&temp_path);
        return Err(EnrollmentSpoolError::Io(err.to_string()));
    }
    if let Err(err) = temp.sync_all() {
        let _ = fs::remove_file(&temp_path);
        return Err(EnrollmentSpoolError::Io(err.to_string()));
    }
    drop(temp);
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(EnrollmentSpoolError::Io(err.to_string()));
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let parent_dir =
            fs::File::open(parent).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
        parent_dir
            .sync_all()
            .map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    }
    Ok(())
}

/// Sibling lock-file path for a ledger: `<ledger>.lock`.
fn ledger_lock_path(ledger_path: &Path) -> PathBuf {
    let mut raw = ledger_path.as_os_str().to_owned();
    raw.push(".lock");
    PathBuf::from(raw)
}

/// Exclusive advisory lock over an enrollment-ledger read-modify-write
/// (RSA-0023). Held by the consumer for the WHOLE `load_ledger → was_consumed →
/// record_consumed → write_ledger` sequence so two concurrent redemptions of the
/// same single-use token cannot both observe "not consumed" and both register a
/// peer (which would honor a one-time token twice — a fail-OPEN race,
/// SecurityMinimumBar §3.3, CWE-362).
///
/// On Unix the lock is an exclusive `flock(LOCK_EX)` which the kernel releases
/// when the descriptor closes — including on process death — so a crash never
/// wedges a future consumer (the lock file may persist; the lock itself does
/// not). Mirrors the hardened `resilience.rs::acquire_lock` posture. On non-Unix
/// it falls back to an `O_EXCL` lock file removed on drop.
#[cfg(unix)]
pub struct LedgerLockGuard {
    _flock: nix::fcntl::Flock<std::fs::File>,
}

#[cfg(not(unix))]
pub struct LedgerLockGuard {
    path: PathBuf,
    _handle: std::fs::File,
}

#[cfg(not(unix))]
impl Drop for LedgerLockGuard {
    fn drop(&mut self) {
        // No advisory-flock auto-release on this platform, so the O_EXCL lock
        // file must be removed on clean release or it would wedge the next
        // consumer permanently.
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(any(not(unix), test))]
fn is_non_unix_ledger_lock_contention_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
    )
}

/// Acquire [`LedgerLockGuard`]. Blocks (bounded retry, 3s) on genuine live
/// contention; fails closed on timeout or I/O error rather than proceeding
/// without the lock.
#[cfg(unix)]
pub fn acquire_ledger_lock(ledger_path: &Path) -> Result<LedgerLockGuard, EnrollmentSpoolError> {
    use std::os::unix::fs::OpenOptionsExt;
    let lock_path = ledger_lock_path(ledger_path);
    const MAX_WAIT: Duration = Duration::from_secs(3);
    const WAIT_MS: u64 = 10;
    let deadline = Instant::now() + MAX_WAIT;
    loop {
        // create(true) (not create_new): a lock file may legitimately survive a
        // crash; mutual exclusion comes from the advisory flock below.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            // The lock file is a pure mutex token; never truncate it (and there
            // is nothing to truncate). Explicit to satisfy the open-options lint.
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|err| {
                EnrollmentSpoolError::Io(format!(
                    "open enrollment ledger lock {}: {err}",
                    lock_path.display()
                ))
            })?;
        match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock) {
            Ok(flock) => return Ok(LedgerLockGuard { _flock: flock }),
            Err((_file, _errno)) => {
                // Held by another live descriptor; a dead holder's flock is
                // already released, so this only loops for genuine contention.
                if Instant::now() >= deadline {
                    return Err(EnrollmentSpoolError::Io(
                        "enrollment ledger lock contended (timeout)".to_owned(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(WAIT_MS));
            }
        }
    }
}

#[cfg(not(unix))]
pub fn acquire_ledger_lock(ledger_path: &Path) -> Result<LedgerLockGuard, EnrollmentSpoolError> {
    let lock_path = ledger_lock_path(ledger_path);
    const MAX_WAIT: Duration = Duration::from_secs(3);
    const WAIT_MS: u64 = 10;
    let deadline = Instant::now() + MAX_WAIT;
    loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(handle) => {
                return Ok(LedgerLockGuard {
                    path: lock_path,
                    _handle: handle,
                });
            }
            Err(err) if is_non_unix_ledger_lock_contention_kind(err.kind()) => {
                if Instant::now() >= deadline {
                    if err.kind() == std::io::ErrorKind::PermissionDenied {
                        return Err(EnrollmentSpoolError::Io(format!(
                            "create enrollment ledger lock {} after bounded contention wait: {err}",
                            lock_path.display()
                        )));
                    }
                    return Err(EnrollmentSpoolError::Io(
                        "enrollment ledger lock contended (timeout)".to_owned(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(WAIT_MS));
            }
            Err(err) => {
                return Err(EnrollmentSpoolError::Io(format!(
                    "create enrollment ledger lock {}: {err}",
                    lock_path.display()
                )));
            }
        }
    }
}

/// Read a 32-byte enrollment secret from disk. The file must be
/// EXACTLY [`ENROLLMENT_SECRET_LEN`] bytes — neither hex nor base64.
/// Returns a `Zeroizing` wrapper so the secret is wiped on drop.
///
/// Security:
///
/// * On Unix the file's permissions are checked: world/group access
///   is refused (the daemon would never have written such a file
///   itself, and reading it would mean a misconfigured deployment).
/// * The size cap rejects oversized inputs in O(1) — a hostile
///   replacement file cannot force the daemon to allocate megabytes
///   of plaintext before the length check fires.
/// * The path must be a regular file, not a symlink (see
///   [`ensure_regular_file_no_symlink`]).
pub fn load_secret(
    path: &std::path::Path,
) -> Result<Zeroizing<[u8; ENROLLMENT_SECRET_LEN]>, EnrollmentSpoolError> {
    use std::fs;
    use std::io::Read;
    ensure_regular_file_no_symlink(path)?;
    let metadata = fs::metadata(path).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    if metadata.len() as usize != ENROLLMENT_SECRET_LEN {
        return Err(EnrollmentSpoolError::Corrupt(
            "enrollment secret file size mismatch (must be exactly 32 bytes)",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        // Allow 0o400 (read-only owner) or 0o600 (read/write owner).
        // Anything that grants group/world access is a misconfiguration;
        // fail-closed so the operator notices.
        if mode & 0o077 != 0 {
            return Err(EnrollmentSpoolError::Corrupt(
                "enrollment secret file has group/world permission bits set",
            ));
        }
    }
    let mut file = fs::File::open(path).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    let mut buf = Zeroizing::new([0u8; ENROLLMENT_SECRET_LEN]);
    file.read_exact(buf.as_mut_slice())
        .map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    Ok(buf)
}

/// Write a 32-byte enrollment secret atomically with 0o600 perms on
/// Unix. Used by daemon bring-up to persist a freshly-generated
/// secret. Refuses to overwrite an existing file (fail-closed: a
/// secret rotation must explicitly delete the old file first).
pub fn write_secret(
    path: &std::path::Path,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
) -> Result<(), EnrollmentSpoolError> {
    use std::fs;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};
    if path.exists() {
        return Err(EnrollmentSpoolError::Corrupt(
            "enrollment secret file already exists; refusing to overwrite",
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let temp_path = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut temp = options
        .open(&temp_path)
        .map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    if let Err(err) = temp.write_all(secret) {
        let _ = fs::remove_file(&temp_path);
        return Err(EnrollmentSpoolError::Io(err.to_string()));
    }
    if let Err(err) = temp.sync_all() {
        let _ = fs::remove_file(&temp_path);
        return Err(EnrollmentSpoolError::Io(err.to_string()));
    }
    drop(temp);
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(EnrollmentSpoolError::Io(err.to_string()));
    }
    Ok(())
}

/// Verify + consume a token in one atomic operation.
///
/// Steps:
/// 1. Decode the base64 to component fields.
/// 2. Recompute the HMAC tag under the daemon's secret.
/// 3. Constant-time compare against the presented tag.
/// 4. Check `expires_at > now`.
/// 5. Check `issued_at <= now + ISSUED_AT_FUTURE_TOLERANCE_SECS`.
/// 6. Check the token_id is not already in the consumed ledger.
/// 7. Insert the token_id into the consumed ledger.
///
/// Either every step succeeds (and the ledger is updated atomically
/// from the caller's perspective) or none of the visible-state
/// effects happen.
pub fn verify_and_consume_token(
    encoded: &str,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ledger: &mut ConsumedTokenLedger,
) -> Result<EnrollmentToken, EnrollmentTokenError> {
    let now = current_unix_seconds()?;
    verify_and_consume_token_with_now(encoded, secret, ledger, now)
}

/// Test-friendly variant taking an explicit "now".
pub fn verify_and_consume_token_with_now(
    encoded: &str,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ledger: &mut ConsumedTokenLedger,
    now_unix: u64,
) -> Result<EnrollmentToken, EnrollmentTokenError> {
    verify_and_consume_token_with_now_and_revocation(encoded, secret, ledger, None, now_unix)
}

/// Verify-and-consume with an optional revocation set (S2). Consultation
/// order is tag -> future -> expiry -> REVOKED -> consumed, so a
/// revoked-and-expired token refuses as revoked (revocation outlives
/// expiry inside the retention window).
pub fn verify_and_consume_token_with_now_and_revocation(
    encoded: &str,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ledger: &mut ConsumedTokenLedger,
    revocation: Option<&crate::enrollment_revocation::EnrollmentTokenRevocationSet>,
    now_unix: u64,
) -> Result<EnrollmentToken, EnrollmentTokenError> {
    let token = decode_token(encoded)?;
    // Recompute and constant-time compare the tag. Do this BEFORE any
    // expiry/replay check so a tampered token never even reaches the
    // ledger.
    let expected = compute_tag(
        secret,
        &token.token_id,
        token.issued_at_unix,
        token.expires_at_unix,
    );
    if expected.ct_eq(&token.tag).unwrap_u8() != 1 {
        return Err(EnrollmentTokenError::TagMismatch);
    }
    if token.issued_at_unix > now_unix.saturating_add(ISSUED_AT_FUTURE_TOLERANCE_SECS) {
        return Err(EnrollmentTokenError::IssuedInFuture {
            drift_secs: token.issued_at_unix - now_unix,
        });
    }
    if token.expires_at_unix <= now_unix {
        return Err(EnrollmentTokenError::Expired {
            expired_secs_ago: now_unix - token.expires_at_unix,
        });
    }
    if let Some(revocation) = revocation {
        if revocation.is_revoked(&token.token_id, now_unix) {
            return Err(EnrollmentTokenError::Revoked);
        }
    }
    if ledger.was_consumed(&token.token_id) {
        return Err(EnrollmentTokenError::AlreadyConsumed);
    }
    ledger.record_consumed(token.token_id, token.expires_at_unix);
    ledger.purge_expired_against(now_unix);
    Ok(token)
}

/// Inspect-only variant of [`verify_and_consume_token`]. Decodes
/// the token, verifies the HMAC tag, checks the freshness window,
/// and reports whether the token has already been consumed — but
/// makes NO change to the ledger. Used by the `rustynet enrollment
/// verify` CLI verb so an operator can sanity-check a token without
/// burning it.
///
/// The returned [`TokenInspection`] is a strict-typed report — the
/// caller MUST treat any non-`Valid` outcome as a reject. We do not
/// return `Result::Err` for the `AlreadyConsumed` branch because the
/// "already consumed" status is intentionally observable here: it's
/// the whole point of `verify`.
pub fn inspect_token(
    encoded: &str,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ledger: &ConsumedTokenLedger,
) -> Result<TokenInspection, EnrollmentTokenError> {
    let now = current_unix_seconds()?;
    inspect_token_with_now(encoded, secret, ledger, now)
}

/// Test-friendly variant of [`inspect_token`].
pub fn inspect_token_with_now(
    encoded: &str,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ledger: &ConsumedTokenLedger,
    now_unix: u64,
) -> Result<TokenInspection, EnrollmentTokenError> {
    let token = decode_token(encoded)?;
    let expected = compute_tag(
        secret,
        &token.token_id,
        token.issued_at_unix,
        token.expires_at_unix,
    );
    if expected.ct_eq(&token.tag).unwrap_u8() != 1 {
        return Err(EnrollmentTokenError::TagMismatch);
    }
    if token.issued_at_unix > now_unix.saturating_add(ISSUED_AT_FUTURE_TOLERANCE_SECS) {
        return Err(EnrollmentTokenError::IssuedInFuture {
            drift_secs: token.issued_at_unix - now_unix,
        });
    }
    if token.expires_at_unix <= now_unix {
        return Err(EnrollmentTokenError::Expired {
            expired_secs_ago: now_unix - token.expires_at_unix,
        });
    }
    let already_consumed = ledger.was_consumed(&token.token_id);
    let remaining_secs = token.expires_at_unix.saturating_sub(now_unix);
    Ok(TokenInspection {
        issued_at_unix: token.issued_at_unix,
        expires_at_unix: token.expires_at_unix,
        remaining_secs,
        already_consumed,
    })
}

/// Verdict from [`inspect_token`]. Never carries the secret-bearing
/// `tag` / `token_id` fields — those stay inside `EnrollmentToken`
/// and are zeroised on drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenInspection {
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub remaining_secs: u64,
    pub already_consumed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deterministic_secret(byte: u8) -> [u8; ENROLLMENT_SECRET_LEN] {
        [byte; ENROLLMENT_SECRET_LEN]
    }

    #[test]
    fn verify_refuses_a_token_whose_id_is_in_the_revocation_set() {
        let secret = deterministic_secret(11);
        let mut ledger = ConsumedTokenLedger::new();
        let (token, encoded) =
            mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint succeeds");
        let mut set = crate::enrollment_revocation::EnrollmentTokenRevocationSet::new();
        set.add_revocation(&token.token_id, 1_700_000_100, Some(token.expires_at_unix));
        let err = verify_and_consume_token_with_now_and_revocation(
            &encoded,
            &secret,
            &mut ledger,
            Some(&set),
            1_700_000_300,
        )
        .expect_err("revoked token must refuse");
        assert!(matches!(err, EnrollmentTokenError::Revoked), "{err}");
        assert_eq!(
            ledger.consumed_count(),
            0,
            "refused token must not be recorded as consumed"
        );
    }

    #[test]
    fn verify_without_a_set_still_consumes_normally() {
        let secret = deterministic_secret(12);
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) =
            mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint succeeds");
        let verified = verify_and_consume_token_with_now_and_revocation(
            &encoded,
            &secret,
            &mut ledger,
            None,
            1_700_000_300,
        )
        .expect("verification succeeds without a set");
        assert!(verified.expires_at_unix > 1_700_000_300);
        assert_eq!(ledger.consumed_count(), 1);
    }

    #[test]
    fn mint_and_verify_round_trip_under_same_secret() {
        let secret = deterministic_secret(1);
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) =
            mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint succeeds");
        let verified =
            verify_and_consume_token_with_now(&encoded, &secret, &mut ledger, 1_700_000_300)
                .expect("verification succeeds");
        assert!(verified.expires_at_unix > 1_700_000_300);
        assert_eq!(ledger.consumed_count(), 1);
    }

    #[test]
    fn verify_under_different_secret_fails_with_tag_mismatch() {
        let issuer = deterministic_secret(2);
        let attacker = deterministic_secret(3);
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) =
            mint_token_with_clock(&issuer, 600, 1_700_000_000).expect("mint succeeds");
        let err =
            verify_and_consume_token_with_now(&encoded, &attacker, &mut ledger, 1_700_000_300)
                .expect_err("must reject under different secret");
        assert!(matches!(err, EnrollmentTokenError::TagMismatch));
        assert_eq!(
            ledger.consumed_count(),
            0,
            "ledger must not record a tampered/wrong-secret token"
        );
    }

    #[test]
    fn verify_after_expiry_fails() {
        let secret = deterministic_secret(4);
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) =
            mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint succeeds");
        // 1_700_000_000 + 600 = 1_700_000_600. Check at 1_700_001_000.
        let err = verify_and_consume_token_with_now(&encoded, &secret, &mut ledger, 1_700_001_000)
            .expect_err("must reject expired token");
        match err {
            EnrollmentTokenError::Expired { expired_secs_ago } => {
                assert_eq!(expired_secs_ago, 400);
            }
            other => panic!("expected Expired, got {other:?}"),
        }
        assert_eq!(ledger.consumed_count(), 0);
    }

    #[test]
    fn second_consumption_of_same_token_fails_with_already_consumed() {
        let secret = deterministic_secret(5);
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) =
            mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint succeeds");
        verify_and_consume_token_with_now(&encoded, &secret, &mut ledger, 1_700_000_300)
            .expect("first redemption succeeds");
        let err = verify_and_consume_token_with_now(&encoded, &secret, &mut ledger, 1_700_000_400)
            .expect_err("second redemption must fail");
        assert!(matches!(err, EnrollmentTokenError::AlreadyConsumed));
        assert_eq!(
            ledger.consumed_count(),
            1,
            "ledger should still hold exactly one entry"
        );
    }

    #[test]
    fn malformed_base64_is_rejected_with_descriptive_error() {
        let secret = deterministic_secret(6);
        let mut ledger = ConsumedTokenLedger::new();
        let err = verify_and_consume_token_with_now(
            "this-is-not-a-valid-token!!!",
            &secret,
            &mut ledger,
            1_700_000_000,
        )
        .expect_err("must reject malformed base64");
        assert!(matches!(err, EnrollmentTokenError::Malformed(_)));
    }

    #[test]
    fn truncated_token_is_rejected_with_length_error() {
        let secret = deterministic_secret(7);
        let mut ledger = ConsumedTokenLedger::new();
        // 5 bytes worth of valid base64.
        let too_short = URL_SAFE_NO_PAD.encode([1u8, 2, 3, 4, 5]);
        let err =
            verify_and_consume_token_with_now(&too_short, &secret, &mut ledger, 1_700_000_000)
                .expect_err("must reject short token");
        match err {
            EnrollmentTokenError::Malformed(msg) => {
                assert!(
                    msg.contains("bytes"),
                    "expected length diagnostic, got: {msg}"
                );
            }
            other => panic!("expected Malformed, got {other:?}"),
        }
    }

    #[test]
    fn token_issued_far_in_the_future_is_rejected() {
        let secret = deterministic_secret(8);
        let mut ledger = ConsumedTokenLedger::new();
        // Issued 10 minutes from now — well beyond the 5-minute tolerance.
        let (_, encoded) =
            mint_token_with_clock(&secret, 600, 1_700_000_600).expect("mint succeeds");
        let err = verify_and_consume_token_with_now(&encoded, &secret, &mut ledger, 1_700_000_000)
            .expect_err("future-issued token must be rejected");
        assert!(matches!(err, EnrollmentTokenError::IssuedInFuture { .. }));
    }

    #[test]
    fn ttl_out_of_range_is_rejected_at_mint() {
        let secret = deterministic_secret(9);
        let err = mint_token_with_clock(&secret, 0, 1_700_000_000).expect_err("zero TTL rejected");
        assert!(matches!(err, EnrollmentTokenError::TtlOutOfRange { .. }));

        let err = mint_token_with_clock(&secret, MAX_TOKEN_TTL_SECS + 1, 1_700_000_000)
            .expect_err("over-cap TTL rejected");
        assert!(matches!(err, EnrollmentTokenError::TtlOutOfRange { .. }));
    }

    #[test]
    fn tampered_token_body_is_rejected_with_tag_mismatch() {
        let secret = deterministic_secret(10);
        let mut ledger = ConsumedTokenLedger::new();
        let (token, encoded) =
            mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint succeeds");
        // Decode, mutate expires_at to a later time, re-encode without
        // recomputing the tag — the verifier must reject.
        let mut bytes = URL_SAFE_NO_PAD.decode(encoded.trim()).unwrap();
        let new_expires = (token.expires_at_unix + 3600).to_be_bytes();
        bytes[TOKEN_ID_LEN + 8..TOKEN_ID_LEN + 16].copy_from_slice(&new_expires);
        let tampered = URL_SAFE_NO_PAD.encode(&bytes);
        let err = verify_and_consume_token_with_now(&tampered, &secret, &mut ledger, 1_700_000_300)
            .expect_err("tampered expires_at must fail tag check");
        assert!(matches!(err, EnrollmentTokenError::TagMismatch));
    }

    #[test]
    fn encode_decode_round_trip_preserves_all_fields() {
        let secret = deterministic_secret(11);
        let (token, encoded) =
            mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint succeeds");
        let decoded = decode_token(&encoded).expect("decode succeeds");
        assert_eq!(decoded, token);
    }

    #[test]
    fn encoded_token_is_url_safe_no_padding() {
        let secret = deterministic_secret(12);
        let (_, encoded) =
            mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint succeeds");
        // URL-safe alphabet: A-Z a-z 0-9 - _
        for ch in encoded.chars() {
            assert!(
                ch.is_ascii_alphanumeric() || ch == '-' || ch == '_',
                "encoded token must use URL-safe base64 alphabet only; got {ch:?} in {encoded}"
            );
        }
        // Pad-less encoding never carries '='.
        assert!(!encoded.contains('='));
    }

    #[test]
    fn consumed_ledger_was_consumed_predicate_round_trips() {
        let mut ledger = ConsumedTokenLedger::new();
        let id = [99u8; TOKEN_ID_LEN];
        assert!(!ledger.was_consumed(&id));
        ledger.record_consumed(id, u64::MAX);
        assert!(ledger.was_consumed(&id));
        // Idempotent: recording twice doesn't break the count.
        ledger.record_consumed(id, u64::MAX);
        assert_eq!(ledger.consumed_count(), 1);
    }

    #[test]
    fn decode_token_rejects_oversized_input_before_decoding() {
        // Security pin: a hostile peer can hand the daemon a huge
        // base64-shaped blob (e.g. 1 MB of A's). Without the
        // pre-decode length cap, base64 decoding would allocate
        // ~750 KB before the length check fires. The cap rejects
        // the input in O(1) instead.
        let secret = deterministic_secret(99);
        let mut ledger = ConsumedTokenLedger::new();
        let one_megabyte = "A".repeat(1_000_000);
        let err =
            verify_and_consume_token_with_now(&one_megabyte, &secret, &mut ledger, 1_700_000_000)
                .expect_err("oversized input must be rejected without full decode");
        match err {
            EnrollmentTokenError::Malformed(msg) => {
                assert!(
                    msg.contains("cap") || msg.contains("byte"),
                    "diagnostic should mention the cap/byte limit; got: {msg}"
                );
            }
            other => panic!("expected Malformed (oversize), got: {other:?}"),
        }
    }

    #[test]
    fn boundary_at_exact_expiry_is_rejected() {
        // Token expires at exactly `now` — must be rejected (strict
        // `<= now` check). Anti-replay: if we allowed equality, a
        // token could be consumed in the same second it expired,
        // which is fine; but allowing it at all means the boundary is
        // ambiguous. We reject for clarity.
        let secret = deterministic_secret(13);
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) =
            mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint succeeds");
        let err = verify_and_consume_token_with_now(&encoded, &secret, &mut ledger, 1_700_000_600)
            .expect_err("expiry exactly now must be rejected");
        assert!(matches!(err, EnrollmentTokenError::Expired { .. }));
    }

    #[test]
    fn consumed_token_ledger_debug_output_redacts_consumed_token_ids() {
        // AQ-126: liveness witness for the `ConsumedTokenLedger` entry in
        // secret_log_audit::REVIEWED_REDACTING_DEBUG_IMPLS. The ledger is
        // populated with a fixed marker token id; the redacting Debug must
        // keep the count field live and never print the consumed ids
        // (bearer halves) in decimal or hex.
        let mut ledger = ConsumedTokenLedger::default();
        ledger.record_consumed([0xABu8; TOKEN_ID_LEN], 1_700_000_000);
        let rendered = format!("{ledger:?}");
        assert!(
            rendered.contains("consumed_count: 1"),
            "Debug must keep the consumed_count field live: {rendered}"
        );
        assert!(
            !rendered.contains("171") && !rendered.to_lowercase().contains("ab"),
            "ConsumedTokenLedger Debug must not surface consumed token ids: {rendered}"
        );
    }

    #[test]
    fn enrollment_token_debug_output_redacts_tag_and_token_id() {
        // Security pin: an EnrollmentToken accidentally logged with
        // `{:?}` MUST NOT emit the HMAC tag (the bearer credential)
        // or the token_id (used to look up consumed state) in
        // plaintext. The custom Debug impl elides both.
        let secret = deterministic_secret(99);
        let (token, _encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let debug_string = format!("{token:?}");
        assert!(
            debug_string.contains("<redacted>"),
            "Debug output should redact secret-bearing fields; got: {debug_string}"
        );
        // Hex of the actual tag must not appear in the debug output.
        let tag_hex: String = token.tag.iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            !debug_string.contains(&tag_hex),
            "Debug output must NOT leak the HMAC tag; got: {debug_string}"
        );
        let id_hex: String = token.token_id.iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            !debug_string.contains(&id_hex),
            "Debug output must NOT leak the token_id; got: {debug_string}"
        );
    }

    #[test]
    fn enrollment_token_drop_zeroises_secret_material() {
        // Security pin: dropping an EnrollmentToken zeroises its tag
        // and token_id so a freed token does not leave the bearer
        // credential floating in heap-reused memory. We can't observe
        // the after-drop state directly without unsafe, so we
        // verify the explicit zeroize call by mutating in place.
        let secret = deterministic_secret(101);
        let (mut token, _) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        // Sanity: the freshly minted token has non-zero material.
        assert!(token.tag.iter().any(|b| *b != 0));
        assert!(token.token_id.iter().any(|b| *b != 0));
        // Manually invoke the Zeroize semantics that Drop would.
        token.tag.zeroize();
        token.token_id.zeroize();
        assert!(token.tag.iter().all(|b| *b == 0));
        assert!(token.token_id.iter().all(|b| *b == 0));
    }

    #[test]
    fn inspect_token_does_not_mutate_ledger_on_valid_input() {
        // The verify-only path must NOT mark the token as consumed
        // — otherwise an operator running `rustynet enrollment
        // verify` would accidentally burn a token they were just
        // checking. Pin this distinction strictly.
        let secret = deterministic_secret(40);
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let inspect = inspect_token_with_now(&encoded, &secret, &ledger, 1_700_000_300)
            .expect("inspect succeeds");
        assert!(!inspect.already_consumed);
        assert_eq!(inspect.remaining_secs, 300);
        assert_eq!(
            ledger.consumed_count(),
            0,
            "inspect must not mutate the ledger"
        );
        // Now actually consume it, then inspect again — the
        // already_consumed flag must flip.
        verify_and_consume_token_with_now(&encoded, &secret, &mut ledger, 1_700_000_300)
            .expect("consume");
        let inspect_after = inspect_token_with_now(&encoded, &secret, &ledger, 1_700_000_350)
            .expect("inspect after consume");
        assert!(
            inspect_after.already_consumed,
            "inspect must report already_consumed=true once the ledger has the id"
        );
    }

    #[test]
    fn inspect_token_returns_tag_mismatch_under_wrong_secret() {
        let issuer = deterministic_secret(41);
        let attacker = deterministic_secret(42);
        let ledger = ConsumedTokenLedger::new();
        let (_, encoded) = mint_token_with_clock(&issuer, 600, 1_700_000_000).expect("mint");
        let err = inspect_token_with_now(&encoded, &attacker, &ledger, 1_700_000_300)
            .expect_err("inspect under wrong secret must reject");
        assert!(matches!(err, EnrollmentTokenError::TagMismatch));
    }

    /// ENR-08: `write_ledger` must refuse to persist a ledger larger than
    /// `load_ledger` will accept.
    ///
    /// Without the write-side bound the daemon eventually writes a file it then
    /// permanently refuses to read — fail-closed, but an unrecoverable enrollment
    /// outage whose only field recovery (deleting the ledger) resets single-use
    /// enforcement and reopens replay. Failing at write time keeps it actionable.
    #[test]
    fn write_ledger_refuses_to_persist_an_unreadable_ledger_enr08() {
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("full.ledger");

        // 33 bytes per entry (32 hex chars + separator); overshoot the cap.
        let entries = (MAX_LEDGER_FILE_BYTES / 33) + 64;
        let mut ledger = ConsumedTokenLedger::new();
        for i in 0..entries {
            let mut id = [0u8; TOKEN_ID_LEN];
            id[..8].copy_from_slice(&i.to_be_bytes());
            ledger.record_consumed(id, u64::MAX);
        }

        match write_ledger(&path, &ledger) {
            Err(EnrollmentSpoolError::Corrupt(msg)) => {
                assert!(
                    msg.contains("full"),
                    "must refuse with an actionable message; got: {msg}"
                );
            }
            other => panic!("an oversized ledger must not be persisted, got {other:?}"),
        }
        assert!(
            !path.exists(),
            "no unreadable ledger file may be left behind"
        );
    }

    /// ENR-08: a ledger with group/world permission bits must be refused, and an
    /// oversized one rejected before it is read.
    ///
    /// `load_secret` already enforced both; `load_ledger` enforced neither, despite
    /// the ledger being the single-use enforcement state. `write_ledger` always
    /// writes 0o600, so a looser mode means something else touched the file.
    #[cfg(unix)]
    #[test]
    fn load_ledger_rejects_group_world_permissions_and_oversize_enr08() {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        // Pin the cap VALUE with a literal, not just the relationship. Deriving the
        // oversize fixture from the constant means raising the constant makes the
        // test follow it and stay green — a mutation to `u64::MAX` survived an
        // earlier version of this test for exactly that reason. The bound is the
        // control, so widening it must require editing this line.
        assert_eq!(
            MAX_LEDGER_FILE_BYTES,
            1024 * 1024,
            "the ledger size bound is a DoS/inconsistency control; changing it needs \
             an explicit justification and RN-26's purge, not a silent edit"
        );

        let dir = TempDir::new().expect("tempdir");

        // Loose permissions: refused.
        let loose = dir.path().join("loose.ledger");
        let mut ledger = ConsumedTokenLedger::new();
        ledger.record_consumed([0xa1u8; TOKEN_ID_LEN], u64::MAX);
        write_ledger(&loose, &ledger).expect("seed ledger");
        // 0o640 — GROUP-readable only, no world bits. Chosen deliberately: a
        // weakened predicate of `mode & 0o007` (world only) still trips on 0o666,
        // so that mutation survived an earlier version of this test. Only a mask
        // covering the group bits rejects this.
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o640))
            .expect("relax permissions");
        match load_ledger(&loose) {
            Err(EnrollmentSpoolError::Corrupt(msg)) => {
                assert!(
                    msg.contains("group/world"),
                    "must be refused for permissions; got: {msg}"
                );
            }
            other => panic!("a 0o666 ledger must be refused, got {other:?}"),
        }

        // Restoring 0o600 makes it loadable again — proving the gate is the
        // permission bits and not something incidental about the file.
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o600))
            .expect("restore permissions");
        assert_eq!(
            load_ledger(&loose)
                .expect("0o600 ledger loads")
                .consumed_count(),
            1
        );

        // Oversized: refused before the read.
        let big = dir.path().join("big.ledger");
        std::fs::write(&big, vec![b'x'; (MAX_LEDGER_FILE_BYTES + 1) as usize])
            .expect("write oversized");
        std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600))
            .expect("tighten permissions");
        match load_ledger(&big) {
            Err(EnrollmentSpoolError::Corrupt(msg)) => {
                assert!(
                    msg.contains("larger than"),
                    "must be refused for size; got: {msg}"
                );
            }
            other => panic!("an oversized ledger must be refused, got {other:?}"),
        }
    }

    /// State files this module reads must be regular files, not symlinks
    /// (precedent: key_material validate_secret_file_security,
    /// macos_runtime_acls). A symlinked secret path would let an attacker
    /// who can plant a link in the state directory redirect the daemon's
    /// credential read at an arbitrary target file.
    #[cfg(unix)]
    #[test]
    fn load_secret_rejects_symlinked_secret_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().expect("tempdir");
        let target = dir.path().join("real-secret.bin");
        std::fs::write(&target, [0x42u8; ENROLLMENT_SECRET_LEN]).expect("write target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            .expect("chmod target");
        let link = dir.path().join("secret.link.bin");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        let err = load_secret(&link).expect_err("symlinked secret must be refused");
        assert!(
            matches!(err, EnrollmentSpoolError::Corrupt(_)),
            "rejection must be a structural Corrupt error, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_ledger_rejects_symlinked_ledger_file() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let target = dir.path().join("real.ledger");
        let mut ledger = ConsumedTokenLedger::new();
        ledger.record_consumed([0xa7u8; TOKEN_ID_LEN], u64::MAX);
        write_ledger(&target, &ledger).expect("seed ledger");
        let link = dir.path().join("ledger.link");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        let err = load_ledger(&link).expect_err("symlinked ledger must be refused");
        assert!(
            matches!(err, EnrollmentSpoolError::Corrupt(_)),
            "rejection must be a structural Corrupt error, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_ledger_rejects_a_dangling_symlink() {
        // A dangling symlink makes Path::exists() false, which used to
        // return an EMPTY ledger: every consumed id forgotten, replay
        // admitted. It must refuse instead.
        let dir = tempfile::TempDir::new().expect("tempdir");
        let link = dir.path().join("dangling.ledger");
        std::os::unix::fs::symlink(dir.path().join("never-written-target"), &link)
            .expect("create symlink");
        let err = load_ledger(&link).expect_err("dangling symlink must be refused");
        assert!(
            matches!(err, EnrollmentSpoolError::Corrupt(_)),
            "rejection must be a structural Corrupt error, got {err:?}"
        );
    }

    #[test]
    fn load_ledger_refuses_when_the_parent_is_a_regular_file() {
        // ENOTDIR: the ledger path's parent is a regular file, so
        // Path::exists() is false and the ledger used to silently read
        // as empty instead of refusing.
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let parent = dir.path().join("not-a-directory");
        std::fs::write(&parent, "regular file").expect("write parent file");
        let path = parent.join("enrollment.ledger");
        let err = load_ledger(&path).expect_err("ledger under a regular-file parent must refuse");
        assert!(
            matches!(err, EnrollmentSpoolError::Corrupt(_)),
            "rejection must be a structural Corrupt error, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_ledger_refuses_when_the_parent_is_unreadable() {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let parent = dir.path().join("sealed");
        std::fs::create_dir(&parent).expect("mkdir");
        let path = parent.join("enrollment.ledger");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000))
            .expect("chmod parent");
        // An unprivileged process cannot stat the ledger (EACCES) and
        // the load must refuse rather than read it as empty. As root
        // the mode is bypassed: probe first and skip explicitly.
        let probe = parent.join("probe");
        if std::fs::write(&probe, b"probe").is_ok() {
            let _ = std::fs::remove_file(&probe);
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))
                .expect("restore parent");
            eprintln!("skipping: process privileges bypass mode 0o000 (running as root)");
            return;
        }
        let err = load_ledger(&path).expect_err("ledger under an unreadable parent must refuse");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))
            .expect("restore parent");
        assert!(
            matches!(err, EnrollmentSpoolError::Corrupt(_)),
            "rejection must be a structural Corrupt error, got {err:?}"
        );
    }

    #[test]
    fn absent_ledger_still_returns_empty_and_writes_nothing() {
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("missing.ledger");
        let loaded = load_ledger(&path).expect("absent ok");
        assert_eq!(loaded.consumed_count(), 0);
        assert!(!path.exists(), "an absent-path load must write nothing");
    }

    #[test]
    fn ledger_spool_round_trips_consumed_entries() {
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("enrollment.ledger");
        let mut ledger = ConsumedTokenLedger::new();
        ledger.record_consumed([0xa1u8; TOKEN_ID_LEN], u64::MAX);
        ledger.record_consumed([0xb2u8; TOKEN_ID_LEN], u64::MAX);
        write_ledger(&path, &ledger).expect("write ok");
        let loaded = load_ledger(&path).expect("load ok");
        assert_eq!(loaded.consumed_count(), 2);
        assert!(loaded.was_consumed(&[0xa1u8; TOKEN_ID_LEN]));
        assert!(loaded.was_consumed(&[0xb2u8; TOKEN_ID_LEN]));
    }

    #[test]
    fn concurrent_consume_under_lock_redeems_token_exactly_once() {
        // RSA-0023: N threads racing to redeem the SAME single-use token must
        // yield exactly ONE success; the rest see "already consumed". Each
        // thread mirrors the daemon's locked read-modify-write:
        // acquire_ledger_lock -> load_ledger -> verify_and_consume -> write_ledger.
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tempfile::TempDir;

        let dir = TempDir::new().expect("tempdir");
        let path = Arc::new(dir.path().join("enrollment.ledger"));
        let secret = [0x5au8; ENROLLMENT_SECRET_LEN];
        let (_, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let encoded = Arc::new(encoded);
        // Seed an empty (version-tagged) ledger so every thread loads a real file.
        write_ledger(&path, &ConsumedTokenLedger::new()).expect("seed");

        let successes = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = Arc::clone(&path);
                let encoded = Arc::clone(&encoded);
                let successes = Arc::clone(&successes);
                std::thread::spawn(move || {
                    let _lock = acquire_ledger_lock(&path).expect("acquire ledger lock");
                    let mut ledger = load_ledger(&path).expect("load ledger");
                    if verify_and_consume_token_with_now(
                        &encoded,
                        &secret,
                        &mut ledger,
                        1_700_000_300,
                    )
                    .is_ok()
                    {
                        write_ledger(&path, &ledger).expect("write ledger");
                        successes.fetch_add(1, Ordering::SeqCst);
                    }
                    // `_lock` drops here, AFTER the write — so the next thread
                    // only proceeds once this consume is durably recorded.
                })
            })
            .collect();
        for handle in threads {
            handle.join().expect("thread join");
        }
        assert_eq!(
            successes.load(Ordering::SeqCst),
            1,
            "exactly one redemption of a single-use token may succeed under a race"
        );
        assert_eq!(load_ledger(&path).expect("final load").consumed_count(), 1);
    }

    #[test]
    fn non_unix_ledger_lock_treats_permission_denied_as_contention() {
        // Windows may report CREATE_NEW against a live open lock file as
        // PermissionDenied instead of AlreadyExists. That is still contention:
        // retry bounded, then fail closed if it never clears.
        assert!(is_non_unix_ledger_lock_contention_kind(
            std::io::ErrorKind::AlreadyExists
        ));
        assert!(is_non_unix_ledger_lock_contention_kind(
            std::io::ErrorKind::PermissionDenied
        ));
        assert!(!is_non_unix_ledger_lock_contention_kind(
            std::io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn ledger_spool_returns_empty_when_file_absent() {
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("missing.ledger");
        let loaded = load_ledger(&path).expect("absent ok");
        assert_eq!(loaded.consumed_count(), 0);
    }

    #[test]
    fn ledger_spool_rejects_wrong_version() {
        use std::fs;
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("bad.ledger");
        fs::write(&path, b"version=99\nconsumed=\n").expect("write");
        let err = load_ledger(&path).expect_err("wrong version must reject");
        assert!(matches!(err, EnrollmentSpoolError::Corrupt(_)));
    }

    #[test]
    fn expired_entry_is_purged_and_expiry_still_rejects_the_replay() {
        let secret = deterministic_secret(0x11);
        const T0: u64 = 1_700_000_000;
        let (_token, encoded) = mint_token_with_clock(&secret, 600, T0).expect("mint");

        // Consume while valid.
        let mut ledger = ConsumedTokenLedger::new();
        verify_and_consume_token_with_now(&encoded, &secret, &mut ledger, T0 + 300)
            .expect("first consume");
        assert_eq!(ledger.consumed_count(), 1);

        // After expiry the purge retires the entry...
        assert_eq!(ledger.purge_expired_against(T0 + 601), 1);
        assert_eq!(ledger.consumed_count(), 0);

        // ...and that loses nothing: the same replay is rejected by the
        // expiry check, not silently accepted as a fresh consumption.
        let err = verify_and_consume_token_with_now(&encoded, &secret, &mut ledger, T0 + 601)
            .expect_err("expired replay must fail on expiry, not pass as unconsumed");
        assert!(
            matches!(err, EnrollmentTokenError::Expired { .. }),
            "purge is safe only because expiry fires before the ledger; got {err:?}"
        );
    }

    #[test]
    fn unexpired_entries_survive_purge_and_keep_single_use() {
        let secret = deterministic_secret(0x12);
        const T0: u64 = 1_700_000_000;
        let (_t_short, short_encoded) = mint_token_with_clock(&secret, 600, T0).expect("mint");
        let (t_long, long_encoded) = mint_token_with_clock(&secret, 3600, T0).expect("mint");

        let mut ledger = ConsumedTokenLedger::new();
        verify_and_consume_token_with_now(&short_encoded, &secret, &mut ledger, T0 + 300)
            .expect("consume short-lived");
        verify_and_consume_token_with_now(&long_encoded, &secret, &mut ledger, T0 + 300)
            .expect("consume long-lived");
        assert_eq!(ledger.consumed_count(), 2);

        // Only the expired entry goes.
        assert_eq!(ledger.purge_expired_against(T0 + 601), 1);
        assert_eq!(ledger.consumed_count(), 1);
        assert!(ledger.was_consumed(&t_long.token_id));

        // The survivor still enforces single-use.
        let err = verify_and_consume_token_with_now(&long_encoded, &secret, &mut ledger, T0 + 700)
            .expect_err("surviving entry must still reject replay");
        assert!(
            matches!(err, EnrollmentTokenError::AlreadyConsumed),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn legacy_v1_ledger_loads_and_never_auto_prunes() {
        use std::fs;
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("legacy.ledger");
        fs::write(
            &path,
            b"version=1\nconsumed=0102030405060708090a0b0c0d0e0f10\n",
        )
        .expect("write legacy ledger");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("chmod legacy ledger");
        }

        let mut loaded = load_ledger(&path).expect("v1 loads");
        assert_eq!(loaded.consumed_count(), 1);

        // NO_EXPIRY_RECORDED survives every purge — conservative.
        loaded.purge_expired_against(u64::MAX - 1);
        assert_eq!(loaded.consumed_count(), 1);
    }

    #[test]
    fn v2_round_trip_preserves_expiry_across_disk() {
        use tempfile::TempDir;
        let secret = deterministic_secret(0x13);
        const T0: u64 = 1_700_000_000;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("spool.ledger");

        let (_token, encoded) = mint_token_with_clock(&secret, 600, T0).expect("mint");
        let mut ledger = ConsumedTokenLedger::new();
        verify_and_consume_token_with_now(&encoded, &secret, &mut ledger, T0 + 300)
            .expect("consume");

        write_ledger(&path, &ledger).expect("write v2 spool");
        let mut reloaded = load_ledger(&path).expect("reload v2 spool");
        assert_eq!(reloaded.consumed_count(), 1);

        // The expiry survived the disk round trip: purging at the same
        // instant that pruned the in-memory copy also empties the reloaded
        // one. (The in-memory `ledger` already had its entry retired by the
        // consume-path purge; reload from disk to prove persistence.)
        let _ = &ledger;
        assert_eq!(reloaded.purge_expired_against(T0 + 601), 1);
        assert_eq!(reloaded.consumed_count(), 0);
    }

    #[test]
    fn v2_ledger_rejects_legacy_consumed_list() {
        use std::fs;
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("mixed.ledger");
        fs::write(
            &path,
            b"version=2\nconsumed=0102030405060708090a0b0c0d0e0f10\n",
        )
        .expect("write");
        let err = load_ledger(&path).expect_err("v2 with bare ids must reject");
        assert!(matches!(err, EnrollmentSpoolError::Corrupt(_)));
    }

    #[test]
    fn secret_file_round_trips_via_load_and_write() {
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("enrollment.secret");
        let secret = deterministic_secret(0x5a);
        write_secret(&path, &secret).expect("write secret");
        let loaded = load_secret(&path).expect("load secret");
        assert_eq!(loaded.as_slice(), secret.as_slice());
    }

    #[test]
    fn secret_file_refuses_to_overwrite_existing() {
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("enrollment.secret");
        let s = deterministic_secret(0x5b);
        write_secret(&path, &s).expect("first write");
        let err = write_secret(&path, &s).expect_err("second write must refuse");
        assert!(matches!(err, EnrollmentSpoolError::Corrupt(_)));
    }

    #[test]
    fn secret_file_rejects_wrong_size() {
        use std::fs;
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("short.secret");
        fs::write(&path, [1u8; 10]).expect("write short");
        let err = load_secret(&path).expect_err("wrong size must reject");
        assert!(matches!(err, EnrollmentSpoolError::Corrupt(_)));
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_rejects_group_or_world_readable_permissions() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("lax.secret");
        fs::write(&path, [0u8; ENROLLMENT_SECRET_LEN]).expect("write secret bytes");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod 0o644");
        let err = load_secret(&path).expect_err("lax perms must reject");
        assert!(matches!(err, EnrollmentSpoolError::Corrupt(_)));
    }

    #[test]
    fn generate_enrollment_secret_returns_zeroizing_wrapper_with_full_entropy() {
        // Pin: the production path returns a Zeroizing<[u8; 32]>
        // (not a bare array) so the secret can be carried through the
        // daemon state-loading code without leaking copies. The
        // resulting bytes must be non-trivial (not all-zero).
        let secret = generate_enrollment_secret().expect("OsRng available on this host");
        let all_zero = secret.iter().all(|b| *b == 0);
        assert!(
            !all_zero,
            "fresh enrollment secret must contain entropy (got all-zero)"
        );
        assert_eq!(secret.len(), ENROLLMENT_SECRET_LEN);
    }
}
