//! Enrollment token revocation set — spool store S2 of the
//! throwaway-account enrollment lifecycle (design 1003, wire
//! version 1).
//!
//! The revocation set maps FULL 16-byte token ids to their revocation
//! record. Verify consults it AFTER the tag/future/expiry checks and
//! BEFORE the consumed-ledger check, so a revoked, still-valid token
//! is refused as revoked even if it was never redeemed, and an
//! expired token reports expired (design section 3.5 step order).
//!
//! # Per-daemon scope (AMENDMENTS item D4)
//!
//! Like the consumed-token ledger and the journal, the revocation set
//! is PER-DAEMON state. The enrollment secret in a daemon's custody
//! is unique to that daemon (custody is established per bring-up), so
//! a revocation written here only governs tokens this daemon accepts.
//! A deployment that deliberately shares one enrollment secret across
//! several anchors must revoke on EACH anchor's set (design N15,
//! parked); the default single-anchor deployment needs nothing extra.
//!
//! # Retention
//!
//! An id is retained until `max(expires_at, revoked_at) +
//! REVOCATION_RETENTION_SECS` (7 days). When the token's expiry is
//! unknown the caller passes `None` and the effective expiry becomes
//! [`CONSUMED_LEDGER_NO_EXPIRY_RECORDED`] (u64::MAX), which
//! saturating addition keeps at u64::MAX: the id is retained
//! indefinitely. conservatism beats a revocation that silently lapses
//! while the token could still verify.
//!
//! # Fail-closed rules (mirrors the consumed-token ledger, ENR-08)
//!
//! * File mode 0o600, parent directory 0o700, regular file, never a
//!   symlink.
//! * Reads refuse group/world permission bits, files over the 1 MiB
//!   cap, unknown keys and unknown wire versions. An ABSENT file
//!   loads as an empty set; every other anomaly refuses.
//! * Writes go through a temp file (create_new, mode 0o600), fsync,
//!   atomic rename, parent-directory fsync, and refuse payloads that
//!   would exceed the 1 MiB cap (fail closed, actionable — the same
//!   rationale as the ledger's write-side cap).
//! * A corrupt, unreadable, over-cap or permission-refused set
//!   REFUSES the operation that needs it (consume fails closed); it
//!   is never silently ignored.
//!
//! # Secret hygiene
//!
//! Keys are full token ids; the file carries no secret bytes, no tag
//! bytes and no per-source state. The manual [`Debug`] impl prints
//! only the entry count and is pinned in `secret_log_audit.rs`.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use crate::enrollment_token::{self, EnrollmentSpoolError, TOKEN_ID_LEN};

/// Wire version this module writes and strictly accepts on read.
pub const REVOKED_WIRE_VERSION: u32 = 1;
/// How long past max(expires_at, revoked_at) a revoked id stays in
/// the set (design section 5: 7 days).
pub const REVOCATION_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;
/// Hard cap on the revocation set file, on read and on write.
///
/// Design residual F1: like the journal (S1) there is NO rotation
/// verb. When this cap is reached the write refuses with a typed
/// "full" error (a permanent refusal until an operator archives the
/// file by hand and lets the daemon start a new empty set); see the
/// capacity section in `crate::enrollment_token_journal` for the
/// shared rationale and recovery steps.
const MAX_REVOCATION_FILE_BYTES: u64 = 1024 * 1024;

const HEADER: &str = "version=1\n";

/// Re-exported alias so the "no expiry" conservatism has one meaning
/// across both spool stores.
pub const CONSUMED_LEDGER_NO_EXPIRY_RECORDED: u64 = crate::enrollment_token::NO_EXPIRY_RECORDED;

/// One revoked token id: when it was revoked and how long the entry
/// must be retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevocationEntry {
    pub revoked_at_unix: u64,
    pub retain_until_unix: u64,
}

/// The in-memory revocation set: full token id -> revocation record.
pub struct EnrollmentTokenRevocationSet {
    inner: HashMap<[u8; TOKEN_ID_LEN], RevocationEntry>,
}

impl Clone for EnrollmentTokenRevocationSet {
    fn clone(&self) -> Self {
        EnrollmentTokenRevocationSet {
            inner: self.inner.clone(),
        }
    }
}

impl Default for EnrollmentTokenRevocationSet {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EnrollmentTokenRevocationSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentTokenRevocationSet")
            .field("revoked_count", &self.inner.len())
            .finish()
    }
}

impl EnrollmentTokenRevocationSet {
    pub fn new() -> Self {
        EnrollmentTokenRevocationSet {
            inner: HashMap::new(),
        }
    }

    /// Record a revocation. `expires_at_unix` is the token's expiry
    /// when known; `None` conservatively retains the id forever. The
    /// FIRST revocation of an id wins (re-revoking is idempotent).
    pub fn add_revocation(
        &mut self,
        token_id: &[u8; TOKEN_ID_LEN],
        revoked_at_unix: u64,
        expires_at_unix: Option<u64>,
    ) {
        let effective_expiry = expires_at_unix
            .unwrap_or(crate::enrollment_token::NO_EXPIRY_RECORDED)
            .max(revoked_at_unix);
        let retain_until = effective_expiry.saturating_add(REVOCATION_RETENTION_SECS);
        self.inner.entry(*token_id).or_insert(RevocationEntry {
            revoked_at_unix,
            retain_until_unix: retain_until,
        });
    }

    /// Whether the id is revoked and still inside its retention
    /// window at `now_unix`. Entries past retention are ignored (the
    /// token cannot verify anyway: it expired before retention end).
    pub fn is_revoked(&self, token_id: &[u8; TOKEN_ID_LEN], now_unix: u64) -> bool {
        match self.inner.get(token_id) {
            Some(entry) => now_unix < entry.retain_until_unix,
            None => false,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Sorted entries (by id hex) for serialization.
    fn sorted_entries(&self) -> Vec<([u8; TOKEN_ID_LEN], RevocationEntry)> {
        let mut entries: Vec<([u8; TOKEN_ID_LEN], RevocationEntry)> =
            self.inner.iter().map(|(id, entry)| (*id, *entry)).collect();
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        entries
    }
}

/// Load the revocation set. Absent file = empty set; any structural
/// anomaly refuses (fail closed).
pub fn load_revocation_set(
    path: &Path,
) -> Result<EnrollmentTokenRevocationSet, EnrollmentSpoolError> {
    use std::fs;

    // `Path::exists()` is false not only for ENOENT but also for a
    // dangling symlink and for EACCES/ENOTDIR anywhere on the path,
    // and loading an inaccessible revocation set as EMPTY would admit
    // revoked tokens. Only a PROVABLY absent path (ENOENT on the link
    // itself, seen through symlink_metadata) loads empty; anything
    // else refuses (review fix B2).
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(EnrollmentTokenRevocationSet::new());
        }
        Err(_) => {
            return Err(EnrollmentSpoolError::Corrupt(
                "enrollment state file path cannot be inspected; refusing to treat it as absent",
            ));
        }
        Ok(_) => {}
    }
    enrollment_token::ensure_regular_file_no_symlink(path)?;
    let meta = fs::metadata(path).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    if meta.len() > MAX_REVOCATION_FILE_BYTES {
        return Err(EnrollmentSpoolError::Corrupt(
            "enrollment revocation set exceeds the 1 MiB size cap",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(EnrollmentSpoolError::Corrupt(
                "enrollment revocation set has group/world permission bits set",
            ));
        }
    }
    let text = fs::read_to_string(path).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    parse_revocation_set(&text)
}

fn parse_revocation_set(text: &str) -> Result<EnrollmentTokenRevocationSet, EnrollmentSpoolError> {
    if text.contains('\r') {
        return Err(EnrollmentSpoolError::Corrupt(
            "revocation set contains a carriage return",
        ));
    }
    let expected_header = format!("version={REVOKED_WIRE_VERSION}");
    let mut lines = text.lines();
    let first = lines.next().ok_or(EnrollmentSpoolError::Corrupt(
        "enrollment revocation set is empty",
    ))?;
    if first != expected_header {
        return Err(EnrollmentSpoolError::Corrupt(
            "unsupported revocation set wire version",
        ));
    }
    let mut set = EnrollmentTokenRevocationSet::new();
    for line in lines {
        let body = line
            .strip_prefix("revoked=")
            .ok_or(EnrollmentSpoolError::Corrupt(
                "revocation set contains unknown key",
            ))?;
        for item in body.split(',') {
            let mut fields = item.split(':');
            let id_hex = fields.next().ok_or(EnrollmentSpoolError::Corrupt(
                "revocation set entry is truncated",
            ))?;
            let revoked_text = fields.next().ok_or(EnrollmentSpoolError::Corrupt(
                "revocation set entry is truncated",
            ))?;
            let retain_text = fields.next().ok_or(EnrollmentSpoolError::Corrupt(
                "revocation set entry is truncated",
            ))?;
            if fields.next().is_some() {
                return Err(EnrollmentSpoolError::Corrupt(
                    "revocation set entry has extra fields",
                ));
            }
            let token_id = decode_token_id_hex(id_hex)?;
            let revoked_at_unix = parse_plain_u64(revoked_text)?;
            let retain_until_unix = parse_plain_u64(retain_text)?;
            if set.inner.contains_key(&token_id) {
                return Err(EnrollmentSpoolError::Corrupt(
                    "revocation set contains a duplicate token id",
                ));
            }
            set.inner.insert(
                token_id,
                RevocationEntry {
                    revoked_at_unix,
                    retain_until_unix,
                },
            );
        }
    }
    Ok(set)
}

/// Atomically persist the set: temp file (create_new, mode 0o600),
/// fsync, rename, parent-directory fsync. Before the rename the
/// destination is re-checked: it must either not exist or be a regular
/// file (never a symlink or directory); otherwise the write refuses
/// with a typed error, the temp file is removed and the destination
/// untouched. Over-cap payloads refuse before anything is written.
pub fn write_revocation_set(
    path: &Path,
    set: &EnrollmentTokenRevocationSet,
) -> Result<(), EnrollmentSpoolError> {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    let mut payload = String::from(HEADER);
    payload.push_str("revoked=");
    for (index, (token_id, entry)) in set.sorted_entries().iter().enumerate() {
        if index > 0 {
            payload.push(',');
        }
        payload.push_str(&encode_token_id_hex(token_id));
        payload.push(':');
        payload.push_str(&entry.revoked_at_unix.to_string());
        payload.push(':');
        payload.push_str(&entry.retain_until_unix.to_string());
    }
    payload.push('\n');
    if payload.len() as u64 > MAX_REVOCATION_FILE_BYTES {
        return Err(EnrollmentSpoolError::Corrupt(
            "enrollment revocation set is full",
        ));
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
        }
        let _ = parent;
    }
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or(0);
    let temp_path = path.with_extension(format!("tmp.{pid}.{nanos}"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp_path)
        .map_err(|err| EnrollmentSpoolError::Io(err.to_string()))?;
    let write_result = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all());
    if let Err(err) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(EnrollmentSpoolError::Io(err.to_string()));
    }
    drop(file);
    if let Ok(dest_meta) = fs::symlink_metadata(path) {
        if !dest_meta.is_file() {
            let _ = fs::remove_file(&temp_path);
            return Err(EnrollmentSpoolError::Corrupt(
                "enrollment revocation set destination must be a regular file",
            ));
        }
    }
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(EnrollmentSpoolError::Io(err.to_string()));
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn encode_token_id_hex(token_id: &[u8; TOKEN_ID_LEN]) -> String {
    let mut out = String::with_capacity(TOKEN_ID_LEN * 2);
    for byte in token_id.iter() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn decode_token_id_hex(text: &str) -> Result<[u8; TOKEN_ID_LEN], EnrollmentSpoolError> {
    let bytes = text.as_bytes();
    if bytes.len() != TOKEN_ID_LEN * 2 {
        return Err(EnrollmentSpoolError::Corrupt(
            "revocation set token id must be 32 lowercase hex chars",
        ));
    }
    let mut out = [0u8; TOKEN_ID_LEN];
    for (slot, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = hex_val(*pair.first().ok_or(EnrollmentSpoolError::Corrupt(
            "revocation set token id is malformed",
        ))?)
        .ok_or(EnrollmentSpoolError::Corrupt(
            "revocation set token id is malformed",
        ))?;
        let lo = hex_val(*pair.get(1).ok_or(EnrollmentSpoolError::Corrupt(
            "revocation set token id is malformed",
        ))?)
        .ok_or(EnrollmentSpoolError::Corrupt(
            "revocation set token id is malformed",
        ))?;
        *slot = hi << 4 | lo;
    }
    Ok(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn parse_plain_u64(text: &str) -> Result<u64, EnrollmentSpoolError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(EnrollmentSpoolError::Corrupt(
            "revocation set numeric field is not a plain non-negative integer",
        ));
    }
    text.parse::<u64>()
        .map_err(|_| EnrollmentSpoolError::Corrupt("revocation set numeric field overflows"))
}

#[cfg(test)]
mod tests;
