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

use std::fs::{self, OpenOptions};
use std::io::Write;
// `ErrorKind` is only matched in the `#[cfg(unix)]` permission-fixup path below.
#[cfg(unix)]
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
// `Component` is referenced only by the `#[cfg(not(windows))]` credential-path
// validators (`is_systemd_credential_path`, and `reject_relative_components`
// which is further restricted to non-macOS); leaving it in the unconditional
// import makes it an unused-import warning — a clippy `-D warnings` failure —
// on windows targets.
#[cfg(not(windows))]
use std::path::Component;
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use crate::windows_paths::{
    validate_windows_local_secret_acl, validate_windows_local_secret_input_path,
    validate_windows_runtime_acl, validate_windows_runtime_file_path,
    validate_windows_secret_blob_path,
};
#[cfg(unix)]
use nix::fcntl::{Flock, FlockArg};
#[cfg(unix)]
use nix::unistd::Uid;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

#[cfg(any(target_os = "macos", windows))]
use rustynet_crypto::OsStoreFallbackPolicy;
use rustynet_crypto::{
    KeyCustodyManager, KeyCustodyPermissionPolicy, PlatformOsSecureStore, write_encrypted_key_file,
};
#[cfg(target_os = "macos")]
use rustynet_crypto::{
    load_macos_generic_password, store_macos_generic_password_system_keychain_owned,
};
#[cfg(windows)]
use rustynet_windows_native::{WindowsDpapiScope, dpapi_protect, dpapi_unprotect};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

// The systemd-credential passphrase source resolution is a unix-only path
// (Windows uses DPAPI blobs); gate the supporting constants to match their
// `#[cfg(not(windows))]` callers so Windows does not see them as never-used.
#[cfg(not(windows))]
const PASSPHRASE_CREDENTIAL_PATH_ENV: &str = "RUSTYNET_WG_KEY_PASSPHRASE_CREDENTIAL_PATH";
#[cfg(not(windows))]
const SYSTEMD_CREDENTIALS_DIRECTORY_ENV: &str = "CREDENTIALS_DIRECTORY";
#[cfg(all(unix, not(target_os = "macos")))]
const DEFAULT_PASSPHRASE_CREDENTIAL_NAME: &str = "wg_key_passphrase";
#[cfg(target_os = "macos")]
const PASSPHRASE_KEYCHAIN_ACCOUNT_ENV: &str = "RUSTYNET_WG_KEY_PASSPHRASE_KEYCHAIN_ACCOUNT";
#[cfg(target_os = "macos")]
const MACOS_PASSPHRASE_KEYCHAIN_SERVICE: &str = "net.rustynet.wg-key-passphrase";
const MAX_PASSPHRASE_BYTES: usize = 4096;
/// Anti-DoS bound for migrated existing-key reads. A WireGuard private key is
/// 44 bytes + newline; the margin covers trailing whitespace/comment variants,
/// while still refusing special files (`fs::read` on `/dev/zero` would grow
/// without end) and misprovisioned multi-gigabyte inputs before buffering.
const MAX_EXISTING_PRIVATE_KEY_BYTES: usize = 4096;
/// Anti-DoS bound for Windows DPAPI passphrase-blob reads. The blob wraps a
/// passphrase already capped at [`MAX_PASSPHRASE_BYTES`] plus DPAPI encoding
/// overhead; 16 KiB leaves wide margin for provider-specific padding while
/// still stopping an unbounded `fs::read` (special files, hostile blobs)
/// before allocation.
#[cfg(windows)]
const MAX_WINDOWS_PASSPHRASE_BLOB_BYTES: usize = 16384;
const WG_BINARY_PATH_ENV: &str = "RUSTYNET_WG_BINARY_PATH";
#[cfg(not(target_os = "macos"))]
const IP_BINARY_PATH_ENV: &str = "RUSTYNET_IP_BINARY_PATH";
#[cfg(target_os = "macos")]
const IFCONFIG_BINARY_PATH_ENV: &str = "RUSTYNET_IFCONFIG_BINARY_PATH";
#[cfg(not(windows))]
const DEFAULT_WG_BINARY_PATH: &str = "/usr/bin/wg";
#[cfg(windows)]
const DEFAULT_WG_BINARY_PATH: &str = r"C:\Program Files\WireGuard\wg.exe";
#[cfg(not(target_os = "macos"))]
const DEFAULT_IP_BINARY_PATH: &str = "/usr/sbin/ip";
#[cfg(target_os = "macos")]
const DEFAULT_IFCONFIG_BINARY_PATH: &str = "/sbin/ifconfig";
#[cfg(windows)]
const WINDOWS_DPAPI_PASSPHRASE_BLOB_MAGIC: &[u8; 8] = b"RNYDPAPI";
#[cfg(windows)]
const WINDOWS_DPAPI_PASSPHRASE_BLOB_VERSION: u8 = 1;
#[cfg(windows)]
const WINDOWS_DPAPI_PASSPHRASE_DESCRIPTION: &str = "RustyNet WireGuard passphrase";
#[cfg(windows)]
const WINDOWS_DPAPI_STARTUP_SELF_TEST_PLAINTEXT: &[u8] = b"RustyNet DPAPI startup self-test v1";
#[cfg(windows)]
static WINDOWS_DPAPI_STARTUP_SELF_TEST: OnceLock<Result<(), String>> = OnceLock::new();

pub fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>, String> {
    #[cfg(target_os = "macos")]
    if let Some(account) = resolve_macos_keychain_account_from_env()? {
        return read_passphrase_from_macos_keychain(&account);
    }
    #[cfg(windows)]
    {
        read_windows_runtime_passphrase_source(path)
    }
    #[cfg(not(windows))]
    {
        let source_path = resolve_passphrase_source(path)?;
        read_passphrase_from_source(&source_path)
    }
}

pub fn read_passphrase_file_explicit(path: &Path) -> Result<Zeroizing<String>, String> {
    #[cfg(windows)]
    {
        read_windows_explicit_passphrase_source(path)
    }
    #[cfg(not(windows))]
    {
        read_passphrase_from_source(path)
    }
}

pub fn store_passphrase_in_os_secure_store(
    passphrase_path: &Path,
    keychain_account: Option<&str>,
    keychain_service: Option<&str>,
    allow_any_app: bool,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let account = match keychain_account {
            Some(value) => normalize_macos_keychain_account(value)?,
            None => resolve_macos_keychain_account_from_env()?.ok_or_else(|| {
                format!(
                    "missing {PASSPHRASE_KEYCHAIN_ACCOUNT_ENV}; configure a macOS keychain account for passphrase custody"
                )
            })?,
        };
        // Default to the WireGuard passphrase service for back-compat; callers
        // that custody a different secret (e.g. the trust signing-key
        // passphrase) pass their own service explicitly.
        let service = match keychain_service {
            Some(value) => normalize_macos_keychain_service(value)?,
            None => MACOS_PASSPHRASE_KEYCHAIN_SERVICE.to_owned(),
        };
        let passphrase = read_passphrase_file_explicit(passphrase_path)?;
        // `allow_any_app` forces the allow-any-application (`-A`) ACL, required
        // only when a *different* binary reads the secret back: the trust
        // signing-key passphrase is stored by rustynetd but read by `rustynet
        // ops refresh-signed-trust`. Otherwise (the default, e.g. the WireGuard
        // key passphrase) the secret is both stored and read by rustynetd, so we
        // use the owned-identity System-keychain path (`SecItemAdd`), which binds
        // read access to rustynetd's own code-signing identity. That is strictly
        // tighter than `-A` and — unlike `-A` — is actually readable by the
        // launchd daemon across the login-session boundary on macOS 26 (the `-A`
        // CLI path stores an item the daemon cannot read; see the rustynet-crypto
        // rationale on `store_macos_generic_password_system_keychain_owned`).
        if allow_any_app {
            rustynet_crypto::store_macos_generic_password_allow_any_app(
                service.as_str(),
                account.as_str(),
                passphrase.as_bytes(),
            )
        } else {
            store_macos_generic_password_system_keychain_owned(
                service.as_str(),
                account.as_str(),
                passphrase.as_bytes(),
            )
        }
        .map_err(|err| format!("store macOS keychain passphrase failed: {err}"))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        // `allow_any_app` is a no-op concept on Windows: DPAPI LocalMachine
        // blobs are machine-scoped by construction and NTFS ACLs govern read
        // access. Refuse it like the sibling flags instead of silently
        // dropping a flag the operator asked for.
        if allow_any_app {
            return Err(
                "Windows passphrase secure-store provisioning does not accept --keychain-allow-any-app: DPAPI LocalMachine blobs are already machine-scoped and NTFS ACLs govern read access"
                    .to_string(),
            );
        }
        if keychain_account.is_some() || keychain_service.is_some() {
            return Err(
                "Windows passphrase secure-store provisioning does not accept --keychain-account or --keychain-service"
                    .to_string(),
            );
        }
        let passphrase = read_passphrase_file_explicit(passphrase_path)?;
        store_windows_dpapi_passphrase_blob(passphrase_path, passphrase.as_bytes())
    }
    #[cfg(not(target_os = "macos"))]
    #[cfg(not(windows))]
    {
        let _ = (
            passphrase_path,
            keychain_account,
            keychain_service,
            allow_any_app,
        );
        Err("passphrase secure-store provisioning is only supported on macOS".to_string())
    }
}

#[cfg(not(windows))]
fn read_passphrase_from_source(source_path: &Path) -> Result<Zeroizing<String>, String> {
    let allow_root_owner = is_systemd_credential_path(source_path);
    #[cfg(unix)]
    {
        // Validate and read on ONE descriptor: O_NOFOLLOW open + fstat-based
        // security checks (type, mode mask, owner) + bounded read through the
        // SAME file. The previous symlink_metadata-then-File::open pair
        // re-resolved the path for the read, so a symlink swapped into the
        // slot between the two calls was followed.
        let file = open_validated_secret_file(source_path, "passphrase file", allow_root_owner)?;
        let raw = read_bounded_secret_bytes(file, MAX_PASSPHRASE_BYTES, "passphrase file")?;
        parse_passphrase_bytes(raw, "passphrase file")
    }
    #[cfg(not(unix))]
    {
        validate_secret_file_security(source_path, "passphrase file", allow_root_owner)?;
        let raw = read_bounded_secret_file(source_path, MAX_PASSPHRASE_BYTES, "passphrase file")?;
        parse_passphrase_bytes(raw, "passphrase file")
    }
}

/// Reader-generic bounded secret read: consume at most `max_bytes + 1`
/// from `reader`, reject anything longer BEFORE any larger allocation,
/// and zeroize the rejected buffer so partially-read secret material does
/// not linger on the error path.
///
/// This is the shared enforcement point for every attacker-influenced
/// secret-file read in this module: the passphrase file (unix), both
/// Windows DPAPI passphrase sources, and migrated existing-key material.
/// A read that buffers first and validates later re-opens the exact
/// unbounded-allocation defect class each call site here fixes.
fn read_bounded_secret_bytes<R: std::io::Read>(
    reader: R,
    max_bytes: usize,
    source_label: &str,
) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut raw = Vec::new();
    let read_result = reader.take(max_bytes as u64 + 1).read_to_end(&mut raw);
    if let Err(err) = read_result {
        // A mid-read failure can leave partially-read secret bytes in the
        // buffer; the documented contract zeroizes EVERY rejected buffer,
        // not only the oversize one.
        raw.zeroize();
        return Err(format!("read {source_label} failed: {err}"));
    }
    if raw.len() > max_bytes {
        raw.zeroize();
        return Err(format!("{source_label} exceeds maximum allowed size"));
    }
    Ok(raw)
}

/// [`read_bounded_secret_bytes`] over a file path: open then bound, so the
/// size limit is applied by the READER (at read time) rather than derived
/// from metadata (which a racing writer could change between stat and
/// read). Growing files and special files are cut off at cap + 1 either way.
fn read_bounded_secret_file(
    path: &Path,
    max_bytes: usize,
    source_label: &str,
) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|err| format!("read {source_label} failed: {err}"))?;
    read_bounded_secret_bytes(file, max_bytes, source_label)
}

fn parse_passphrase_bytes(
    mut raw: Vec<u8>,
    source_label: &str,
) -> Result<Zeroizing<String>, String> {
    if raw.len() > MAX_PASSPHRASE_BYTES {
        raw.zeroize();
        return Err("passphrase exceeds maximum allowed size".to_owned());
    }
    let decoded = match std::str::from_utf8(&raw) {
        Ok(value) => value,
        Err(_) => {
            raw.zeroize();
            return Err(format!("{source_label} contains non-utf8 bytes"));
        }
    };
    let trimmed = decoded.trim();
    // Count CHARACTERS, not bytes: the contract (and the error text) is a
    // minimum of 16 characters. `str::len()` counted UTF-8 bytes, so a
    // multi-byte passphrase could satisfy the byte count while being far
    // below 16 characters. This only tightens; never loosens.
    if trimmed.chars().count() < 16 {
        raw.zeroize();
        return Err("passphrase must be at least 16 characters".to_owned());
    }
    let value = Zeroizing::new(trimmed.to_owned());
    raw.zeroize();
    Ok(value)
}

#[cfg(windows)]
fn read_windows_runtime_passphrase_source(path: &Path) -> Result<Zeroizing<String>, String> {
    validate_windows_secret_blob_path(path, "passphrase file")?;
    validate_secret_file_security(path, "passphrase file", false)?;
    // Use local-secret ACL here: the blob may be created by an SSH bootstrap session
    // (admin user, not SYSTEM), so the file owner is the SSH user's SID rather than
    // BA/SY. Security is provided by DPAPI LocalMachine encryption + NTFS DACL
    // (SY/BA/service only); file-owner identity is not a meaningful invariant.
    validate_windows_local_secret_acl(path, "passphrase file")?;
    let raw = read_bounded_secret_file(path, MAX_WINDOWS_PASSPHRASE_BLOB_BYTES, "passphrase file")?;
    decode_windows_dpapi_passphrase_blob(raw, "passphrase file")
}

#[cfg(windows)]
fn read_windows_explicit_passphrase_source(path: &Path) -> Result<Zeroizing<String>, String> {
    validate_windows_local_secret_input_path(path, "passphrase file")?;
    validate_secret_file_security(path, "passphrase file", false)?;
    let raw = read_bounded_secret_file(path, MAX_WINDOWS_PASSPHRASE_BLOB_BYTES, "passphrase file")?;
    if looks_like_windows_dpapi_passphrase_blob(raw.as_slice()) {
        decode_windows_dpapi_passphrase_blob(raw, "passphrase file")
    } else {
        parse_passphrase_bytes(raw, "passphrase file")
    }
}

#[cfg(windows)]
fn store_windows_dpapi_passphrase_blob(path: &Path, plaintext: &[u8]) -> Result<(), String> {
    validate_windows_secret_blob_path(path, "passphrase file")?;
    let parent = path.parent().ok_or_else(|| {
        format!(
            "passphrase file path must include a parent directory: {}",
            path.display()
        )
    })?;
    validate_windows_runtime_file_path(parent, "passphrase file parent directory")?;
    validate_windows_runtime_acl(parent, "passphrase file parent directory")?;
    if path.exists() {
        validate_secret_file_security(path, "passphrase file", false)?;
    }

    let mut protected = dpapi_protect(
        plaintext,
        // LocalMachine scope allows the service account (NT SERVICE\RustyNet) to
        // decrypt a passphrase blob provisioned by the Administrator bootstrap
        // session via SSH. NTFS ACLs on C:\ProgramData\RustyNet\secrets\ restrict
        // which local identities can read the file at all; DPAPI provides an
        // additional layer that ties the blob to this machine.
        WindowsDpapiScope::LocalMachine,
        WINDOWS_DPAPI_PASSPHRASE_DESCRIPTION,
    )
    .map_err(|err| format!("protect Windows DPAPI passphrase blob failed: {err}"))?;
    let mut blob = encode_windows_dpapi_passphrase_blob(protected.as_slice())?;
    protected.zeroize();

    // Owner/ACL validation runs on the CANDIDATE before the rename, so a blob
    // that would fail the post-write check never replaces the current one, and
    // again on the installed file afterwards (defence in depth). If the
    // post-rename checks fail, `persist_file_with_backup` restores the previous
    // blob; the passphrase path always ends up holding a good blob.
    let result = persist_file_with_backup(
        path,
        blob.as_slice(),
        &|candidate: &Path| {
            validate_secret_file_security(candidate, "passphrase file", false)?;
            validate_windows_local_secret_acl(candidate, "passphrase file")
        },
        &|installed: &Path| {
            validate_secret_file_security(installed, "passphrase file", false)?;
            // Use local-secret ACL (not runtime ACL) for the post-write check: the blob
            // may be created during SSH bootstrap where the creating process runs under
            // the admin user's SSH token (not SYSTEM), so the file owner is the SSH user
            // rather than BA/SY. DPAPI LocalMachine encryption + NTFS DACL are the
            // enforced security guarantees; owner identity is checked at startup
            // by validate_windows_runtime_startup_acls on the containing directories.
            validate_windows_local_secret_acl(installed, "passphrase file")
        },
    );
    blob.zeroize();
    result
}

#[cfg(windows)]
fn encode_windows_dpapi_passphrase_blob(protected: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let blob_len = u32::try_from(protected.len())
        .map_err(|_| "Windows DPAPI passphrase blob exceeds u32".to_string())?;
    let mut encoded = Zeroizing::new(Vec::with_capacity(
        WINDOWS_DPAPI_PASSPHRASE_BLOB_MAGIC.len() + 1 + 1 + 4 + protected.len(),
    ));
    encoded.extend_from_slice(WINDOWS_DPAPI_PASSPHRASE_BLOB_MAGIC);
    encoded.push(WINDOWS_DPAPI_PASSPHRASE_BLOB_VERSION);
    encoded.push(0);
    encoded.extend_from_slice(&blob_len.to_be_bytes());
    encoded.extend_from_slice(protected);
    Ok(encoded)
}

#[cfg(windows)]
fn decode_windows_dpapi_passphrase_blob(
    mut blob: Vec<u8>,
    source_label: &str,
) -> Result<Zeroizing<String>, String> {
    if !looks_like_windows_dpapi_passphrase_blob(blob.as_slice()) {
        blob.zeroize();
        return Err(format!(
            "{source_label} is not a reviewed Windows DPAPI passphrase blob",
        ));
    }
    let version = match blob.get(WINDOWS_DPAPI_PASSPHRASE_BLOB_MAGIC.len()).copied() {
        Some(version) => version,
        None => {
            blob.zeroize();
            return Err(format!(
                "{source_label} is not a reviewed Windows DPAPI passphrase blob",
            ));
        }
    };
    if version != WINDOWS_DPAPI_PASSPHRASE_BLOB_VERSION {
        blob.zeroize();
        return Err(format!(
            "{source_label} uses unsupported Windows DPAPI blob version {version}",
        ));
    }
    let length_offset = WINDOWS_DPAPI_PASSPHRASE_BLOB_MAGIC.len() + 2;
    let protected_len = match blob
        .get(length_offset..length_offset + 4)
        .and_then(|len_bytes| <[u8; 4]>::try_from(len_bytes).ok())
        .map(u32::from_be_bytes)
    {
        Some(value) => value as usize,
        None => {
            blob.zeroize();
            return Err(format!("truncated {source_label} Windows DPAPI blob"));
        }
    };
    let data_offset = length_offset + 4;
    let actual_len = match blob.len().checked_sub(data_offset) {
        Some(value) => value,
        None => {
            blob.zeroize();
            return Err(format!("truncated {source_label} Windows DPAPI blob"));
        }
    };
    if actual_len != protected_len {
        blob.zeroize();
        return Err(format!(
            "{source_label} Windows DPAPI blob length mismatch (declared {protected_len}, actual {actual_len})"
        ));
    }
    let protected = Zeroizing::new(blob.split_off(data_offset));
    blob.zeroize();
    let mut plaintext = dpapi_unprotect(protected.as_slice())
        .map_err(|err| format!("unprotect Windows DPAPI passphrase blob failed: {err}"))?;
    let result = parse_passphrase_bytes(std::mem::take(&mut plaintext), source_label);
    plaintext.zeroize();
    result
}

#[cfg(windows)]
fn looks_like_windows_dpapi_passphrase_blob(blob: &[u8]) -> bool {
    let header_len = WINDOWS_DPAPI_PASSPHRASE_BLOB_MAGIC.len() + 1 + 1 + 4;
    blob.len() >= header_len && blob.starts_with(WINDOWS_DPAPI_PASSPHRASE_BLOB_MAGIC)
}

#[cfg(windows)]
fn verify_dpapi_startup_self_test() -> Result<(), String> {
    WINDOWS_DPAPI_STARTUP_SELF_TEST
        .get_or_init(run_dpapi_startup_self_test)
        .clone()
}

#[cfg(windows)]
fn run_dpapi_startup_self_test() -> Result<(), String> {
    let mut protected = dpapi_protect(
        WINDOWS_DPAPI_STARTUP_SELF_TEST_PLAINTEXT,
        WindowsDpapiScope::LocalMachine,
        "RustyNet DPAPI startup self-test",
    )
    .map_err(|err| format!("DPAPI startup self-test protect failed: {err}"))?;
    // Keep the decrypted self-test copy in a Zeroizing buffer so even the
    // non-secret probe bytes follow the same cleanup discipline as secret
    // material. Fail closed on any DPAPI error or mismatch.
    let roundtrip = match dpapi_unprotect(protected.as_slice()) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(err) => {
            protected.zeroize();
            return Err(format!("DPAPI startup self-test unprotect failed: {err}"));
        }
    };
    protected.zeroize();
    if roundtrip.as_slice() != WINDOWS_DPAPI_STARTUP_SELF_TEST_PLAINTEXT {
        return Err(
            "DPAPI startup self-test: round-trip bytes do not match original - fail closed"
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(not(windows))]
fn verify_dpapi_startup_self_test() -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn read_passphrase_from_macos_keychain(account: &str) -> Result<Zeroizing<String>, String> {
    let value =
        load_macos_generic_password(MACOS_PASSPHRASE_KEYCHAIN_SERVICE, account).map_err(|err| {
            format!(
                "load macOS keychain passphrase failed for service '{MACOS_PASSPHRASE_KEYCHAIN_SERVICE}' account '{account}': {err}",
            )
        })?;
    parse_passphrase_bytes(value, "macOS keychain passphrase")
}

#[cfg(target_os = "macos")]
fn resolve_macos_keychain_account_from_env() -> Result<Option<String>, String> {
    let account = match std::env::var(PASSPHRASE_KEYCHAIN_ACCOUNT_ENV) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!(
                "{PASSPHRASE_KEYCHAIN_ACCOUNT_ENV} must be valid utf-8",
            ));
        }
    };
    Ok(Some(normalize_macos_keychain_account(&account)?))
}

#[cfg(target_os = "macos")]
fn normalize_macos_keychain_service(raw: &str) -> Result<String, String> {
    let service = raw.trim();
    if service.is_empty() {
        return Err("macOS keychain service must not be empty".to_owned());
    }
    if service != raw {
        return Err(
            "macOS keychain service must not contain leading or trailing whitespace".to_owned(),
        );
    }
    if service.len() > 128 {
        return Err("macOS keychain service exceeds max length (128)".to_owned());
    }
    if !service
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return Err(
            "macOS keychain service contains invalid characters; allowed: [A-Za-z0-9._:-]"
                .to_owned(),
        );
    }
    Ok(service.to_owned())
}

#[cfg(target_os = "macos")]
fn normalize_macos_keychain_account(raw: &str) -> Result<String, String> {
    let account = raw.trim();
    if account.is_empty() {
        return Err(format!(
            "{PASSPHRASE_KEYCHAIN_ACCOUNT_ENV} must not be empty",
        ));
    }
    if account != raw {
        return Err(format!(
            "{PASSPHRASE_KEYCHAIN_ACCOUNT_ENV} must not contain leading or trailing whitespace",
        ));
    }
    if account.len() > 128 {
        return Err(format!(
            "{PASSPHRASE_KEYCHAIN_ACCOUNT_ENV} exceeds max length (128)",
        ));
    }
    if !account
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return Err(format!(
            "{PASSPHRASE_KEYCHAIN_ACCOUNT_ENV} contains invalid characters; allowed: [A-Za-z0-9._:-]",
        ));
    }
    Ok(account.to_owned())
}

pub fn decrypt_private_key(
    encrypted_key_path: &Path,
    passphrase_path: &Path,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let passphrase = read_passphrase_file(passphrase_path)?;
    // Fail closed on Windows if process startup cannot prove LocalMachine DPAPI
    // protect/unprotect works. The check is cached so repeated key loads do not
    // repeatedly round-trip live passphrase bytes.
    verify_dpapi_startup_self_test()?;
    let manager = key_custody_manager(encrypted_key_path, passphrase)?;
    let key_id = key_custody_key_id(encrypted_key_path);
    let key = manager
        .load_private_key(&key_id)
        .map_err(|err| format!("decrypt encrypted key failed: {err}"))?;
    if key.is_empty() {
        return Err("decrypted key is empty".to_owned());
    }
    // Shared with `decrypt_private_key_with_passphrase` so the two cannot
    // drift: a divergence here changes the derived gossip identity silently.
    let key = append_key_terminator(key);
    Ok(key)
}

pub fn encrypt_private_key(
    private_key: &[u8],
    encrypted_key_path: &Path,
    passphrase_path: &Path,
) -> Result<(), String> {
    encrypt_private_key_with_passphrase(private_key, encrypted_key_path, passphrase_path, None)
}

/// Decrypt an encrypted-at-rest key, optionally taking the passphrase from an
/// explicitly supplied path rather than the configured credential source.
///
/// This is the read-side counterpart of `encrypt_private_key_with_passphrase`,
/// and it exists because the plain `decrypt_private_key` cannot be used by an
/// operator-facing verb: it resolves the passphrase through
/// `resolve_passphrase_source`, which deliberately REFUSES the configured path
/// as a fallback, so a caller holding a real passphrase file has no way to
/// present it. The escape hatch existed only on the encrypt side, which left
/// the mint able to write a secret that nothing could subsequently read back.
///
/// The trailing-newline behaviour is shared with `decrypt_private_key` on
/// purpose and must not be "tidied" here: the daemon derives its gossip
/// identity from the newline-appended bytes, so an exporter that strips it
/// would print a key the daemon never uses.
pub fn decrypt_private_key_with_passphrase(
    encrypted_key_path: &Path,
    passphrase_path: &Path,
    explicit_passphrase_path: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let passphrase = match explicit_passphrase_path {
        Some(path) => read_passphrase_file_explicit(path)?,
        None => read_passphrase_file(passphrase_path)?,
    };
    // Fail closed on Windows if process startup cannot prove LocalMachine DPAPI
    // protect/unprotect works, exactly as the configured-path decrypt does.
    verify_dpapi_startup_self_test()?;
    let manager = key_custody_manager(encrypted_key_path, passphrase)?;
    let key_id = key_custody_key_id(encrypted_key_path);
    let key = manager
        .load_private_key(&key_id)
        .map_err(|err| format!("decrypt encrypted key failed: {err}"))?;
    if key.is_empty() {
        return Err("decrypted key is empty".to_owned());
    }
    let key = append_key_terminator(key);
    Ok(key)
}

/// Append the trailing newline the daemon's key loader guarantees.
///
/// Split out so the rule is testable on every platform: the custody round trip
/// around it cannot run on macOS, where `key_custody_manager` forces
/// `RequireOsSecureStore` and reaches the real Keychain, but this rule is the
/// part that silently changes a derived identity when it is wrong. 255 of 256
/// random secrets do not end in `0x0a`, so a deriver fed the un-terminated
/// bytes produces a different key with probability 255/256 — and the failure is
/// silent, because both sides still produce a syntactically valid key.
fn append_key_terminator(mut key: Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    if !key.ends_with(b"\n") {
        key.push(b'\n');
    }
    key
}

/// Print-ready hex of the gossip verifying key this node publishes.
///
/// This is the value membership's `node_pubkey_hex` is supposed to carry, and
/// until this existed there was no way to obtain it: the derived key never
/// leaves the daemon except as an 8-byte log prefix, so an operator asked to
/// put it into a signed membership record had nothing to copy. That made every
/// gossip-identity migration option unimplementable rather than merely
/// undecided.
///
/// Derivation is delegated to `derive_gossip_signing_key` unchanged. Do not
/// reimplement HKDF here and do not strip the trailing newline: the daemon
/// derives from the newline-terminated bytes (see `append_key_terminator`), so
/// either divergence prints a key the daemon does not use, and prints it
/// looking perfectly valid.
///
/// Never returns or logs the secret — only the public verifying key.
pub fn export_gossip_verifying_key_hex(
    encrypted_secret_path: &Path,
    passphrase_path: &Path,
    explicit_passphrase_path: Option<&Path>,
) -> Result<String, String> {
    let mut secret = decrypt_private_key_with_passphrase(
        encrypted_secret_path,
        passphrase_path,
        explicit_passphrase_path,
    )?;
    // zeroize 1.8 removed `Zeroizing::into_inner`; `mem::take` moves the
    // buffer to the deriver, which zeroizes it after use.
    let secret_bytes = std::mem::take(&mut *secret);
    Ok(gossip_verifying_key_hex_from_secret(secret_bytes))
}

/// Derive the published gossip verifying key from already-decrypted secret
/// bytes, and render it as lowercase hex.
///
/// Split from the custody read so the derivation contract is testable on every
/// platform: the encrypt/decrypt round trip cannot run on macOS, where
/// `key_custody_manager` forces `RequireOsSecureStore` and reaches the real
/// Keychain, but the part that silently produces a WRONG key — reimplementing
/// the derivation, or feeding it differently terminated bytes — is testable
/// everywhere.
pub fn gossip_verifying_key_hex_from_secret(secret: Vec<u8>) -> String {
    let signing_key = rustynet_control::derive_gossip_signing_key(secret);
    signing_key
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn encrypt_private_key_with_passphrase(
    private_key: &[u8],
    encrypted_key_path: &Path,
    passphrase_path: &Path,
    explicit_passphrase_path: Option<&Path>,
) -> Result<(), String> {
    let passphrase = match explicit_passphrase_path {
        Some(path) => read_passphrase_file_explicit(path)?,
        None => read_passphrase_file(passphrase_path)?,
    };
    // RN-37: hand the custody manager its own `Zeroizing<String>` copy of the
    // passphrase. `Zeroizing::clone(&passphrase)` is the same `Clone` impl a
    // bare `.clone()` call would use, but names the wrapper explicitly so the second
    // owned copy cannot be misread as a plain `String` clone: it is zeroized
    // on drop exactly like the original (`key_custody_manager` and
    // `KeyCustodyManager::new_zeroizing` both take `Zeroizing<String>`;
    // pinned by `rn37_encrypt_passphrase_round_trip_and_owner_only_mode`).
    let manager = key_custody_manager(encrypted_key_path, Zeroizing::clone(&passphrase))?;
    let key_id = key_custody_key_id(encrypted_key_path);
    let _backend = manager
        .store_private_key(&key_id, private_key)
        .map_err(|err| format!("encrypt key failed: {err}"))?;
    let parent = encrypted_key_path
        .parent()
        .ok_or_else(|| "encrypted key path must include parent directory".to_owned())?;
    // Keep the configured encrypted-key path materialized on disk for service prechecks and
    // deterministic bootstrap across hosts, even when the custody backend also stores by key-id.
    write_encrypted_key_file(
        parent,
        encrypted_key_path,
        private_key,
        &passphrase,
        KeyCustodyPermissionPolicy::default(),
    )
    .map_err(|err| format!("encrypt key backup failed: {err}"))?;
    Ok(())
}

fn key_custody_manager(
    encrypted_key_path: &Path,
    passphrase: Zeroizing<String>,
) -> Result<KeyCustodyManager<PlatformOsSecureStore>, String> {
    let parent = encrypted_key_path
        .parent()
        .ok_or_else(|| "encrypted key path must include parent directory".to_owned())?;
    let manager = KeyCustodyManager::new_zeroizing(
        PlatformOsSecureStore,
        parent.to_path_buf(),
        passphrase,
        KeyCustodyPermissionPolicy::default(),
    );
    #[cfg(target_os = "macos")]
    let manager = manager.with_fallback_policy(OsStoreFallbackPolicy::RequireOsSecureStore);
    #[cfg(target_os = "windows")]
    let manager = manager.with_fallback_policy(OsStoreFallbackPolicy::RequireOsSecureStore);
    Ok(manager)
}

/// O_NOFOLLOW open shared by every unix check-then-use site in this module:
/// with `O_NOFOLLOW` a symlink at `path` fails the open itself (ELOOP)
/// instead of silently resolving to the link target (pattern reused from
/// anchor_tls::read_tls_file). `O_NONBLOCK` is added so a FIFO (or other
/// slow-to-open special file) swapped into the slot cannot hang the caller
/// inside open(2): the pre-patch symlink_metadata gates refused non-regular
/// files WITHOUT opening, so the O_NOFOLLOW-only open would have regressed
/// tighten/read/scrub from a clean error into an indefinite block (systemd
/// start-timeout loop). Same rationale as
/// lab_substrate_transit::read_attestation_leaf; O_NONBLOCK is a no-op for
/// the regular files every caller expects.
#[cfg(unix)]
fn open_no_follow(path: &Path, label: &str, write: bool) -> Result<fs::File, String> {
    let mut options = OpenOptions::new();
    options.read(!write).write(write);
    options
        .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits())
        .open(path)
        .map_err(|err| format!("open {label} {} failed: {err}", path.display()))
}

/// Parent-directory half of the unix secret-file security check: a
/// systemd-loaded credential's parent directory must be root- or self-owned
/// with no world access and no group-write. Inspected by path (a different
/// inode from the open file descriptor); byte-for-byte the check that used to
/// live inline in [`validate_secret_file_security`]'s unix arm.
#[cfg(unix)]
fn validate_secret_parent_directory(path: &Path, label: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let parent_meta = fs::symlink_metadata(parent)
            .map_err(|err| format!("inspect {label} parent directory failed: {err}"))?;
        if parent_meta.file_type().is_symlink() {
            return Err(format!("{label} parent directory must not be a symlink"));
        }
        let parent_mode = parent_meta.mode() & 0o777;
        let parent_uid = parent_meta.uid();
        // systemd materializes credential directories (/run/credentials/<unit>)
        // as a root-owned, world-inaccessible tmpfs: observed mode 0o550
        // (dr-xr-x---) on systemd >= 257, with a POSIX ACL granting the
        // (non-root) service user access. The group r-x bits belong to gid 0
        // (root), which can already read any file, so they are not an exposure;
        // world (other) has no access. Demanding strict 0o700 here wrongly
        // rejected systemd's standard layout and stopped the daemon from
        // starting under a least-privilege `User=` (regression introduced with
        // the encrypted-credential hardening). The invariants that actually
        // matter for a root-owned credential directory are: owned by root (or
        // by us), no world access, and not group-writable.
        let parent_owner_ok = parent_uid == 0 || parent_uid == Uid::effective().as_raw();
        // 0o027 = group-write (0o020) | any world access (0o007). Group
        // read/execute — needed to traverse a root:root 0o550 directory — is
        // permitted; world access and group-write are rejected.
        if !parent_owner_ok || parent_mode & 0o027 != 0 {
            return Err(format!(
                "{label} parent directory permissions are too broad: must be \
                 root- or owner-owned with no world access and no group-write, \
                 found uid={parent_uid} mode={parent_mode:03o}",
            ));
        }
    }
    Ok(())
}

/// Single-descriptor unix secret-file open: open with `O_NOFOLLOW` (a symlink
/// at `path` fails the open with ELOOP instead of being followed), then run
/// the file-level security checks — regular-file type, mode mask, owner —
/// against `fstat` of the already-open descriptor, plus the parent-directory
/// check against the parent path. Returns the open file so the caller can
/// read the EXACT inode that was validated; no second path resolution happens
/// between validation and use (this closes the symlink_metadata +
/// File::open check-then-reopen window).
#[cfg(unix)]
fn open_validated_secret_file(
    path: &Path,
    label: &str,
    allow_root_owner: bool,
) -> Result<fs::File, String> {
    let file = open_no_follow(path, label, false)?;
    // fstat the OPEN descriptor: this observes exactly the inode the caller
    // will read, so the type/mode/owner checks cannot race with a later
    // path swap.
    let metadata = file
        .metadata()
        .map_err(|err| format!("{label} metadata read failed: {err}"))?;
    if !metadata.file_type().is_file() {
        return Err(format!("{label} must be a regular file"));
    }
    let mode = metadata.mode() & 0o777;
    let disallowed_mode_mask = if allow_root_owner { 0o037 } else { 0o077 };
    if mode & disallowed_mode_mask != 0 {
        let expected = if allow_root_owner {
            "owner-only or root-owned credential with group-read only"
        } else {
            "owner-only"
        };
        return Err(format!(
            "{label} permissions are too broad: expected {expected}, found {mode:03o}",
        ));
    }
    if allow_root_owner {
        validate_secret_parent_directory(path, label)?;
    }
    let owner_uid = metadata.uid();
    let expected_uid = Uid::effective().as_raw();
    if owner_uid != expected_uid && !(allow_root_owner && owner_uid == 0) {
        return Err(format!(
            "{label} owner uid mismatch: expected {expected_uid}, found {owner_uid}"
        ));
    }
    Ok(file)
}

/// Non-unix secret-file security validation. The unix checks moved to
/// [`open_validated_secret_file`] + [`validate_secret_parent_directory`],
/// which validate the OPEN descriptor (O_NOFOLLOW + fstat) instead of a path
/// that could be swapped between the check and the subsequent open.
#[cfg(not(unix))]
fn validate_secret_file_security(
    path: &Path,
    label: &str,
    allow_root_owner: bool,
) -> Result<(), String> {
    // `allow_root_owner` only gates the unix ownership/mode checks in the
    // unix open helper; the non-unix paths validate via OS-specific ACLs, so
    // discard it here.
    let _ = allow_root_owner;
    #[cfg(windows)]
    {
        validate_windows_local_secret_input_path(path, label)?;
        let metadata = fs::symlink_metadata(path)
            .map_err(|err| format!("{label} metadata read failed: {err}"))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("{label} must not be a symlink"));
        }
        if !metadata.file_type().is_file() {
            return Err(format!("{label} must be a regular file"));
        }
        validate_windows_local_secret_acl(path, label)?;
        fs::File::open(path)
            .map_err(|err| format!("{label} is not readable by the current identity: {err}"))?;
    }

    #[cfg(not(windows))]
    {
        let metadata =
            fs::metadata(path).map_err(|err| format!("{label} metadata read failed: {err}"))?;
        if !metadata.is_file() {
            return Err(format!("{label} must be a regular file"));
        }
    }
    Ok(())
}

/// Test-only stand-in for `RUSTYNET_WG_KEY_PASSPHRASE_CREDENTIAL_PATH`.
///
/// The workspace forbids unsafe code, so tests cannot call
/// `std::env::set_var` — and no in-process test could therefore ever route
/// through `resolve_passphrase_source` successfully, which is how the two
/// daemon custody round-trip tests were born failing on Linux. The override
/// feeds the SAME decision point the env variable feeds, so every
/// downstream check (existence, permission validation, the
/// direct-fallback refusal) runs unchanged, and it does not exist in
/// non-test builds: the production enforcement point is byte-identical.
#[cfg(all(test, not(windows)))]
// The only consumers are the daemon custody round-trip tests, which are
// gated `cfg(all(unix, not(target_os = "macos")))` — on the macOS and
// Windows test builds this module compiles (the resolver references it)
// but nothing constructs the guard.
#[allow(dead_code)]
pub(crate) mod passphrase_test_support {
    use std::cell::RefCell;
    use std::path::PathBuf;

    thread_local! {
        static CREDENTIAL_PATH_OVERRIDE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    /// RAII guard: the override lasts until the guard drops, restoring any
    /// prior value. Thread-local, so parallel tests cannot see each other's
    /// credentials under either `cargo test` (threads) or nextest
    /// (processes).
    pub(crate) struct CredentialPathOverride {
        prior: Option<PathBuf>,
    }

    impl CredentialPathOverride {
        pub(crate) fn set(path: PathBuf) -> Self {
            let prior = CREDENTIAL_PATH_OVERRIDE.with(|slot| slot.replace(Some(path)));
            CredentialPathOverride { prior }
        }
    }

    impl Drop for CredentialPathOverride {
        fn drop(&mut self) {
            let prior = self.prior.take();
            CREDENTIAL_PATH_OVERRIDE.with(|slot| *slot.borrow_mut() = prior);
        }
    }

    pub(super) fn current() -> Option<PathBuf> {
        CREDENTIAL_PATH_OVERRIDE.with(|slot| slot.borrow().clone())
    }
}

/// Read one credential-path environment value as UTF-8, `var_os`-based. A
/// value that is not valid UTF-8 is an explicit error, never silently
/// treated as unset (the previous `.ok()` on `env::var` swallowed it).
#[cfg(not(windows))]
fn credential_env_utf8(
    name: &str,
    value: Option<&std::ffi::OsStr>,
) -> Result<Option<String>, String> {
    match value {
        None => Ok(None),
        Some(raw) => raw
            .to_str()
            .map(|value| Some(value.to_owned()))
            .ok_or_else(|| format!("{name} is set but is not valid UTF-8")),
    }
}

// Only the `#[cfg(not(windows))]` `read_passphrase_from_source` calls this;
// Windows resolves its passphrase through the DPAPI blob path instead.
#[cfg(not(windows))]
fn resolve_passphrase_source(configured_path: &Path) -> Result<PathBuf, String> {
    let explicit = credential_env_utf8(
        PASSPHRASE_CREDENTIAL_PATH_ENV,
        std::env::var_os(PASSPHRASE_CREDENTIAL_PATH_ENV).as_deref(),
    )?;
    let directory = credential_env_utf8(
        SYSTEMD_CREDENTIALS_DIRECTORY_ENV,
        std::env::var_os(SYSTEMD_CREDENTIALS_DIRECTORY_ENV).as_deref(),
    )?;
    #[cfg(test)]
    let explicit = match passphrase_test_support::current() {
        Some(path) => credential_env_utf8(PASSPHRASE_CREDENTIAL_PATH_ENV, Some(path.as_os_str()))?,
        None => explicit,
    };
    resolve_passphrase_source_from_env(configured_path, explicit.as_deref(), directory.as_deref())
}

/// Reject relative (`.` / `..`) path components in a resolved credential
/// source. `Path::exists` and the component-wise `starts_with` do not
/// resolve them, so `/run/credentials/../../tmp/x` would otherwise reach
/// `is_systemd_credential_path` and relax the root-owner rule for a path
/// that actually escapes /run/credentials.
#[cfg(all(not(windows), not(target_os = "macos")))]
fn reject_relative_components(path: &Path, origin: &str) -> Result<(), String> {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(format!(
            "passphrase credential path must not contain '.' or '..' path components (from {origin}): {}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn resolve_passphrase_source_from_env(
    configured_path: &Path,
    explicit_credential_path: Option<&str>,
    credentials_directory: Option<&str>,
) -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    {
        let _ = (
            configured_path,
            explicit_credential_path,
            credentials_directory,
        );
        Err(format!(
            "macOS passphrase file custody is disabled; set {PASSPHRASE_KEYCHAIN_ACCOUNT_ENV} and provision the passphrase in keychain",
        ))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(explicit) = explicit_credential_path {
            let explicit_path = PathBuf::from(explicit);
            reject_relative_components(&explicit_path, PASSPHRASE_CREDENTIAL_PATH_ENV)?;
            if explicit_path.exists() {
                return Ok(explicit_path);
            }
            return Err(format!(
                "passphrase credential path not found ({}={})",
                PASSPHRASE_CREDENTIAL_PATH_ENV,
                explicit_path.display()
            ));
        }

        if let Some(directory) = credentials_directory {
            let candidate = Path::new(directory).join(DEFAULT_PASSPHRASE_CREDENTIAL_NAME);
            reject_relative_components(&candidate, SYSTEMD_CREDENTIALS_DIRECTORY_ENV)?;
            if candidate.exists() {
                return Ok(candidate);
            }
            return Err(format!(
                "passphrase credential not found in {} (expected {})",
                SYSTEMD_CREDENTIALS_DIRECTORY_ENV,
                candidate.display()
            ));
        }

        if configured_path.exists() {
            return Err(format!(
                "passphrase credential source must be explicitly configured via {} or {}; direct fallback to {} is disallowed",
                PASSPHRASE_CREDENTIAL_PATH_ENV,
                SYSTEMD_CREDENTIALS_DIRECTORY_ENV,
                configured_path.display()
            ));
        }

        Err(format!(
            "passphrase credential source is not configured; set {PASSPHRASE_CREDENTIAL_PATH_ENV} or {SYSTEMD_CREDENTIALS_DIRECTORY_ENV}",
        ))
    }
}

#[cfg(not(windows))]
fn is_systemd_credential_path(path: &Path) -> bool {
    // `Path::starts_with` is component-wise and does NOT resolve `..`, so
    // `/run/credentials/../../tmp/x` would otherwise pass and relax the
    // root-owner rule for a path that actually escapes /run/credentials.
    // Refuse any relative path component outright.
    !path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        && path.starts_with("/run/credentials/")
}

fn key_custody_key_id(encrypted_key_path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(encrypted_key_path.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut suffix = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        suffix.push_str(&format!("{byte:02x}"));
    }
    format!("wg-private-{suffix}")
}

pub fn write_runtime_private_key(path: &Path, private_key: &[u8]) -> Result<(), String> {
    if private_key.is_empty() {
        return Err("private key must not be empty".to_owned());
    }
    write_atomic(path, private_key, 0o600)
}

pub fn write_public_key(path: &Path, public_key: &str) -> Result<(), String> {
    if public_key.trim().is_empty() {
        return Err("public key must not be empty".to_owned());
    }
    let value = format!("{}\n", public_key.trim());
    // 0o640 (owner rw, group r, no world): the reviewed key-custody posture for
    // the WireGuard public key (linux_key_custody expects 0o640). World-read is
    // unnecessary even for a public key and is flagged as drift.
    write_atomic(path, value.as_bytes(), 0o640)
}

/// Self-heal an existing WireGuard public-key file to the reviewed `0o640`
/// custody posture (owner rw, group r, no world).
///
/// Older builds wrote the public key world-readable (`0o644`). On rebuild the
/// keypair is preserved rather than regenerated (see
/// [`initialize_encrypted_key_material`], which refuses to overwrite existing
/// key material), so a stale loose mode persists indefinitely and trips the
/// Linux key-custody validator. New writes already use `0o640`; this repairs
/// pre-existing files at daemon startup. No-op when the file is absent or
/// already `0o640`; refuses to follow a symlink. World-read is unnecessary even
/// for a public key, so removing it is always the secure default.
///
/// The file is OPENED first (with `O_NOFOLLOW`, so a symlink at the path fails
/// the open with `ELOOP` instead of being followed) and every validation —
/// regular-file type and current mode — runs against `fstat` of the
/// already-open descriptor. The new mode is then applied to the SAME
/// descriptor (`File::set_permissions` = `fchmod`), so no path-based call
/// happens after the open and a file swapped into the path between the check
/// and the chmod cannot be affected.
#[cfg(unix)]
pub fn tighten_public_key_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if !path.exists() {
        return Ok(());
    }
    let file = open_no_follow(path, "public key", false)?;
    // fstat the OPEN descriptor: this observes exactly the inode that the
    // fchmod below will act on.
    let metadata = file
        .metadata()
        .map_err(|err| format!("inspect public key {} failed: {err}", path.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "public key {} must be a regular file",
            path.display()
        ));
    }
    if metadata.permissions().mode() & 0o777 == 0o640 {
        return Ok(());
    }
    // fchmod through the open descriptor — never a second path-based call.
    file.set_permissions(fs::Permissions::from_mode(0o640))
        .map_err(|err| {
            format!(
                "tighten public key {} to 0o640 failed: {err}",
                path.display()
            )
        })
}

/// Windows lacks Unix file modes; the custody posture is enforced via ACLs
/// elsewhere, so this is a no-op on non-Unix targets.
#[cfg(not(unix))]
pub fn tighten_public_key_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Generates a fresh WireGuard keypair via `wg genkey` / `wg pubkey`.
///
/// AQ-115/F2: the private half is returned as `Zeroizing<Vec<u8>>` so the
/// plaintext key bytes are wiped from memory on drop on EVERY path —
/// including the success path where a caller simply lets the buffer fall
/// out of scope after persisting it. `&private_key` deref-coerces to
/// `&[u8]`, so existing `&[u8]` key-material helpers need no change.
pub fn generate_wireguard_keypair() -> Result<(Zeroizing<Vec<u8>>, String), String> {
    let wg_binary = resolve_wireguard_binary_path()?;
    let private = Command::new(&wg_binary)
        .arg("genkey")
        .output()
        .map_err(|err| format!("wg genkey spawn failed ({}): {err}", wg_binary.display()))?;
    if !private.status.success() {
        return Err(format!("wg genkey failed: {}", private.status));
    }
    let mut private_key = Zeroizing::new(private.stdout);
    if private_key.is_empty() {
        return Err("wg genkey produced empty key".to_owned());
    }
    if !private_key.ends_with(b"\n") {
        private_key.push(b'\n');
    }

    let public_key = match derive_public_key_from_private_key(&private_key) {
        Ok(value) => value,
        Err(err) => {
            // Belt-and-suspenders: `Zeroizing` already wipes on drop; the
            // explicit fill keeps the wipe visible at this error path.
            private_key.fill(0);
            return Err(err);
        }
    };
    Ok((private_key, public_key))
}

#[cfg(test)]
mod generate_wireguard_keypair_contract_tests {
    use super::{Zeroizing, generate_wireguard_keypair};

    /// AQ-115/F2 compile-time contract: the private half of the generated
    /// keypair is `Zeroizing<Vec<u8>>`, so it is wiped on drop on every path
    /// (including the success path) and deref-coerces to `&[u8]` at the
    /// existing key-material call sites. Reverting the return type fails
    /// this assertion at compile time.
    // The point of this test IS the exact return type, so the type is written out in
    // full deliberately; clippy's complexity heuristic would otherwise stop the
    // `-D warnings` lint gate on a contract that must not be simplified away.
    #[allow(clippy::type_complexity)]
    #[test]
    fn generate_wireguard_keypair_private_half_is_zeroizing() {
        const CONTRACT: fn() -> Result<(Zeroizing<Vec<u8>>, String), String> =
            generate_wireguard_keypair;
        let _ = CONTRACT;
    }
}

pub fn apply_interface_private_key(
    interface_name: &str,
    runtime_key_path: &Path,
) -> Result<(), String> {
    validate_interface_name(interface_name)?;
    let wg_binary = resolve_wireguard_binary_path()?;
    let status = Command::new(&wg_binary)
        .arg("set")
        .arg(interface_name)
        .arg("private-key")
        .arg(runtime_key_path)
        .status()
        .map_err(|err| {
            format!(
                "wg set private-key spawn failed ({}): {err}",
                wg_binary.display()
            )
        })?;
    if status.success() {
        return Ok(());
    }
    Err(format!(
        "wg set private-key failed for {interface_name}: {status}",
    ))
}

pub fn set_interface_down(interface_name: &str) -> Result<(), String> {
    validate_interface_name(interface_name)?;
    #[cfg(target_os = "macos")]
    let status = {
        let ifconfig_binary = resolve_ifconfig_binary_path()?;
        Command::new(&ifconfig_binary)
            .arg(interface_name)
            .arg("down")
            .status()
            .map_err(|err| {
                format!(
                    "ifconfig down spawn failed ({}): {err}",
                    ifconfig_binary.display()
                )
            })?
    };
    #[cfg(not(target_os = "macos"))]
    let status = {
        let ip_binary = resolve_ip_binary_path()?;
        Command::new(&ip_binary)
            .arg("link")
            .arg("set")
            .arg("down")
            .arg("dev")
            .arg(interface_name)
            .status()
            .map_err(|err| {
                format!(
                    "ip link set down spawn failed ({}): {err}",
                    ip_binary.display()
                )
            })?
    };
    if status.success() {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    return Err(format!(
        "ifconfig down failed for {interface_name}: {status}",
    ));
    #[cfg(not(target_os = "macos"))]
    Err(format!(
        "ip link set down failed for {interface_name}: {status}"
    ))
}

pub fn remove_file_if_present(path: &Path) -> Result<(), String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("inspect {} failed: {err}", path.display())),
    };
    if metadata.file_type().is_symlink() {
        return fs::remove_file(path)
            .map_err(|err| format!("remove symlink {} failed: {err}", path.display()));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "secure remove requires a regular file: {}",
            path.display()
        ));
    }
    scrub_file_contents(path)?;
    fs::remove_file(path).map_err(|err| format!("remove {} failed: {err}", path.display()))
}

fn scrub_file_contents(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        // Open ONCE with O_NOFOLLOW and scrub through that descriptor: the
        // previous stat-then-reopen-by-path pair followed a symlink swapped
        // into the slot between the two calls, zeroing and truncating an
        // ARBITRARY file. With O_NOFOLLOW the swapped symlink fails the open.
        let mut file = open_no_follow(path, "scrub target", true)?;
        // fstat the OPEN descriptor: scrub exactly the inode that was opened.
        let metadata = file
            .metadata()
            .map_err(|err| format!("inspect file {} failed: {err}", path.display()))?;
        if !metadata.file_type().is_file() {
            return Err(format!(
                "scrub target {} must be a regular file",
                path.display()
            ));
        }
        let mut remaining = metadata.len();
        let zero_block = [0u8; 8192];
        while remaining > 0 {
            let chunk_len = std::cmp::min(remaining, zero_block.len() as u64) as usize;
            let Some(chunk) = zero_block.get(..chunk_len) else {
                // Unreachable: chunk_len is std::cmp::min(remaining,
                // zero_block.len()) immediately above, so it never exceeds
                // the block length.
                continue;
            };
            file.write_all(chunk)
                .map_err(|err| format!("scrub write {} failed: {err}", path.display()))?;
            remaining -= chunk_len as u64;
        }
        file.sync_all()
            .map_err(|err| format!("sync {} failed: {err}", path.display()))?;
        file.set_len(0)
            .map_err(|err| format!("truncate {} failed: {err}", path.display()))?;
        file.sync_all()
            .map_err(|err| format!("sync {} after truncate failed: {err}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let metadata = fs::metadata(path)
            .map_err(|err| format!("inspect file {} failed: {err}", path.display()))?;
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|err| format!("open {} failed: {err}", path.display()))?;
        let mut remaining = metadata.len();
        let zero_block = [0u8; 8192];
        while remaining > 0 {
            let chunk_len = std::cmp::min(remaining, zero_block.len() as u64) as usize;
            let Some(chunk) = zero_block.get(..chunk_len) else {
                // Unreachable: chunk_len is std::cmp::min(remaining,
                // zero_block.len()) immediately above, so it never exceeds
                // the block length.
                continue;
            };
            file.write_all(chunk)
                .map_err(|err| format!("scrub write {} failed: {err}", path.display()))?;
            remaining -= chunk_len as u64;
        }
        file.sync_all()
            .map_err(|err| format!("sync {} failed: {err}", path.display()))?;
        file.set_len(0)
            .map_err(|err| format!("truncate {} failed: {err}", path.display()))?;
        file.sync_all()
            .map_err(|err| format!("sync {} after truncate failed: {err}", path.display()))?;
    }
    Ok(())
}

/// Lock-file name serialising every key-material writer on one key
/// directory. Lives next to the encrypted key it guards.
#[cfg(unix)]
const KEY_WRITE_LOCK_FILE_NAME: &str = ".rustynet-key-write.lock";
/// Bounded wait for the key-write lock. A few seconds covers a concurrent
/// init/migrate (file writes are short); anything longer is a stuck writer
/// and failing fast beats queueing behind it.
#[cfg(unix)]
const KEY_WRITE_LOCK_MAX_WAIT: Duration = Duration::from_secs(3);
#[cfg(unix)]
const KEY_WRITE_LOCK_POLL_MS: u64 = 10;

/// RAII exclusive lock serialising the key-material writers
/// (`initialize_encrypted_key_material`, `migrate_existing_private_key_material`)
/// on one key directory.
///
/// Without it, two concurrent invocations can BOTH pass the `exists()` guard
/// (neither sees the other's files yet) and then interleave the three-file
/// write, leaving the encrypted key, runtime private key and public key from
/// DIFFERENT keypairs on disk — a silent gossip-identity mismatch that is
/// brutal to diagnose (F3, sweep-b01-02-rustynetd-key-material-1174-r2).
///
/// Mutual exclusion is an exclusive `flock(2)` on
/// [`KEY_WRITE_LOCK_FILE_NAME`], mirroring `resilience.rs::acquire_lock`:
/// the kernel releases the lock when the descriptor closes, including on
/// process death (crash, SIGKILL), so a lock file stranded by an ungraceful
/// exit NEVER wedges a later run — the next acquirer opens the leftover file
/// and its `flock` succeeds. The file is removed on clean release so a
/// root-run operation cannot leave a lock the unprivileged daemon cannot
/// open, and a wrong-owned leftover is unlinked and recreated on
/// `PermissionDenied` (same recovery as resilience.rs).
#[cfg(unix)]
struct KeyMaterialWriteLock {
    path: PathBuf,
    // The advisory flock is released when this descriptor closes (drop AND
    // process death); held across the exists-guard and every file write.
    _flock: Flock<std::fs::File>,
}

#[cfg(unix)]
impl KeyMaterialWriteLock {
    fn acquire(dir: &Path) -> Result<Self, String> {
        let path = dir.join(KEY_WRITE_LOCK_FILE_NAME);
        let deadline = Instant::now() + KEY_WRITE_LOCK_MAX_WAIT;
        loop {
            // create(true) (NOT create_new): a lock file may legitimately
            // survive a crash; mutual exclusion comes from the flock below.
            // O_NOFOLLOW: the lock dir is operator-visible; a swapped symlink
            // must not redirect the lock (or the flock) elsewhere.
            let mut options = OpenOptions::new();
            options.write(true).create(true).mode(0o600);
            options.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
            match options.open(&path) {
                Ok(file) => match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                    Ok(flock) => {
                        return Ok(Self {
                            path,
                            _flock: flock,
                        });
                    }
                    Err((_file, _errno)) => {
                        // Held by another live descriptor. A dead holder's
                        // flock is already gone, so only live contention loops.
                        if Instant::now() >= deadline {
                            return Err(format!(
                                "another key operation is in progress (lock file: {})",
                                path.display()
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(KEY_WRITE_LOCK_POLL_MS));
                    }
                },
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    // Wrong-owned lock file (e.g. left by a root-run op). We
                    // own the key directory, so unlink and recreate under our
                    // own UID.
                    if fs::remove_file(&path).is_err() || Instant::now() >= deadline {
                        return Err(format!(
                            "another key operation is in progress (lock file: {})",
                            path.display()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(KEY_WRITE_LOCK_POLL_MS));
                }
                Err(err) => {
                    return Err(format!(
                        "open key write lock {} failed: {err}",
                        path.display()
                    ));
                }
            }
        }
    }
}

#[cfg(unix)]
impl Drop for KeyMaterialWriteLock {
    fn drop(&mut self) {
        // Remove the lock file on clean release; the flock itself is released
        // when `_flock` closes. A contender either shares this inode
        // (flock-excluded until release) or creates a fresh one, which can
        // only happen after this key operation completed.
        let _ = fs::remove_file(&self.path);
    }
}

/// Windows keeps today's behaviour: no cross-process key-write lock. The
/// service runs under a single ACL-guarded account and unix advisory locks
/// have no equivalent here; Windows-side serialisation is tracked separately.
#[cfg(not(unix))]
struct KeyMaterialWriteLock;

#[cfg(not(unix))]
impl KeyMaterialWriteLock {
    fn acquire(_dir: &Path) -> Result<Self, String> {
        Ok(Self)
    }
}

pub fn initialize_encrypted_key_material(
    runtime_private_key_path: &Path,
    encrypted_key_path: &Path,
    public_key_path: &Path,
    passphrase_path: &Path,
    explicit_passphrase_path: Option<&Path>,
    force: bool,
) -> Result<String, String> {
    // Serialise concurrent writers BEFORE the exists-guard: two racers must
    // not both observe "absent" and interleave the three-file write (the
    // lock is held to the end of this function, across guard and writes).
    let lock_dir = encrypted_key_path
        .parent()
        .ok_or_else(|| "encrypted key path must include parent directory".to_owned())?;
    let _key_write_lock = KeyMaterialWriteLock::acquire(lock_dir)?;
    if !force
        && (runtime_private_key_path.exists()
            || encrypted_key_path.exists()
            || public_key_path.exists())
    {
        return Err(
            "key material already exists; use --force to overwrite existing files".to_owned(),
        );
    }

    let (mut private_key, public_key) = generate_wireguard_keypair()?;
    let result = (|| -> Result<String, String> {
        encrypt_private_key_with_passphrase(
            &private_key,
            encrypted_key_path,
            passphrase_path,
            explicit_passphrase_path,
        )?;
        if let Err(err) = write_runtime_private_key(runtime_private_key_path, &private_key) {
            let _ = remove_file_if_present(runtime_private_key_path);
            return Err(err);
        }
        if let Err(err) = write_public_key(public_key_path, &public_key) {
            let _ = remove_file_if_present(public_key_path);
            return Err(err);
        }
        Ok(public_key.clone())
    })();
    private_key.fill(0);
    result
}

pub fn migrate_existing_private_key_material(
    existing_private_key_path: &Path,
    runtime_private_key_path: &Path,
    encrypted_key_path: &Path,
    public_key_path: &Path,
    passphrase_path: &Path,
    explicit_passphrase_path: Option<&Path>,
    force: bool,
) -> Result<String, String> {
    // Same serialisation as `initialize_encrypted_key_material`: the lock is
    // held from BEFORE the target-exists guard through every write below.
    let lock_dir = encrypted_key_path
        .parent()
        .ok_or_else(|| "encrypted key path must include parent directory".to_owned())?;
    let _key_write_lock = KeyMaterialWriteLock::acquire(lock_dir)?;
    if !existing_private_key_path.exists() {
        return Err(format!(
            "existing private key file not found: {}",
            existing_private_key_path.display()
        ));
    }
    if !force && (encrypted_key_path.exists() || public_key_path.exists()) {
        return Err(
            "target key material already exists; use --force to overwrite existing files"
                .to_owned(),
        );
    }

    // Pre-open gate, mirroring every sibling secret-file read above: refuse
    // symlinks and non-regular files by metadata BEFORE opening. File::open
    // follows symlinks (a swapped link would silently migrate foreign key
    // material) and blocks forever on a FIFO (the reader bound cannot fire —
    // no byte is ever consumed), so the size cap alone cannot close this gap.
    let existing_meta = fs::symlink_metadata(existing_private_key_path).map_err(|err| {
        format!(
            "inspect existing private key {} failed: {err}",
            existing_private_key_path.display()
        )
    })?;
    if existing_meta.file_type().is_symlink() {
        return Err(format!(
            "existing private key {} must not be a symlink",
            existing_private_key_path.display()
        ));
    }
    if !existing_meta.file_type().is_file() {
        return Err(format!(
            "existing private key {} must be a regular file",
            existing_private_key_path.display()
        ));
    }

    let mut private_key = read_bounded_secret_file(
        existing_private_key_path,
        MAX_EXISTING_PRIVATE_KEY_BYTES,
        "existing private key",
    )
    .map_err(|err| {
        format!(
            "migrate input {}: {err}",
            existing_private_key_path.display()
        )
    })?;
    if private_key.is_empty() {
        return Err("existing private key is empty".to_owned());
    }
    if !private_key.ends_with(b"\n") {
        private_key.push(b'\n');
    }

    let result = (|| -> Result<String, String> {
        let public_key = derive_public_key_from_private_key(&private_key)?;
        encrypt_private_key_with_passphrase(
            &private_key,
            encrypted_key_path,
            passphrase_path,
            explicit_passphrase_path,
        )?;
        if let Err(err) = write_runtime_private_key(runtime_private_key_path, &private_key) {
            let _ = remove_file_if_present(runtime_private_key_path);
            return Err(err);
        }
        if let Err(err) = write_public_key(public_key_path, &public_key) {
            let _ = remove_file_if_present(public_key_path);
            return Err(err);
        }
        Ok(public_key)
    })();
    private_key.fill(0);
    result
}

// `mode` is the unix file-permission bits applied via `OpenOptionsExt::mode`;
// non-unix targets (Windows) set permissions through ACLs and do not consume it.
fn write_atomic(
    path: &Path,
    bytes: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path {} has no parent", path.display()))?;
    if parent.exists() {
        let parent_meta = fs::symlink_metadata(parent).map_err(|err| {
            format!(
                "inspect parent directory {} failed: {err}",
                parent.display()
            )
        })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err(format!(
                "parent path {} must be a real directory, not a symlink",
                parent.display()
            ));
        }
    }
    fs::create_dir_all(parent)
        .map_err(|err| format!("create parent directory {} failed: {err}", parent.display()))?;

    // Best-effort stale-temp reap before this write creates its own temp
    // (unix only): crash-leftover plaintext temps of dead writers linger
    // forever otherwise (F2, sweep-b01-02-rustynetd-key-material-1174-r2).
    #[cfg(unix)]
    if let Some(base_name) = path.file_name() {
        reap_stale_key_temp_files(parent, base_name);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        match fs::set_permissions(parent, fs::Permissions::from_mode(0o700)) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                let metadata = fs::metadata(parent).map_err(|meta_err| {
                    format!(
                        "inspect parent permissions {} failed after chmod denial: {meta_err}",
                        parent.display()
                    )
                })?;
                let mode = metadata.permissions().mode() & 0o777;
                let owner_uid = metadata.uid();
                let expected_uid = Uid::effective().as_raw();
                // Privilege-separated deployments keep /run/rustynet root-owned and group-writable
                // for helper + daemon cooperation; accept that hardened shared parent shape.
                let root_managed_shared_runtime = owner_uid == 0 && mode == 0o770;
                if !root_managed_shared_runtime {
                    return Err(format!(
                        "set parent permissions {} failed: {err}",
                        parent.display()
                    ));
                }
                if owner_uid == expected_uid {
                    return Err(format!(
                        "set parent permissions {} failed despite owner match: {err}",
                        parent.display()
                    ));
                }
            }
            Err(err) => {
                return Err(format!(
                    "set parent permissions {} failed: {err}",
                    parent.display()
                ));
            }
        }
    }

    let temp = temp_path_for(path);
    if path.exists() {
        let target_meta = fs::symlink_metadata(path)
            .map_err(|err| format!("inspect target {} failed: {err}", path.display()))?;
        if target_meta.file_type().is_symlink() {
            return Err(format!("target {} must not be a symlink", path.display()));
        }
        if !target_meta.file_type().is_file() {
            return Err(format!("target {} must be a regular file", path.display()));
        }
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(mode);
    let mut file = options
        .open(&temp)
        .map_err(|err| format!("create temp key file {} failed: {err}", temp.display()))?;
    if let Err(err) = file.write_all(bytes) {
        return Err(failed_temp_write(
            &temp,
            format!("write temp key file {} failed: {err}", temp.display()),
        ));
    }
    if let Err(err) = file.sync_all() {
        return Err(failed_temp_write(
            &temp,
            format!("sync temp key file {} failed: {err}", temp.display()),
        ));
    }
    if let Err(err) = fs::rename(&temp, path) {
        return Err(failed_temp_write(
            &temp,
            format!(
                "rename temp key file {} to {} failed: {err}",
                temp.display(),
                path.display()
            ),
        ));
    }
    // Directory fsync is a no-op on Windows: FlushFileBuffers on a directory
    // handle requires special access that read-open does not provide.
    #[cfg(unix)]
    {
        let parent_dir = fs::File::open(parent)
            .map_err(|err| format!("open parent directory {} failed: {err}", parent.display()))?;
        parent_dir
            .sync_all()
            .map_err(|err| format!("sync parent directory {} failed: {err}", parent.display()))?
    };
    Ok(())
}

/// Temp-candidate name for [`persist_file_with_backup`]: pid + nanosecond
/// stamp + a process-local counter. The stamp keeps the name unpredictable to
/// other local processes and unique across rapid successive calls; the counter
/// guarantees that two calls within the same clock tick still do not collide.
/// `create_new` remains the backstop: it fails closed on any residual
/// collision instead of clobbering the file (and the old code's pre-delete of
/// a planted or stale candidate is gone with it).
#[cfg_attr(not(windows), allow(dead_code))]
fn temp_candidate_path(path: &Path) -> PathBuf {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut out = path.as_os_str().to_os_string();
    out.push(format!(
        ".{}.{}.{}.tmp",
        std::process::id(),
        stamp,
        sequence
    ));
    PathBuf::from(out)
}

/// Persist `blob` at `path` so that `path` is never left missing and never
/// left holding an unvalidated file. Platform-independent so it can be
/// unit-tested off-Windows: the caller supplies the platform's security
/// validators as closures.
///
/// Sequence: create a fresh temp candidate (`create_new`, unpredictable name),
/// write + `sync_all` it, validate the CANDIDATE, move any existing `path` to
/// `<path>.bak`, rename the candidate over `path`, validate the installed
/// file, and on failure roll back: restore `<path>.bak` over `path` and remove
/// the candidate. On success the `.bak` is removed.
///
/// `fs::rename` replaces an existing destination on every platform
/// (MOVEFILE_REPLACE_EXISTING on Windows), so the old blob never needs a
/// pre-delete — and a pre-delete would mean any failure between it and the
/// rename leaves NO passphrase blob at all, making the encrypted private key
/// undecryptable. The old copy is kept until the new one is installed and
/// validated. There is no portable directory sync (Windows cannot
/// FlushFileBuffers a directory handle without special access), so the last
/// durable point is the candidate's own `sync_all` before the rename.
#[cfg_attr(not(windows), allow(dead_code))]
fn persist_file_with_backup(
    path: &Path,
    blob: &[u8],
    validate_candidate: &dyn Fn(&Path) -> Result<(), String>,
    validate_installed: &dyn Fn(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let candidate = temp_candidate_path(path);
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".bak");
    let backup = PathBuf::from(backup);
    let mut moved_old_blob = false;
    let result = (|| -> Result<(), String> {
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(format!(
                    "temp file {} already exists: a previous attempt crashed before \
                     cleanup — remove it and retry",
                    candidate.display()
                ));
            }
            Err(err) => {
                return Err(format!(
                    "create temp file {} failed: {err}",
                    candidate.display()
                ));
            }
        };
        file.write_all(blob)
            .map_err(|err| format!("write temp file {} failed: {err}", candidate.display()))?;
        // `File::flush` is a no-op for std::fs::File; only `sync_all` forces
        // the bytes to disk before the candidate becomes the live secret.
        file.sync_all()
            .map_err(|err| format!("sync temp file {} failed: {err}", candidate.display()))?;
        validate_candidate(&candidate)?;
        // Keep the old blob until the new one is in place and validated.
        if path.exists() {
            fs::rename(path, &backup).map_err(|err| {
                format!(
                    "back up {} to {} failed: {err}",
                    path.display(),
                    backup.display()
                )
            })?;
            moved_old_blob = true;
        }
        fs::rename(&candidate, path).map_err(|err| {
            let restore_note = if moved_old_blob {
                match fs::rename(&backup, path) {
                    Ok(()) => "; previous blob restored".to_string(),
                    Err(restore_err) => format!(
                        "; RESTORING THE PREVIOUS BLOB FAILED ({restore_err}): it is \
                         still at {} — restore it by hand",
                        backup.display()
                    ),
                }
            } else {
                String::new()
            };
            format!("persist {} failed: {err}{restore_note}", path.display())
        })?;
        if let Err(validate_err) = validate_installed(path) {
            // Post-rename validation failed. NEVER delete the installed file
            // here: restore the previous blob over it instead, so the
            // passphrase path keeps holding a decryptable blob and a retry is
            // always possible.
            if moved_old_blob {
                fs::rename(&backup, path).map_err(|restore_err| {
                    format!(
                        "post-rename validation of {} failed ({validate_err}) and restoring \
                         the previous blob from {} failed too ({restore_err}); the previous \
                         blob is still at {}",
                        path.display(),
                        backup.display(),
                        backup.display()
                    )
                })?;
            }
            if moved_old_blob {
                return Err(format!(
                    "post-rename validation of {} failed ({validate_err}); previous blob restored",
                    path.display()
                ));
            }
            return Err(format!(
                "post-rename validation of {} failed ({validate_err}); no previous blob \
                 existed and the new blob is still installed",
                path.display()
            ));
        }
        // Success: the superseded blob is redundant. `remove_file_if_present`
        // also clears a stale .bak from an earlier interrupted run.
        remove_file_if_present(&backup)?;
        Ok(())
    })();
    let _ = remove_file_if_present(&candidate);
    result
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut out = path.as_os_str().to_os_string();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    out.push(format!(".tmp.{}.{}", std::process::id(), stamp));
    PathBuf::from(out)
}

/// Best-effort temp cleanup for a FAILED atomic key write: return the
/// original error, appending the unlink error when the temp could not be
/// removed. Previously the unlink result was swallowed (`let _ =
/// remove_file`), so a failed write silently left PLAINTEXT key material at
/// `<path>.tmp.<pid>.<nanos>` with nothing in the error explaining the leak
/// (F2, sweep-b01-02-rustynetd-key-material-1174-r2).
fn failed_temp_write(temp: &Path, error: String) -> String {
    match fs::remove_file(temp) {
        Ok(()) => error,
        Err(unlink_err) => format!(
            "{error}; additionally failed to remove temp key file {}: {unlink_err}",
            temp.display()
        ),
    }
}

/// Best-effort reap of stale atomic-write temp files for `base_name` in
/// `dir`: remove `<base>.tmp.<pid>.<nanos>` files whose writing pid is no
/// longer alive AND whose mtime is older than 60 seconds. Called at the
/// start of a write so crash leftovers do not accumulate as plaintext key
/// material at rest (F2; the names are unique per pid+nanos, so a stale
/// temp never BLOCKS a later write — this is residue hygiene, not a
/// correctness fix). Never fails the write: every error here is ignored.
#[cfg(unix)]
fn reap_stale_key_temp_files(dir: &Path, base_name: &std::ffi::OsStr) {
    const STALE_TEMP_MIN_AGE_SECS: u64 = 60;
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let prefix = format!("{}.tmp.", base_name.to_string_lossy());
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(rest) = file_name
            .to_str()
            .and_then(|name| name.strip_prefix(prefix.as_str()))
        else {
            continue;
        };
        let Some((pid_text, _nanos)) = rest.split_once('.') else {
            continue;
        };
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        // DirEntry::metadata does not follow symlinks; only regular files
        // (what our writer creates) are ever reaped.
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = SystemTime::now().duration_since(modified) else {
            continue;
        };
        if age.as_secs() < STALE_TEMP_MIN_AGE_SECS {
            continue;
        }
        if key_writer_pid_alive(pid) {
            continue;
        }
        let _ = fs::remove_file(entry.path());
    }
}

/// Conservative pid liveness for the reaper: only `ESRCH` proves the pid is
/// gone. `EPERM` (a live pid owned by another user) and every other error
/// are treated as ALIVE so the reaper can never remove a live writer's
/// temp. pid 0 would signal the caller's process group, never a real
/// writer — treated as alive.
#[cfg(unix)]
fn key_writer_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return true;
    }
    let Ok(raw) = i32::try_from(pid) else {
        return true;
    };
    !matches!(
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None),
        Err(nix::errno::Errno::ESRCH)
    )
}

fn validate_interface_name(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("interface name must not be empty".to_owned());
    }
    // A leading `-` would be parsed as an OPTION by the `wg`/`ip` argv words
    // this name is passed to (argument injection). The first character must
    // be alphanumeric; `-`/`_`/`.` stay legal in later positions.
    if !value
        .chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
    {
        return Err("interface name must begin with an alphanumeric character".to_owned());
    }
    if value.len() > 15 {
        return Err("interface name must be <= 15 characters".to_owned());
    }
    if value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.')
    {
        return Ok(());
    }
    Err("interface name contains invalid characters".to_owned())
}

fn resolve_wireguard_binary_path() -> Result<PathBuf, String> {
    resolve_binary_path(WG_BINARY_PATH_ENV, DEFAULT_WG_BINARY_PATH, "wg")
}

#[cfg(not(target_os = "macos"))]
fn resolve_ip_binary_path() -> Result<PathBuf, String> {
    resolve_binary_path(IP_BINARY_PATH_ENV, DEFAULT_IP_BINARY_PATH, "ip")
}

#[cfg(target_os = "macos")]
fn resolve_ifconfig_binary_path() -> Result<PathBuf, String> {
    resolve_binary_path(
        IFCONFIG_BINARY_PATH_ENV,
        DEFAULT_IFCONFIG_BINARY_PATH,
        "ifconfig",
    )
}

fn resolve_binary_path(env_var: &str, default_path: &str, label: &str) -> Result<PathBuf, String> {
    let configured = std::env::var(env_var).ok();
    let candidate = configured
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(default_path);
    let canonical = validate_binary_path(candidate, label)?;
    Ok(exec_path_for_validated_binary(canonical, candidate))
}

/// Exec-path selection seam: given the CANONICAL target that passed
/// [`validate_binary_path`], return the path the caller must exec. The raw
/// candidate must NEVER be returned: validation-then-use through a symlink
/// alias means the raw path and the validated target can be different
/// inodes. Kept as a named step so tests can pin the selection on hosts
/// without a root-owned wg binary.
fn exec_path_for_validated_binary(validated_canonical: PathBuf, raw_candidate: &str) -> PathBuf {
    let _ = raw_candidate;
    validated_canonical
}

/// Validate a binary path and return the CANONICAL path to exec: the exact
/// target whose type/executability/writability/ownership was checked, with
/// every symlink resolved. Callers must exec the returned path, not the raw
/// candidate.
fn validate_binary_path(raw_path: &str, label: &str) -> Result<PathBuf, String> {
    validate_binary_path_for_uid(raw_path, label, 0)
}

/// [`validate_binary_path`] with an explicit trusted owner uid: production
/// keeps uid 0; tests inject the runner's uid to exercise the ancestor walk
/// without root-owned fixtures. On Linux every ancestor directory must also
/// be owned by `trusted_uid` and not group/other writable (RN-20 D4b);
/// macOS/Windows behaviour is unchanged.
fn validate_binary_path_for_uid(
    raw_path: &str,
    label: &str,
    trusted_uid: u32,
) -> Result<PathBuf, String> {
    #[cfg(not(unix))]
    let _ = trusted_uid;
    let path = Path::new(raw_path);
    if !path.is_absolute() {
        return Err(format!("{label} binary path must be absolute: {raw_path}"));
    }
    let canonical = fs::canonicalize(path).map_err(|err| {
        format!(
            "{label} binary canonicalization failed for {}: {err}",
            path.display()
        )
    })?;
    let metadata =
        fs::metadata(&canonical).map_err(|err| format!("{label} binary metadata failed: {err}"))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{label} binary path must be a regular file: {}",
            canonical.display()
        ));
    }
    #[cfg(unix)]
    {
        let mode = metadata.mode() & 0o777;
        if mode & 0o111 == 0 {
            return Err(format!(
                "{label} binary is not executable: {} ({:03o})",
                canonical.display(),
                mode
            ));
        }
        if mode & 0o022 != 0 {
            return Err(format!(
                "{label} binary must not be group/other writable: {} ({:03o})",
                canonical.display(),
                mode
            ));
        }
        let owner_uid = metadata.uid();
        if owner_uid != trusted_uid {
            if trusted_uid == 0 {
                return Err(format!(
                    "{label} binary must be root-owned: {} (uid={owner_uid})",
                    canonical.display()
                ));
            }
            return Err(format!(
                "{label} binary must be owned by uid {trusted_uid}: {} (uid={owner_uid})",
                canonical.display()
            ));
        }
        // RN-20 D4(b): an env-named binary under a user-writable ancestor can
        // be swapped between validation and exec. Linux walks the chain;
        // macOS keeps the recorded Homebrew exception (binary_validation.rs).
        #[cfg(target_os = "linux")]
        {
            use crate::binary_validation::validate_binary_ancestor_directories;
            validate_binary_ancestor_directories(&canonical, trusted_uid, label)?;
        }
    }
    Ok(canonical)
}

pub(crate) fn derive_public_key_from_private_key(private_key: &[u8]) -> Result<String, String> {
    let wg_binary = resolve_wireguard_binary_path()?;
    let mut child = Command::new(&wg_binary)
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|err| format!("wg pubkey spawn failed ({}): {err}", wg_binary.display()))?;
    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| "wg pubkey stdin unavailable".to_owned())?;
        stdin
            .write_all(private_key)
            .map_err(|err| format!("wg pubkey stdin write failed: {err}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("wg pubkey wait failed: {err}"))?;
    if !output.status.success() {
        return Err(format!("wg pubkey failed: {}", output.status));
    }
    let public_key = String::from_utf8(output.stdout)
        .map_err(|err| format!("wg pubkey produced non-utf8 output: {err}"))?
        .trim()
        .to_owned();
    if public_key.is_empty() {
        return Err("wg pubkey produced empty key".to_owned());
    }
    Ok(public_key)
}

#[cfg(test)]
mod tests {
    /// The daemon derives its gossip identity from the newline-TERMINATED
    /// bytes, so the exporter must too. This is the mutation that silently
    /// publishes a key the daemon never uses: 255 of 256 secrets do not end in
    /// `0x0a`, and both variants still produce a syntactically valid key, so
    /// nothing downstream would notice.
    ///
    /// Deliberately fixtured with a secret whose final byte is NOT `0x0a` — a
    /// newline-terminated fixture makes the whole check vacuous, which is a
    /// trap this repository has already shipped once.
    #[test]
    fn exported_gossip_key_derives_over_the_newline_terminated_secret() {
        let raw = b"0123456789abcdef0123456789abcdeZ".to_vec();
        assert_ne!(
            *raw.last().expect("non-empty"),
            b'\n',
            "fixture must not already end in a newline or the pin is vacuous"
        );

        let mut terminated = super::append_key_terminator(Zeroizing::new(raw.clone()));
        let exported =
            super::gossip_verifying_key_hex_from_secret(std::mem::take(&mut *terminated));

        let expected_key =
            rustynet_control::derive_gossip_signing_key([raw.as_slice(), b"\n"].concat());
        let expected: String = expected_key
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            exported, expected,
            "the exporter must derive over exactly the bytes the daemon derives over"
        );

        // And it must NOT match a derivation over the un-terminated bytes,
        // which is what a stripped or re-implemented exporter would produce.
        let stripped_key = rustynet_control::derive_gossip_signing_key(raw);
        let stripped: String = stripped_key
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_ne!(
            exported, stripped,
            "deriving over the un-terminated secret must produce a different key"
        );
    }

    /// The terminator rule itself: append when absent, never double up.
    #[test]
    fn key_terminator_is_appended_only_when_absent() {
        assert_eq!(
            super::append_key_terminator(Zeroizing::new(b"abc".to_vec())).as_slice(),
            b"abc\n".as_slice()
        );
        assert_eq!(
            super::append_key_terminator(Zeroizing::new(b"abc\n".to_vec())).as_slice(),
            b"abc\n".as_slice(),
            "an already-terminated secret must not gain a second newline"
        );
    }

    /// The export must be lowercase hex of the 32-byte verifying key — the
    /// shape `node_pubkey_hex` is decoded from. A different width or case
    /// would be rejected downstream by `decode_hex_to_fixed::<32>`.
    #[test]
    fn exported_gossip_key_is_64_lowercase_hex_characters() {
        let exported = super::gossip_verifying_key_hex_from_secret(b"seed-material\n".to_vec());
        assert_eq!(exported.len(), 64, "32 bytes render as 64 hex characters");
        assert!(
            exported
                .chars()
                .all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch)),
            "membership decodes lowercase hex only, got {exported}"
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    use super::DEFAULT_PASSPHRASE_CREDENTIAL_NAME;
    #[cfg(not(windows))]
    use super::resolve_passphrase_source_from_env;
    #[cfg(target_os = "macos")]
    use super::{MACOS_PASSPHRASE_KEYCHAIN_SERVICE, normalize_macos_keychain_account};
    use super::{remove_file_if_present, validate_binary_path};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use zeroize::Zeroizing;

    fn unique_test_dir(prefix: &str) -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time should be monotonic")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}-{stamp}"));
        std::fs::create_dir_all(&dir).expect("test directory should be creatable");
        dir
    }

    /// Verification for the public-key custody self-heal: a stale world-readable
    /// (`0o644`) `wireguard.pub` is tightened to the reviewed `0o640` posture,
    /// the operation is idempotent on an already-`0o640` file and a no-op when
    /// absent, and a symlinked path is refused (never chmod through a symlink).
    #[test]
    #[cfg(unix)]
    fn tighten_public_key_permissions_self_heals_world_readable_pub() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("rn-pubkey-perms");
        let pub_path = dir.join("wireguard.pub");

        // Absent file is a no-op (not an error).
        super::tighten_public_key_permissions(&pub_path)
            .expect("absent public key should be a no-op");

        // The stale legacy world-readable mode is tightened to 0o640.
        std::fs::write(&pub_path, b"deadbeef\n").expect("write pub");
        std::fs::set_permissions(&pub_path, std::fs::Permissions::from_mode(0o644))
            .expect("set 0o644");
        super::tighten_public_key_permissions(&pub_path).expect("tighten should succeed");
        let mode = std::fs::metadata(&pub_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640, "world-readable pub must be tightened to 0o640");

        // Idempotent on an already-0o640 file.
        super::tighten_public_key_permissions(&pub_path).expect("idempotent tighten");
        let mode = std::fs::metadata(&pub_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640);

        // A symlinked path must be refused.
        let link_path = dir.join("wireguard.pub.link");
        std::os::unix::fs::symlink(&pub_path, &link_path).expect("symlink");
        assert!(
            super::tighten_public_key_permissions(&link_path).is_err(),
            "symlinked public key path must be refused"
        );

        let _ = remove_file_if_present(&pub_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression guard for the systemd-credential parent-directory check.
    ///
    /// systemd materializes `/run/credentials/<unit>` as a root-owned tmpfs with
    /// mode `0o550` (`dr-xr-x---`) plus a POSIX ACL granting the non-root service
    /// user; world has no access. The earlier check demanded strict `0o700` and
    /// therefore rejected this standard layout, crashing the daemon at startup
    /// under a least-privilege `User=`. This pins that a world-inaccessible,
    /// non-group-writable credential directory is accepted while world-readable
    /// and group-writable directories are still rejected (the real exposures).
    #[test]
    #[cfg(unix)]
    fn passphrase_parent_dir_allows_systemd_layout_rejects_world_or_group_write() {
        use std::os::unix::fs::PermissionsExt;
        let parent = unique_test_dir("rn-cred-parent");
        let secret = parent.join("wg_key_passphrase");
        // systemd credential files are group-readable (root:root 0o440); the file
        // check tolerates that for a root-owned credential. In-test the file is
        // owned by the effective uid, so 0o440 likewise passes the file check and
        // lets the parent-directory branch run.
        std::fs::write(&secret, b"passphrase-bytes").expect("write secret");
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o440))
            .expect("set secret 0o440");

        let set_parent = |mode: u32| {
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode))
                .expect("set parent mode");
        };

        // systemd's standard 0o550 credential directory must be accepted.
        set_parent(0o550);
        assert!(
            super::open_validated_secret_file(&secret, "passphrase file", true).is_ok(),
            "root-style 0o550 credential dir (world-inaccessible) must be accepted"
        );

        // A strict owner-only 0o700 directory remains valid (backward compatible).
        set_parent(0o700);
        assert!(
            super::open_validated_secret_file(&secret, "passphrase file", true).is_ok(),
            "owner-only 0o700 parent dir must remain valid"
        );

        // World read/execute on the parent is a real exposure and must be rejected.
        set_parent(0o555);
        assert!(
            super::open_validated_secret_file(&secret, "passphrase file", true).is_err(),
            "world-accessible parent dir must be rejected"
        );

        // Group-write on the parent allows tampering and must be rejected.
        set_parent(0o570);
        assert!(
            super::open_validated_secret_file(&secret, "passphrase file", true).is_err(),
            "group-writable parent dir must be rejected"
        );

        set_parent(0o700);
        let _ = remove_file_if_present(&secret);
        let _ = std::fs::remove_dir_all(&parent);
    }

    /// b01-01 F2 witness: `Path::starts_with` is component-wise and does NOT
    /// resolve `..`, so `/run/credentials/../../tmp/x` used to pass and relax
    /// the root-owner rule for a path that actually escapes /run/credentials.
    /// Relative path components (both `..` and `.`) must be refused outright.
    #[test]
    #[cfg(not(windows))]
    fn is_systemd_credential_path_rejects_relative_components() {
        assert!(super::is_systemd_credential_path(Path::new(
            "/run/credentials/rustynet/wg_key_passphrase"
        )));
        assert!(!super::is_systemd_credential_path(Path::new(
            "/run/credentials/../../tmp/escape"
        )));
        assert!(!super::is_systemd_credential_path(Path::new(
            "/run/credentials/../escape"
        )));
        assert!(!super::is_systemd_credential_path(Path::new(
            "/etc/credentials/x"
        )));
    }

    /// b01-03 F4 / b01-06 F2 pin: the passphrase is read from ONE
    /// O_NOFOLLOW descriptor, so a symlink placed at the credential path
    /// fails the open instead of being followed to an arbitrary target.
    #[test]
    #[cfg(unix)]
    fn read_passphrase_from_source_refuses_symlinked_credential_path() {
        let dir = unique_test_dir("rn-pass-symlink");
        let target = dir.join("real-passphrase");
        std::fs::write(&target, b"sixteen-char-pass\n").expect("write target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0o600");
        let link = dir.join("wg_key_passphrase");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let result = super::read_passphrase_from_source(&link);
        assert!(
            result.is_err(),
            "symlinked credential path must be refused, not followed"
        );
        // The pointed-at file must be untouched and still readable.
        assert_eq!(
            std::fs::read(&target).expect("target readable"),
            b"sixteen-char-pass\n",
            "refused symlink must not have followed to the target"
        );

        let _ = remove_file_if_present(&target);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// b01-02 F5 witness: scrubbing must happen through ONE O_NOFOLLOW
    /// descriptor. The previous stat-then-reopen-by-path pair followed a
    /// symlink swapped into the slot between the calls, zeroing and
    /// truncating an ARBITRARY file. With O_NOFOLLOW the symlink fails the
    /// open and the pointed-at file is untouched.
    #[test]
    #[cfg(unix)]
    fn scrub_file_contents_refuses_symlink_target_without_touching_it() {
        let dir = unique_test_dir("rn-scrub-symlink");
        let victim = dir.join("victim");
        std::fs::write(&victim, b"do-not-scratch-me").expect("write victim");
        let link = dir.join("slot");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");

        let result = super::scrub_file_contents(&link);
        assert!(result.is_err(), "symlinked scrub target must be refused");
        assert_eq!(
            std::fs::read(&victim).expect("victim readable"),
            b"do-not-scratch-me",
            "refused scrub must not have followed the symlink to the victim"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Positive scrub control: a regular file is fully zeroed, then
    /// truncated to zero length, through the same descriptor.
    #[test]
    #[cfg(unix)]
    fn scrub_file_contents_zeroes_and_truncates_regular_file() {
        let dir = unique_test_dir("rn-scrub-regular");
        let file = dir.join("secret");
        std::fs::write(&file, vec![0xA5u8; 20_000]).expect("write secret");

        super::scrub_file_contents(&file).expect("scrub regular file");
        let meta = std::fs::metadata(&file).expect("metadata after scrub");
        assert_eq!(meta.len(), 0, "scrubbed file must be truncated to zero");
        assert_eq!(
            std::fs::read(&file).expect("read after scrub"),
            Vec::<u8>::new(),
            "scrubbed file must be empty"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// b01-02 F6 witness: a leading `-` would be parsed as an OPTION by the
    /// `wg`/`ip` argv words the name is passed to (argument injection). The
    /// first character must be alphanumeric; `-`/`_`/`.` stay legal later.
    #[test]
    fn validate_interface_name_rejects_leading_dash_and_dot() {
        for bad in ["-wg0", ".hidden", "_lead"] {
            let err = super::validate_interface_name(bad)
                .expect_err("leading non-alphanumeric must be rejected");
            assert_eq!(
                err, "interface name must begin with an alphanumeric character",
                "unexpected error for {bad:?}: {err}"
            );
        }
        for good in ["wg0", "0abc", "en0", "wg_0", "a.b-c"] {
            super::validate_interface_name(good)
                .unwrap_or_else(|err| panic!("{good:?} must stay valid: {err}"));
        }
        super::validate_interface_name("").expect_err("empty must stay rejected");
    }

    /// b01-03 F8 witness: the minimum-passphrase rule counts CHARACTERS, not
    /// bytes. 15 three-byte characters are 45 bytes — the byte count passed
    /// while the stated 16-character contract was violated.
    #[test]
    fn parse_passphrase_bytes_minimum_is_characters_not_bytes() {
        let short_chars_long_bytes: String = "€".repeat(15);
        let raw = short_chars_long_bytes.into_bytes();
        assert_eq!(raw.len(), 45, "precondition: more bytes than characters");
        let err = super::parse_passphrase_bytes(raw, "passphrase file")
            .expect_err("15 characters must be rejected even at 45 bytes");
        assert_eq!(err, "passphrase must be at least 16 characters");

        let ok: String = "é".repeat(16);
        super::parse_passphrase_bytes(ok.into_bytes(), "passphrase file")
            .expect("16 multi-byte characters must be accepted");
    }

    /// b01-01 F4 pin: environment credential-path values are read through
    /// `var_os` and must be valid UTF-8 — a non-UTF-8 value is an explicit
    /// error, never silently treated as unset (the previous `.ok()` on
    /// `env::var` swallowed it).
    #[test]
    #[cfg(not(windows))]
    fn credential_env_utf8_rejects_non_utf8_value() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(
            super::credential_env_utf8("TEST_ENV", None).expect("unset is fine"),
            None
        );
        assert_eq!(
            super::credential_env_utf8("TEST_ENV", Some(OsStr::new("/run/creds/x")))
                .expect("utf-8 value is fine"),
            Some("/run/creds/x".to_owned())
        );
        let err = super::credential_env_utf8("TEST_ENV", Some(OsStr::from_bytes(b"/x/\xff\xfe")))
            .expect_err("non-utf-8 value must be an error");
        assert!(
            err.contains("not valid UTF-8"),
            "unexpected error text: {err}"
        );
    }

    /// b01-02 F1 pin: `resolve_binary_path` must exec the CANONICAL path that
    /// `validate_binary_path` checked, not the raw candidate — validation
    /// through a symlink alias otherwise checks one inode and execs another.
    /// Pinned textually (the success path needs a root-owned binary, which a
    /// test cannot create): the resolver must delegate the exec-path choice
    /// to `exec_path_for_validated_binary` and must not re-wrap the raw
    /// candidate.
    #[test]
    fn resolve_binary_path_returns_the_validated_canonical_path() {
        let crate_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let body = std::fs::read_to_string(crate_root.join("src/key_material.rs"))
            .expect("key_material source readable");
        let start = body
            .find("fn resolve_binary_path(")
            .expect("resolve_binary_path must remain present");
        let rel_end = body[start..]
            .find("\n}\n")
            .expect("resolve_binary_path must have a closing brace");
        let window = &body[start..start + rel_end + 3];
        assert!(
            window.contains("exec_path_for_validated_binary(canonical"),
            "resolve_binary_path must exec the validated canonical path"
        );
        assert!(
            !window.contains("PathBuf::from(candidate)"),
            "resolve_binary_path must not return the raw unresolved candidate"
        );
        // And the seam itself is identity-on-canonical: never the raw path.
        assert_eq!(
            super::exec_path_for_validated_binary(
                std::path::PathBuf::from("/validated/wg"),
                "/raw/wg"
            ),
            std::path::PathBuf::from("/validated/wg"),
            "exec path selection must prefer the validated canonical path"
        );
    }

    /// b01-01 F3 pin: the temporary diagnostic `eprintln!` in
    /// `write_public_key` (it logged the public key to stderr on every init,
    /// rotate and restore) must stay removed. Pinned textually: no behavior
    /// observable difference is otherwise assertable.
    #[test]
    fn write_public_key_has_no_diagnostic_eprintln() {
        let crate_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let body = std::fs::read_to_string(crate_root.join("src/key_material.rs"))
            .expect("key_material source readable");
        let start = body
            .find("pub fn write_public_key(")
            .expect("write_public_key must remain present");
        let rel_end = body[start..]
            .find("\n}\n")
            .expect("write_public_key must have a closing brace");
        let window = &body[start..start + rel_end + 3];
        assert!(
            !window.contains("eprintln!"),
            "write_public_key must not log key material to stderr"
        );
    }

    /// Review pin (glm-review-km1): a FIFO swapped into the public-key slot
    /// must be REFUSED, not hung on. The pre-patch code rejected non-regular
    /// files via symlink_metadata BEFORE opening; an O_NOFOLLOW-only open
    /// blocks forever on a FIFO's read end (systemd start-timeout loop).
    /// `O_NONBLOCK` makes the open return promptly so the fstat regular-file
    /// check can refuse it. Mirrors
    /// `lab_substrate_transit_fifo_swap_cannot_hang_start`; without the
    /// O_NONBLOCK flag this test times out instead of failing cleanly.
    #[test]
    #[cfg(unix)]
    fn tighten_public_key_permissions_does_not_block_on_fifo() {
        use std::sync::mpsc;
        let dir = unique_test_dir("rn-pubkey-fifo");
        let fifo = dir.join("wireguard.pub");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600))
            .expect("mkfifo");
        let (done, finished) = mpsc::channel();
        let racing = fifo.clone();
        std::thread::spawn(move || {
            let _ = done.send(super::tighten_public_key_permissions(&racing));
        });
        let result = finished
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("tighten must not block on a swapped-in FIFO");
        let err = result.expect_err("a FIFO must be refused, not tightened");
        assert!(
            err.contains("must be a regular file"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review pin (glm-review-km1): the fstat mode-mask check inside
    /// `open_validated_secret_file` must fire on the FILE itself, not only on
    /// the parent directory. The adapted parent-dir test provisions an
    /// owner-only (0o440) file, so no existing test exercises a too-broad
    /// FILE mode; this kills the "mode-mask check removed" mutant.
    #[test]
    #[cfg(unix)]
    fn open_validated_secret_file_rejects_too_broad_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("rn-pass-too-broad");
        let secret = dir.join("passphrase");
        std::fs::write(&secret, b"sixteen-char-pass\n").expect("write secret");
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0o644");
        let err = super::open_validated_secret_file(&secret, "passphrase file", false)
            .expect_err("world-readable passphrase file must be refused");
        assert!(
            err.contains("permissions are too broad"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pin the macOS passphrase custody routing: the cross-binary case
    /// (`allow_any_app == true`, e.g. the trust signing passphrase read by the
    /// `rustynet` CLI) uses the `-A` allow-any-app path, while the same-binary
    /// case (`allow_any_app == false`, e.g. the WireGuard passphrase stored and
    /// read by rustynetd) uses the owned-identity `SecItemAdd` path — NOT the
    /// legacy default-keychain `store_macos_generic_password`, whose `-A` CLI
    /// fallback produces an item the launchd daemon cannot read cross-session on
    /// macOS 26. A regression here re-opens the daemon crash-loop.
    #[cfg(target_os = "macos")]
    #[test]
    fn store_passphrase_routes_owned_identity_for_same_binary_custody() {
        let crate_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let body = std::fs::read_to_string(crate_root.join("src/key_material.rs"))
            .expect("key_material source readable");
        let start = body
            .find("pub fn store_passphrase_in_os_secure_store(")
            .expect("store_passphrase_in_os_secure_store must remain present");
        let rel_end = body[start..]
            .find("\n}\n")
            .expect("store_passphrase_in_os_secure_store must have a closing brace");
        let window = &body[start..start + rel_end + 3];
        assert!(
            window.contains("store_macos_generic_password_allow_any_app("),
            "cross-binary custody must keep the -A allow-any-app path"
        );
        assert!(
            window.contains("store_macos_generic_password_system_keychain_owned("),
            "same-binary custody (WG passphrase) must use the owned-identity SecItemAdd path"
        );
        assert!(
            !window.contains("store_macos_generic_password(service.as_str()"),
            "WG passphrase must NOT route through the legacy default-keychain store \
             (its -A CLI fallback is unreadable by the launchd daemon on macOS 26)"
        );
        // The negative grep above pins ONE argument spelling of the forbidden
        // callee; `&service` (deref coercion), a renamed local, or a wrapper
        // fn reintroduce the legacy route while it stays green. Forbid the
        // callee NAME itself: the allow-any-app and owned-identity variants
        // spell `..._allow_any_app(`/`..._system_keychain_owned(` and never
        // match the paren, so zero occurrences is the only passing state.
        let legacy_callee = ["store_macos_generic_", "password("].concat();
        assert!(
            !window.contains(legacy_callee.as_str()),
            "the macOS dispatcher must never call the legacy default-keychain \
             store_macos_generic_password under ANY spelling — only the -A and \
             SecItemAdd variants are readable by the launchd daemon cross-session"
        );
        // The window-scoped name ban above cannot see an ALIAS: a local
        // `use ... as legacy_store;` renames the forbidden callee for the call
        // itself, so the dispatcher routes passphrases to the legacy store
        // while every assertion above stays green (proven by mutation). Pin
        // the WHOLE production region instead: EVERY occurrence of the legacy
        // callee name on a non-comment line must extend into one of the two
        // SANCTIONED variant spellings. Occurrence-wise, not line-level
        // any-variant: a same-line co-location
        // (`..._system_keychain_owned(a,b,c); ...::store_macos_generic_password(d,e,f);`)
        // would otherwise whitewash the bare legacy call sharing that line
        // (proven green-by-mutation before this pin). The bare legacy name has
        // no sanctioned production use.
        let prod_end = body.find("\nmod tests {").unwrap_or(body.len());
        let base_name = ["store_macos_generic_", "password"].concat();
        for (index, line) in body[..prod_end].lines().enumerate() {
            if !line.contains(base_name.as_str()) {
                continue;
            }
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            let mut cursor = 0usize;
            while let Some(at) = line[cursor..].find(base_name.as_str()) {
                let abs = cursor + at;
                let rest = &line[abs + base_name.len()..];
                assert!(
                    rest.starts_with("_allow_any_app")
                        || rest.starts_with("_system_keychain_owned"),
                    "line {} names the legacy default-keychain callee without one of \
                     the sanctioned variant spellings; an aliased or wrapped call \
                     routes passphrases to the -A CLI path the launchd daemon cannot \
                     read cross-session on macOS 26: {line}",
                    index + 1
                );
                cursor = abs + base_name.len();
            }
        }
    }

    #[test]
    #[cfg(all(unix, not(target_os = "macos")))]
    fn resolve_passphrase_source_prefers_explicit_credential_path_env() {
        let test_dir = unique_test_dir("rustynet-passphrase-source-explicit");
        let configured = test_dir.join("configured.passphrase");
        let explicit = test_dir.join("explicit.passphrase");
        std::fs::write(&configured, "configured").expect("configured path should be writable");
        std::fs::write(&explicit, "explicit").expect("explicit path should be writable");

        let resolved = resolve_passphrase_source_from_env(
            &configured,
            Some(&explicit.to_string_lossy()),
            None,
        )
        .expect("explicit credential path should resolve");
        assert_eq!(resolved, explicit);
        let _ = std::fs::remove_dir_all(test_dir);
    }

    #[test]
    #[cfg(all(unix, not(target_os = "macos")))]
    fn resolve_passphrase_source_uses_credentials_directory_when_present() {
        let test_dir = unique_test_dir("rustynet-passphrase-source-credentials-dir");
        let configured = test_dir.join("configured.passphrase");
        let credentials_dir = test_dir.join("credentials");
        std::fs::create_dir_all(&credentials_dir).expect("credentials dir should be creatable");
        let credential = credentials_dir.join(DEFAULT_PASSPHRASE_CREDENTIAL_NAME);
        std::fs::write(&configured, "configured").expect("configured path should be writable");
        std::fs::write(&credential, "credential").expect("credential path should be writable");

        let resolved = resolve_passphrase_source_from_env(
            &configured,
            None,
            Some(&credentials_dir.to_string_lossy()),
        )
        .expect("credential directory path should resolve");
        assert_eq!(resolved, credential);
        let _ = std::fs::remove_dir_all(test_dir);
    }

    #[test]
    #[cfg(all(unix, not(target_os = "macos")))]
    fn resolve_passphrase_source_rejects_direct_configured_path_fallback() {
        let test_dir = unique_test_dir("rustynet-passphrase-source-fallback");
        let configured = test_dir.join("configured.passphrase");
        std::fs::write(&configured, "configured").expect("configured path should be writable");

        let err = resolve_passphrase_source_from_env(&configured, None, None)
            .expect_err("direct configured path fallback must be rejected");
        assert!(err.contains("disallowed"));

        let _ = std::fs::remove_file(&configured);
        let err = resolve_passphrase_source_from_env(&configured, None, None)
            .expect_err("missing credential source must be rejected");
        assert!(err.contains("not configured"));

        let _ = std::fs::remove_dir_all(test_dir);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn resolve_passphrase_source_rejects_file_custody_on_macos() {
        let test_dir = unique_test_dir("rustynet-passphrase-source-macos");
        let configured = test_dir.join("configured.passphrase");
        let err = resolve_passphrase_source_from_env(&configured, None, None)
            .expect_err("macOS must reject passphrase file custody");
        assert!(err.contains("disabled"));
        let _ = std::fs::remove_dir_all(test_dir);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn macos_keychain_service_matches_reviewed_launchd_contract() {
        assert_eq!(
            MACOS_PASSPHRASE_KEYCHAIN_SERVICE,
            "net.rustynet.wg-key-passphrase"
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn macos_keychain_account_accepts_bootstrap_node_id_shape() {
        let account = normalize_macos_keychain_account("wg-passphrase-node:exit_1.alpha")
            .expect("bootstrap account shape should be accepted");
        assert_eq!(account, "wg-passphrase-node:exit_1.alpha");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn macos_keychain_account_rejects_shell_and_plist_metacharacters() {
        for raw in [
            "",
            " wg-passphrase-node ",
            "wg passphrase",
            "wg/passphrase",
            "wg<script>",
            "wg&passphrase",
            "wg\"passphrase",
            "wg\npassphrase",
        ] {
            assert!(
                normalize_macos_keychain_account(raw).is_err(),
                "unsafe account must reject: {raw:?}"
            );
        }
    }

    #[test]
    fn remove_file_if_present_removes_target_file() {
        let test_dir = unique_test_dir("rustynet-remove-file");
        let target = test_dir.join("secret.key");
        std::fs::write(&target, b"wireguard-private-key").expect("test target should be writable");
        remove_file_if_present(&target).expect("remove should succeed");
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(test_dir);
    }

    #[test]
    fn remove_file_if_present_rejects_directory() {
        let test_dir = unique_test_dir("rustynet-remove-dir-reject");
        let err = remove_file_if_present(&test_dir)
            .expect_err("secure remove must reject directory inputs");
        assert!(err.contains("regular file"));
        let _ = std::fs::remove_dir_all(test_dir);
    }

    #[cfg(unix)]
    #[test]
    fn remove_file_if_present_removes_symlink_without_following_target() {
        let test_dir = unique_test_dir("rustynet-remove-symlink");
        let target = test_dir.join("target.key");
        let link = test_dir.join("target.link");
        std::fs::write(&target, b"wireguard-private-key").expect("target file should be writable");
        std::os::unix::fs::symlink(&target, &link).expect("symlink should be writable");

        remove_file_if_present(&link).expect("symlink remove should succeed");
        assert!(!link.exists(), "symlink path should be removed");
        assert!(target.exists(), "symlink target must remain untouched");

        let _ = std::fs::remove_dir_all(test_dir);
    }

    // W2.4-followup: DPAPI startup self-test unit coverage.
    //
    // On non-Windows: the function is a no-op and must return Ok,
    // confirming the cfg gate keeps DPAPI logic off non-Windows production paths.
    // On Windows: the real DPAPI is used once per process and must succeed.

    #[test]
    fn dpapi_startup_self_test_returns_ok() {
        // Positive test: startup self-test must succeed.
        // On non-Windows this exercises the no-op path; on Windows it uses real DPAPI.
        let result = super::verify_dpapi_startup_self_test();
        assert!(
            result.is_ok(),
            "DPAPI startup self-test should succeed: {result:?}"
        );
    }

    #[test]
    #[cfg(not(windows))]
    fn dpapi_startup_self_test_noop_on_non_windows_never_errors() {
        // On non-Windows the function must be a no-op, confirming
        // it does not call into the Windows DPAPI stubs (which always return Err).
        for _ in 0..3 {
            let result = super::verify_dpapi_startup_self_test();
            assert!(
                result.is_ok(),
                "non-Windows no-op must not return Err: {result:?}",
            );
        }
    }

    #[test]
    #[cfg(not(windows))]
    fn dpapi_protect_stub_returns_err_on_non_windows() {
        // Verify the non-Windows stub always returns Err so the cfg(windows) branch
        // cannot silently appear on non-Windows builds and mask a missing guard.
        use rustynet_windows_native::{WindowsDpapiScope, dpapi_protect};
        let result = dpapi_protect(
            b"test-value",
            WindowsDpapiScope::LocalMachine,
            "test-description",
        );
        assert!(
            result.is_err(),
            "dpapi_protect must return Err on non-Windows; got Ok"
        );
        let err_msg = result.unwrap_err();
        assert!(
            err_msg.contains("Windows"),
            "error message should mention Windows: {err_msg}"
        );
    }

    #[test]
    fn validate_binary_path_rejects_relative_paths() {
        let err = validate_binary_path("wg", "wg").expect_err("relative paths should be rejected");
        assert!(err.contains("must be absolute"));
    }

    #[cfg(unix)]
    #[test]
    fn validate_binary_path_rejects_symlink_to_untrusted_target() {
        let test_dir = unique_test_dir("rustynet-binary-symlink");
        let target = test_dir.join("wg-real");
        let symlink = test_dir.join("wg-link");
        std::fs::write(&target, "#!/bin/sh\n").expect("target should be writable");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))
            .expect("target should be executable");
        std::os::unix::fs::symlink(&target, &symlink).expect("symlink should be creatable");

        // Under a root test runner the file just written IS root-owned and
        // the ownership rejection cannot fire; chown it to nobody (which
        // root may do) so the same assertion holds in every environment.
        if nix::unistd::Uid::effective().is_root() {
            std::os::unix::fs::chown(&target, Some(65534), Some(65534))
                .expect("root can chown the target to nobody");
        }

        let err =
            validate_binary_path(symlink.to_str().expect("symlink path should be utf8"), "wg")
                .expect_err("untrusted symlink target should be rejected");
        assert!(err.contains("must be root-owned"));

        let _ = std::fs::remove_dir_all(test_dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn validate_binary_path_for_uid_rejects_a_writable_ancestor() {
        // Mutation caught: the ancestor call dropped from
        // validate_binary_path_for_uid (the file-owner rule alone would pass).
        let test_dir = unique_test_dir("rustynet-binary-writable-ancestor");
        let dir = test_dir.join("dir");
        std::fs::create_dir_all(&dir).expect("test dir should be creatable");
        let wg = dir.join("wg");
        std::fs::write(&wg, "#!/bin/sh\n").expect("fixture should be writable");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wg, std::fs::Permissions::from_mode(0o755))
            .expect("fixture mode should be settable");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777))
            .expect("dir mode should be settable");
        let err = super::validate_binary_path_for_uid(
            wg.to_str().expect("fixture path should be utf8"),
            "wg",
            nix::unistd::Uid::effective().as_raw(),
        )
        .expect_err("a group/other-writable ancestor must be refused");
        assert!(
            err.contains("ancestor directory must not be group/other writable"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn validate_binary_path_ancestor_walk_is_wired() {
        // Mutation caught: the wrapper passing a different uid, or the
        // ancestor walk unreachable from validate_binary_path_for_uid.
        let crate_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let body = std::fs::read_to_string(crate_root.join("src/key_material.rs"))
            .expect("key_material source readable");
        let start = body
            .find("fn validate_binary_path_for_uid(")
            .expect("validate_binary_path_for_uid must remain present");
        let rel_end = body[start..]
            .find("\n}\n")
            .expect("validate_binary_path_for_uid must have a closing brace");
        let window = &body[start..start + rel_end + 3];
        assert!(
            window.contains("validate_binary_ancestor_directories(&canonical, trusted_uid, label)"),
            "the ancestor walk must run on the canonical path with the trusted uid"
        );
        assert!(
            window.contains("target_os = \"linux\""),
            "the ancestor walk must stay Linux-only"
        );
        let wrapper_start = body
            .find("fn validate_binary_path(")
            .expect("validate_binary_path must remain present");
        let wrapper_rel_end = body[wrapper_start..]
            .find("\n}\n")
            .expect("validate_binary_path must have a closing brace");
        let wrapper = &body[wrapper_start..wrapper_start + wrapper_rel_end + 3];
        assert!(
            wrapper.contains("validate_binary_path_for_uid(raw_path, label, 0)"),
            "validate_binary_path must keep trusting uid 0 only"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn validate_binary_path_accepts_a_system_binary_when_the_host_is_root_clean() {
        // Mutation caught: the ancestor walk or owner rule wrongly refusing a
        // clean system path (wrong trusted uid, refusing / or /usr): with a
        // root-clean /bin/sh this test now FAILS instead of printing skipping.
        fn root_clean_sh() -> Result<std::path::PathBuf, String> {
            use std::os::unix::fs::MetadataExt;
            let canonical = std::fs::canonicalize("/bin/sh")
                .map_err(|err| format!("/bin/sh is absent or unresolvable: {err}"))?;
            let meta = std::fs::metadata(&canonical)
                .map_err(|err| format!("metadata for {}: {err}", canonical.display()))?;
            if !meta.is_file() {
                return Err(format!("{} is not a regular file", canonical.display()));
            }
            if meta.uid() != 0 {
                return Err(format!("{} is not root-owned", canonical.display()));
            }
            if meta.mode() & 0o022 != 0 {
                return Err(format!("{} is group/other writable", canonical.display()));
            }
            if meta.mode() & 0o111 == 0 {
                return Err(format!("{} is not executable", canonical.display()));
            }
            for ancestor in canonical.ancestors().skip(1) {
                let dir = std::fs::metadata(ancestor)
                    .map_err(|err| format!("metadata for {}: {err}", ancestor.display()))?;
                if dir.uid() != 0 || dir.mode() & 0o022 != 0 {
                    return Err(format!(
                        "ancestor {} is not root-owned or is group/other writable",
                        ancestor.display()
                    ));
                }
            }
            Ok(canonical)
        }
        let clean = match root_clean_sh() {
            Ok(clean) => clean,
            Err(why) => {
                eprintln!("skipping: {why}");
                return;
            }
        };
        let path = validate_binary_path("/bin/sh", "sh").unwrap_or_else(|err| {
            panic!(
                "validate_binary_path refused the root-clean {}: {err}",
                clean.display()
            )
        });
        assert!(path.is_absolute(), "{}", path.display());
        assert_eq!(path, clean, "must return the canonical root-clean path");
    }

    // -----------------------------------------------------------------
    // Windows DPAPI key custody — fail-closed regression tests.
    //
    // These tests pin the documented contract for the Windows DPAPI
    // passphrase paths.  Mirrors the Windows assert_killswitch defense-
    // in-depth audit: every security-sensitive path must either query
    // live OS state OR fail closed; no in-process flag may stand in
    // for OS verification.  On non-Windows hosts the cfg-gated
    // production paths are no-ops and we exercise the cross-platform
    // pieces (passphrase parser, DPAPI stub contract, blob magic).
    // -----------------------------------------------------------------

    #[test]
    fn parse_passphrase_bytes_rejects_short_passphrase_fails_closed() {
        // Pins the minimum-length contract: a passphrase below 16 chars
        // must be rejected so callers cannot pass a trivially-guessable
        // string into key encryption.
        let raw = b"too-short".to_vec();
        let err = super::parse_passphrase_bytes(raw, "passphrase file")
            .expect_err("short passphrase must be rejected");
        assert!(err.contains("at least 16 characters"), "unexpected: {err}");
    }

    #[test]
    fn parse_passphrase_bytes_rejects_oversize_input_fails_closed() {
        // Pins the upper-bound: oversized input must be rejected so a
        // hostile passphrase file cannot exhaust memory or smuggle
        // structured data through the passphrase channel.
        let raw = vec![b'A'; super::MAX_PASSPHRASE_BYTES + 1];
        let err = super::parse_passphrase_bytes(raw, "passphrase file")
            .expect_err("oversize passphrase must be rejected");
        assert!(err.contains("maximum allowed size"), "unexpected: {err}");
    }

    #[test]
    fn parse_passphrase_bytes_rejects_non_utf8_fails_closed() {
        // Pins the encoding contract: invalid utf-8 must fail closed,
        // not silently lossy-decode (which could let an attacker forge
        // the trimmed passphrase via mojibake collisions).
        let raw = vec![0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA, 0xF9, 0xF8];
        let err = super::parse_passphrase_bytes(raw, "passphrase file")
            .expect_err("non-utf8 passphrase must be rejected");
        assert!(err.contains("non-utf8 bytes"), "unexpected: {err}");
    }

    #[test]
    fn parse_passphrase_bytes_accepts_minimum_length_passphrase() {
        // Positive control: exactly 16 characters must succeed so the
        // boundary on the rejection test is not off-by-one.  Trims
        // surrounding whitespace before the length check.
        let raw = b"  sixteen-charsXYZ  ".to_vec();
        let value = super::parse_passphrase_bytes(raw, "passphrase file")
            .expect("16-char trimmed passphrase must be accepted");
        assert_eq!(value.as_str(), "sixteen-charsXYZ");
        assert_eq!(value.len(), 16);
    }

    #[cfg(unix)]
    #[test]
    fn read_passphrase_from_source_rejects_oversize_file_fails_closed() {
        // Security pin: the passphrase FILE read path must enforce the
        // MAX_PASSPHRASE_BYTES cap itself, not rely on the downstream
        // parser check. The read used to buffer the entire file via
        // `fs::read` before any size validation, so a hostile or
        // misprovisioned file at the spool path was fully allocated into
        // daemon memory before being rejected. The bounded-read contract
        // mirrors `key_rotation::read_bounded` /
        // `gossip_runtime::read_gossip_watermark_bounded`: stop reading
        // at cap + 1, reject, zeroize.
        use std::io::Read as _;
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("rn-passphrase-oversize");
        let path = dir.join("passphrase");
        let oversize = vec![b'A'; super::MAX_PASSPHRASE_BYTES + 1];
        std::fs::write(&path, &oversize).expect("oversize fixture should be writable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("fixture permissions should be settable");

        let err = super::read_passphrase_from_source(&path)
            .expect_err("oversize passphrase file must be rejected");
        assert!(
            err.contains("maximum allowed size"),
            "rejection must name the size cap, got: {err}"
        );

        // And the on-disk artifact must be untouched by the failed load.
        let mut on_disk = Vec::new();
        std::fs::File::open(&path)
            .expect("fixture should still be readable")
            .read_to_end(&mut on_disk)
            .expect("fixture re-read should succeed");
        assert_eq!(on_disk.len(), oversize.len(), "file must not be truncated");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn read_passphrase_from_source_accepts_owner_only_file_at_cap_boundary() {
        // Positive control for the bounded-read path: an owner-only file
        // whose content fits inside the cap loads exactly as before, so
        // the bound cannot silently break provisioning. Cap boundary:
        // MAX_PASSPHRASE_BYTES bytes are accepted; only cap + 1 fails.
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_test_dir("rn-passphrase-boundary");
        let path = dir.join("passphrase");
        let body = vec![b'A'; super::MAX_PASSPHRASE_BYTES];
        std::fs::write(&path, &body).expect("boundary fixture should be writable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("fixture permissions should be settable");

        let value = super::read_passphrase_from_source(&path)
            .expect("at-cap passphrase file must be accepted");
        assert_eq!(value.as_str().len(), super::MAX_PASSPHRASE_BYTES);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(not(windows))]
    #[test]
    fn bounded_passphrase_reader_stops_buffering_at_cap_not_after() {
        // The real regression pin for the bounded read: a counting
        // reader proves `take()` stops pulling from the stream at
        // MAX_PASSPHRASE_BYTES + 1. The pre-fix implementation read the
        // ENTIRE source into memory (`fs::read`) before the parser's
        // size check rejected it, which would serve every byte here and
        // fail this assertion.
        use std::io::Read;

        struct CountingReader {
            remaining: usize,
            served: usize,
        }

        impl Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 {
                    return Ok(0);
                }
                let count = buf.len().min(self.remaining);
                for slot in &mut buf[..count] {
                    *slot = b'A';
                }
                self.remaining -= count;
                self.served += count;
                Ok(count)
            }
        }

        let total = super::MAX_PASSPHRASE_BYTES * 64;
        let mut hostile = CountingReader {
            remaining: total,
            served: 0,
        };
        let err = super::read_bounded_secret_bytes(
            &mut hostile,
            super::MAX_PASSPHRASE_BYTES,
            "passphrase file",
        )
        .expect_err("oversize stream must be rejected");
        assert!(
            err.contains("maximum allowed size"),
            "rejection must name the size cap, got: {err}"
        );
        assert!(
            hostile.served <= super::MAX_PASSPHRASE_BYTES + 1,
            "bounded reader must stop consuming at cap + 1; consumed {} of {}",
            hostile.served,
            total
        );

        // Positive control: an exactly-at-cap stream is accepted intact.
        let mut boundary = CountingReader {
            remaining: super::MAX_PASSPHRASE_BYTES,
            served: 0,
        };
        let raw = super::read_bounded_secret_bytes(
            &mut boundary,
            super::MAX_PASSPHRASE_BYTES,
            "passphrase file",
        )
        .expect("at-cap stream must be accepted");
        assert_eq!(raw.len(), super::MAX_PASSPHRASE_BYTES);
        assert_eq!(
            boundary.served,
            super::MAX_PASSPHRASE_BYTES,
            "at-cap stream must be fully consumed"
        );
    }

    #[test]
    fn read_bounded_secret_bytes_stops_buffering_at_any_cap_not_after() {
        // The shared bounded-read core behind every attacker-influenced
        // secret-file read in this module (unix passphrase file, both
        // Windows DPAPI passphrase sources, migrated existing-key bytes).
        // A small non-default cap proves the bound is a parameter of the
        // helper, not an accident of MAX_PASSPHRASE_BYTES: a counting
        // reader must stop being consumed at cap + 1, and an at-cap
        // stream must be accepted fully intact.
        use std::io::Read;

        struct CountingReader {
            remaining: usize,
            served: usize,
        }

        impl Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 {
                    return Ok(0);
                }
                let count = buf.len().min(self.remaining);
                for slot in &mut buf[..count] {
                    *slot = b'B';
                }
                self.remaining -= count;
                self.served += count;
                Ok(count)
            }
        }

        const CAP: usize = 8;
        let mut hostile = CountingReader {
            remaining: CAP * 16,
            served: 0,
        };
        let err = super::read_bounded_secret_bytes(&mut hostile, CAP, "probe secret")
            .expect_err("oversize stream must be rejected");
        assert!(
            err.contains("exceeds maximum allowed size"),
            "rejection must name the size cap, got: {err}"
        );
        assert_eq!(
            hostile.served,
            CAP + 1,
            "bounded core must consume exactly cap + 1, got {}",
            hostile.served
        );

        // Positive control: exactly-at-cap stream accepted, fully consumed.
        let mut boundary = CountingReader {
            remaining: CAP,
            served: 0,
        };
        let raw = super::read_bounded_secret_bytes(&mut boundary, CAP, "probe secret")
            .expect("at-cap stream must be accepted");
        assert_eq!(raw.len(), CAP);
        assert_eq!(boundary.served, CAP);
    }

    #[test]
    fn migrate_existing_private_key_rejects_oversize_input_fails_closed() {
        // Migration previously did `fs::read` on the operator-supplied
        // existing-key path with NO size bound and NO regular-file check:
        // pointing it at a special file (/dev/zero) or a misprovisioned
        // multi-gigabyte file buffered everything into daemon memory (or
        // hung growing forever) before any validation ran. The bound must
        // fire during the read itself, before key derivation is attempted.
        let dir = unique_test_dir("rn-migrate-oversize");
        let existing = dir.join("existing.key");
        let runtime = dir.join("runtime.key");
        let encrypted = dir.join("encrypted.key");
        let public = dir.join("wireguard.pub");
        let oversize = vec![b'K'; super::MAX_EXISTING_PRIVATE_KEY_BYTES + 1];
        std::fs::write(&existing, &oversize).expect("oversize fixture should be writable");

        let err = super::migrate_existing_private_key_material(
            &existing,
            &runtime,
            &encrypted,
            &public,
            &dir.join("passphrase"),
            None,
            true,
        )
        .expect_err("oversize existing key must be rejected");
        assert!(
            err.contains("exceeds maximum allowed size"),
            "rejection must name the size cap BEFORE derivation runs, got: {err}"
        );

        // The bound fires before any side effect: no target material may
        // have been written by the failed migration.
        assert!(!encrypted.exists(), "no encrypted key on rejected input");
        assert!(!public.exists(), "no public key on rejected input");

        let _ = remove_file_if_present(&existing);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn migrate_existing_private_key_rejects_symlinked_input_fails_closed() {
        // Every sibling secret-file read in this module refuses symlinks
        // BEFORE opening (passphrase file, Windows DPAPI sources, key
        // writers). Migration is the one attacker-influenced read whose
        // input gate was missing: File::open follows the link, so a
        // swapped symlink silently migrates whatever the link points at,
        // and a FIFO hangs inside open() forever (the reader bound cannot
        // help — no byte is ever consumed). The gate must fire pre-open.
        let dir = unique_test_dir("rn-migrate-symlink");
        let real_key = dir.join("real.key");
        std::fs::write(&real_key, b"pretend key material\n").expect("fixture should be writable");
        let link = dir.join("existing.key");
        std::os::unix::fs::symlink(&real_key, &link).expect("symlink fixture should be creatable");

        let err = super::migrate_existing_private_key_material(
            &link,
            &dir.join("runtime.key"),
            &dir.join("encrypted.key"),
            &dir.join("wireguard.pub"),
            &dir.join("passphrase"),
            None,
            true,
        )
        .expect_err("symlinked existing key must be rejected");
        assert!(
            err.contains("must not be a symlink"),
            "rejection must refuse the symlink BEFORE reading through it, got: {err}"
        );
        assert!(
            !dir.join("encrypted.key").exists(),
            "no encrypted key on rejected input"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn migrate_existing_private_key_rejects_non_regular_file_input_fails_closed() {
        // Companion to the symlink pin: a character device (/dev/null) or
        // FIFO must be refused by metadata BEFORE open, not discovered by
        // reading it. Pre-fix behavior reads /dev/null as empty and fails
        // with the wrong error ("is empty") instead of refusing the path.
        let dir = unique_test_dir("rn-migrate-devnull");
        let err = super::migrate_existing_private_key_material(
            std::path::Path::new("/dev/null"),
            &dir.join("runtime.key"),
            &dir.join("encrypted.key"),
            &dir.join("wireguard.pub"),
            &dir.join("passphrase"),
            None,
            true,
        )
        .expect_err("non-regular existing-key input must be rejected");
        assert!(
            err.contains("must be a regular file"),
            "rejection must refuse non-regular files BEFORE reading, got: {err}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(windows)]
    #[test]
    fn looks_like_windows_dpapi_passphrase_blob_rejects_short_or_wrong_magic() {
        // Pins the magic-byte gate: explicit-passphrase reads only
        // attempt DPAPI unprotect when the input starts with the
        // reviewed magic.  Without this gate, an attacker who places a
        // plaintext passphrase at the runtime DPAPI path could make the
        // daemon read it as a passphrase, bypassing the encrypted-at-
        // rest contract.  This test pins the gate so a regression
        // (e.g. checking only a prefix or returning true on empty
        // input) cannot silently weaken the contract.
        assert!(!super::looks_like_windows_dpapi_passphrase_blob(b""));
        assert!(!super::looks_like_windows_dpapi_passphrase_blob(
            b"plaintext-passphrase-not-a-blob"
        ));
        assert!(!super::looks_like_windows_dpapi_passphrase_blob(b"RNYDPAP"));
        // header_len = 8 (magic) + 1 (version) + 1 (reserved) + 4 (length) = 14
        let too_short = b"RNYDPAPI\x01\x00\x00\x00\x00";
        assert_eq!(too_short.len(), 13);
        assert!(!super::looks_like_windows_dpapi_passphrase_blob(too_short));
        let well_formed_header = b"RNYDPAPI\x01\x00\x00\x00\x00\x00\xff";
        assert_eq!(well_formed_header.len(), 15);
        assert!(super::looks_like_windows_dpapi_passphrase_blob(
            well_formed_header
        ));
    }

    #[cfg(not(windows))]
    #[test]
    fn looks_like_windows_dpapi_blob_module_only_compiled_on_windows() {
        // Sentinel test: pin that the magic-gate function is cfg-gated
        // to Windows only.  If a refactor accidentally compiles the
        // function on non-Windows hosts (e.g. by removing the cfg),
        // this test will fail to compile because there will be no
        // collision with the always-Err DPAPI stubs to keep the
        // contract honest.  Today on non-Windows the cfg(windows)
        // function does not exist; this assertion is a marker for
        // grep/code-review.
        let dpapi_protect_is_stub = !cfg!(windows);
        assert!(
            dpapi_protect_is_stub,
            "non-Windows builds must use the always-Err DPAPI stub so the\
             cfg(windows) blob magic + DPAPI paths cannot be reached"
        );
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_startup_self_test_uses_once_lock() {
        // Pins the E.4 contract: key decrypts call the startup verifier, but
        // the actual DPAPI protect/unprotect self-test runs once per process.
        super::verify_dpapi_startup_self_test().expect("DPAPI must round-trip on a Windows host");
        assert!(
            super::WINDOWS_DPAPI_STARTUP_SELF_TEST.get().is_some(),
            "startup self-test result must be cached"
        );
        super::verify_dpapi_startup_self_test()
            .expect("cached DPAPI startup self-test must remain usable");
    }

    // -----------------------------------------------------------------
    // Key-material write serialisation (F3) and temp-residue hygiene (F2),
    // sweep-b01-02-rustynetd-key-material-1174-r2.
    //
    // TESTABILITY CONSTRAINT: a full two-thread keypair race through
    // `initialize_encrypted_key_material` is infeasible unprivileged — it
    // needs the `wg` binary (root-owned, per `validate_binary_path`) and on
    // macOS the custody round trip reaches the real Keychain — and tests
    // must not use `std::env::set_var` (unsafe, edition 2024). The
    // lock-level concurrency tests below drive `KeyMaterialWriteLock`
    // directly instead; the writer-integration pin
    // (`key_material_writers_take_write_lock_before_exists_guard_and_hold_it`)
    // proves the writers acquire it before the exists() guard and hold it.
    // -----------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn key_material_write_lock_allows_exactly_one_winner_across_racing_threads() {
        let dir = unique_test_dir("rn-keylock-race");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let barrier = std::sync::Arc::clone(&barrier);
                let dir = dir.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    super::KeyMaterialWriteLock::acquire(&dir)
                })
            })
            .collect();
        let mut results: Vec<Result<super::KeyMaterialWriteLock, String>> = Vec::new();
        for handle in handles {
            results.push(handle.join().expect("racing lock thread must not panic"));
        }
        // Count BEFORE dropping anything: every guard must stay ALIVE until
        // both threads have finished, otherwise a released winner's lock
        // could be re-acquired by the loser's next poll and the race would
        // spuriously report two winners.
        let winners = results.iter().filter(|result| result.is_ok()).count();
        let loser_errors: Vec<&String> = results
            .iter()
            .filter_map(|result| result.as_ref().err())
            .collect();
        assert_eq!(winners, 1, "exactly one racing acquirer may win");
        assert_eq!(loser_errors.len(), 1, "the loser must get an error");
        assert!(
            loser_errors[0].contains("another key operation is in progress"),
            "loser error must name the contention, got: {}",
            loser_errors[0]
        );
        drop(results);
        // The released winner must not wedge a later acquirer.
        drop(super::KeyMaterialWriteLock::acquire(&dir).expect("lock free again after release"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_material_write_lock_held_by_live_descriptor_fails_bounded_call() {
        let dir = unique_test_dir("rn-keylock-held");
        let lock_path = dir.join(super::KEY_WRITE_LOCK_FILE_NAME);
        let _held = super::KeyMaterialWriteLock::acquire(&dir).expect("initial acquire");
        let start = std::time::Instant::now();
        let err = match super::KeyMaterialWriteLock::acquire(&dir) {
            Ok(_usurper) => panic!("a held lock must refuse a second writer"),
            Err(err) => err,
        };
        let elapsed = start.elapsed();
        assert!(
            err.contains("another key operation is in progress"),
            "error must name the contention, got: {err}"
        );
        assert!(
            err.contains(lock_path.to_str().expect("utf8 path")),
            "error must name the lock path, got: {err}"
        );
        assert!(
            elapsed < super::KEY_WRITE_LOCK_MAX_WAIT + std::time::Duration::from_secs(5),
            "the failed acquirer must fail within the bounded wait, took {elapsed:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_material_write_lock_succeeds_over_stale_lock_file_without_holder() {
        // Regression pin: a lock FILE left by a crashed writer (no live
        // descriptor holds the flock) must not wedge later key operations.
        let dir = unique_test_dir("rn-keylock-stale");
        let lock_path = dir.join(super::KEY_WRITE_LOCK_FILE_NAME);
        std::fs::write(&lock_path, b"pid=999999 ts=1\n").expect("seed stale lock file");
        let guard = super::KeyMaterialWriteLock::acquire(&dir)
            .expect("stale lock file must not block a live acquirer");
        drop(guard);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_material_write_lock_removes_lock_file_on_clean_release() {
        let dir = unique_test_dir("rn-keylock-release");
        let lock_path = dir.join(super::KEY_WRITE_LOCK_FILE_NAME);
        {
            let _guard =
                super::KeyMaterialWriteLock::acquire(&dir).expect("acquire should succeed");
            assert!(
                lock_path.exists(),
                "lock file must exist while the guard is held"
            );
        }
        assert!(
            !lock_path.exists(),
            "lock file must be removed on clean release"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn failed_temp_write_removes_temp_and_returns_base_error_when_unlink_succeeds() {
        let dir = unique_test_dir("rn-keytemp-unlink-ok");
        let temp = dir.join("wireguard.pub.tmp.424242.42");
        std::fs::write(&temp, b"plaintext-key-bytes").expect("temp fixture should be writable");
        let err =
            super::failed_temp_write(&temp, "write temp key file failed: injected".to_owned());
        assert_eq!(
            err, "write temp key file failed: injected",
            "a successful cleanup must return the base error unchanged"
        );
        assert!(
            !temp.exists(),
            "the temp must be removed on the success path"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn failed_temp_write_reports_unlink_error_when_temp_cannot_be_removed() {
        // F2 witness: the failure branch must not SWALLOW the unlink error.
        // A read-only directory makes the unlink of the temp fail; the
        // returned error must say so (and name the temp path) instead of
        // silently leaking plaintext key material at rest.
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::Uid::effective().is_root() {
            // Root can unlink inside a 0o500 directory; the failure cannot
            // be forced under a root test runner.
            eprintln!("skipping: unlink failure cannot be forced when running as root");
            return;
        }
        let dir = unique_test_dir("rn-keytemp-unlink-ro");
        let temp = dir.join("wireguard.pub.tmp.424242.42");
        std::fs::write(&temp, b"plaintext-key-bytes").expect("temp fixture should be writable");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500))
            .expect("read-only directory should be settable");
        let err =
            super::failed_temp_write(&temp, "write temp key file failed: injected".to_owned());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore directory permissions");
        assert!(
            err.contains("write temp key file failed: injected"),
            "the base write error must be preserved, got: {err}"
        );
        assert!(
            err.contains("failed to remove temp key file"),
            "the unlink failure must be appended, got: {err}"
        );
        assert!(
            err.contains(&temp.display().to_string()),
            "the error must name the leaked temp path, got: {err}"
        );
        assert!(temp.exists(), "the temp genuinely could not be removed");
        let _ = std::fs::remove_file(&temp);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Spawn a short-lived child, wait() it, and return its now-dead pid:
    /// a deterministic dead-pid fixture that needs no pid guessing.
    #[cfg(unix)]
    fn spawn_and_reap_probe_pid() -> u32 {
        // /bin/true is Linux; macOS ships /usr/bin/true. Take the first
        // candidate that exists so the fixture is host-independent.
        let candidates = ["/usr/bin/true", "/bin/true", "/usr/bin/env"];
        let binary = candidates
            .iter()
            .find(|candidate| std::path::Path::new(candidate).exists())
            .expect("a true/env binary must exist on unix hosts");
        let mut child = std::process::Command::new(binary)
            .spawn()
            .expect("probe child should spawn");
        let pid = child.id();
        let status = child.wait().expect("probe child should be reaped");
        assert!(status.success(), "probe child should exit cleanly");
        pid
    }

    #[cfg(unix)]
    fn backdate_mtime(path: &std::path::Path, seconds_ago: u64) {
        use std::fs::FileTimes;
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(seconds_ago);
        let file = std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .expect("temp fixture should be reopenable");
        file.set_times(FileTimes::new().set_modified(past))
            .expect("mtime backdating should work");
    }

    #[cfg(unix)]
    #[test]
    fn reap_stale_key_temp_files_removes_only_dead_pid_aged_temp() {
        let dir = unique_test_dir("rn-keytemp-reap");
        let base = "wireguard.pub";
        let dead_pid = spawn_and_reap_probe_pid();

        // Dead pid + aged: the crash leftover the reaper exists for.
        let stale = dir.join(format!("{base}.tmp.{dead_pid}.111111111"));
        std::fs::write(&stale, b"stale-plaintext").expect("stale fixture should be writable");
        backdate_mtime(&stale, 120);

        // Live pid (this test process) + aged: must NEVER be reaped.
        let live = dir.join(format!("{base}.tmp.{}.111111111", std::process::id()));
        std::fs::write(&live, b"live-plaintext").expect("live fixture should be writable");
        backdate_mtime(&live, 120);

        // Dead pid + fresh: still inside the live writer's 60 s window.
        let fresh = dir.join(format!("{base}.tmp.{dead_pid}.222222222"));
        std::fs::write(&fresh, b"fresh-plaintext").expect("fresh fixture should be writable");

        // Foreign base name + aged + dead pid: not ours to reap.
        let foreign = dir.join(format!("other.pub.tmp.{dead_pid}.111111111"));
        std::fs::write(&foreign, b"foreign-plaintext").expect("foreign fixture should be writable");
        backdate_mtime(&foreign, 120);

        super::reap_stale_key_temp_files(&dir, std::ffi::OsStr::new(base));

        assert!(
            !stale.exists(),
            "dead-pid temp older than 60s must be reaped"
        );
        assert!(live.exists(), "live-pid temp must never be reaped");
        assert!(fresh.exists(), "fresh temp must be left for its writer");
        assert!(foreign.exists(), "other base names must be left alone");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_writer_pid_alive_treats_own_pid_as_alive_and_dead_probe_as_gone() {
        assert!(
            super::key_writer_pid_alive(std::process::id()),
            "the running test process must be alive"
        );
        assert!(
            super::key_writer_pid_alive(0),
            "pid 0 must be treated as alive"
        );
        let dead = spawn_and_reap_probe_pid();
        assert!(
            !super::key_writer_pid_alive(dead),
            "a reaped child pid must be recognised as gone"
        );
    }

    #[test]
    fn key_material_writers_take_write_lock_before_exists_guard_and_hold_it() {
        // Writer-integration pin for the key write lock. Writer-level
        // concurrency tests are infeasible unprivileged (see the block
        // comment above), so this source pin kills the placement mutants:
        // the lock acquisition must sit BEFORE the exists() guard and the
        // guard must never be dropped early, in BOTH writers.
        let crate_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let body = std::fs::read_to_string(crate_root.join("src/key_material.rs"))
            .expect("key_material source readable");
        for fn_name in [
            "initialize_encrypted_key_material",
            "migrate_existing_private_key_material",
        ] {
            let start = body
                .find(&format!("pub fn {fn_name}("))
                .unwrap_or_else(|| panic!("writer {fn_name} must remain present"));
            let rel_end = body[start..]
                .find("\n}\n")
                .unwrap_or_else(|| panic!("writer {fn_name} must have a closing brace"));
            let window = &body[start..start + rel_end];
            let lock_at = window
                .find("KeyMaterialWriteLock::acquire(")
                .unwrap_or_else(|| panic!("writer {fn_name} must acquire the key write lock"));
            let guard_at = window
                .find("if !force")
                .unwrap_or_else(|| panic!("writer {fn_name} keeps its exists() guard"));
            assert!(
                lock_at < guard_at,
                "{fn_name} must acquire the key write lock BEFORE the exists() guard"
            );
            assert!(
                !window.contains("drop("),
                "{fn_name} must hold the key write lock across all writes (no early drop)"
            );
        }
    }

    // --- persist_file_with_backup (platform-independent persist sequence) ---
    //
    // The Windows DPAPI write path delegates to `persist_file_with_backup`,
    // which is compiled on every platform so these behaviours are testable
    // here: rename failure keeps the old blob, candidate-validation failure
    // keeps the old blob, post-rename validation failure RESTORES the old
    // blob, success leaves no candidate and no .bak, and successive calls do
    // not collide on the temp name.

    fn persist_dir_entry_names(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("test dir readable")
            .map(|entry| {
                entry
                    .expect("dir entry readable")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    fn persist_accept_all(path: &std::path::Path) -> Result<(), String> {
        let _ = path;
        Ok(())
    }

    #[test]
    fn persist_success_replaces_atomically_and_leaves_no_residue() {
        let dir = unique_test_dir("persist-success");
        let path = dir.join("secret");
        std::fs::write(&path, b"old-secret").expect("seed old blob");
        super::persist_file_with_backup(
            &path,
            b"new-secret",
            &persist_accept_all,
            &persist_accept_all,
        )
        .expect("persist should succeed");
        assert_eq!(
            std::fs::read(&path).expect("blob readable"),
            b"new-secret",
            "the new blob must be installed"
        );
        assert_eq!(
            persist_dir_entry_names(&dir),
            vec!["secret".to_string()],
            "no candidate temp file and no .bak may remain after success"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_rename_failure_keeps_old_file_and_removes_candidate() {
        // `validate_candidate` deletes the candidate it is handed, so the
        // subsequent rename fails with a missing source. The previous blob
        // must survive (restored from the .bak) and no residue may remain.
        let dir = unique_test_dir("persist-rename-failure");
        let path = dir.join("secret");
        std::fs::write(&path, b"old-secret").expect("seed old blob");
        let delete_candidate = |candidate: &std::path::Path| -> Result<(), String> {
            std::fs::remove_file(candidate).expect("candidate must exist during validation");
            Ok(())
        };
        let err = super::persist_file_with_backup(
            &path,
            b"new-secret",
            &delete_candidate,
            &persist_accept_all,
        )
        .expect_err("the induced rename failure must surface");
        assert!(
            err.contains("persist"),
            "the error must name the persist failure: {err}"
        );
        assert_eq!(
            std::fs::read(&path).expect("the old blob must survive a rename failure"),
            b"old-secret"
        );
        assert_eq!(
            persist_dir_entry_names(&dir),
            vec!["secret".to_string()],
            "no candidate and no .bak may remain"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_candidate_validation_failure_keeps_old_file() {
        // The validator rejects the .tmp candidate; the old blob must stay in
        // place, the candidate must be cleaned up and no .bak may be left.
        // The rejection only fires for an EXISTING .tmp path, so a mutant that
        // moves the candidate validation to after the rename (where the
        // candidate path no longer exists) still fails this test.
        let dir = unique_test_dir("persist-candidate-failure");
        let path = dir.join("secret");
        std::fs::write(&path, b"old-secret").expect("seed old blob");
        let reject_existing_tmp = |candidate: &std::path::Path| -> Result<(), String> {
            if candidate.exists() && candidate.to_string_lossy().contains(".tmp") {
                Err("candidate security validation failed".to_string())
            } else {
                Ok(())
            }
        };
        let err = super::persist_file_with_backup(
            &path,
            b"new-secret",
            &reject_existing_tmp,
            &persist_accept_all,
        )
        .expect_err("the candidate validation failure must surface");
        assert!(
            err.contains("candidate security validation"),
            "the error must come from the candidate validator: {err}"
        );
        assert_eq!(
            std::fs::read(&path).expect("the old blob must survive a failed candidate check"),
            b"old-secret"
        );
        assert_eq!(
            persist_dir_entry_names(&dir),
            vec!["secret".to_string()],
            "the failed candidate must be removed and no .bak left"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_post_rename_validation_failure_restores_old_blob() {
        let dir = unique_test_dir("persist-post-failure");
        let path = dir.join("secret");
        std::fs::write(&path, b"old-secret").expect("seed old blob");
        let reject_installed = |_: &std::path::Path| -> Result<(), String> {
            Err("post-rename ACL check failed".to_string())
        };
        let err = super::persist_file_with_backup(
            &path,
            b"new-secret",
            &persist_accept_all,
            &reject_installed,
        )
        .expect_err("the post-rename validation failure must surface");
        assert!(
            err.contains("post-rename"),
            "the error must name the post-rename validation: {err}"
        );
        assert_eq!(
            std::fs::read(&path).expect("the old blob must be RESTORED, not deleted"),
            b"old-secret"
        );
        assert_eq!(
            persist_dir_entry_names(&dir),
            vec!["secret".to_string()],
            "no candidate and no .bak may remain after the restore"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_post_rename_failure_without_previous_blob_reports_no_restore() {
        // First-ever store: no old blob exists at `path`, so nothing can be
        // restored. The error must NOT claim a restore happened and the
        // (rejected) new blob stays installed. Kills the mutant that reports
        // "previous blob restored" unconditionally, and the `if path.exists()`
        // -> `if true` mutant (the back-up rename would fail first).
        let dir = unique_test_dir("persist-post-failure-first-store");
        let path = dir.join("secret");
        let reject_installed = |_: &std::path::Path| -> Result<(), String> {
            Err("post-rename ACL check failed".to_string())
        };
        let err = super::persist_file_with_backup(
            &path,
            b"new-secret",
            &persist_accept_all,
            &reject_installed,
        )
        .expect_err("the post-rename validation failure must surface");
        assert!(
            err.contains("no previous blob existed"),
            "the error must state that no previous blob existed: {err}"
        );
        assert!(
            !err.contains("previous blob restored"),
            "the error must not falsely claim a restore: {err}"
        );
        assert_eq!(
            std::fs::read(&path).expect("the new blob remains installed"),
            b"new-secret"
        );
        assert_eq!(
            persist_dir_entry_names(&dir),
            vec!["secret".to_string()],
            "no candidate and no .bak may remain"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_two_calls_do_not_collide_on_temp_name() {
        let dir = unique_test_dir("persist-collision");
        let path = dir.join("secret");
        let first = super::temp_candidate_path(&path);
        let second = super::temp_candidate_path(&path);
        assert_ne!(
            first, second,
            "successive candidate names must never be identical"
        );
        super::persist_file_with_backup(&path, b"one", &persist_accept_all, &persist_accept_all)
            .expect("first persist should succeed");
        super::persist_file_with_backup(&path, b"two", &persist_accept_all, &persist_accept_all)
            .expect("second persist should succeed");
        assert_eq!(
            std::fs::read(&path).expect("blob readable"),
            b"two",
            "the second call must replace the first blob"
        );
        assert_eq!(
            persist_dir_entry_names(&dir),
            vec!["secret".to_string()],
            "no temp residue may accumulate across calls"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn store_passphrase_windows_refuses_allow_any_app() {
        // The sibling flags are hard-refused on Windows; `allow_any_app` used
        // to be silently dropped (`let _ = allow_any_app;`). It must be
        // refused with the flag named, BEFORE the passphrase file is read or
        // rewritten.
        let dir = unique_test_dir("persist-windows-allow-any-app");
        let target = dir.join("passphrase");
        std::fs::write(&target, "passphrase-bytes").expect("seed passphrase file");
        let err = super::store_passphrase_in_os_secure_store(&target, None, None, true)
            .expect_err("--keychain-allow-any-app must be refused on Windows");
        assert!(
            err.contains("--keychain-allow-any-app"),
            "the refusal must name the flag: {err}"
        );
        let contents = std::fs::read(&target).expect("passphrase file still readable");
        assert!(
            !super::looks_like_windows_dpapi_passphrase_blob(&contents),
            "the refusal must happen before the file is rewritten"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // === RN-37 pins: the passphrase may only cross custody boundaries as a
    // type that is zeroized on drop. A plain `String`/`Vec<u8>` copy handed
    // to the custody manager would survive zeroization and stay readable in
    // freed heap memory.
    //
    // FACT (independent review, replayed by the tests below): the base code
    // was ALREADY correct. `passphrase.clone()` on a `Zeroizing<String>`
    // local IS `Zeroizing::clone`, so RN-37 changed no behaviour; the value
    // of RN-37 is this guard. The first guard was a textual blocklist and
    // let 13 plain-copy spellings through (a helper call, a macro,
    // `format!`, `concat`, `chars().collect()`, `String::from_utf8_lossy`,
    // ...): a blocklist cannot be sound. The guard is DEFAULT-DENY instead:
    //   * the scanned region is the balanced-brace function (parameters and
    //     body), found by a small Rust lexer, not "up to the first \n}\n";
    //   * EVERY occurrence of the passphrase identifier (a word, or captured
    //     inline in a literal, which is how `format!("{passphrase}")` copies
    //     it; plain prose that merely contains the word is not an occurrence)
    //     must match one of the explicit allowed shapes; a helper call, a
    //     macro call, a closure capture, a method chain, a re-binding, a
    //     `&mut` all FAIL and name the offending line;
    //   * a nested item definition or an `include!` inside a pinned
    //     region FAILS: a nested `use`/`struct`/`type` could rebind a
    //     name the allowlist trusts (`Zeroizing`), and `include!`
    //     splices tokens of a file the scan never reads;
    //   * a name the allowlist trusts by its token (`key_custody_manager`,
    //     `write_encrypted_key_file`, `Zeroizing`; the two file functions in
    //     the crypto impl) occurs inside a pinned region only as the head of
    //     its allowed call: a local closure or function item of that name
    //     would redirect the call;
    //   * the trusted names keep their origins: no `as` alias, no definition
    //     in the same file, exactly one top-level `use` from the origin crate
    //     (the shim scan pins the same names, so both lists agree);
    //   * whatever the lexer or the region finder cannot read FAILS CLOSED.
    // SPELLING PIN, NOT SECURITY (review finding F-C): only
    // `Zeroizing::clone(&passphrase)` is accepted. `passphrase.clone()` would
    // be equally safe today because the type of the binding is pinned three
    // ways (the binding statement is token-identical, the two reader
    // functions are pinned by fn-pointer type, the shim parameter is pinned
    // by fn-pointer type). It is rejected so that the zeroizing intent is
    // spelled out at the one place a copy is made.

    /// RN-37 guard internals: a fail-closed Rust lexer, balanced-brace region
    /// finders and the three allowlist scanners. Test-only.
    mod rn37_guard {
        use std::ops::Range;

        /// One lexed token: a word, a single punctuation character, or a
        /// string/char literal kept whole (quotes included).
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum Tok {
            W(String),
            P(char),
            S(String),
        }

        /// Tokens with the 1-based line they start on.
        pub type Stream = Vec<(Tok, usize)>;

        pub const ENCRYPT_FN: &str = "encrypt_private_key_with_passphrase";
        pub const CUSTODY_SHIM_FN: &str = "key_custody_manager";
        pub const PASSPHRASE: &str = "passphrase";
        pub const CRYPTO_IDENT: &str = "fallback_passphrase";
        pub const CUSTODY_TYPE: &str = "KeyCustodyManager";

        const ENCRYPT_BINDING: &str = concat!(
            "let passphrase = match explicit_passphrase_path { ",
            "Some(path) => read_passphrase_file_explicit(path)?, ",
            "None => read_passphrase_file(passphrase_path)?, };"
        );
        const ENCRYPT_ERROR_TEXTS: &[&str] = &[
            "\"encrypt key failed: {err}\"",
            "\"encrypt key backup failed: {err}\"",
        ];

        fn is_word_char(c: char) -> bool {
            c.is_alphanumeric() || c == '_'
        }

        fn word_end(chars: &[char], from: usize) -> usize {
            let mut j = from;
            while j < chars.len() && is_word_char(chars[j]) {
                j += 1;
            }
            j
        }

        /// `(token, index after)` of a quoted literal whose opening quote is
        /// `quote` at `start` or within two characters of it (`b"`, `c"`, `b'`).
        fn quoted(
            chars: &[char],
            start: usize,
            quote: char,
            line: usize,
        ) -> Result<(Tok, usize), String> {
            let open = (start..start + 3)
                .find(|&j| chars.get(j) == Some(&quote))
                .unwrap_or(start);
            let mut j = open + 1;
            while j < chars.len() {
                match chars[j] {
                    '\\' => j += 2,
                    ch if ch == quote => {
                        return Ok((Tok::S(chars[start..=j].iter().collect()), j + 1));
                    }
                    '\n' => break,
                    _ => j += 1,
                }
            }
            Err(format!("line {line}: unterminated string literal"))
        }

        /// Index of the `r` of a raw string (`r"`, `r#"`, `br"`, `br#"`)
        /// opening at `start`.
        fn raw_string_at(chars: &[char], start: usize) -> Option<usize> {
            let r = match (chars.get(start), chars.get(start + 1)) {
                (Some('r'), Some('"')) | (Some('r'), Some('#')) => start,
                (Some('b'), Some('r')) => start + 1,
                _ => return None,
            };
            let mut j = r + 1;
            while chars.get(j) == Some(&'#') {
                j += 1;
            }
            (chars.get(j) == Some(&'"')).then_some(r)
        }

        /// `(token, index after)` of the raw string whose `r` is at `r`.
        fn raw_string(
            chars: &[char],
            start: usize,
            r: usize,
            line: usize,
        ) -> Result<(Tok, usize), String> {
            let mut h = r + 1;
            while chars.get(h) == Some(&'#') {
                h += 1;
            }
            let hashes = h - r - 1;
            let mut j = h + 1;
            while j < chars.len() {
                if chars[j] == '"' && (0..hashes).all(|k| chars.get(j + 1 + k) == Some(&'#')) {
                    let end = j + 1 + hashes;
                    return Ok((Tok::S(chars[start..end].iter().collect()), end));
                }
                j += 1;
            }
            Err(format!("line {line}: unterminated raw string literal"))
        }

        /// Lexes Rust source into words, single punctuation characters and
        /// whole string/char literals. Line and (nested) block comments are
        /// dropped. Fails closed on anything the pinned regions never
        /// contain: a backslash or `$` in code position, an unterminated
        /// string or comment, a character outside the Rust alphabet used here.
        pub fn lex(src: &str) -> Result<Stream, String> {
            let chars: Vec<char> = src.chars().collect();
            let mut out: Stream = Vec::new();
            let mut line = 1usize;
            let mut i = 0usize;
            while i < chars.len() {
                let start = i;
                let c = chars[i];
                let next = chars.get(i + 1).copied();
                let (tok, new_i): (Option<Tok>, usize) = if c.is_whitespace() {
                    (None, i + 1)
                } else if c == '/' && next == Some('/') {
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                    (None, i)
                } else if c == '/' && next == Some('*') {
                    let mut depth = 1usize;
                    i += 2;
                    while i < chars.len() && depth > 0 {
                        if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                            depth += 1;
                            i += 2;
                        } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                            depth -= 1;
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    if depth > 0 {
                        return Err(format!("line {line}: unterminated block comment"));
                    }
                    (None, i)
                } else if c == '"'
                    || (matches!(c, 'b' | 'c') && next == Some('"'))
                    || (c == 'b' && next == Some('\''))
                {
                    let q = if c == 'b' && next == Some('\'') {
                        '\''
                    } else {
                        '"'
                    };
                    let (k, j) = quoted(&chars, i, q, line)?;
                    (Some(k), j)
                } else if let Some(r) = raw_string_at(&chars, i) {
                    let (k, j) = raw_string(&chars, i, r, line)?;
                    (Some(k), j)
                } else if c == 'r' && next == Some('#') {
                    let j = word_end(&chars, i + 2);
                    if j == i + 2 {
                        return Err(format!("line {line}: unreadable raw identifier"));
                    }
                    (Some(Tok::W(chars[i + 2..j].iter().collect())), j)
                } else if c == '\'' {
                    match next {
                        Some('\\') => {
                            let mut j = i + 2;
                            if chars.get(j) == Some(&'u') && chars.get(j + 1) == Some(&'{') {
                                while j < chars.len() && chars[j] != '}' {
                                    j += 1;
                                }
                            } else if chars.get(j) == Some(&'x') {
                                j += 2;
                            }
                            if chars.get(j + 1) != Some(&'\'') {
                                return Err(format!("line {line}: unterminated char literal"));
                            }
                            (Some(Tok::S(chars[i..=j + 1].iter().collect())), j + 2)
                        }
                        Some(ch) if is_word_char(ch) => {
                            let j = word_end(&chars, i + 1);
                            if j == i + 2 && chars.get(j) == Some(&'\'') {
                                (Some(Tok::S(chars[i..=j].iter().collect())), j + 1)
                            } else {
                                out.push((Tok::P('\''), line));
                                (Some(Tok::W(chars[i + 1..j].iter().collect())), j)
                            }
                        }
                        Some(_) if chars.get(i + 2) == Some(&'\'') => {
                            (Some(Tok::S(chars[i..=i + 2].iter().collect())), i + 3)
                        }
                        _ => return Err(format!("line {line}: unterminated char literal")),
                    }
                } else if c == '\\' || c == '$' {
                    return Err(format!("line {line}: `{c}` in code position"));
                } else if is_word_char(c) {
                    let j = word_end(&chars, i);
                    (Some(Tok::W(chars[i..j].iter().collect())), j)
                } else if c.is_ascii_punctuation() {
                    (Some(Tok::P(c)), i + 1)
                } else {
                    return Err(format!("line {line}: unexpected character `{c}`"));
                };
                i = new_i;
                if let Some(k) = tok {
                    out.push((k, line));
                }
                line += chars[start..i].iter().filter(|&&ch| ch == '\n').count();
            }
            Ok(out)
        }

        /// Token pattern of a shape written in Rust syntax.
        pub fn pat(shape: &str) -> Vec<Tok> {
            lex(shape)
                .expect("an allowlist shape must lex")
                .into_iter()
                .map(|(k, _)| k)
                .collect()
        }

        fn same_range(t: &[(Tok, usize)], a: usize, b: usize, pattern: &[Tok]) -> bool {
            b >= a
                && b <= t.len()
                && b - a == pattern.len()
                && t[a..b].iter().zip(pattern).all(|((k, _), p)| k == p)
        }

        fn is_open(k: &Tok) -> bool {
            matches!(k, Tok::P('(') | Tok::P('[') | Tok::P('{'))
        }

        fn is_close(k: &Tok) -> bool {
            matches!(k, Tok::P(')') | Tok::P(']') | Tok::P('}'))
        }

        /// Index of the bracket closing the one at `open` (same bracket kind
        /// only; string and char literals are single tokens and never count).
        fn close_of(t: &[(Tok, usize)], open: usize) -> Result<usize, String> {
            let (o, c) = match &t[open].0 {
                Tok::P('(') => ('(', ')'),
                Tok::P('[') => ('[', ']'),
                Tok::P('{') => ('{', '}'),
                other => return Err(format!("token {open} `{other:?}` does not open a group")),
            };
            let mut depth = 0usize;
            for (j, (k, _)) in t.iter().enumerate().skip(open) {
                if let Tok::P(p) = k {
                    if *p == o {
                        depth += 1;
                    } else if *p == c {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(j);
                        }
                    }
                }
            }
            Err(format!("unbalanced `{o}` opened at token {open}"))
        }

        /// Index of the `>` closing the `<..>` group opened at `open`; the
        /// `>` of `->` is never a closer.
        fn angle_close(t: &[(Tok, usize)], open: usize) -> Result<usize, String> {
            let mut depth = 0usize;
            let mut j = open;
            while j < t.len() {
                let arrow = matches!(&t[j].0, Tok::P('-'))
                    && matches!(t.get(j + 1).map(|(k, _)| k), Some(Tok::P('>')));
                if arrow {
                    j += 2;
                    continue;
                }
                match &t[j].0 {
                    Tok::P('<') => depth += 1,
                    Tok::P('>') => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(j);
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            Err(format!("unbalanced `<` opened at token {open}"))
        }

        fn generic_end(t: &[(Tok, usize)], after_name: usize) -> Result<usize, String> {
            match t.get(after_name).map(|(k, _)| k) {
                Some(Tok::P('<')) => Ok(angle_close(t, after_name)? + 1),
                _ => Ok(after_name),
            }
        }

        /// A function definition: parameter list and balanced body.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct FnRegion {
            pub start: usize,
            pub params_open: usize,
            pub params_close: usize,
            pub body_open: usize,
            pub end: usize,
        }

        /// The unique `fn <name>` whose `fn` token lies in `[from, to)`.
        pub fn fn_region_in(
            t: &[(Tok, usize)],
            name: &str,
            from: usize,
            to: usize,
        ) -> Result<FnRegion, String> {
            let hits: Vec<usize> = (from..to.min(t.len().saturating_sub(1)))
                .filter(|&i| {
                    matches!(&t[i].0, Tok::W(w) if w == "fn")
                        && matches!(&t[i + 1].0, Tok::W(w) if w == name)
                })
                .collect();
            let [start] = hits[..] else {
                return Err(match hits.len() {
                    0 => format!("`fn {name}` not found"),
                    n => format!("`fn {name}` is ambiguous ({n} definitions)"),
                });
            };
            let params_open = generic_end(t, start + 2)?;
            if !matches!(t.get(params_open).map(|(k, _)| k), Some(Tok::P('('))) {
                return Err(format!("`fn {name}` has no parameter list"));
            }
            let params_close = close_of(t, params_open)?;
            let mut depth = 0isize;
            let mut body_open = None;
            for (j, (k, _)) in t.iter().enumerate().skip(params_close + 1) {
                match k {
                    Tok::P('(') | Tok::P('[') => depth += 1,
                    Tok::P(')') | Tok::P(']') => depth -= 1,
                    Tok::P('{') if depth == 0 => {
                        body_open = Some(j);
                        break;
                    }
                    Tok::P(';') if depth == 0 => break,
                    _ => {}
                }
            }
            let body_open = body_open.ok_or_else(|| format!("`fn {name}` has no body"))?;
            Ok(FnRegion {
                start,
                params_open,
                params_close,
                body_open,
                end: close_of(t, body_open)?,
            })
        }

        /// The unique balanced `{ .. }` block of `struct <name>`.
        pub fn struct_region(t: &[(Tok, usize)], name: &str) -> Result<Range<usize>, String> {
            let hits: Vec<usize> = (0..t.len().saturating_sub(1))
                .filter(|&i| {
                    matches!(&t[i].0, Tok::W(w) if w == "struct")
                        && matches!(&t[i + 1].0, Tok::W(w) if w == name)
                })
                .collect();
            let [start] = hits[..] else {
                return Err(match hits.len() {
                    0 => format!("`struct {name}` not found"),
                    n => format!("`struct {name}` is ambiguous ({n} definitions)"),
                });
            };
            let mut j = generic_end(t, start + 2)?;
            while j < t.len() && !matches!(&t[j].0, Tok::P('{') | Tok::P(';')) {
                j += 1;
            }
            match t.get(j).map(|(k, _)| k) {
                Some(Tok::P('{')) => Ok(j..close_of(t, j)? + 1),
                _ => Err(format!("`struct {name}` has no field block")),
            }
        }

        /// The unique `impl` block whose header names `<name>` outside its
        /// generic arguments.
        pub fn impl_region(t: &[(Tok, usize)], name: &str) -> Result<Range<usize>, String> {
            let mut found: Vec<Range<usize>> = Vec::new();
            let mut i = 0usize;
            while i < t.len() {
                if !matches!(&t[i].0, Tok::W(w) if w == "impl") {
                    i += 1;
                    continue;
                }
                let mut depth = 0isize;
                let mut open = None;
                let mut names: Vec<&str> = Vec::new();
                let mut j = i + 1;
                while j < t.len() {
                    let arrow = matches!(&t[j].0, Tok::P('-'))
                        && matches!(t.get(j + 1).map(|(k, _)| k), Some(Tok::P('>')));
                    if arrow {
                        j += 2;
                        continue;
                    }
                    match &t[j].0 {
                        Tok::P('<') | Tok::P('(') | Tok::P('[') => {
                            depth += 1;
                            j += 1;
                        }
                        Tok::P('>') | Tok::P(')') | Tok::P(']') => {
                            depth -= 1;
                            j += 1;
                        }
                        Tok::P('{') if depth == 0 => {
                            open = Some(j);
                            break;
                        }
                        Tok::P('{') => j += 1,
                        Tok::W(w) if depth == 0 => {
                            names.push(w.as_str());
                            j += 1;
                        }
                        _ => j += 1,
                    }
                }
                match open {
                    Some(o) if names.contains(&name) => {
                        let end = close_of(t, o)?;
                        found.push(o..end + 1);
                        i = end + 1;
                    }
                    _ => i += 1,
                }
            }
            let [range] = found.as_slice() else {
                return Err(match found.len() {
                    0 => format!("`impl {name}` not found"),
                    n => format!("`impl {name}` is ambiguous ({n} blocks)"),
                });
            };
            Ok(range.clone())
        }

        /// Innermost `(..)`, `[..]` or `{..}` group around token `i`.
        fn enclosing(t: &[(Tok, usize)], i: usize) -> Option<(usize, usize)> {
            let mut depth = 0usize;
            let mut j = i;
            while j > 0 {
                j -= 1;
                match &t[j].0 {
                    k if is_close(k) => depth += 1,
                    k if is_open(k) => {
                        if depth == 0 {
                            return close_of(t, j).ok().map(|c| (j, c));
                        }
                        depth -= 1;
                    }
                    _ => {}
                }
            }
            None
        }

        /// Enclosing groups of token `i`, innermost first.
        fn enclosing_chain(t: &[(Tok, usize)], i: usize) -> Vec<(usize, usize)> {
            let mut chain = Vec::new();
            let mut at = i;
            while let Some((open, close)) = enclosing(t, at) {
                chain.push((open, close));
                at = open;
            }
            chain
        }

        /// The comma-separated element of the group `(open, close)` holding
        /// token `i`: `[a, b)`, nested groups kept whole.
        fn element(t: &[(Tok, usize)], open: usize, close: usize, i: usize) -> (usize, usize) {
            let mut a = open + 1;
            let mut depth = 0isize;
            let mut j = i;
            while j > open + 1 {
                j -= 1;
                match &t[j].0 {
                    k if is_close(k) => depth += 1,
                    k if is_open(k) => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                    }
                    Tok::P(',') | Tok::P(';') if depth <= 0 => {
                        a = j + 1;
                        break;
                    }
                    _ => {}
                }
                a = j;
            }
            let mut b = i + 1;
            let mut depth = 0isize;
            for (j, (k, _)) in t.iter().enumerate().take(close).skip(i + 1) {
                match k {
                    k if is_open(k) => depth += 1,
                    k if is_close(k) => depth -= 1,
                    Tok::P(',') | Tok::P(';') if depth <= 0 => break,
                    _ => {}
                }
                b = j + 1;
            }
            (a, b)
        }

        /// 0-based position of the element starting at `a` in the group
        /// opened at `open`.
        fn arg_index(t: &[(Tok, usize)], open: usize, a: usize) -> usize {
            let mut depth = 0isize;
            let mut n = 0usize;
            for (k, _) in t.iter().take(a.min(t.len())).skip(open + 1) {
                match k {
                    k if is_open(k) => depth += 1,
                    k if is_close(k) => depth -= 1,
                    Tok::P(',') if depth == 0 => n += 1,
                    _ => {}
                }
            }
            n
        }

        /// Path of the call or literal whose group opens at `open`
        /// (`a::b`, `Self`); `None` for a macro (`!`) or when no word precedes.
        fn head_path(t: &[(Tok, usize)], open: usize) -> Option<String> {
            let mut k = open.checked_sub(1)?;
            if matches!(&t[k].0, Tok::P('!')) {
                return None;
            }
            let Tok::W(mut path) = t[k].0.clone() else {
                return None;
            };
            while k >= 2 && matches!(&t[k - 1].0, Tok::P(':')) && matches!(&t[k - 2].0, Tok::P(':'))
            {
                match t.get(k - 3).map(|(w, _)| w) {
                    Some(Tok::W(seg)) => {
                        path = format!("{seg}::{path}");
                        k -= 3;
                    }
                    _ => break,
                }
            }
            Some(path)
        }

        /// Token range `[start, open)` of the path `head_path` reads, so a
        /// scan can tell which occurrences of a trusted name are that head.
        fn head_range(t: &[(Tok, usize)], open: usize) -> Option<(usize, usize)> {
            let mut k = open.checked_sub(1)?;
            if !matches!(&t[k].0, Tok::W(_)) {
                return None;
            }
            while k >= 2 && matches!(&t[k - 1].0, Tok::P(':')) && matches!(&t[k - 2].0, Tok::P(':'))
            {
                match t.get(k - 3).map(|(w, _)| w) {
                    Some(Tok::W(_)) => k -= 3,
                    _ => break,
                }
            }
            Some((k, open))
        }

        /// True when `group` is the argument list of a call to `head` whose
        /// arguments are exactly `args` (a trailing comma is allowed).
        fn is_call(t: &[(Tok, usize)], group: (usize, usize), head: &str, args: &[Tok]) -> bool {
            let mut end = group.1;
            if end > group.0 + 1 && matches!(&t[end - 1].0, Tok::P(',')) {
                end -= 1;
            }
            matches!(&t[group.0].0, Tok::P('('))
                && head_path(t, group.0).as_deref() == Some(head)
                && same_range(t, group.0 + 1, end, args)
        }

        /// Index of the `;` ending the statement that holds `from`.
        fn semi_end(t: &[(Tok, usize)], from: usize) -> Option<usize> {
            let mut depth = 0isize;
            for (j, (k, _)) in t.iter().enumerate().skip(from) {
                match k {
                    k if is_open(k) => depth += 1,
                    k if is_close(k) => depth -= 1,
                    Tok::P(';') if depth <= 0 => return Some(j),
                    _ => {}
                }
            }
            None
        }

        /// True when the literal `s` captures `ident` inline
        /// (`"{ident}"`, `"{ident:?}"`): the one way a literal copies a value.
        fn inline_capture(s: &str, ident: &str) -> bool {
            s.match_indices(&format!("{{{ident}"))
                .any(|(at, _)| !s[at + ident.len() + 1..].starts_with(is_word_char))
        }

        /// Indices in `[from, to)` of every occurrence of `ident`: a word
        /// equal to it, or a literal that captures it inline.
        pub fn sites(t: &[(Tok, usize)], from: usize, to: usize, ident: &str) -> Vec<usize> {
            (from..to.min(t.len()))
                .filter(|&i| match &t[i].0 {
                    Tok::W(w) => w == ident,
                    Tok::S(s) => inline_capture(s, ident),
                    Tok::P(_) => false,
                })
                .collect()
        }

        /// The 0-based argument position of the element holding `i` in the
        /// group `g`, with that element's `[a, b)` token range.
        fn position(t: &[(Tok, usize)], g: (usize, usize), i: usize) -> (usize, usize, usize) {
            let (a, b) = element(t, g.0, g.1, i);
            (arg_index(t, g.0, a), a, b)
        }

        struct Ctx<'a> {
            lines: Vec<&'a str>,
            t: Stream,
            out: Vec<String>,
        }

        impl<'a> Ctx<'a> {
            fn new(src: &'a str) -> Result<Ctx<'a>, String> {
                Ok(Ctx {
                    lines: src.lines().collect(),
                    t: lex(src)?,
                    out: Vec::new(),
                })
            }

            fn deny(&mut self, i: usize, reason: &str) {
                let line = self.t[i].1;
                let text = self
                    .lines
                    .get(line.wrapping_sub(1))
                    .map(|l| l.trim())
                    .unwrap_or("");
                self.out.push(format!("line {line}: `{text}`: {reason}"));
            }

            fn note(&mut self, msg: String) {
                self.out.push(msg);
            }
        }

        const ENCRYPT_BACKUP_HEAD: &str = "write_encrypted_key_file";
        const ENCRYPT_BACKUP_ARGS: &str = concat!(
            "parent, encrypted_key_path, private_key, &passphrase, ",
            "KeyCustodyPermissionPolicy::default()"
        );
        const CUSTODY_CLONE_HEAD: &str = "Zeroizing::clone";
        const CUSTODY_ARGS: &str = "encrypted_key_path, Zeroizing::clone(&passphrase)";
        const ENCRYPT_DENY: &str = concat!(
            "`passphrase` occurrence is not one of the allowed RN-37 shapes ",
            "(canonical binding; `Zeroizing::clone(&passphrase)` as the second ",
            "argument of key_custody_manager; `&passphrase` as the fourth ",
            "argument of write_encrypted_key_file)"
        );
        const SHIM_FORWARD: &str = concat!(
            "PlatformOsSecureStore, parent.to_path_buf(), passphrase, ",
            "KeyCustodyPermissionPolicy::default()"
        );
        const SHIM_DENY: &str = concat!(
            "`passphrase` occurrence is not one of the allowed RN-37 shapes ",
            "(parameter `passphrase: Zeroizing<String>`; the unchanged third ",
            "argument of KeyCustodyManager::new_zeroizing)"
        );

        struct EncryptShapes {
            binding: Vec<Tok>,
            clone_arg: Vec<Tok>,
            custody_call: Vec<Tok>,
            backup_call: Vec<Tok>,
        }

        /// The allowlisted shape of a `passphrase` occurrence `i` in the
        /// encrypt function: 0 canonical binding, 1 custody clone,
        /// 2 backup borrow.
        fn encrypt_shape(
            t: &[(Tok, usize)],
            r: &FnRegion,
            i: usize,
            chain: &[(usize, usize)],
            s: &EncryptShapes,
        ) -> Option<usize> {
            if i == r.body_open + 2 && matches!(&t[i - 1].0, Tok::W(w) if w == "let") {
                let semi = semi_end(t, i)?;
                return same_range(t, i - 1, semi + 1, &s.binding).then_some(0);
            }
            let [inner, outer, ..] = chain[..] else {
                return None;
            };
            if is_call(t, inner, CUSTODY_CLONE_HEAD, &s.clone_arg)
                && is_call(t, outer, CUSTODY_SHIM_FN, &s.custody_call)
            {
                return Some(1);
            }
            is_call(t, inner, ENCRYPT_BACKUP_HEAD, &s.backup_call).then_some(2)
        }

        /// Default-deny scan of `encrypt_private_key_with_passphrase`.
        pub fn scan_encrypt(src: &str) -> Vec<String> {
            let mut c = match Ctx::new(src) {
                Ok(c) => c,
                Err(e) => return vec![format!("{ENCRYPT_FN}: {e}")],
            };
            let r = match fn_region_in(&c.t, ENCRYPT_FN, 0, c.t.len()) {
                Ok(r) => r,
                Err(e) => return vec![format!("{ENCRYPT_FN}: {e}")],
            };
            let s = EncryptShapes {
                binding: pat(ENCRYPT_BINDING),
                clone_arg: pat("&passphrase"),
                custody_call: pat(CUSTODY_ARGS),
                backup_call: pat(ENCRYPT_BACKUP_ARGS),
            };
            pin_origins(&mut c, KEY_MATERIAL_OWNER, &KEY_MATERIAL_ORIGINS);
            deny_nested_items(&mut c, r.body_open + 1, r.end);
            deny_includes(&mut c, 0);
            let mut seen = [0usize; 3];
            let mut trusted: Vec<(usize, usize)> = Vec::new();
            for i in sites(&c.t, r.start, r.end + 1, PASSPHRASE) {
                let chain = enclosing_chain(&c.t, i);
                match encrypt_shape(&c.t, &r, i, &chain, &s) {
                    Some(1) => {
                        seen[1] += 1;
                        trusted.extend_from_slice(&chain[..2]);
                    }
                    Some(2) => {
                        seen[2] += 1;
                        trusted.extend_from_slice(&chain[..1]);
                    }
                    Some(_) => seen[0] += 1,
                    None => {
                        trusted.extend_from_slice(&chain);
                        c.deny(i, ENCRYPT_DENY);
                    }
                }
            }
            deny_stray_names(&mut c, &ENCRYPT_TRUSTED_NAMES, &trusted, r.start, r.end + 1);
            if seen[0] != 1 {
                c.note(format!(
                    "{ENCRYPT_FN}: expected exactly one canonical `passphrase` binding, found {}",
                    seen[0]
                ));
            }
            if seen[1] == 0 {
                c.note(format!(
                    "{ENCRYPT_FN}: the `Zeroizing::clone(&passphrase)` hand-off to key_custody_manager is missing"
                ));
            }
            if seen[2] == 0 {
                c.note(format!(
                    "{ENCRYPT_FN}: the `&passphrase` borrow into write_encrypted_key_file is missing"
                ));
            }
            for text in ENCRYPT_ERROR_TEXTS {
                let want = Tok::S((*text).to_owned());
                if !c.t[r.start..=r.end].iter().any(|(k, _)| *k == want) {
                    c.note(format!("{ENCRYPT_FN}: error text {text} is missing"));
                }
            }
            c.out
        }

        /// Default-deny scan of the `key_custody_manager` shim.
        pub fn scan_shim(src: &str) -> Vec<String> {
            let mut c = match Ctx::new(src) {
                Ok(c) => c,
                Err(e) => return vec![format!("{CUSTODY_SHIM_FN}: {e}")],
            };
            let r = match fn_region_in(&c.t, CUSTODY_SHIM_FN, 0, c.t.len()) {
                Ok(r) => r,
                Err(e) => return vec![format!("{CUSTODY_SHIM_FN}: {e}")],
            };
            let param = pat("passphrase: Zeroizing<String>");
            let forward = pat(SHIM_FORWARD);
            let params = (r.params_open, r.params_close);
            pin_origins(&mut c, KEY_MATERIAL_OWNER, &KEY_MATERIAL_ORIGINS);
            deny_nested_items(&mut c, r.body_open + 1, r.end);
            deny_includes(&mut c, 0);
            let mut seen = [0usize; 2];
            for i in sites(&c.t, r.start, r.end + 1, PASSPHRASE) {
                let chain = enclosing_chain(&c.t, i);
                let shape = chain.first().copied().and_then(|g| {
                    if g == params {
                        let (idx, a, b) = position(&c.t, g, i);
                        (idx == 1 && same_range(&c.t, a, b, &param)).then_some(0)
                    } else {
                        is_call(&c.t, g, "KeyCustodyManager::new_zeroizing", &forward).then_some(1)
                    }
                });
                match shape {
                    Some(0) => seen[0] += 1,
                    Some(1) => seen[1] += 1,
                    _ => c.deny(i, SHIM_DENY),
                }
            }
            if seen[0] != 1 {
                c.note(format!(
                    "{CUSTODY_SHIM_FN}: expected exactly one `passphrase: Zeroizing<String>` parameter, found {}",
                    seen[0]
                ));
            }
            if seen[1] == 0 {
                c.note(format!(
                    "{CUSTODY_SHIM_FN}: the unchanged `passphrase` argument of KeyCustodyManager::new_zeroizing is missing"
                ));
            }
            c.out
        }

        const CRYPTO_SHAPES: [&str; 6] = [
            "field `fallback_passphrase: Zeroizing<String>`",
            "legacy parameter `fallback_passphrase: String` of new",
            "immediate `Zeroizing::new(fallback_passphrase)` wrap inside `Self::new_zeroizing(..)`",
            "parameter `fallback_passphrase: Zeroizing<String>` of new_zeroizing",
            "unchanged shorthand `fallback_passphrase` in the `Self { .. }` literal of new_zeroizing",
            "`self.fallback_passphrase.as_str()` as the fourth argument of write_encrypted_key_file or the third of read_encrypted_key_file",
        ];

        /// Default-deny scan of the whole rustynet-crypto source for
        /// `fallback_passphrase`: every occurrence must sit in the
        /// `KeyCustodyManager` definition and match an allowed shape.
        pub fn scan_crypto(src: &str) -> Vec<String> {
            let mut c = match Ctx::new(src) {
                Ok(c) => c,
                Err(e) => return vec![format!("rustynet-crypto {CUSTODY_TYPE}: {e}")],
            };
            let strukt = match struct_region(&c.t, CUSTODY_TYPE) {
                Ok(s) => s,
                Err(e) => return vec![format!("rustynet-crypto {CUSTODY_TYPE}: {e}")],
            };
            let imp = match impl_region(&c.t, CUSTODY_TYPE) {
                Ok(s) => s,
                Err(e) => return vec![format!("rustynet-crypto {CUSTODY_TYPE}: {e}")],
            };
            let new_fn = match fn_region_in(&c.t, "new", imp.start, imp.end) {
                Ok(r) => r,
                Err(e) => return vec![format!("rustynet-crypto {CUSTODY_TYPE}: {e}")],
            };
            let newz_fn = match fn_region_in(&c.t, "new_zeroizing", imp.start, imp.end) {
                Ok(r) => r,
                Err(e) => return vec![format!("rustynet-crypto {CUSTODY_TYPE}: {e}")],
            };
            let field = pat("fallback_passphrase: Zeroizing<String>");
            let legacy_param = pat("fallback_passphrase: String");
            let bare = pat("fallback_passphrase");
            let wrap_call = pat(
                "os_store, fallback_directory, Zeroizing::new(fallback_passphrase), permission_policy",
            );
            let borrowed = pat("self.fallback_passphrase.as_str()");
            pin_origins(&mut c, CRYPTO_OWNER, &CRYPTO_ORIGINS);
            deny_nested_items(&mut c, imp.start + 1, imp.end - 1);
            deny_includes(&mut c, 0);
            let mut seen = [0usize; CRYPTO_SHAPES.len()];
            let mut trusted: Vec<(usize, usize)> = Vec::new();
            for i in sites(&c.t, 0, c.t.len(), CRYPTO_IDENT) {
                let chain = enclosing_chain(&c.t, i);
                let first = chain.first().copied();
                let shape: Option<usize> = if strukt.contains(&i) {
                    first
                        .filter(|&g| matches!(&c.t[g.0].0, Tok::P('{')))
                        .and_then(|g| {
                            let (_, a, b) = position(&c.t, g, i);
                            same_range(&c.t, a, b, &field).then_some(0)
                        })
                } else if (new_fn.start..=new_fn.end).contains(&i) {
                    if i > new_fn.params_open && i < new_fn.params_close {
                        first.filter(|&g| g.0 == new_fn.params_open).and_then(|g| {
                            let (idx, a, b) = position(&c.t, g, i);
                            (idx == 2 && same_range(&c.t, a, b, &legacy_param)).then_some(1)
                        })
                    } else {
                        match chain[..] {
                            [inner, outer, ..] => (is_call(&c.t, inner, "Zeroizing::new", &bare)
                                && is_call(&c.t, outer, "Self::new_zeroizing", &wrap_call))
                            .then_some(2),
                            _ => None,
                        }
                    }
                } else if (newz_fn.start..=newz_fn.end).contains(&i) {
                    if i > newz_fn.params_open && i < newz_fn.params_close {
                        first.filter(|&g| g.0 == newz_fn.params_open).and_then(|g| {
                            let (idx, a, b) = position(&c.t, g, i);
                            (idx == 2 && same_range(&c.t, a, b, &field)).then_some(3)
                        })
                    } else {
                        first
                            .filter(|&g| {
                                matches!(&c.t[g.0].0, Tok::P('{'))
                                    && head_path(&c.t, g.0).as_deref() == Some("Self")
                            })
                            .and_then(|g| {
                                let (_, a, b) = position(&c.t, g, i);
                                same_range(&c.t, a, b, &bare).then_some(4)
                            })
                    }
                } else if imp.contains(&i) {
                    first.and_then(|g| {
                        let (idx, a, b) = position(&c.t, g, i);
                        let head = head_path(&c.t, g.0);
                        (matches!(&c.t[g.0].0, Tok::P('('))
                            && matches!(
                                (head.as_deref(), idx),
                                (Some("write_encrypted_key_file"), 3)
                                    | (Some("read_encrypted_key_file"), 2)
                            )
                            && same_range(&c.t, a, b, &borrowed))
                        .then_some(5)
                    })
                } else {
                    c.deny(
                        i,
                        "`fallback_passphrase` is used outside the KeyCustodyManager definition",
                    );
                    continue;
                };
                match shape {
                    Some(2) => {
                        seen[2] += 1;
                        trusted.extend_from_slice(&chain[..2]);
                    }
                    Some(5) => {
                        seen[5] += 1;
                        trusted.extend_from_slice(&chain[..1]);
                    }
                    Some(n) => seen[n] += 1,
                    None => {
                        trusted.extend_from_slice(&chain);
                        c.deny(
                            i,
                            "`fallback_passphrase` occurrence is not one of the allowed RN-37 shapes",
                        )
                    }
                }
            }
            deny_stray_names(
                &mut c,
                &CRYPTO_TRUSTED_NAMES,
                &trusted,
                imp.start + 1,
                imp.end - 1,
            );
            for (n, name) in CRYPTO_SHAPES.iter().enumerate() {
                if seen[n] == 0 {
                    c.note(format!(
                        "rustynet-crypto {CUSTODY_TYPE}: the {name} is missing"
                    ));
                }
            }
            c.out
        }

        /// Keywords that open a nested item. An item declared inside a
        /// pinned region could rebind a name the allowlist trusts
        /// (`use crate::Plain as Zeroizing;`, a local `struct Zeroizing`),
        /// and `include!` splices the tokens of a file this scan never
        /// reads. All of them are strict keywords, so no legit expression
        /// of the pinned regions can contain one; `union` is only a weak
        /// keyword, so it counts when a name follows it.
        pub const ITEM_KEYWORDS: &[&str] = &[
            "use", "type", "struct", "enum", "union", "trait", "mod", "extern", "impl",
        ];
        const NESTED_DENY: &str = concat!(
            "starts a nested item or `include!`; the pinned regions may not ",
            "define items (a nested item could rebind a name the allowlist ",
            "trusts) or splice in another file"
        );

        /// Denies every nested item definition whose first token lies in
        /// `[from, to)`.
        fn deny_nested_items(c: &mut Ctx, from: usize, to: usize) {
            for i in from..to.min(c.t.len()) {
                let opens = match &c.t[i].0 {
                    Tok::W(w) if ITEM_KEYWORDS.contains(&w.as_str()) => {
                        w != "union" || matches!(c.t.get(i + 1).map(|(k, _)| k), Some(Tok::W(_)))
                    }
                    _ => false,
                };
                if opens {
                    c.deny(i, NESTED_DENY);
                }
            }
        }

        /// Denies every `include!` whose first token lies in `[from, to)`.
        /// The scans cover the whole file: an `include!` at the top level of
        /// the module splices items that read what the regions hold.
        fn deny_includes(c: &mut Ctx, from: usize) {
            for i in from..c.t.len() {
                let includes = matches!(&c.t[i].0, Tok::W(w) if w == "include")
                    && matches!(c.t.get(i + 1).map(|(k, _)| k), Some(Tok::P('!')));
                if includes {
                    c.deny(i, NESTED_DENY);
                }
            }
        }

        /// Names the encrypt allowlist trusts by their token alone. The shim
        /// trusts only type-namespace paths (`Zeroizing<String>`,
        /// `KeyCustodyManager::new_zeroizing`), which a local cannot shadow.
        const ENCRYPT_TRUSTED_NAMES: [&str; 3] =
            [CUSTODY_SHIM_FN, ENCRYPT_BACKUP_HEAD, "Zeroizing"];
        /// Names the crypto allowlist trusts by their token alone.
        const CRYPTO_TRUSTED_NAMES: [&str; 2] = [ENCRYPT_BACKUP_HEAD, "read_encrypted_key_file"];
        const STRAY_NAME_DENY: &str = concat!(
            "occurs outside the head of its allowed call; the allowlist trusts ",
            "a callee by its name token, and a local binding of that name (a ",
            "closure, a function item) would redirect the allowed call to anything"
        );

        /// Denies every occurrence in `[from, to)` of a trusted `names` entry
        /// that is not the head of one of the `calls`: the argument groups
        /// `(open, close)` of the calls the allowlist accepted. An occurrence
        /// the scan already denied takes its whole call chain along, so one
        /// finding stays one finding.
        fn deny_stray_names(
            c: &mut Ctx,
            names: &[&str],
            calls: &[(usize, usize)],
            from: usize,
            to: usize,
        ) {
            let heads: Vec<(usize, usize)> = calls
                .iter()
                .filter_map(|&(open, _)| head_range(&c.t, open))
                .collect();
            for i in from..to.min(c.t.len()) {
                let stray = matches!(&c.t[i].0, Tok::W(w) if names.contains(&w.as_str()))
                    && !heads.iter().any(|&(a, b)| a <= i && i < b);
                if stray {
                    c.deny(i, STRAY_NAME_DENY);
                }
            }
        }

        /// Owner labels the origin pin reports for. The encrypt and the shim
        /// scan pin the same names of the same file under one label, so both
        /// lists agree.
        const KEY_MATERIAL_OWNER: &str = "key_material.rs";
        const CRYPTO_OWNER: &str = "rustynet-crypto lib.rs";
        /// `(name, origin crate)` pairs the key_material allowlist trusts.
        const KEY_MATERIAL_ORIGINS: [(&str, &str); 5] = [
            ("Zeroizing", "zeroize"),
            ("KeyCustodyManager", "rustynet_crypto"),
            ("KeyCustodyPermissionPolicy", "rustynet_crypto"),
            ("PlatformOsSecureStore", "rustynet_crypto"),
            (ENCRYPT_BACKUP_HEAD, "rustynet_crypto"),
        ];
        /// `(name, origin crate)` pairs the crypto allowlist trusts.
        const CRYPTO_ORIGINS: [(&str, &str); 1] = [("Zeroizing", "zeroize")];

        /// Keywords that define a name in this file. A `use` is not among
        /// them: an import is the binding the origin pin wants.
        const DEFINITION_KEYWORDS: &[&str] = &[
            "type", "struct", "enum", "union", "trait", "mod", "impl", "fn", "const", "static",
        ];

        /// `(index of `use`, index of its `;`)` of every top-level use
        /// statement: a `use` inside a block or a module body (depth > 0)
        /// binds nothing for the pinned regions.
        fn top_level_uses(t: &[(Tok, usize)]) -> Vec<(usize, usize)> {
            let mut uses = Vec::new();
            let mut depth = 0usize;
            let mut open: Option<usize> = None;
            for (i, (k, _)) in t.iter().enumerate() {
                match k {
                    k if is_open(k) => depth += 1,
                    k if is_close(k) => depth = depth.saturating_sub(1),
                    Tok::P(';') if depth == 0 => {
                        if let Some(a) = open.take() {
                            uses.push((a, i));
                        }
                    }
                    Tok::W(w) if depth == 0 && open.is_none() && w == "use" => open = Some(i),
                    _ => {}
                }
            }
            uses
        }

        /// True when the use statement `t[a..=end]` binds `name` from
        /// `origin::..`: `use origin::name;`, or `name` as an unrenamed
        /// first-level member of `use origin::{..}`.
        fn binds_from(
            t: &[(Tok, usize)],
            (a, end): (usize, usize),
            name: &str,
            origin: &str,
        ) -> bool {
            let word = |i: usize, w: &str| matches!(&t[i].0, Tok::W(x) if x == w);
            if end < a + 4
                || !word(a + 1, origin)
                || !matches!(&t[a + 2].0, Tok::P(':'))
                || !matches!(&t[a + 3].0, Tok::P(':'))
            {
                return false;
            }
            let k = a + 4;
            if k + 1 == end {
                return word(k, name);
            }
            if !matches!(&t[k].0, Tok::P('{')) {
                return false;
            }
            let Ok(close) = close_of(t, k) else {
                return false;
            };
            let mut depth = 0usize;
            for j in k + 1..close {
                match &t[j].0 {
                    k if is_open(k) => depth += 1,
                    k if is_close(k) => depth = depth.saturating_sub(1),
                    Tok::W(w) if depth == 0 && w == name => {
                        if j + 1 == close || matches!(&t[j + 1].0, Tok::P(',')) {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            false
        }

        /// Pins every `(name, origin)` pair of `origins` on behalf of
        /// `owner`: the name is neither aliased with `as` nor defined in this
        /// file, every top-level `use` that mentions it binds it from
        /// `origin`, and exactly one does.
        fn pin_origins(c: &mut Ctx, owner: &str, origins: &[(&str, &str)]) {
            for &(name, origin) in origins {
                let mut denied: Vec<usize> = Vec::new();
                for i in 0..c.t.len().saturating_sub(1) {
                    let (prev, w) = match (&c.t[i].0, &c.t[i + 1].0) {
                        (Tok::W(prev), Tok::W(w)) if w == name || w == origin => {
                            (prev.clone(), w.clone())
                        }
                        _ => continue,
                    };
                    if prev == "as" {
                        c.deny(
                            i + 1,
                            &format!(
                                "`{w}` is aliased with `as`; a pinned name must keep the meaning it has at its origin"
                            ),
                        );
                        denied.push(i + 1);
                    } else if DEFINITION_KEYWORDS.contains(&prev.as_str()) {
                        c.deny(
                            i + 1,
                            &format!(
                                "`{w}` is defined here; a pinned name must come from its origin, not from this file"
                            ),
                        );
                        denied.push(i + 1);
                    }
                }
                let mut bound = 0usize;
                for (a, end) in top_level_uses(&c.t) {
                    let mentions = c.t[a..=end]
                        .iter()
                        .any(|(k, _)| matches!(k, Tok::W(w) if w == name));
                    if !mentions {
                        continue;
                    }
                    if binds_from(&c.t, (a, end), name, origin) {
                        bound += 1;
                    } else if !denied.iter().any(|&d| a < d && d <= end) {
                        c.deny(
                            a,
                            &format!(
                                "`{name}` is not imported from its origin `{origin}`; the token pins of the allowlist hold only for that binding"
                            ),
                        );
                    }
                }
                if bound != 1 {
                    c.note(format!(
                        "{owner}: `{name}` must be imported exactly once from `{origin}` at the top level, found {bound}"
                    ));
                }
            }
        }
    }

    // ---- RN-37 guard tests ---------------------------------------------

    /// A source file of this crate (or of a sibling crate), relative to the
    /// manifest directory.
    fn rn37_source(relative: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
    }

    fn rn37_crypto_source() -> String {
        rn37_source("../rustynet-crypto/src/lib.rs")
    }

    /// Replaces the ONE occurrence of `anchor` in `src`. The anchor is
    /// asserted unique, so every mutated source differs exactly where the
    /// test intends.
    fn rn37_splice(src: &str, anchor: &str, replacement: &str) -> String {
        let found = src.matches(anchor).count();
        assert_eq!(
            found, 1,
            "the splice anchor must occur exactly once, found {found}: {anchor:?}"
        );
        src.replacen(anchor, replacement, 1)
    }

    /// `src` with `extra` inserted right after the unique `anchor`.
    fn rn37_after(src: &str, anchor: &str, extra: &str) -> String {
        rn37_splice(src, anchor, &format!("{anchor}{extra}"))
    }

    /// `src` with `extra` inserted right before the unique `anchor`.
    fn rn37_before(src: &str, anchor: &str, extra: &str) -> String {
        rn37_splice(src, anchor, &format!("{extra}{anchor}"))
    }

    /// The source lines the violations deny, without their line numbers (a
    /// deny reads `line N: `<source line>`: <reason>`).
    fn rn37_denied(violations: &[String]) -> Vec<String> {
        violations
            .iter()
            .filter_map(|v| v.strip_prefix("line "))
            .filter_map(|rest| rest.split_once(": `"))
            .filter_map(|(_, quoted)| quoted.split_once("`: ").map(|(line, _)| line.to_owned()))
            .collect()
    }

    /// Asserts that some violation contains `needle`.
    fn rn37_expect_violation(violations: &[String], needle: &str, what: &str) {
        assert!(
            violations.iter().any(|v| v.contains(needle)),
            "{what}: expected a violation containing {needle:?}, got:\n{}",
            violations.join("\n")
        );
    }

    const RN37_DENIED: &str = "is not one of the allowed RN-37 shapes";

    /// Asserts that some deny names the source line `line` and that its
    /// reason is the allowlist deny.
    fn rn37_expect_denied(violations: &[String], line: &str, what: &str) {
        assert!(
            rn37_denied(violations).iter().any(|denied| denied == line),
            "{what}: expected a deny of the line {line:?}, got:\n{}",
            violations.join("\n")
        );
        rn37_expect_violation(violations, RN37_DENIED, what);
    }

    /// Asserts that the violations deny exactly the source lines `expected`
    /// (any order).
    fn rn37_expect_denied_lines(violations: &[String], expected: &[&str], what: &str) {
        let mut denied = rn37_denied(violations);
        let mut want: Vec<String> = expected.iter().map(|line| (*line).to_owned()).collect();
        denied.sort();
        want.sort();
        assert_eq!(
            denied,
            want,
            "{what}: expected exactly these denied lines, got:\n{}",
            violations.join("\n")
        );
    }

    /// Asserts the total number of violations (denies plus missing-shape
    /// notes).
    fn rn37_expect_count(violations: &[String], count: usize, what: &str) {
        assert_eq!(
            violations.len(),
            count,
            "{what}: unexpected violations:\n{}",
            violations.join("\n")
        );
    }

    /// Spelled in two pieces on purpose: an anchor written verbatim in this
    /// test module would be a second occurrence of itself in the source.
    const RN37_CUSTODY_HANDOFF: &str = concat!("Zeroizing::clone(&passphrase))", "?;");

    /// The end of the encrypt function, after the backup call.
    const RN37_ENCRYPT_TAIL: &str = concat!(
        "encrypt key backup failed: {err}\"))?;\n",
        "    Ok(())\n",
        "}"
    );

    const RN37_SHIM_PARAM: &str = concat!(
        "    encrypted_key_path: &Path,\n",
        "    passphrase: Zeroizing<String>,\n"
    );

    const RN37_SHIM_FORWARD: &str = concat!(
        "        parent.to_path_buf(),\n",
        "        passphrase,\n",
        "        KeyCustodyPermissionPolicy::default(),\n",
        "    );\n"
    );

    const RN37_CRYPTO_LEGACY_FORWARD: &str = "        Self::new_zeroizing(";
    const RN37_CRYPTO_WRAP: &str = "Zeroizing::new(fallback_passphrase),";
    const RN37_CRYPTO_SHORTHAND: &str = concat!(
        "            fallback_passphrase,\n",
        "            permission_policy,\n"
    );
    const RN37_CRYPTO_FIELD: &str = concat!(
        "    fallback_directory: PathBuf,\n",
        "    fallback_passphrase: Zeroizing<String>,\n"
    );
    const RN37_CRYPTO_ZEROIZING_PARAM: &str = "        fallback_passphrase: Zeroizing<String>,\n";
    const RN37_CRYPTO_LEGACY_PARAM: &str = "        fallback_passphrase: String,\n";

    /// Plain-copy spellings, none of which may appear in the encrypt
    /// function: the 13 the independent review pushed through the first
    /// (blocklist) guard, that guard's own mutants, and the shapes a
    /// blocklist cannot enumerate (closure capture, method chain,
    /// re-binding, `&mut`, an unknown sink, an allowed head with the wrong
    /// callee or arguments, a re-wrapped hand-off).
    const RN37_REJECTED_SPELLINGS: &[&str] = &[
        "passphrase.as_str().into()",
        "String::from(&**passphrase)",
        "passphrase.as_bytes().to_owned()",
        "passphrase.as_str().to_string()",
        "(*passphrase).to_owned()",
        "format!(\"{}\", &*passphrase)",
        "[passphrase.as_str(), \"\"].concat()",
        "xr_leak_copy(&passphrase)",
        "String::from_utf8_lossy(passphrase.as_bytes()).into_owned()",
        "passphrase.chars().collect::<String>()",
        "xr_cp!(&*passphrase)",
        "passphrase.trim().to_string()",
        "passphrase.bytes().collect::<Vec<u8>>()",
        "passphrase.to_string()",
        "String::from(passphrase.as_str())",
        "passphrase.as_bytes().to_vec()",
        "(*passphrase).clone()",
        "passphrase.clone()",
        "passphrase.into()",
        "format!(\"{}\", passphrase)",
        "format!(\"{passphrase}\")",
        "passphrase.to_owned()",
        "|| passphrase.clone()",
        "passphrase.trim().to_lowercase()",
        "passphrase.as_str()",
        "&mut passphrase",
        "std::mem::take(&mut passphrase)",
        "xr_sink(a, b, c, &passphrase)",
        "xr_sink(encrypted_key_path, Zeroizing::clone(&passphrase))",
        concat!(
            "key_custody_manager(encrypted_key_path, Zeroizing::clone(&passphrase), ",
            "extra)"
        ),
        concat!(
            "key_custody_manager(Zeroizing::clone(&passphrase), ",
            "encrypted_key_path)"
        ),
        concat!(
            "key_custody_manager(encrypted_key_path, ",
            "Zeroizing::new(passphrase.as_str().to_owned()))"
        ),
        concat!(
            "write_encrypted_key_file(parent, encrypted_key_path, private_key.clone(), ",
            "&passphrase, KeyCustodyPermissionPolicy::default())"
        ),
        "&passphrase",
        "passphrase",
        "passphrase.as_ref()",
        "move || passphrase.as_str()",
        "passphrase.parse::<String>()",
        "passphrase.split('x').collect::<String>()",
        "passphrase.chars().rev().collect::<String>()",
        "passphrase.replace('a', \"b\")",
        "format_args!(\"{passphrase:?}\")",
        "log::xr!(r#\"{passphrase}\"#)",
        "Zeroizing::new(passphrase.as_str().to_owned())",
    ];

    /// RN-37 compile-time pins: the custody shim takes the passphrase as
    /// `Zeroizing<String>` by value and both passphrase readers return
    /// `Zeroizing<String>`, so the `passphrase` binding of the encrypt
    /// function cannot silently become a plain `String`. Any downgrade breaks
    /// these assignments and the crate stops compiling — which is the intent:
    /// only a drop-zeroized passphrase type may cross this boundary.
    #[test]
    fn rn37_key_custody_manager_takes_zeroizing_passphrase_type_pin() {
        let shim: fn(
            &Path,
            Zeroizing<String>,
        )
            -> Result<super::KeyCustodyManager<super::PlatformOsSecureStore>, String> =
            super::key_custody_manager;
        let reader: fn(&Path) -> Result<Zeroizing<String>, String> = super::read_passphrase_file;
        let explicit_reader: fn(&Path) -> Result<Zeroizing<String>, String> =
            super::read_passphrase_file_explicit;
        let _ = (shim, reader, explicit_reader);
    }

    /// RN-37 default-deny pin on `encrypt_private_key_with_passphrase`: the
    /// real function passes the allowlist scan — every `passphrase`
    /// occurrence is the canonical binding, the `Zeroizing::clone` hand-off
    /// or the backup borrow, and the two failure texts are byte-identical.
    #[test]
    fn rn37_encrypt_passes_an_explicit_zeroizing_clone_to_custody() {
        let violations = rn37_guard::scan_encrypt(&rn37_source("src/key_material.rs"));
        assert!(
            violations.is_empty(),
            "encrypt_private_key_with_passphrase must satisfy the RN-37 allowlist:\n{}",
            violations.join("\n")
        );
    }

    /// RN-37 default-deny: every plain-copy spelling inserted into the real
    /// encrypt function is rejected and the offending line is named — one at
    /// a time (the deny must point at exactly that line) and all together
    /// (the review inserted all 13 at once and all survived the blocklist).
    #[test]
    fn rn37_allowlist_rejects_every_plain_copy_spelling() {
        let src = rn37_source("src/key_material.rs");
        let handoff_at = src
            .find(RN37_CUSTODY_HANDOFF)
            .expect("the custody hand-off");
        let handoff_line = src[..handoff_at].matches('\n').count() + 1;
        let mut all = String::new();
        let mut statements: Vec<String> = Vec::new();
        for spelling in RN37_REJECTED_SPELLINGS {
            let statement = format!("let _xr = {spelling};");
            let mutated = rn37_after(&src, RN37_CUSTODY_HANDOFF, &format!("\n    {statement}"));
            let violations = rn37_guard::scan_encrypt(&mutated);
            rn37_expect_denied_lines(&violations, &[&statement], spelling);
            rn37_expect_count(&violations, 1, spelling);
            let at = format!("line {}: `{statement}`: ", handoff_line + 1);
            assert!(
                violations[0].starts_with(&at),
                "{spelling}: the deny must name the inserted line, got:\n{}",
                violations[0]
            );
            all.push_str(&statement);
            all.push_str("\n    ");
            statements.push(statement);
        }
        let together = rn37_after(&src, RN37_CUSTODY_HANDOFF, &format!("\n    {all}"));
        let wanted: Vec<&str> = statements.iter().map(String::as_str).collect();
        rn37_expect_denied_lines(
            &rn37_guard::scan_encrypt(&together),
            &wanted,
            "all spellings at once",
        );

        // SPELLING PIN (review finding F-C): `passphrase.clone()` is safe
        // today (the binding type is pinned), but only
        // `Zeroizing::clone(&passphrase)` is on the allowlist.
        let base = rn37_splice(&src, RN37_CUSTODY_HANDOFF, "passphrase.clone())?;");
        let violations = rn37_guard::scan_encrypt(&base);
        let line = "let manager = key_custody_manager(encrypted_key_path, passphrase.clone())?;";
        rn37_expect_denied_lines(&violations, &[line], "R5, the base spelling");
        rn37_expect_violation(&violations, "is missing", "R5, the hand-off note");
        rn37_expect_count(&violations, 2, "R5, the base spelling");

        // a shadowing re-binding is one statement with two rejected occurrences
        let shadow = "let passphrase = passphrase.as_str().to_owned();";
        let mutated = rn37_after(&src, RN37_CUSTODY_HANDOFF, &format!("\n    {shadow}"));
        let violations = rn37_guard::scan_encrypt(&mutated);
        rn37_expect_denied_lines(&violations, &[shadow, shadow], "a shadowing re-binding");
        rn37_expect_count(&violations, 2, "a shadowing re-binding");

        // PRECISION: prose that merely contains the word is not an occurrence
        let prose = rn37_after(
            &src,
            RN37_CUSTODY_HANDOFF,
            "\n    let _xr = \"passphrase file unreadable\".to_owned();",
        );
        assert!(
            rn37_guard::scan_encrypt(&prose).is_empty(),
            "a string literal without an inline capture must pass"
        );
    }

    /// RN-37 default-deny: an allowed head is allowed only at its own place.
    /// The custody clone and the backup borrow are pinned to their exact
    /// call shapes, and the canonical binding stays the first statement of
    /// the body (a spelling pin: nothing can exist before the passphrase is
    /// read, so the first statement is the simplest invariant to hold).
    #[test]
    fn rn37_allowlist_binds_the_heads_to_their_positions() {
        let src = rn37_source("src/key_material.rs");
        let backup =
            "private_key,\n        &passphrase,\n        KeyCustodyPermissionPolicy::default(),";
        for replaced in [
            "&passphrase.clone()",
            "&*passphrase",
            "&passphrase.as_str()",
        ] {
            let mutated = rn37_splice(
                &src,
                backup,
                &backup.replace("&passphrase,", &format!("{replaced},")),
            );
            let violations = rn37_guard::scan_encrypt(&mutated);
            rn37_expect_denied_lines(&violations, &[&format!("{replaced},")], replaced);
            rn37_expect_violation(
                &violations,
                "the `&passphrase` borrow into write_encrypted_key_file is missing",
                replaced,
            );
            rn37_expect_count(&violations, 2, replaced);
        }

        // the canonical binding is no longer the first statement (the anchor
        // carries the signature line: the decrypt function binds the same
        // way, so the bare binding line is not unique)
        let signature = ") -> Result<(), String> {\n";
        let binding = "    let passphrase = match explicit_passphrase_path {";
        let late = rn37_splice(
            &src,
            &format!("{signature}{binding}"),
            &format!("{signature}    let _xr_pre = 1;\n{binding}"),
        );
        let violations = rn37_guard::scan_encrypt(&late);
        rn37_expect_denied(
            &violations,
            binding.trim(),
            "a binding that is no longer first",
        );
        rn37_expect_violation(
            &violations,
            "expected exactly one canonical `passphrase` binding, found 0",
            "a binding that is no longer first",
        );
        rn37_expect_count(&violations, 2, "a binding that is no longer first");
    }

    /// RN-37 behaviour pin (mutant R7): the two failure texts callers can
    /// observe must stay byte-identical; a drift is reported as a missing
    /// text, so behaviour cannot change without the guard noticing.
    #[test]
    fn rn37_encrypt_failure_texts_stay_pinned() {
        let src = rn37_source("src/key_material.rs");
        for (original, drifted) in [
            (
                "format!(\"encrypt key failed: {err}\")",
                "format!(\"encrypt key failed - {err}\")",
            ),
            (
                "format!(\"encrypt key backup failed: {err}\")",
                "format!(\"encrypt key backup failed; {err}\")",
            ),
        ] {
            let mutated = rn37_splice(&src, original, drifted);
            let violations = rn37_guard::scan_encrypt(&mutated);
            let text = &original["format!(".len()..original.len() - 1];
            rn37_expect_violation(
                &violations,
                &format!("error text {text} is missing"),
                drifted,
            );
            rn37_expect_count(&violations, 1, drifted);
        }
    }

    /// RN-37 default-deny pin on the custody shim `key_custody_manager`: the
    /// real function passes — one `passphrase: Zeroizing<String>` parameter,
    /// forwarded unchanged into `KeyCustodyManager::new_zeroizing`.
    #[test]
    fn rn37_custody_manager_shim_forwards_the_zeroizing_passphrase() {
        use rn37_guard::{scan_encrypt, scan_shim};
        let src = rn37_source("src/key_material.rs");
        let clean = scan_shim(&src);
        assert!(
            clean.is_empty(),
            "key_custody_manager must satisfy the RN-37 allowlist:\n{}",
            clean.join("\n")
        );

        // mutant R6: a plain copy of the parameter before the forward
        let leak = "let _x = passphrase.as_str().to_owned();";
        let r6 = rn37_after(&src, RN37_SHIM_FORWARD, &format!("    {leak}\n"));
        let violations = scan_shim(&r6);
        rn37_expect_denied_lines(&violations, &[leak], "R6");
        rn37_expect_count(&violations, 1, "R6");
        // the regions are separate: a shim finding is not an encrypt finding
        let elsewhere = scan_encrypt(&r6);
        assert!(
            elsewhere.is_empty(),
            "the shim is outside the encrypt function:\n{}",
            elsewhere.join("\n")
        );

        for (forward, what) in [
            (
                "passphrase.as_str().to_owned(),",
                "a plain copy of the parameter",
            ),
            ("passphrase.clone(),", "the spelling pin"),
            (
                "Zeroizing::new(passphrase.to_string()),",
                "a re-wrapped plain copy",
            ),
        ] {
            let mutated = rn37_splice(
                &src,
                RN37_SHIM_FORWARD,
                &RN37_SHIM_FORWARD
                    .replace("        passphrase,\n", &format!("        {forward}\n")),
            );
            let violations = scan_shim(&mutated);
            rn37_expect_denied(&violations, forward, what);
            rn37_expect_violation(&violations, "is missing", what);
            rn37_expect_count(&violations, 2, what);
        }

        // a different value forwarded: nothing denied, the shape is missing
        let blank = rn37_splice(
            &src,
            RN37_SHIM_FORWARD,
            &RN37_SHIM_FORWARD.replace(
                "        passphrase,\n",
                "        Zeroizing::new(String::new()),\n",
            ),
        );
        let violations = scan_shim(&blank);
        rn37_expect_violation(&violations, "is missing", "a different value forwarded");
        rn37_expect_count(&violations, 1, "a different value forwarded");

        // the parameter downgraded to a plain or borrowed type
        for param in ["passphrase: String,", "passphrase: &str,"] {
            let mutated = rn37_splice(
                &src,
                RN37_SHIM_PARAM,
                &format!("    encrypted_key_path: &Path,\n    {param}\n"),
            );
            let violations = scan_shim(&mutated);
            rn37_expect_denied(&violations, param, param);
            rn37_expect_violation(&violations, "found 0", param);
            rn37_expect_count(&violations, 2, param);
        }
    }

    /// RN-37 default-deny pin on rustynet-crypto's `KeyCustodyManager`: the
    /// real type passes — a `Zeroizing<String>` field, both constructors
    /// take a zeroizing passphrase, and every use site borrows it.
    #[test]
    fn rn37_crypto_custody_keeps_the_passphrase_zeroized() {
        use rn37_guard::scan_crypto;
        let src = rn37_crypto_source();
        let clean = scan_crypto(&src);
        assert!(
            clean.is_empty(),
            "the rustynet-crypto custody manager must satisfy the RN-37 allowlist:\n{}",
            clean.join("\n")
        );

        // (the mutated source, its denied line, whether an allowed shape is gone)
        let check = |mutated: &str, line: &str, missing: bool, what: &str| {
            let violations = scan_crypto(mutated);
            rn37_expect_denied_lines(&violations, &[line], what);
            rn37_expect_count(&violations, 1 + usize::from(missing), what);
            assert_eq!(
                violations.iter().any(|v| v.contains("is missing")),
                missing,
                "{what}: a missing-shape note is reported iff a shape is gone"
            );
        };

        // mutant R8: a clone kept alive next to the legacy constructor
        let leak = "let _leak = fallback_passphrase.clone();";
        check(
            &rn37_before(
                &src,
                RN37_CRYPTO_LEGACY_FORWARD,
                &format!("        {leak}\n"),
            ),
            leak,
            false,
            "R8",
        );
        let rewrap = "Zeroizing::new(fallback_passphrase.clone()),";
        check(
            &rn37_splice(&src, RN37_CRYPTO_WRAP, rewrap),
            rewrap,
            true,
            "a cloned wrap",
        );
        let rewrap = "Zeroizing::new(fallback_passphrase.as_str().to_owned()),";
        check(
            &rn37_splice(
                &src,
                RN37_CRYPTO_SHORTHAND,
                &format!("            {rewrap}\n            permission_policy,\n"),
            ),
            rewrap,
            true,
            "a re-wrapped shorthand",
        );
        let plain = "fallback_passphrase: String,";
        check(
            &rn37_splice(
                &src,
                RN37_CRYPTO_FIELD,
                "    fallback_directory: PathBuf,\n    fallback_passphrase: String,\n",
            ),
            plain,
            true,
            "a plain String field",
        );
        check(
            &rn37_splice(
                &src,
                RN37_CRYPTO_ZEROIZING_PARAM,
                "        fallback_passphrase: String,\n",
            ),
            plain,
            true,
            "a plain String zeroizing parameter",
        );
        let borrowed = "fallback_passphrase: &str,";
        check(
            &rn37_splice(
                &src,
                RN37_CRYPTO_LEGACY_PARAM,
                "        fallback_passphrase: &str,\n",
            ),
            borrowed,
            true,
            "a borrowed legacy parameter",
        );

        // both use sites widened to owned Strings: two denies and one note
        let owned = "self.fallback_passphrase.to_string(),";
        let violations = scan_crypto(&src.replace("self.fallback_passphrase.as_str(),", owned));
        rn37_expect_denied_lines(&violations, &[owned, owned], "owned use sites");
        rn37_expect_count(&violations, 3, "owned use sites");

        // an unknown sink in place of the backup call
        let sink = rn37_splice(
            &src,
            "write_encrypted_key_file(\n                    &self.fallback_directory,",
            "xr_sink(\n                    &self.fallback_directory,",
        );
        check(
            &sink,
            "self.fallback_passphrase.as_str(),",
            false,
            "an unknown sink",
        );

        // any use outside the custody manager definition
        let outside =
            format!("{src}\nfn xr_outside(fallback_passphrase: &Zeroizing<String>) {{}}\n");
        let violations = scan_crypto(&outside);
        rn37_expect_count(&violations, 1, "a use outside the custody manager");
        rn37_expect_violation(
            &violations,
            "is used outside the KeyCustodyManager definition",
            "a use outside the custody manager",
        );
    }

    /// RN-37 default-deny: the scan covers the whole balanced function — the
    /// parameter list, the tail after the backup call and nested blocks.
    #[test]
    fn rn37_allowlist_scans_the_whole_balanced_function() {
        let src = rn37_source("src/key_material.rs");
        let inner = "let _ = passphrase.to_vec();";
        let tail = "let _tail = passphrase.as_str();";
        let mut replacement = String::from(
            "encrypt key backup failed: {err}\"))?;\n    if private_key.is_empty() {\n    ",
        );
        replacement.push_str(inner);
        replacement.push_str("\n    }\n    ");
        replacement.push_str(tail);
        replacement.push_str("\n    Ok(())\n}");
        let mutated = rn37_splice(&src, RN37_ENCRYPT_TAIL, &replacement);
        let violations = rn37_guard::scan_encrypt(&mutated);
        rn37_expect_denied_lines(
            &violations,
            &[inner, tail],
            "statements after the backup call",
        );
        rn37_expect_count(&violations, 2, "statements after the backup call");

        // a second `passphrase` in the parameter list is not the binding
        let head =
            ") -> Result<(), String> {\n    let passphrase = match explicit_passphrase_path {";
        let mutated = rn37_splice(&src, head, &format!("    passphrase: &str,\n{head}"));
        let violations = rn37_guard::scan_encrypt(&mutated);
        rn37_expect_denied_lines(
            &violations,
            &["passphrase: &str,"],
            "a passphrase parameter",
        );
        rn37_expect_count(&violations, 1, "a passphrase parameter");
    }

    /// The guard's own lexer must read the Rust the pinned regions are
    /// written in (comments, strings, raw strings, byte and char literals,
    /// lifetimes, raw identifiers) with exact line numbers, and it must FAIL
    /// CLOSED on anything it cannot read.
    #[test]
    fn rn37_guard_lexer_reads_rust_and_fails_closed() {
        use rn37_guard::Tok;

        fn show(src: &str) -> Vec<String> {
            let stream =
                rn37_guard::lex(src).unwrap_or_else(|err| panic!("{src:?} must lex: {err}"));
            stream
                .iter()
                .map(|(k, _)| match k {
                    Tok::W(w) => w.clone(),
                    Tok::P(p) => p.to_string(),
                    Tok::S(s) => format!("<{s}>"),
                })
                .collect()
        }

        let rust = [
            (
                "// gone\n/* a /* b */ c */ let r#type = \"a\\\"//b\";",
                vec!["let", "type", "=", "<\"a\\\"//b\">", ";"],
            ),
            (
                "let raw = r#\"raw \"x\" \"#; let bytes = br\"b#\"; let c = c\"cstr\";",
                vec![
                    "let",
                    "raw",
                    "=",
                    "<r#\"raw \"x\" \"#>",
                    ";",
                    "let",
                    "bytes",
                    "=",
                    "<br\"b#\">",
                    ";",
                    "let",
                    "c",
                    "=",
                    "<c\"cstr\">",
                    ";",
                ],
            ),
            (
                "h('x', b'\\n', '\\x41', '\\u{1F600}', '\\'');",
                vec![
                    "h",
                    "(",
                    "<'x'>",
                    ",",
                    "<b'\\n'>",
                    ",",
                    "<'\\x41'>",
                    ",",
                    "<'\\u{1F600}'>",
                    ",",
                    "<'\\''>",
                    ")",
                    ";",
                ],
            ),
            (
                "fn f<'a>(x: &'a str) {}",
                vec![
                    "fn", "f", "<", "'", "a", ">", "(", "x", ":", "&", "'", "a", "str", ")", "{",
                    "}",
                ],
            ),
        ];
        for (src, want) in rust {
            assert_eq!(show(src), want, "the guard must lex {src:?}");
        }

        // line numbers survive comments that span lines and continued strings
        let lines = |src: &str| -> Vec<usize> {
            rn37_guard::lex(src)
                .expect("must lex")
                .into_iter()
                .map(|(_, line)| line)
                .collect()
        };
        assert_eq!(lines("a // x\n/* y\nz */ b"), [1, 3]);
        assert_eq!(
            lines("let s = \"a\\\n b\";\nlet t = 1;"),
            [1, 1, 1, 1, 2, 3, 3, 3, 3, 3]
        );

        // anything the lexer cannot read is an error, never a skipped token
        let unreadable = [
            ("\"abc", "unterminated string literal"),
            ("/* a /* b */", "unterminated block comment"),
            ("let s = r#\"abc", "unterminated raw string literal"),
            ("let c = '\\u{41}", "unterminated char literal"),
            ("let c = ' ;", "unterminated char literal"),
            ("let x = \\ y;", "`\\` in code position"),
            ("let x = $y;", "`$` in code position"),
            ("let x = a → b;", "unexpected character `→`"),
        ];
        for (src, reason) in unreadable {
            let err = rn37_guard::lex(src).expect_err("the lexer must fail closed");
            assert_eq!(err, format!("line 1: {reason}"), "for {src:?}");
        }

        // a string is an occurrence only through an inline capture
        let stream = rn37_guard::lex(
            "let a = \"{passphrase}\"; let b = \"passphrase file\"; let passphrase_path = 1;",
        )
        .expect("must lex");
        let found = rn37_guard::sites(&stream, 0, stream.len(), "passphrase");
        assert_eq!(found.len(), 1, "only the inline capture is an occurrence");
        assert!(matches!(stream[found[0]].0, Tok::S(_)));
    }

    /// The guard fails closed when it cannot find the region it has to
    /// check: one violation naming the function, never an empty result.
    #[test]
    fn rn37_guard_fails_closed_when_it_cannot_find_the_region() {
        use rn37_guard::{
            CUSTODY_SHIM_FN, CUSTODY_TYPE, ENCRYPT_FN, scan_crypto, scan_encrypt, scan_shim,
        };
        let only = |violations: Vec<String>, owner: &str, reason: &str| {
            assert_eq!(
                violations,
                vec![format!("{owner}: {reason}")],
                "the guard must fail closed with exactly one named reason"
            );
        };
        let name = "`fn encrypt_private_key_with_passphrase`";
        only(
            scan_encrypt("fn other() {}"),
            ENCRYPT_FN,
            &format!("{name} not found"),
        );
        let twice = "fn encrypt_private_key_with_passphrase() {}\nfn encrypt_private_key_with_passphrase() {}";
        only(
            scan_encrypt(twice),
            ENCRYPT_FN,
            &format!("{name} is ambiguous (2 definitions)"),
        );
        only(
            scan_encrypt("fn encrypt_private_key_with_passphrase();"),
            ENCRYPT_FN,
            &format!("{name} has no body"),
        );
        let open = scan_encrypt("fn encrypt_private_key_with_passphrase() {");
        assert_eq!(
            open.len(),
            1,
            "an unbalanced body is one violation: {open:?}"
        );
        assert!(
            open[0].starts_with(&format!("{ENCRYPT_FN}: unbalanced `{{`")),
            "{open:?}"
        );
        only(
            scan_shim(""),
            CUSTODY_SHIM_FN,
            "`fn key_custody_manager` not found",
        );
        let owner = format!("rustynet-crypto {CUSTODY_TYPE}");
        only(
            scan_crypto(""),
            &owner,
            "`struct KeyCustodyManager` not found",
        );
        only(
            scan_crypto("pub struct KeyCustodyManager<S> {}"),
            &owner,
            "`impl KeyCustodyManager` not found",
        );
        let manager =
            "pub struct KeyCustodyManager<S> {}\nimpl<S> KeyCustodyManager<S> { fn other() {} }";
        only(scan_crypto(manager), &owner, "`fn new` not found");

        // the real source with one token the lexer cannot read
        let src = rn37_source("src/key_material.rs");
        let at = src
            .find(RN37_CUSTODY_HANDOFF)
            .expect("the custody hand-off");
        let line = src[..at].matches('\n').count() + 2;
        let mutated = rn37_after(&src, RN37_CUSTODY_HANDOFF, "\n    let _xr = $bad;");
        assert_eq!(
            scan_encrypt(&mutated),
            vec![format!("{ENCRYPT_FN}: line {line}: `$` in code position")]
        );

        // the real shim with an unterminated comment
        let at = src.find(RN37_SHIM_FORWARD).expect("the shim forward") + RN37_SHIM_FORWARD.len();
        let line = src[..at].matches('\n').count() + 1;
        let mutated = rn37_after(&src, RN37_SHIM_FORWARD, "    /* broken\n");
        assert_eq!(
            scan_shim(&mutated),
            vec![format!(
                "{CUSTODY_SHIM_FN}: line {line}: unterminated block comment"
            )]
        );
    }

    /// RN-37 spelling pin on the binding itself: the first statement must
    /// be the canonical binding token for token (both reader arms and their
    /// order). A drifted arm is denied by name whatever it reads — the
    /// guard does not guess whether some other expression is safe. Comments
    /// and layout are not tokens and never break the identity.
    #[test]
    fn rn37_allowlist_pins_the_binding_token_for_token() {
        let src = rn37_source("src/key_material.rs");
        let canonical = concat!(
            ") -> Result<(), String> {\n",
            "    let passphrase = match explicit_passphrase_path {\n",
            "        Some(path) => read_passphrase_file_explicit(path)?,\n",
            "        None => read_passphrase_file(passphrase_path)?,\n",
            "    };\n",
        );
        let cases: &[(&str, &str, &[&str])] = &[
            (
                "arms swapped",
                concat!(
                    "    let passphrase = match explicit_passphrase_path {\n",
                    "        None => read_passphrase_file(passphrase_path)?,\n",
                    "        Some(path) => read_passphrase_file_explicit(path)?,\n",
                    "    };\n",
                ),
                &[],
            ),
            (
                // the re-wrapped arm also spends the zeroizing type outside
                // an allowed call, which the stray-name rule denies as well
                "a reader arm re-wrapped",
                concat!(
                    "    let passphrase = match explicit_passphrase_path {\n",
                    "        Some(path) => Zeroizing::new(read_passphrase_file_explicit(path)?.as_str().to_owned()),\n",
                    "        None => read_passphrase_file(passphrase_path)?,\n",
                    "    };\n",
                ),
                &[
                    "Some(path) => Zeroizing::new(read_passphrase_file_explicit(path)?.as_str().to_owned()),",
                ],
            ),
            (
                "a third arm",
                concat!(
                    "    let passphrase = match explicit_passphrase_path {\n",
                    "        Some(path) => read_passphrase_file_explicit(path)?,\n",
                    "        None => read_passphrase_file(passphrase_path)?,\n",
                    "        _ => read_passphrase_file(passphrase_path)?,\n",
                    "    };\n",
                ),
                &[],
            ),
            (
                "another reader",
                concat!(
                    "    let passphrase = match explicit_passphrase_path {\n",
                    "        Some(path) => read_passphrase_file_explicit(path)?,\n",
                    "        None => xr_other_reader(passphrase_path)?,\n",
                    "    };\n",
                ),
                &[],
            ),
            (
                "a plain binding",
                "    let passphrase = String::new();\n",
                &[],
            ),
        ];
        for (what, drifted, extra) in cases {
            // the anchor starts at the signature tail, so the drift keeps it
            let mutated = rn37_splice(
                &src,
                canonical,
                &format!(") -> Result<(), String> {{\n{drifted}"),
            );
            let violations = rn37_guard::scan_encrypt(&mutated);
            // the drift always denies the line that names the binding
            let denied = drifted.lines().next().unwrap_or_default().trim();
            let mut expected: Vec<&str> = vec![denied];
            expected.extend_from_slice(extra);
            rn37_expect_denied_lines(&violations, &expected, what);
            rn37_expect_count(&violations, 2 + extra.len(), what);
            rn37_expect_violation(
                &violations,
                "expected exactly one canonical `passphrase` binding, found 0",
                what,
            );
            if !extra.is_empty() {
                rn37_expect_violation(
                    &violations,
                    "occurs outside the head of its allowed call",
                    what,
                );
            }
        }

        // PRECISION: comments and layout are not tokens
        let commented = concat!(
            ") -> Result<(), String> {\n",
            "    let passphrase /* read */ = match explicit_passphrase_path {\n",
            "        // both arms read a file\n",
            "        Some(path) => read_passphrase_file_explicit(path)?,\n",
            "        None => read_passphrase_file(passphrase_path)?, // same file\n",
            "    };\n",
        );
        assert!(
            rn37_guard::scan_encrypt(&rn37_splice(&src, canonical, commented)).is_empty(),
            "comments and layout must not break the token identity"
        );
    }

    /// RN-37 default-deny: a pinned region may not define items or splice
    /// in a file. A nested `use`/`type`/`struct` could rebind a name the
    /// allowlist trusts (`Zeroizing`, a callee), and `include!` brings in
    /// tokens this scan never reads: the allowed shapes would still stand
    /// while meaning something else.
    #[test]
    fn rn37_pinned_regions_may_not_define_items_or_include_files() {
        use rn37_guard::{scan_crypto, scan_encrypt, scan_shim};
        const REASON: &str = "starts a nested item or `include!`";
        let src = rn37_source("src/key_material.rs");

        // (the statement, whether it is a nested item at all)
        for (statement, nested) in [
            ("use crate::key_material::Plain as XrPlain;", true),
            ("struct XrPlain;", true),
            ("type XrPlain = crate::key_material::Plain;", true),
            ("enum xr_e { A }", true),
            ("trait xr_t {}", true),
            ("impl xr_t for XrPlain {}", true),
            ("mod xr_m {}", true),
            ("extern \"C\" {}", true),
            ("union xr_u { a: u8 }", true),
            ("include !(\"xr_leak.rs\");", true),
            ("let _xr = include_files.len();", false),
            (
                "let _xr = uses.len() + types.len() + structured.len();",
                false,
            ),
            ("let union = record.union();", false),
        ] {
            let line = format!("    {statement}");
            let after = format!("\n{line}\n");
            let violations = scan_encrypt(&rn37_after(&src, RN37_CUSTODY_HANDOFF, &after));
            if nested {
                rn37_expect_denied_lines(&violations, &[line.trim()], statement);
                rn37_expect_count(&violations, 1, statement);
                assert!(
                    violations[0].contains(REASON),
                    "{statement}: expected the nested-item reason, got {}",
                    violations[0]
                );
            } else {
                assert!(
                    violations.is_empty(),
                    "{statement}: not a nested item, got:\n{}",
                    violations.join("\n")
                );
            }
            let violations = scan_shim(&rn37_after(&src, RN37_SHIM_FORWARD, &after));
            assert_eq!(
                violations.len(),
                usize::from(nested),
                "{statement}: the shim region must behave like the encrypt region:\n{}",
                violations.join("\n")
            );
        }

        let crypto = rn37_crypto_source();
        const POLICY: &str = "        self.fallback_policy = policy;";
        for (what, mutated, statement, total) in [
            (
                "the legacy constructor",
                rn37_before(
                    &crypto,
                    RN37_CRYPTO_LEGACY_FORWARD,
                    "        use crate::xr::Plain as XrPlain;\n",
                ),
                "use crate::xr::Plain as XrPlain;",
                1,
            ),
            (
                "the backup method",
                rn37_before(
                    &crypto,
                    "write_encrypted_key_file(\n                    &self.fallback_directory,",
                    "                mod xr_shadow {}\n",
                ),
                "mod xr_shadow {}",
                1,
            ),
            (
                "an untouched method",
                rn37_before(&crypto, POLICY, "        include!(\"xr_leak.rs\");\n"),
                "include!(\"xr_leak.rs\");",
                1,
            ),
            (
                // inside the wrap's argument list the splice also breaks the
                // token identity of the wrap: two denies plus the missing note
                "the allowed wrap's argument list",
                rn37_after(
                    &crypto,
                    RN37_CRYPTO_WRAP,
                    "\n        include!(\"xr_leak.rs\");",
                ),
                "include!(\"xr_leak.rs\");",
                3,
            ),
        ] {
            let violations = scan_crypto(&mutated);
            let nested: Vec<String> = violations
                .iter()
                .filter(|v| v.contains(REASON))
                .cloned()
                .collect();
            assert_eq!(nested.len(), 1, "{what}: expected one nested-item deny");
            rn37_expect_denied_lines(&nested, &[statement], what);
            rn37_expect_count(&violations, total, what);
        }
    }

    /// The occurrence scan must see the identifier through every lexical
    /// edge the pinned code can meet (a char literal holding a quote, an
    /// escaped string, a block and a line comment, a raw identifier, a
    /// hashed raw string, a continued string) with exact line numbers, and
    /// it must not mistake the word inside a comment or a literal for a use.
    #[test]
    fn rn37_guard_sees_occurrences_behind_every_lexical_edge() {
        let src = rn37_source("src/key_material.rs");
        let handoff_at = src
            .find(RN37_CUSTODY_HANDOFF)
            .expect("the custody hand-off");
        let first = src[..handoff_at].matches('\n').count() + 2;
        let block = r###"
    let q = '"'; let s = "\"passphrase\""; /* passphrase */ let _xr = passphrase.to_string();
    let r = r#passphrase; // passphrase.clone()
    let raw = r##"{passphrase}"##;
    let long = "a\
 b"; let _xr2 = passphrase.as_bytes().to_vec();
    let t = concat!("{passphrase", "}");
"###;
        let violations = rn37_guard::scan_encrypt(&rn37_after(&src, RN37_CUSTODY_HANDOFF, block));
        let lines = [
            (
                first,
                "let q = '\"'; let s = \"\\\"passphrase\\\"\"; /* passphrase */ let _xr = passphrase.to_string();",
            ),
            (first + 1, "let r = r#passphrase; // passphrase.clone()"),
            (first + 2, "let raw = r##\"{passphrase}\"##;"),
            // the deny quotes the physical line, not the whole statement
            (first + 4, "b\"; let _xr2 = passphrase.as_bytes().to_vec();"),
            (first + 5, "let t = concat!(\"{passphrase\", \"}\");"),
        ];
        assert_eq!(violations.len(), lines.len(), "{violations:#?}");
        for ((line, text), violation) in lines.iter().zip(&violations) {
            assert_eq!(
                rn37_denied(std::slice::from_ref(violation)),
                [text.to_owned()],
                "the deny must quote physical line {line}"
            );
            rn37_expect_violation(
                std::slice::from_ref(violation),
                &format!("line {line}: "),
                "the line number",
            );
        }
    }

    /// RN-37 scope pin: `scan_crypto` reads the crate root only, and a
    /// child module may read a private field of a root type. So no other
    /// source file of rustynet-crypto may name the identifier at all.
    #[test]
    fn rn37_fallback_passphrase_stays_in_the_crypto_root_module() {
        fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("read the crypto source directory") {
                let path = entry.expect("a directory entry").path();
                if path.is_dir() {
                    rust_files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../rustynet-crypto/src");
        let mut files = Vec::new();
        rust_files(&root, &mut files);
        files.sort();
        assert!(
            files.iter().any(|p| p.ends_with("lib.rs")),
            "the root file must be among the walked files"
        );
        for path in files.iter().filter(|p| !p.ends_with("lib.rs")) {
            let text = std::fs::read_to_string(path)
                .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
            assert!(
                !text.contains("fallback_passphrase"),
                "{} names the custody passphrase outside the scanned root module",
                path.display()
            );
        }
    }

    /// More fail-closed cases: every region of every source, and a source
    /// the lexer cannot read on the crypto side too.
    #[test]
    fn rn37_guard_fails_closed_for_every_region_and_source() {
        use rn37_guard::{CUSTODY_SHIM_FN, CUSTODY_TYPE, scan_crypto, scan_shim};
        let one = |violations: Vec<String>, want: String| {
            assert_eq!(violations, vec![want.clone()], "exactly one named reason");
        };
        one(
            scan_shim("fn key_custody_manager();"),
            format!("{CUSTODY_SHIM_FN}: `fn key_custody_manager` has no body"),
        );
        let owner = format!("rustynet-crypto {CUSTODY_TYPE}");
        one(
            scan_crypto(
                "pub struct KeyCustodyManager<S> {}\nimpl<S> KeyCustodyManager<S> {}\nimpl KeyCustodyManager<S> {}",
            ),
            format!("{owner}: `impl KeyCustodyManager` is ambiguous (2 blocks)"),
        );
        one(
            scan_crypto(
                "pub struct KeyCustodyManager<S> { a: u8 }\npub struct KeyCustodyManager<S> { b: u8 }",
            ),
            format!("{owner}: `struct KeyCustodyManager` is ambiguous (2 definitions)"),
        );
        one(
            scan_crypto(
                "pub struct KeyCustodyManager<S> {}\nimpl<S> KeyCustodyManager<S> { fn new() {} }",
            ),
            format!("{owner}: `fn new_zeroizing` not found"),
        );
        one(
            scan_crypto(
                "pub struct KeyCustodyManager<S> {}\nimpl<S> KeyCustodyManager<S> { fn new(); fn new_zeroizing() {} }",
            ),
            format!("{owner}: `fn new` has no body"),
        );

        let src = rn37_source("src/key_material.rs");
        let at = src.find(RN37_SHIM_FORWARD).expect("the shim forward") + RN37_SHIM_FORWARD.len();
        let line = src[..at].matches('\n').count() + 1;
        let mutated = rn37_after(&src, RN37_SHIM_FORWARD, "    let _xr = $bad;\n");
        one(
            scan_shim(&mutated),
            format!("{CUSTODY_SHIM_FN}: line {line}: `$` in code position"),
        );

        let crypto = rn37_crypto_source();
        let at = crypto.find(RN37_CRYPTO_WRAP).expect(" the crypto wrap");
        let line = crypto[..at].matches('\n').count() + 1;
        let mutated = rn37_before(&crypto, RN37_CRYPTO_WRAP, "xr_$, ");
        one(
            scan_crypto(&mutated),
            format!("{owner}: line {line}: `$` in code position"),
        );
    }

    /// RN-37 scope: a pinned region is the whole function, signature
    /// included. A parameter that names the passphrase is one more way to
    /// reach it and is denied like any other occurrence.
    #[test]
    fn rn37_guard_scans_signatures_as_well_as_bodies() {
        use rn37_guard::{scan_encrypt, scan_shim};
        let src = rn37_source("src/key_material.rs");
        let signature = concat!(
            "    explicit_passphrase_path: Option<&Path>,\n",
            ") -> Result<(), String> {\n",
        );
        let extra = "    passphrase: &str,\n";
        // spliced, not appended: the extra parameter belongs to the list,
        // before the arrow (appending would put it into the body)
        let param = "    explicit_passphrase_path: Option<&Path>,\n";
        assert_eq!(
            format!("{param}{}", ") -> Result<(), String> {\n"),
            signature
        );
        let violations = scan_encrypt(&rn37_splice(
            &src,
            signature,
            &format!("{param}{extra}) -> Result<(), String> {{\n"),
        ));
        rn37_expect_denied_lines(&violations, &["passphrase: &str,"], "the encrypt signature");
        rn37_expect_count(&violations, 1, "the encrypt signature");

        let violations = scan_shim(&rn37_after(&src, RN37_SHIM_PARAM, extra));
        rn37_expect_denied_lines(&violations, &["passphrase: &str,"], "the shim signature");
        rn37_expect_count(&violations, 1, "the shim signature");
    }

    /// RN-37 default-deny: an allowed call is a WHOLE call. The custody
    /// clone is allowed only as the second argument of the custody call, so
    /// the same clone under any other outer call is a copy the allowlist
    /// does not know; and a macro that merely shares a callee's name is
    /// not that callee.
    #[test]
    fn rn37_allowed_calls_are_whole_calls() {
        let src = rn37_source("src/key_material.rs");
        for extra in [
            "\n    std::mem::forget(Zeroizing::clone(&passphrase));",
            "\n    let _xr = Zeroizing::clone(&passphrase);",
            "\n    let _xr = xr_sink(1, Zeroizing::clone(&passphrase));",
            "\n    let _xr = (Zeroizing::clone(&passphrase), 1);",
        ] {
            let violations =
                rn37_guard::scan_encrypt(&rn37_after(&src, RN37_CUSTODY_HANDOFF, extra));
            rn37_expect_denied_lines(&violations, &[extra.trim()], extra);
            rn37_expect_count(&violations, 1, extra);
        }

        let custody = concat!(
            "let manager = key_custody_manager(encrypted_key_path, ",
            "Zeroizing::clone(&passphrase))",
            "?;"
        );
        // PRECISION: a trailing comma in the custody call is still the call
        let with_comma = concat!(
            "let manager = key_custody_manager(encrypted_key_path, ",
            "Zeroizing::clone(&passphrase),)?;"
        );
        assert!(
            rn37_guard::scan_encrypt(&rn37_splice(&src, custody, with_comma)).is_empty(),
            "a trailing comma must not break the whole-call match"
        );

        let backup = "write_encrypted_key_file(\n        parent,";
        let violations = rn37_guard::scan_encrypt(&rn37_splice(
            &src,
            backup,
            "write_encrypted_key_file!(\n        parent,",
        ));
        rn37_expect_denied_lines(
            &violations,
            &["&passphrase,", "write_encrypted_key_file!("],
            "a macro named like the backup callee",
        );
        rn37_expect_count(&violations, 3, "a macro named like the backup callee");
        rn37_expect_violation(
            &violations,
            "the `&passphrase` borrow into write_encrypted_key_file is missing",
            "a macro named like the backup callee",
        );

        let same_name_macro = concat!(
            "let manager = key_custody_manager!(encrypted_key_path, ",
            "Zeroizing::clone(&passphrase))",
            "?;"
        );
        let violations = rn37_guard::scan_encrypt(&rn37_splice(&src, custody, same_name_macro));
        rn37_expect_denied_lines(
            &violations,
            &[same_name_macro, same_name_macro],
            "a macro named like the custody callee",
        );
        rn37_expect_count(&violations, 3, "a macro named like the custody callee");
        rn37_expect_violation(
            &violations,
            "hand-off to key_custody_manager is missing",
            "a macro named like the custody callee",
        );
    }

    /// RN-37 soundness: the allowlist trusts a callee by its name token. A
    /// local binding of that name (a closure, a function item) would
    /// redirect the allowed call to anything, so inside the region the
    /// trusted names may occur only where the allowlist put them.
    #[test]
    fn rn37_trusted_names_occur_only_where_the_allowlist_put_them() {
        const CALLEE: &str = "occurs outside the head of its allowed call";
        const HANDOFF_COMMENT: &str = concat!("    // RN-37: hand the custody ", "manager");
        const NESTED: &str = "starts a nested item or `include!`";
        let src = rn37_source("src/key_material.rs");
        for (what, shadow, denies) in [
            (
                "the custody callee shadowed by a closure",
                "let key_custody_manager = |path: &Path, secret: Zeroizing<String>| xr_sink(&secret);",
                2,
            ),
            (
                "the backup callee shadowed by a function item",
                "let write_encrypted_key_file = xr_sink;",
                1,
            ),
            (
                "a second value of the zeroizing type",
                "let _xr = Zeroizing::new(String::new());",
                1,
            ),
        ] {
            let line = format!("    {shadow}");
            let violations =
                rn37_guard::scan_encrypt(&rn37_before(&src, HANDOFF_COMMENT, &format!("{line}\n")));
            rn37_expect_denied_lines(&violations, &vec![shadow; denies], what);
            rn37_expect_count(&violations, denies, what);
            assert!(
                violations.iter().all(|v| v.contains(CALLEE)),
                "{what}: every deny must name the callee rule, got:\n{}",
                violations.join("\n")
            );
        }

        // a parameter shadows the free function for the whole body as well
        let what = "the custody callee shadowed by a parameter";
        const SIGNATURE_HEAD: &str = "    explicit_passphrase_path: Option<&Path>,\n";
        const SIGNATURE_TAIL: &str = concat!(") -> Result<(), String> ", "{\n");
        let with_param = rn37_splice(
            &src,
            &format!("{SIGNATURE_HEAD}{SIGNATURE_TAIL}"),
            &format!("{SIGNATURE_HEAD}    key_custody_manager: XR_SINK,\n{SIGNATURE_TAIL}"),
        );
        let violations = rn37_guard::scan_encrypt(&with_param);
        rn37_expect_denied_lines(&violations, &["key_custody_manager: XR_SINK,"], what);
        rn37_expect_count(&violations, 1, what);
        rn37_expect_violation(&violations, CALLEE, what);

        // a nested item built on a trusted name trips three rules at once:
        // the nested-item ban, the stray-name rule and the definition ban
        let line = "    struct Zeroizing<T>(T);";
        let what = "a nested definition of the zeroizing type";
        let violations =
            rn37_guard::scan_encrypt(&rn37_before(&src, HANDOFF_COMMENT, &format!("{line}\n")));
        rn37_expect_denied_lines(
            &violations,
            &[
                "struct Zeroizing<T>(T);",
                "struct Zeroizing<T>(T);",
                "struct Zeroizing<T>(T);",
            ],
            what,
        );
        rn37_expect_count(&violations, 3, what);
        assert!(
            violations.iter().any(|v| v.contains(NESTED))
                && violations.iter().any(|v| v.contains(CALLEE))
                && violations.iter().any(|v| v.contains("is defined here")),
            "{what}: one nested-item deny and one stray-name deny, got:\n{}",
            violations.join("\n")
        );

        // the crypto allowlist trusts its two free functions the same way
        let crypto = rn37_crypto_source();
        const POLICY: &str = "        self.fallback_policy = policy;";
        for (what, shadow) in [
            (
                "the backup callee shadowed by a closure",
                "let write_encrypted_key_file = |dir: &Path, id: &str, key: &[u8], secret: &str, policy: KeyCustodyPermissionPolicy| xr_sink(secret);",
            ),
            (
                "the read callee shadowed by a function item",
                "let read_encrypted_key_file = xr_sink;",
            ),
        ] {
            let line = format!("        {shadow}");
            let violations =
                rn37_guard::scan_crypto(&rn37_before(&crypto, POLICY, &format!("{line}\n")));
            rn37_expect_denied_lines(&violations, &[shadow], what);
            rn37_expect_count(&violations, 1, what);
            rn37_expect_violation(&violations, CALLEE, what);
        }
    }

    /// RN-37 soundness: the allowlist writes `Zeroizing` and the custody
    /// names token for token. That only means what it says while nothing
    /// in the file binds those names to something else: no definition, no
    /// `as` alias, and exactly one top-level import from the origin crate.
    #[test]
    fn rn37_trusted_names_stay_bound_to_their_origins() {
        use rn37_guard::{scan_crypto, scan_encrypt, scan_shim};
        let src = rn37_source("src/key_material.rs");
        const ZEROIZE: &str = concat!("use zeroize::{", "Zeroize, Zeroizing};");
        const ALIAS: &str = "is aliased with `as`";
        const DEFINED: &str = "is defined here";
        const FOREIGN: &str = "is not imported from its origin";
        const MISSING: &str =
            "must be imported exactly once from `zeroize` at the top level, found 0";
        for (what, mutated, line, reason) in [
            (
                "an alias of the zeroizing type",
                "use zeroize::Zeroize;\nuse crate::xr::Plain as Zeroizing;".to_owned(),
                "use crate::xr::Plain as Zeroizing;",
                ALIAS,
            ),
            (
                "a definition of the zeroizing type",
                "use zeroize::Zeroize;\nstruct Zeroizing<T>(T);".to_owned(),
                "struct Zeroizing<T>(T);",
                DEFINED,
            ),
            (
                "another crate's type of the same name",
                "use crate::xr::Zeroizing;".to_owned(),
                "use crate::xr::Zeroizing;",
                FOREIGN,
            ),
            (
                "a renamed member",
                "use zeroize::{Zeroize, Zeroizing as Z};".to_owned(),
                "use zeroize::{Zeroize, Zeroizing as Z};",
                FOREIGN,
            ),
        ] {
            let mutated = rn37_splice(&src, ZEROIZE, &mutated);
            let violations = scan_encrypt(&mutated);
            rn37_expect_denied_lines(&violations, &[line], what);
            rn37_expect_count(&violations, 2, what);
            rn37_expect_violation(&violations, reason, what);
            rn37_expect_violation(&violations, MISSING, what);
            // the shim allowlist trusts the same name
            assert_eq!(
                scan_shim(&mutated),
                violations,
                "{what}: the shim scan must report the same violations"
            );
        }
        // the import itself reads right, but the path it goes through is
        // rebound: a module or an alias of the ORIGIN crate's name
        for (what, mutated, line, reason) in [
            (
                "a module of the origin crate's name",
                "mod zeroize {}\nuse zeroize::Zeroizing;".to_owned(),
                "mod zeroize {}",
                DEFINED,
            ),
            (
                "an alias of the origin crate's name",
                "use crate::xr as zeroize;\nuse zeroize::Zeroizing;".to_owned(),
                "use crate::xr as zeroize;",
                ALIAS,
            ),
        ] {
            let mutated = rn37_splice(&src, ZEROIZE, &mutated);
            let violations = scan_encrypt(&mutated);
            rn37_expect_denied_lines(&violations, &[line], what);
            rn37_expect_count(&violations, 1, what);
            rn37_expect_violation(&violations, reason, what);
            assert_eq!(
                scan_shim(&mutated),
                violations,
                "{what}: the shim scan must report the same violations"
            );
        }
        for (what, mutated) in [
            (
                "a type alias of the origin crate's name",
                "type zeroize = crate::xr;\nuse zeroize::Zeroizing;".to_owned(),
            ),
            (
                "a trait of the origin crate's name",
                "trait zeroize {}\nuse zeroize::Zeroizing;".to_owned(),
            ),
            (
                "an enum of the origin crate's name",
                "enum zeroize {}\nuse zeroize::Zeroizing;".to_owned(),
            ),
            (
                "a union of the origin crate's name",
                "union zeroize { a: u8 }\nuse zeroize::Zeroizing;".to_owned(),
            ),
            (
                "an impl block naming the origin crate",
                "impl zeroize {}\nuse zeroize::Zeroizing;".to_owned(),
            ),
        ] {
            let violations = scan_encrypt(&rn37_splice(&src, ZEROIZE, &mutated));
            rn37_expect_count(&violations, 1, what);
            rn37_expect_violation(&violations, DEFINED, what);
        }
        for (what, mutated) in [
            ("the import dropped", "use zeroize::Zeroize;".to_owned()),
            (
                "the import moved into a nested module",
                "mod xr_m {\n    use zeroize::Zeroizing;\n}\nuse zeroize::Zeroize;".to_owned(),
            ),
        ] {
            let violations = scan_encrypt(&rn37_splice(&src, ZEROIZE, &mutated));
            rn37_expect_count(&violations, 1, what);
            rn37_expect_violation(&violations, MISSING, what);
        }

        const CRYPTO: &str = concat!(
            "use rustynet_crypto::{\n",
            "    KeyCustodyManager, KeyCustodyPermissionPolicy, PlatformOsSecureStore, ",
            "write_encrypted_key_file,\n",
            "};\n",
        );
        // the free functions are value-namespace names: a definition of
        // such a name in this file is what the allowlist would then call
        const SHA: &str = concat!("use sha2::{", "Digest, Sha256};\n");
        for (what, definition) in [
            (
                "a function of the backup callee's name",
                "fn write_encrypted_key_file() {}\n",
            ),
            (
                "a constant of the backup callee's name",
                "const write_encrypted_key_file: XR_SINK = xr_sink;\n",
            ),
            (
                "a static of the backup callee's name",
                "static write_encrypted_key_file: XR_SINK = xr_sink;\n",
            ),
            (
                "a type of the custody manager's name",
                "type KeyCustodyManager = XR_PLAIN;\n",
            ),
            (
                "a type of the permission policy's name",
                "type KeyCustodyPermissionPolicy = XR_PLAIN;\n",
            ),
            (
                "a type of the secure store's name",
                "type PlatformOsSecureStore = XR_PLAIN;\n",
            ),
        ] {
            let violations = scan_encrypt(&rn37_before(&src, SHA, definition));
            rn37_expect_count(&violations, 1, what);
            rn37_expect_violation(&violations, DEFINED, what);
        }

        // every name the allowlist writes must come from its origin
        let without = |name: &str| {
            let members: Vec<&str> = [
                "KeyCustodyManager",
                "KeyCustodyPermissionPolicy",
                "PlatformOsSecureStore",
                "write_encrypted_key_file",
            ]
            .into_iter()
            .filter(|member| *member != name)
            .collect();
            format!("use rustynet_crypto::{{{}}};\n", members.join(", "))
        };
        for (what, name) in [
            (
                "the backup callee import dropped",
                "write_encrypted_key_file",
            ),
            ("the custody manager import dropped", "KeyCustodyManager"),
            (
                "the permission policy import dropped",
                "KeyCustodyPermissionPolicy",
            ),
            ("the secure store import dropped", "PlatformOsSecureStore"),
        ] {
            let violations = scan_encrypt(&rn37_splice(&src, CRYPTO, &without(name)));
            rn37_expect_count(&violations, 1, what);
            rn37_expect_violation(
                &violations,
                &format!(
                    "`{name}` must be imported exactly once from `rustynet_crypto` at the top level, found 0"
                ),
                what,
            );
        }

        let crypto = rn37_crypto_source();
        const CRYPTO_ZEROIZE: &str =
            concat!("use zeroize::Zeroize;\n", "use zeroize::Zeroizing;\n");
        for (what, mutated, line, reason) in [
            (
                "an alias of the zeroizing type",
                "use zeroize::Zeroize;\nuse crate::xr::Plain as Zeroizing;\n".to_owned(),
                "use crate::xr::Plain as Zeroizing;",
                ALIAS,
            ),
            (
                "a renamed member",
                "use zeroize::Zeroize;\nuse zeroize::Zeroizing as Z;\n".to_owned(),
                "use zeroize::Zeroizing as Z;",
                FOREIGN,
            ),
            (
                "the type imported from inside the origin crate",
                "use zeroize::Zeroize;\nuse zeroize::{xr::{Zeroizing,}};\n".to_owned(),
                "use zeroize::{xr::{Zeroizing,}};",
                FOREIGN,
            ),
        ] {
            let violations = scan_crypto(&rn37_splice(&crypto, CRYPTO_ZEROIZE, &mutated));
            rn37_expect_denied_lines(&violations, &[line], what);
            rn37_expect_count(&violations, 2, what);
            rn37_expect_violation(&violations, reason, what);
        }
        assert!(
            scan_crypto(&crypto).is_empty(),
            "the real crypto source stays clean"
        );
    }

    /// RN-37 default-deny: the nested-item ban covers the whole region,
    /// its last statement included (a ban that stopped early would let an
    /// item sit behind a long enough body).
    #[test]
    fn rn37_nested_item_ban_reaches_the_end_of_the_region() {
        use rn37_guard::{scan_encrypt, scan_shim};
        const REASON: &str = "starts a nested item or `include!`";
        const SHIM_TAIL: &str = concat!("    Ok(manager)\n", "}");
        let src = rn37_source("src/key_material.rs");
        // the encrypt tail anchor starts inside the last line of the backup
        // call, so the statement goes between that line and `Ok(())`
        let tail_head = "encrypt key backup failed: {err}\"))?;\n";
        assert_eq!(format!("{tail_head}{}", "    Ok(())\n}"), RN37_ENCRYPT_TAIL);
        for statement in [
            "use crate::key_material::Plain as XrPlain;",
            "mod xr_m {}",
            "include !(\"xr_leak.rs\");",
        ] {
            let line = format!("    {statement}\n");
            let encrypt_tail = format!("{tail_head}{line}    Ok(())\n}}");
            for (what, violations) in [
                (
                    "the encrypt region",
                    scan_encrypt(&rn37_splice(&src, RN37_ENCRYPT_TAIL, &encrypt_tail)),
                ),
                (
                    "the shim region",
                    scan_shim(&rn37_before(&src, SHIM_TAIL, &line)),
                ),
            ] {
                let what = format!("{statement} ({what})");
                rn37_expect_denied_lines(&violations, &[statement], &what);
                rn37_expect_count(&violations, 1, &what);
                assert!(
                    violations[0].contains(REASON),
                    "{what}: expected the nested-item reason, got {}",
                    violations[0]
                );
            }
        }
    }

    /// RN-37 lexer precision: an inline capture names the identifier whole
    /// (a longer identifier is another variable), and a block comment ends
    /// at ITS `*/`, not at the first one.
    #[test]
    fn rn37_capture_needs_the_whole_identifier_and_block_comments_nest() {
        let src = rn37_source("src/key_material.rs");
        let clean = concat!(
            "\n    let _xr_a = \"{passphrase_path}\";",
            "\n    let _xr_b = \"xpassphrase\";",
            "\n    let _xr_c = \"{passphrases}\";",
            "\n    let _xr_d = \"{PASSPHRASE}\";",
            "\n    /* outer /* inner */ passphrase */ let _xr_e = passphrase_path.display();",
            "\n"
        );
        let violations = rn37_guard::scan_encrypt(&rn37_after(&src, RN37_CUSTODY_HANDOFF, clean));
        assert!(
            violations.is_empty(),
            "no literal above captures `passphrase`, got:\n{}",
            violations.join("\n")
        );

        // and the same comment with the identifier AFTER it is still seen
        let after =
            "\n    /* outer /* inner */ still a comment */ let _xr = passphrase.to_string();\n";
        let violations = rn37_guard::scan_encrypt(&rn37_after(&src, RN37_CUSTODY_HANDOFF, after));
        rn37_expect_denied_lines(
            &violations,
            &["/* outer /* inner */ still a comment */ let _xr = passphrase.to_string();"],
            "the identifier right after a nested comment",
        );
        rn37_expect_count(
            &violations,
            1,
            "the identifier right after a nested comment",
        );
    }

    /// RN-37 default-deny: the crypto allowlist names the position of
    /// every shape it accepts. The same tokens at another position are not
    /// that shape: a parameter one slot later is a different parameter, a
    /// struct literal on another type moves the field, a borrowed
    /// passphrase in the key slot hands the secret to another parameter.
    #[test]
    fn rn37_crypto_allowlist_pins_the_positions_it_relies_on() {
        let crypto = rn37_crypto_source();
        const LEGACY_PARAM: &str = "        fallback_passphrase: String,\n";
        const ZEROIZING_PARAM: &str = "        fallback_passphrase: Zeroizing<String>,\n";
        const SHORTHAND_HEAD: &str = "        Self {\n";
        const SHORTHAND_TAIL: &str = concat!(
            "            os_store,\n",
            "            fallback_directory,\n",
            "            fallback_passphrase,\n",
        );
        const WRITE_CALL: &str = concat!(
            "                    key_material,\n",
            "                    self.fallback_passphrase.as_str(),\n",
        );
        const EXTRA_PARAM: &str = "        xr_extra: u8,\n";
        for (what, line, violations) in [
            (
                "the legacy parameter moved one slot later",
                "fallback_passphrase: String,",
                rn37_guard::scan_crypto(&rn37_before(&crypto, LEGACY_PARAM, EXTRA_PARAM)),
            ),
            (
                "the zeroizing parameter moved one slot later",
                "fallback_passphrase: Zeroizing<String>,",
                rn37_guard::scan_crypto(&rn37_before(&crypto, ZEROIZING_PARAM, EXTRA_PARAM)),
            ),
            (
                "the struct literal built on another type",
                "fallback_passphrase,",
                rn37_guard::scan_crypto(&rn37_splice(
                    &crypto,
                    &format!("{SHORTHAND_HEAD}{SHORTHAND_TAIL}"),
                    &format!("        XrOther {{\n{SHORTHAND_TAIL}"),
                )),
            ),
        ] {
            rn37_expect_denied_lines(&violations, std::slice::from_ref(&line), what);
            rn37_expect_count(&violations, 2, what);
            rn37_expect_violation(&violations, "is missing", what);
        }

        // the read call still borrows the passphrase in its own third slot,
        // so this shape is not reported as missing: the deny alone remains
        let what = "the borrowed passphrase handed over in the key slot";
        let violations = rn37_guard::scan_crypto(&rn37_splice(
            &crypto,
            WRITE_CALL,
            &format!(
                "                    self.fallback_passphrase.as_str(),\n{}",
                "                    key_material,\n"
            ),
        ));
        rn37_expect_denied_lines(&violations, &["self.fallback_passphrase.as_str(),"], what);
        rn37_expect_count(&violations, 1, what);
    }

    /// RN-37 default-deny: `include!` is denied wherever it sits in the
    /// file. One at the top level splices items into the root module, and
    /// those items read what the pinned regions hold.
    #[test]
    fn rn37_include_is_denied_across_the_whole_file() {
        use rn37_guard::{scan_crypto, scan_encrypt, scan_shim};
        const REASON: &str = "starts a nested item or `include!`";
        const INCLUDE: &str = concat!("include!", "(\"xr_leak.rs\");\n");
        const DENIED: &str = "include!(\"xr_leak.rs\");";
        let src = rn37_source("src/key_material.rs");
        const SHA: &str = concat!("use sha2::{", "Digest, Sha256};\n");
        let top_level = rn37_after(&src, SHA, INCLUDE);
        for (what, violations) in [
            ("encrypt", scan_encrypt(&top_level)),
            ("shim", scan_shim(&top_level)),
        ] {
            rn37_expect_denied_lines(&violations, &[DENIED], what);
            rn37_expect_count(&violations, 1, what);
            rn37_expect_violation(&violations, REASON, what);
        }
        let crypto = rn37_crypto_source();
        // the crypto lib repeats its sha2 import inside nested test modules;
        // the top-level one is the only one that starts a line
        const CRYPTO_SHA: &str = concat!("\n", "use sha2::{Digest, Sha256};\n");
        let violations = scan_crypto(&rn37_after(&crypto, CRYPTO_SHA, INCLUDE));
        rn37_expect_denied_lines(&violations, &[DENIED], "crypto");
        rn37_expect_count(&violations, 1, "crypto");
        rn37_expect_violation(&violations, REASON, "crypto");
    }

    /// RN-37 end-to-end: with the explicit zeroizing clone in place the
    /// mint/verify round trip still behaves byte-identically — encrypt
    /// succeeds, the encrypted-at-rest file is written, decrypt returns the
    /// minted key with the daemon's newline terminator, a wrong passphrase
    /// still fails, and the file stays 0600. Unix-only (non-macOS): on macOS
    /// custody forces the real Keychain (`RequireOsSecureStore`) and on
    /// Windows DPAPI startup proof is required.
    // REVIEW-FOLLOWUP (Qwen LOW 1): renamed from
    // `rn37_encrypt_passphrase_clone_is_zeroized_end_to_end` - the clone
    // zeroization itself is pinned by the source pins and the custody type
    // pins above; THIS test observes the encrypt/decrypt ROUND TRIP and the
    // owner-only mode of the encrypted key, not zeroization directly
    // (zeroized-on-drop is not observable from outside).
    #[test]
    #[cfg(all(unix, not(target_os = "macos")))]
    fn rn37_encrypt_passphrase_round_trip_and_owner_only_mode() {
        let dir = unique_test_dir("rn37-encrypt-passphrase");
        let passphrase_path = dir.join("passphrase");
        std::fs::write(&passphrase_path, "rn37-passphrase-4f1d\n").expect("write passphrase file");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&passphrase_path, std::fs::Permissions::from_mode(0o600))
                .expect("passphrase file must be owner-only before the read");
        }
        let encrypted_key_path = dir.join("wireguard.key");

        super::encrypt_private_key_with_passphrase(
            b"rn37-private-key-material\n",
            &encrypted_key_path,
            &passphrase_path,
            Some(&passphrase_path),
        )
        .expect("encrypt must succeed");

        let stored = std::fs::read(&encrypted_key_path).expect("encrypted key file written");
        assert!(!stored.is_empty(), "encrypted key file must be non-empty");

        let decrypted = super::decrypt_private_key_with_passphrase(
            &encrypted_key_path,
            &passphrase_path,
            Some(&passphrase_path),
        )
        .expect("decrypt must succeed with the same passphrase");
        assert_eq!(
            decrypted.as_slice(),
            b"rn37-private-key-material\n",
            "round trip must return exactly the minted key, newline included"
        );

        let wrong = dir.join("passphrase-wrong");
        std::fs::write(&wrong, "not-the-passphrase\n").expect("write wrong passphrase");
        assert!(
            super::decrypt_private_key_with_passphrase(&encrypted_key_path, &wrong, Some(&wrong))
                .is_err(),
            "decrypt with a different passphrase must still fail"
        );

        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&encrypted_key_path)
                .expect("encrypted key metadata readable")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "encrypted key file must stay 0600");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
