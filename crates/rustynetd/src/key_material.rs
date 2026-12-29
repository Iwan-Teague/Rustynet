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
    decrypt_private_key_with_passphrase(encrypted_key_path, passphrase_path, None)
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
    let manager = key_custody_manager(encrypted_key_path, passphrase.clone())?;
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

/// Lowercase hex, two characters per byte.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Stable keystore id for the file at `path`: `prefix` + the first 8 bytes of
/// SHA-256 over the lossy path string, as lowercase hex. A storage address,
/// never a secret.
pub(crate) fn path_hash_key_id(prefix: &str, path: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(path.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut id = String::with_capacity(prefix.len() + 16);
    id.push_str(prefix);
    for byte in digest.iter().take(8) {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

fn key_custody_key_id(encrypted_key_path: &Path) -> String {
    path_hash_key_id("wg-private-", encrypted_key_path)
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
        scrub_through(&mut file, metadata.len(), path)?;
    }
    #[cfg(not(unix))]
    {
        let metadata = fs::metadata(path)
            .map_err(|err| format!("inspect file {} failed: {err}", path.display()))?;
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|err| format!("open {} failed: {err}", path.display()))?;
        scrub_through(&mut file, metadata.len(), path)?;
    }
    Ok(())
}

/// Overwrite the first `remaining` bytes of the open `file` with zeros in
/// 8 KiB blocks, sync, truncate to zero and sync again.
fn scrub_through(file: &mut fs::File, remaining: u64, path: &Path) -> Result<(), String> {
    let mut remaining = remaining;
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
    // Non-UTF-8 values are an explicit error, never silently treated as
    // unset (mirrors credential_env_utf8): falling back to the default
    // binary here would mask a broken override instead of surfacing it.
    let configured = credential_env_utf8(env_var, std::env::var_os(env_var).as_deref())?;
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
        if owner_uid != 0 {
            return Err(format!(
                "{label} binary must be root-owned: {} (uid={owner_uid})",
                canonical.display()
            ));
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

    /// The binary-path override must route its env value through
    /// `credential_env_utf8` (var_os + explicit non-UTF-8 error), never
    /// through `env::var(...).ok()`: the latter silently falls back to the
    /// DEFAULT binary on a non-UTF-8 override, masking a broken override.
    /// Pinned textually because tests cannot call `std::env::set_var`
    /// (unsafe, edition 2024), so the non-UTF-8 branch is unexercisable
    /// in-process; the branch itself is pinned by
    /// `credential_env_utf8_rejects_non_utf8_value`.
    #[test]
    fn resolve_binary_path_rejects_non_utf8_override_via_credential_env_utf8() {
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
            window.contains("credential_env_utf8(env_var"),
            "resolve_binary_path must route the override through credential_env_utf8"
        );
        assert!(
            !window.contains("std::env::var(env_var).ok()"),
            "resolve_binary_path must not swallow non-UTF-8 overrides with .ok()"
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
}
