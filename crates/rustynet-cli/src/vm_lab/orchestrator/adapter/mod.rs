#![allow(dead_code)]
pub mod android;
pub mod factory;
pub mod ios;
pub mod linux;
pub mod linux_install;
pub mod linux_membership;
pub mod linux_relay_tokens;
pub mod linux_traffic;
pub mod macos;
pub mod macos_exit_traffic;
pub mod macos_install;
pub mod macos_manifest_seam;
pub mod macos_membership;
pub mod macos_traffic;
pub mod node_adapter;
pub mod ssh;
pub mod validated_args;
pub mod verifier_key;
pub mod windows;
pub mod windows_install;
pub mod windows_membership;
pub mod windows_traffic;

/// The ONLY sanctioned `<alias>-bootstrap` node-id mint (QH-68 class;
/// `NodeEngineSetupProvenanceAudit_2026-09-09.md` F2).
///
/// At INSTALL time no daemon exists yet to ask for its identity, so the
/// label-derived bootstrap id is unavoidable; the install adapters call this
/// named helper so the mint is explicit and greppable instead of an inline
/// `unwrap_or_else` fallback. At ENFORCE time it is NOT unavoidable —
/// `EnforceBaselineRuntime` is transitively downstream of `CollectPubkeys`,
/// so reaching enforce with `ctx.node_ids` empty means a skip/reuse path
/// bypassed collection — and the enforce paths must fail closed instead of
/// inventing an identity (see `linux_install::enforce_daemon`,
/// `macos_install::enforce_daemon`).
pub(crate) fn mint_bootstrap_node_id(alias: &str) -> String {
    format!("{alias}-bootstrap")
}

/// Unique per-invocation token for adapter- and stage-owned temporary paths
/// (bundle-issuer env files and issue dirs, source-archive staging). The pid
/// alone collided across parallel issuances in one process — the test harness
/// runs many of them as threads — where one thread's write/scp/tar clobbered
/// another's in-flight file, minting empty verifier keys (observed on a
/// 16-thread lab host). The pid keeps the name debuggable; nanos plus a
/// monotonic counter separate calls landing in the same nanosecond (the
/// `TEMP_SEQUENCE` precedent in `orchestrator::context`).
pub(crate) fn unique_temp_token() -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{}_{:x}_{:x}",
        std::process::id(),
        nanos,
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

/// Create a collision-free, owner-only temporary file for parallel adapter
/// workers. The caller removes the persisted path after transfer.
pub(super) fn write_secure_temp_file(
    prefix: &str,
    suffix: &str,
    content: &[u8],
) -> Result<std::path::PathBuf, crate::vm_lab::orchestrator::error::AdapterError> {
    use std::io::Write;

    let mut file = tempfile::Builder::new()
        .prefix(prefix)
        .suffix(suffix)
        .tempfile()
        .map_err(|err| crate::vm_lab::orchestrator::error::AdapterError::Io {
            message: format!("create temp file failed: {err}"),
        })?;
    file.write_all(content).map_err(|err| {
        crate::vm_lab::orchestrator::error::AdapterError::Io {
            message: format!("write temp file failed: {err}"),
        }
    })?;
    file.flush()
        .map_err(|err| crate::vm_lab::orchestrator::error::AdapterError::Io {
            message: format!("flush temp file failed: {err}"),
        })?;
    let (_open_file, path) =
        file.keep()
            .map_err(|err| crate::vm_lab::orchestrator::error::AdapterError::Io {
                message: format!("persist temp file failed: {err}"),
            })?;
    Ok(path)
}

// ── Shared decoders (one definition for the per-platform adapters) ───────────

/// Minimal base64 decode that handles the standard alphabet (A-Z, a-z, 0-9, +, /).
/// Used for the 44-char `WireGuard` key (32 bytes → 44 base64 chars with `=` padding).
pub(super) fn base64_decode_simple(encoded: &[u8]) -> Result<Vec<u8>, String> {
    // Filter out whitespace.
    let filtered: Vec<u8> = encoded
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if filtered.is_empty() {
        return Err("empty base64 input".to_owned());
    }
    // Lookup table: ASCII byte → 6-bit value (64 = padding, 255 = invalid).
    let mut table = [255u8; 256];
    for (i, ch) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*ch as usize] = i as u8;
    }
    table[b'=' as usize] = 64;

    let mut output = Vec::with_capacity((filtered.len() * 3) / 4);
    let mut i = 0;
    while i + 3 < filtered.len() {
        let a = table[filtered[i] as usize];
        let b = table[filtered[i + 1] as usize];
        let c = table[filtered[i + 2] as usize];
        let d = table[filtered[i + 3] as usize];
        if a == 255 || b == 255 {
            return Err(format!("invalid base64 character at position {i}"));
        }
        output.push((a << 2) | (b >> 4));
        if c != 64 {
            output.push(((b & 0xf) << 4) | (c >> 2));
        }
        if d != 64 {
            output.push(((c & 0x3) << 6) | d);
        }
        i += 4;
    }
    Ok(output)
}

/// Decode a 44-character base64 WireGuard public key into 64 lowercase
/// hex characters.
pub(super) fn decode_wireguard_pubkey_to_hex(value: &str) -> Result<String, String> {
    let decoded = base64_decode_simple(value.as_bytes())
        .map_err(|err| format!("base64 decode of WireGuard public key failed: {err}"))?;
    if decoded.len() != 32 {
        return Err(format!(
            "expected 32-byte WireGuard public key, got {} bytes",
            decoded.len()
        ));
    }
    let mut out = String::with_capacity(64);
    for byte in decoded {
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

/// Decode a standard-alphabet base64 payload through the local `base64 -d`.
/// (The macOS and Windows membership adapters forward peer snapshots this way.)
pub(super) fn base64_std_decode(encoded: &str) -> Result<Vec<u8>, String> {
    let clean: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    use std::io::Write;
    use std::process::{Command, Stdio};
    let output = Command::new("base64")
        .arg("-d")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(clean.as_bytes());
            }
            child.wait_with_output()
        })
        .map_err(|err| format!("base64 -d spawn failed: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(format!("base64 -d failed: {stderr}"));
    }
    Ok(output.stdout)
}

/// Decode a standard-alphabet base64 payload, reporting failure as a protocol
/// error.
pub(super) fn base64_decode(
    encoded: &str,
) -> Result<Vec<u8>, crate::vm_lab::orchestrator::error::AdapterError> {
    base64_std_decode(encoded).map_err(|err| {
        crate::vm_lab::orchestrator::error::AdapterError::Protocol {
            message: format!("base64 decode of membership snapshot failed: {err}"),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::unique_temp_token;

    /// Parallel issuances in one test process share the pid; the token must
    /// still separate every call, or two threads clobber each other's
    /// in-flight env file / issue dir / staging tarball again.
    #[test]
    fn unique_temp_token_never_repeats() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            assert!(seen.insert(unique_temp_token()), "token repeated");
        }
        assert!(
            unique_temp_token().starts_with(&format!("{}_", std::process::id())),
            "token must keep the pid prefix for debuggability"
        );
    }
}
