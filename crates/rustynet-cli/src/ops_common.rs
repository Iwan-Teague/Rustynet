//! Small helpers the ops modules used to carry as byte-identical private
//! copies: cwd-relative path resolution, the markdown report writer, and
//! the lowercase-hex predicate / encoder.
//!
//! Declared in both crate roots (the binary compiles its own module tree):
//! unconditional in `main.rs`, `vm-lab`-gated in `lib.rs`, matching the
//! modules compiled in both trees (`ops_cross_network_reports`,
//! `release_manifest`).

use std::fs;
use std::path::{Path, PathBuf};

/// Resolve `path` against the process cwd unless it is already absolute.
pub(crate) fn resolve_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir()
        .map_err(|err| format!("resolve current directory failed: {err}"))?;
    Ok(cwd.join(path))
}

/// Write `body` to `path`, creating its parent directory first.
pub(crate) fn write_markdown(path: &Path, body: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "create output parent directory failed ({}): {err}",
                parent.display()
            )
        })?;
    }
    fs::write(path, body).map_err(|err| format!("write output failed ({}): {err}", path.display()))
}

/// A 40-character lowercase-hex string (a SHA-1 commit id).
pub(crate) fn is_lower_hex_sha40(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Lowercase hex, two characters per byte.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
