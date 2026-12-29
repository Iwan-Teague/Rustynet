//! Shared helpers for the three macOS launchd installers
//! (`ops_install_macos_anchor`, `ops_install_macos_exit`,
//! `ops_install_macos_relay`): the fail-closed label / domain /
//! destination validators, the atomic plist write and the argv-only
//! `launchctl` runner.
//!
//! Each installer keeps its own config and report types, mode enum and
//! executor (the anchor's reviewed-shape gate and the exit installer's
//! embedded-plist fallback stay in their own files); only the code the
//! three used to carry as byte-identical private copies lives here.

use std::path::Path;
use std::process::Command;

/// Fail-closed label check: a non-empty reverse-DNS ASCII identifier, so
/// no shell metacharacter can reach `launchctl`.
pub(crate) fn validate_label(label: &str) -> Result<(), String> {
    if label.is_empty()
        || !label.contains('.')
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err("launchd label must be a reverse-DNS ASCII identifier".to_owned());
    }
    Ok(())
}

/// Fail-closed domain check: `system` or `gui/<uid>`.
pub(crate) fn validate_domain(domain: &str) -> Result<(), String> {
    if domain == "system" {
        return Ok(());
    }
    if let Some(uid) = domain.strip_prefix("gui/")
        && !uid.is_empty()
        && uid.bytes().all(|b| b.is_ascii_digit())
    {
        return Ok(());
    }
    Err("launchd domain must be `system` or `gui/<uid>`".to_owned())
}

/// The installer's target checks, in order: label, domain, then — outside
/// a dry run — an absolute destination path.
pub(crate) fn validate_launchd_target(
    label: &str,
    domain: &str,
    dest_plist_path: &Path,
    dry_run: bool,
) -> Result<(), String> {
    validate_label(label)?;
    validate_domain(domain)?;
    if !dry_run && !dest_plist_path.is_absolute() {
        return Err(format!(
            "launchd destination must be absolute: {}",
            dest_plist_path.display()
        ));
    }
    Ok(())
}

/// The `launchctl` target `"{domain}/{label}"`.
pub(crate) fn domain_target(domain: &str, label: &str) -> String {
    format!("{domain}/{label}")
}

/// The source plist read from disk. A dry run treats an absent source as
/// an empty body (nothing is written).
pub(crate) fn read_source_plist(path: &Path, dry_run: bool) -> Result<String, String> {
    if dry_run && !path.exists() {
        return Ok(String::new());
    }
    std::fs::read_to_string(path)
        .map_err(|err| format!("read source plist at {} failed: {err}", path.display()))
}

/// Write `body` to `dest` through `.{file name}.tmp` (mode 0o644) and a
/// rename. `fallback_name` names the temp file only when the destination
/// has no UTF-8 file name.
pub(crate) fn write_plist_atomic(
    dest: &Path,
    body: &str,
    fallback_name: &str,
) -> Result<(), String> {
    let parent = dest
        .parent()
        .ok_or_else(|| format!("destination {} has no parent directory", dest.display()))?;
    let tmp = parent.join(format!(
        ".{}.tmp",
        dest.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(fallback_name)
    ));
    std::fs::write(&tmp, body.as_bytes())
        .map_err(|err| format!("write {} failed: {err}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
    }
    std::fs::rename(&tmp, dest).map_err(|err| {
        format!(
            "rename {} -> {} failed: {err}",
            tmp.display(),
            dest.display()
        )
    })?;
    Ok(())
}

/// Run `launchctl <args>` (argv-only) and record the step. A dry run only
/// records the planned step; a failed call is recorded and tolerated when
/// `allow_failure` is set and fails the installer otherwise.
pub(crate) fn run_launchctl(
    args: &[&str],
    dry_run: bool,
    steps: &mut Vec<String>,
    allow_failure: bool,
) -> Result<(), String> {
    if dry_run {
        steps.push(format!("would run: launchctl {}", args.join(" ")));
        return Ok(());
    }
    let output = Command::new("launchctl")
        .args(args)
        .output()
        .map_err(|err| format!("launchctl exec failed: {err}"))?;
    let summary = format!(
        "launchctl {} (exit={})",
        args.join(" "),
        output.status.code().unwrap_or(-1)
    );
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if allow_failure {
            steps.push(format!("{summary}; ignored: {}", stderr.trim()));
            return Ok(());
        }
        return Err(format!("{summary}: {stderr}"));
    }
    steps.push(summary);
    Ok(())
}
