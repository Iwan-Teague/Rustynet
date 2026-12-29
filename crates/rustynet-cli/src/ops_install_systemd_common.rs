//! Shared helpers for the systemd unit installers
//! (`ops_install_systemd_relay`, `ops_install_systemd_exit`,
//! `ops_install_systemd_service`): the atomic unit-file write and the
//! argv-only `systemctl` runner.
//!
//! Each installer keeps its own config and report types, mode enum,
//! embedded unit and executor; the service installer's ownership split
//! (`validate()` refusing the relay and DNS kinds) stays in its own file.

use std::path::Path;
use std::process::Command;

/// Write `body` to `dest` through `.{file name}.tmp` (mode 0o644) and a
/// rename. `fallback_name` names the temp file only when the destination
/// has no UTF-8 file name.
pub(crate) fn write_unit_atomic(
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
            .and_then(|n| n.to_str())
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
            "rename {} → {} failed: {err}",
            tmp.display(),
            dest.display()
        )
    })?;
    Ok(())
}

/// Run `systemctl <args>` (argv-only) and record the step. A dry run only
/// records the planned step.
pub(crate) fn run_systemctl(
    args: &[&str],
    dry_run: bool,
    steps: &mut Vec<String>,
) -> Result<(), String> {
    if dry_run {
        steps.push(format!("would run: systemctl {}", args.join(" ")));
        return Ok(());
    }
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|err| format!("systemctl exec failed: {err}"))?;
    let summary = format!(
        "systemctl {} (exit={})",
        args.join(" "),
        output.status.code().unwrap_or(-1)
    );
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{summary}: {stderr}"));
    }
    steps.push(summary);
    Ok(())
}
