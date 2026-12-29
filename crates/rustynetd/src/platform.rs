#![forbid(unsafe_code)]

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPlatform {
    Linux,
    MacOs,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformIntegrationStatus {
    pub platform: ClientPlatform,
    pub route_hook_ready: bool,
    pub dns_hook_ready: bool,
    pub firewall_hook_ready: bool,
    pub leak_matrix_passed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformParityError {
    MissingRouteHook,
    MissingDnsHook,
    MissingFirewallHook,
    LeakMatrixFailed,
}

impl fmt::Display for PlatformParityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlatformParityError::MissingRouteHook => f.write_str("missing route hook"),
            PlatformParityError::MissingDnsHook => f.write_str("missing dns hook"),
            PlatformParityError::MissingFirewallHook => f.write_str("missing firewall hook"),
            PlatformParityError::LeakMatrixFailed => f.write_str("leak matrix did not pass"),
        }
    }
}

impl std::error::Error for PlatformParityError {}

pub fn validate_platform_parity(
    status: PlatformIntegrationStatus,
) -> Result<(), PlatformParityError> {
    if !status.route_hook_ready {
        return Err(PlatformParityError::MissingRouteHook);
    }
    if !status.dns_hook_ready {
        return Err(PlatformParityError::MissingDnsHook);
    }
    if !status.firewall_hook_ready {
        return Err(PlatformParityError::MissingFirewallHook);
    }
    if !status.leak_matrix_passed {
        return Err(PlatformParityError::LeakMatrixFailed);
    }
    Ok(())
}

/// Wall-clock seconds since the Unix epoch, shared by the per-OS collectors.
/// Returns `0` when the platform clock is behind the epoch so age math fails
/// closed downstream. The `Result`-returning clocks in `peer_gossip` and
/// `enrollment_token` are deliberately separate: they fail closed on clock
/// error instead of returning 0.
pub(crate) fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// UID of `username` via nix, `None` when the user is not present on this
/// host (callers fail closed on `None`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn resolve_uid_for_username(username: &str) -> Option<u32> {
    nix::unistd::User::from_name(username)
        .ok()
        .flatten()
        .map(|user| user.uid.as_raw())
}

/// GID of `groupname` via nix, `None` when the group is not present on this
/// host (callers fail closed on `None`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn resolve_gid_for_groupname(groupname: &str) -> Option<u32> {
    nix::unistd::Group::from_name(groupname)
        .ok()
        .flatten()
        .map(|group| group.gid.as_raw())
}

#[cfg(test)]
mod tests {
    use super::{
        ClientPlatform, PlatformIntegrationStatus, PlatformParityError, validate_platform_parity,
    };

    #[test]
    fn macos_and_windows_parity_checks_pass_when_hooks_are_ready() {
        for platform in [ClientPlatform::MacOs, ClientPlatform::Windows] {
            let status = PlatformIntegrationStatus {
                platform,
                route_hook_ready: true,
                dns_hook_ready: true,
                firewall_hook_ready: true,
                leak_matrix_passed: true,
            };
            assert!(validate_platform_parity(status).is_ok());
        }
    }

    #[test]
    fn parity_check_fails_when_leak_matrix_is_not_green() {
        let status = PlatformIntegrationStatus {
            platform: ClientPlatform::Windows,
            route_hook_ready: true,
            dns_hook_ready: true,
            firewall_hook_ready: true,
            leak_matrix_passed: false,
        };
        assert_eq!(
            validate_platform_parity(status).err(),
            Some(PlatformParityError::LeakMatrixFailed)
        );
    }
}
