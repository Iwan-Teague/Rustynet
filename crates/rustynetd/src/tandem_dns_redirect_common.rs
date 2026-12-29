//! Shared strict validators and render-error type for the tandem transparent
//! DNS redirect renderers (Linux nftables and macOS pf). Both OS modules are
//! ungated and compile on every OS, so these checks are shared rather than
//! duplicated per OS. Pure checks only — no I/O, no process execution, no
//! backend types. Every field is strictly validated here before it is
//! allowed into rendered rule text.

use rustynet_control::managed_dns_handoff::{ManagedDnsEndpoint, MeshIpv4Prefix};
use std::net::Ipv4Addr;

/// Characters permitted inside an interface name in rendered rule text.
fn is_interface_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

/// Strict interface-name validation before any interpolation into rule text.
/// The accepted length is the per-OS limit (Linux kernel 15, `pf` 31).
pub(crate) fn validate_interface_name(
    name: &str,
    max_len: usize,
) -> Result<(), TandemDnsRedirectRenderError> {
    if name.is_empty() || name.len() > max_len {
        return Err(TandemDnsRedirectRenderError {
            reason: format!(
                "interface name must be 1-{max_len} ascii characters, got length {}",
                name.len()
            ),
        });
    }
    if !name.chars().all(is_interface_name_char) {
        return Err(TandemDnsRedirectRenderError {
            reason: "interface name contains characters outside [A-Za-z0-9._-]".to_string(),
        });
    }
    Ok(())
}

/// Strict generation validation: generation-scoped table/anchor names carry
/// a non-zero decimal generation suffix, mirroring the base `_g<N>`
/// convention.
pub(crate) fn validate_generation(generation: u64) -> Result<(), TandemDnsRedirectRenderError> {
    if generation == 0 {
        return Err(TandemDnsRedirectRenderError {
            reason: "generation must be non-zero".to_string(),
        });
    }
    Ok(())
}

/// Strict service-address validation: the translation target must sit inside
/// the mesh prefix so a mis-typed endpoint can never point the redirect at an
/// arbitrary off-mesh address.
pub(crate) fn validate_service_address(
    endpoint: &ManagedDnsEndpoint,
    mesh_prefix: Option<&MeshIpv4Prefix>,
) -> Result<Ipv4Addr, TandemDnsRedirectRenderError> {
    let address = endpoint.mesh_address();
    match mesh_prefix {
        Some(prefix) if prefix.contains(address) => Ok(address),
        _ => Err(TandemDnsRedirectRenderError {
            reason: "service address missing or outside the mesh prefix".to_string(),
        }),
    }
}

/// Parse and validate an explicit selected-source list for
/// [`rustynet_control::tandem_dns::TandemScope::NodeIds`]-scoped redirection.
/// The list must be non-empty; every entry must be a valid IPv4 address.
/// Order is preserved so rendering is deterministic for a given input.
pub(crate) fn validate_selected_sources(
    sources: &[String],
) -> Result<Vec<Ipv4Addr>, TandemDnsRedirectRenderError> {
    if sources.is_empty() {
        return Err(TandemDnsRedirectRenderError {
            reason: "explicit selected-source list must not be empty".to_string(),
        });
    }
    let mut parsed = Vec::with_capacity(sources.len());
    for source in sources {
        let addr: Ipv4Addr = source.parse().map_err(|_| TandemDnsRedirectRenderError {
            reason: format!("selected source {source:?} is not a valid IPv4 address"),
        })?;
        parsed.push(addr);
    }
    Ok(parsed)
}

/// Render error: every refusal carries a concrete reason and Display text
/// prefixed with "render refused" so a caller can never mistake a refusal for
/// an empty rule set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TandemDnsRedirectRenderError {
    pub reason: String,
}

impl std::fmt::Display for TandemDnsRedirectRenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "render refused: {}", self.reason)
    }
}

impl std::error::Error for TandemDnsRedirectRenderError {}
