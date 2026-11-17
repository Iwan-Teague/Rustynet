#![allow(dead_code)]
//! Cross-OS anchor capability-advertisement validation.
//!
//! This is the orchestrator-native port of the
//! capability-advertisement surface of the Linux-only
//! `live_linux_anchor_test` bin, refitted to drive the single probe it
//! needs (`rustynet anchor list`) through the hardened
//! [`RemoteShellHost`] seam instead of the bin's raw
//! `capture_anchor_list_from_host` shell-out. The bin built a shell body
//! string per probe; here the one probe is an explicit argv +
//! Rust-side parsing of [`RemoteExitStatus::stdout`], so no shell string
//! is ever constructed from a non-constant value.
//!
//! Scope: the anchor CAPABILITY-ADVERTISEMENT surface, which works
//! cross-OS today (the same six [`anchor.*`] capabilities are advertised
//! on every OS — see
//! [`NodeRole::product_capabilities_for_platform`](crate::vm_lab::orchestrator::role::NodeRole)).
//! The two checks here are PURE PARSERS over the text the daemon prints
//! for `rustynet anchor list`:
//!
//! 1. [`validate_anchor_capabilities`] — assert the anchor's own row
//!    carries ALL required anchor capabilities.
//! 2. [`validate_anchor_gossip_seed`] — assert the primary anchor
//!    carries `anchor.gossip_seed` and at least one node advertises it.
//!
//! Neither parser needs a listener, an enrollment token, or a
//! membership-mutation: they only read the `anchor list` stdout + the
//! anchor's node-id. The runtime-dependent substages (bundle-pull
//! loopback, invalid-token, log-redaction, enrollment-endpoint) and the
//! mutation substages (gossip-priority, downgrade-revocation) from the
//! bin are NOT ported here — they require anchor bundle-pull /
//! enrollment runtime setup in the orchestrator install path and the
//! Windows membership-mutation backend, and are reported as explicit
//! skips by the owning stage rather than silently dropped.
//!
//! Security posture (per `CLAUDE.md` / `documents/SecurityMinimumBar.md`):
//!
//! * Argv-only: the single probe is a fixed argument vector with no
//!   untrusted interpolation. The POSIX backend wraps argv in `sudo -n`;
//!   the Windows backend forwards it via PowerShell `-EncodedCommand`.
//! * Read-only: `anchor list` only reads the daemon's membership view;
//!   nothing is mutated.
//! * Fail closed: a transport error or a non-zero `anchor list` exit is
//!   surfaced as `Err`, never a silent pass.

use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::vm_lab::VmGuestPlatform;
use crate::vm_lab::orchestrator::remote_shell::RemoteShellHost;

/// Capabilities the daemon must advertise for an anchor node, exactly
/// mirroring the bin's `REQUIRED_ANCHOR_CAPS`. These are the six
/// composable anchor capabilities plus the `anchor` marker and the
/// `relay_host` capability anchors co-advertise. The set matches
/// [`NodeRole::Anchor`](crate::vm_lab::orchestrator::role::NodeRole)'s
/// product capabilities plus `relay_host` (anchors run as relay hosts).
const REQUIRED_ANCHOR_CAPS: &[&str] = &[
    "anchor",
    "relay_host",
    "anchor.gossip_seed",
    "anchor.bundle_pull",
    "anchor.enrollment_endpoint",
    "anchor.relay_colocation",
    "anchor.port_mapping_authoritative",
];

// ── Per-OS membership snapshot/log paths ──────────────────────────────
//
// `rustynet anchor list` reconstructs the anchor view from the on-disk
// signed membership snapshot + append log. The canonical per-OS paths
// match the orchestrator's install + daemon defaults:
//
//   * Linux:   /var/lib/rustynet/membership.{snapshot,log}
//              (rustynetd::daemon::DEFAULT_MEMBERSHIP_{SNAPSHOT,LOG}_PATH
//               on a non-Windows daemon build; pinned as literals here so
//               the path is host-build-independent — the build host may
//               be macOS, where those cfg-gated constants would resolve
//               to the macOS-build values).
//   * macOS:   /usr/local/var/rustynet/membership/membership.{snapshot,log}
//              (vm_lab::orchestrator::adapter::macos_install::
//               MACOS_MEMBERSHIP_SNAPSHOT_PATH and the sibling log path).
//   * Windows: C:\ProgramData\RustyNet\membership\membership.{snapshot,log}
//              (rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_
//               {SNAPSHOT,LOG}_PATH).

const LINUX_MEMBERSHIP_SNAPSHOT_PATH: &str = "/var/lib/rustynet/membership.snapshot";
const LINUX_MEMBERSHIP_LOG_PATH: &str = "/var/lib/rustynet/membership.log";
const MACOS_MEMBERSHIP_SNAPSHOT_PATH: &str =
    "/usr/local/var/rustynet/membership/membership.snapshot";
const MACOS_MEMBERSHIP_LOG_PATH: &str = "/usr/local/var/rustynet/membership/membership.log";

/// Per-OS `(rustynet program, snapshot path, log path)` for the
/// `anchor list` probe. The POSIX backend runs this under `sudo -n`, and
/// RHEL-family `sudo` (e.g. Rocky) ships a `secure_path` that omits
/// `/usr/local/bin`, so a bare `rustynet` program name resolves on Debian but
/// fails "command not found" on Rocky. Name the CLI by its absolute install
/// path (`/usr/local/bin/rustynet` on both Linux and macOS — the same path
/// admin_issue.rs / exit_demotion_residue.rs already use) so the probe is
/// PATH-independent. The Windows row references the reviewed
/// `rustynetd::windows_paths` constants so a canonical-layout rename
/// surfaces at compile time; Linux + macOS use module constants pinned
/// to the orchestrator install defaults (and host-build-independent).
fn anchor_list_invocation(
    platform: VmGuestPlatform,
) -> Result<(&'static str, String, String), String> {
    match platform {
        VmGuestPlatform::Linux => Ok((
            "/usr/local/bin/rustynet",
            LINUX_MEMBERSHIP_SNAPSHOT_PATH.to_owned(),
            LINUX_MEMBERSHIP_LOG_PATH.to_owned(),
        )),
        VmGuestPlatform::Macos => Ok((
            "/usr/local/bin/rustynet",
            MACOS_MEMBERSHIP_SNAPSHOT_PATH.to_owned(),
            MACOS_MEMBERSHIP_LOG_PATH.to_owned(),
        )),
        VmGuestPlatform::Windows => Ok((
            "rustynet.exe",
            rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_SNAPSHOT_PATH.to_owned(),
            rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_LOG_PATH.to_owned(),
        )),
        VmGuestPlatform::Ios | VmGuestPlatform::Android => Err(format!(
            "anchor capability advertisement validation is only implemented for Linux, macOS, and Windows (got {platform:?})"
        )),
    }
}

/// Drive the anchor capability-advertisement proof for `platform`:
/// capture `rustynet anchor list` over the shell, then feed the output
/// to both pure parsers. Returns the gossip-seed summary string on
/// success.
///
/// Fail-closed contract: a transport error OR a non-zero `anchor list`
/// exit returns `Err` (never a silent pass — an unreadable membership
/// view must surface as a failure, not be treated as "no capabilities").
pub fn validate_anchor_capability_advertisement(
    shell: &dyn RemoteShellHost,
    platform: VmGuestPlatform,
    anchor_node_id: &str,
) -> Result<String, String> {
    let (program, snapshot, log) = anchor_list_invocation(platform)?;
    // Argv-only: a fixed argument vector. The POSIX backend wraps this in
    // `sudo -n`; the Windows backend forwards it via `-EncodedCommand`.
    // The only non-constant elements are the reviewed per-OS path
    // strings — never any untrusted value.
    let argv = [
        program,
        "anchor",
        "list",
        "--snapshot",
        snapshot.as_str(),
        "--log",
        log.as_str(),
    ];
    let status = shell
        .run_argv(&argv, &[], &[])
        .map_err(|err| format!("anchor list run_argv failed: {err}"))?;
    if status.code != 0 {
        return Err(format!(
            "anchor list exited {} (stdout: {}; stderr: {})",
            status.code,
            output_snippet(&status.stdout),
            output_snippet(&status.stderr)
        ));
    }
    let anchor_list = String::from_utf8_lossy(&status.stdout).into_owned();

    validate_anchor_capabilities(&anchor_list, anchor_node_id)?;
    let gossip_summary = validate_anchor_gossip_seed(&anchor_list, anchor_node_id)?;
    Ok(gossip_summary)
}

/// First 200 bytes of a command-output blob, single-lined, for embedding in a
/// failure string without flooding the report.
fn output_snippet(output: &[u8]) -> String {
    let snippet = String::from_utf8_lossy(output)
        .chars()
        .take(200)
        .collect::<String>()
        .replace('\n', " ")
        .trim()
        .to_owned();
    if snippet.is_empty() {
        "<empty>".to_owned()
    } else {
        snippet
    }
}

// ── Pure parsers (copied verbatim from `live_linux_anchor_test`) ──────

/// Assert the anchor's row in `rustynet anchor list` output carries ALL
/// required anchor capabilities. Copied verbatim from the bin's
/// `validate_anchor_capabilities`.
fn validate_anchor_capabilities(anchor_list: &str, anchor_node_id: &str) -> Result<(), String> {
    let row = anchor_list
        .lines()
        .find(|line| line.starts_with(anchor_node_id))
        .ok_or_else(|| format!("anchor node {anchor_node_id} missing from anchor list"))?;
    for capability in REQUIRED_ANCHOR_CAPS {
        // Word-boundary match — a substring check would accept a
        // hypothetical future cap like `anchor.gossip_seed_v2` and
        // hide a real drop of `anchor.gossip_seed`.
        if !row_has_capability(row, capability) {
            return Err(format!(
                "anchor capability {capability} missing for {anchor_node_id}: {row}"
            ));
        }
    }
    Ok(())
}

/// Dedicated gossip-seed advertisement check. Reads the `rustynet anchor
/// list` output that the running daemon derived from its in-memory
/// membership snapshot and asserts:
///   * the primary anchor carries `anchor.gossip_seed`
///   * at least one node total advertises `anchor.gossip_seed`
///
/// Copied from the bin's `validate_anchor_gossip_seed`; the only change
/// is the parameter — the bin took the whole `Config` but used only
/// `config.anchor_node_id`, so this takes that `anchor_node_id: &str`
/// directly.
///
/// The daemon hashes this same view into the runtime
/// `anchor_gossip_seed_peer_ids` set used by gossip re-broadcast
/// targeting, so an advertisement-side regression would also break
/// runtime targeting. The check is intentionally parser-only (no host
/// mutation) so it is cheap to run on every live-lab pass.
fn validate_anchor_gossip_seed(anchor_list: &str, anchor_node_id: &str) -> Result<String, String> {
    let seed_rows: Vec<&str> = anchor_list
        .lines()
        .filter(|line| row_has_capability(line, "anchor.gossip_seed"))
        .collect();
    if seed_rows.is_empty() {
        return Err(
            "no node in anchor list advertises anchor.gossip_seed — daemon membership view is missing the capability"
                .to_owned(),
        );
    }
    let primary_row = anchor_list
        .lines()
        .find(|line| line.starts_with(anchor_node_id))
        .ok_or_else(|| {
            format!("primary anchor {anchor_node_id} missing from anchor list while checking gossip_seed")
        })?;
    if !row_has_capability(primary_row, "anchor.gossip_seed") {
        return Err(format!(
            "primary anchor {anchor_node_id} is missing anchor.gossip_seed capability: {primary_row}"
        ));
    }
    let seed_node_ids: Vec<String> = seed_rows
        .iter()
        .filter_map(|line| line.split_once(' ').map(|(node_id, _)| node_id.to_owned()))
        .collect();
    Ok(format!(
        "primary={} seed_count={} seeds={}",
        anchor_node_id,
        seed_node_ids.len(),
        seed_node_ids.join(",")
    ))
}

/// Word-boundary capability match. The daemon emits anchor rows as
/// `<node_id> capabilities=<csv>` with CSV entries separated by `,`
/// (see `crates/rustynet-cli/src/main.rs::render_anchor_list`). A
/// naive `line.contains("anchor.gossip_seed")` would also match a
/// hypothetical future capability `anchor.gossip_seed_v2` and let a
/// drift pass silently. Anchor here on the explicit CSV separators
/// so a future capability rename surfaces as a test break instead.
fn row_has_capability(line: &str, capability: &str) -> bool {
    let Some((_, csv)) = line.split_once("capabilities=") else {
        return false;
    };
    // Strip a trailing newline / whitespace so the terminator
    // boundary check works for the last entry.
    let csv = csv.trim();
    csv.split(',').any(|entry| entry.trim() == capability)
}

// ── Runtime-dependent bundle-pull substages (cross-OS, gated) ─────────
//
// Ported from the formerly Linux-only `live_linux_anchor_test` bin's
// Phase-29 RemoteShellHost-driven substages. They prove the daemon's
// anchor bundle-pull listener actually serves the signed membership
// snapshot to an authorised token, rejects an unauthorised one, and
// (Linux) redacts the raw token from the journal. Every probe is an
// explicit RemoteShellHost call (read_file / tcp_send_recv / run_argv)
// with Rust-side parsing — no shell string is built from a non-constant
// value. The owning stage runs these only where
// [`anchor_lab_runtime_implemented`] holds (Linux inline; macOS through
// the dedicated macOS anchor validator set, MAC-D1) and reported-skips
// the rest, never consulting `NodeRole::Anchor::is_supported_for_platform`
// — gating a stage on the same predicate whose promotion requires the
// stage's own green run is circular (MAC-D1,
// `MacCellsHarvest_2026-08-28.md` §2.2), the same decoupling
// `relay_lab_runtime_implemented` / `active_exit_runtime_implemented`
// already apply to their stages.

/// Is the anchor bundle-pull RUNTIME (loopback / invalid-token /
/// log-redaction) implemented and live-provable for this platform —
/// independent of the posture-promotion gate
/// (`NodeRole::Anchor::is_supported_for_platform`)?
///
/// * Linux: yes — the inline substages run against the token
///   `ops install-systemd` seeds for admin-role nodes.
/// * macOS: yes — the runtime is implemented (`AnchorRuntimeParams::
///   for_platform` carries the macOS token path) and its provisioning +
///   evidence path is the dedicated macOS anchor validator set
///   (`deploy_macos_anchor_profile` /
///   `validate_macos_anchor_bundle_pull` /
///   `validate_macos_anchor_port_mapping_authority`, dispatched by
///   `--anchor-platform macos`). The owning stage delegates macOS runtime
///   coverage to that set instead of running the inline substages, whose
///   token provisioning lives behind the validator set's deploy stage.
/// * Windows: no — bundle-pull token/listener provisioning is not wired
///   (cross-OS Phase 8); reported-skip, never a silent pass.
///
/// Mirrors `relay_lab_runtime_implemented` /
/// `active_exit_runtime_implemented` (MAC-D1 de-circularisation).
pub fn anchor_lab_runtime_implemented(platform: VmGuestPlatform) -> bool {
    matches!(platform, VmGuestPlatform::Linux | VmGuestPlatform::Macos)
}

/// Linux anchor bundle-pull token path — seeded by `ops install-systemd`
/// for admin-role nodes (mirrors `ops_install_systemd`'s
/// `ANCHOR_BUNDLE_PULL_TOKEN_PATH`).
const LINUX_ANCHOR_BUNDLE_PULL_TOKEN_PATH: &str = "/var/lib/rustynet/anchor-bundle-pull.token";
/// macOS/Windows token paths: best-effort install-layout analogues. The
/// substages are gated to Linux until Phase 8 wires + evidences the
/// macOS/Windows bundle-pull token provisioning, so these are not yet
/// exercised on a live run.
const MACOS_ANCHOR_BUNDLE_PULL_TOKEN_PATH: &str =
    "/usr/local/var/rustynet/anchor-bundle-pull.token";
const WINDOWS_ANCHOR_BUNDLE_PULL_TOKEN_PATH: &str =
    "C:\\ProgramData\\RustyNet\\anchor-bundle-pull.token";
/// Loopback address the daemon binds its bundle-pull listener on (the
/// `RUSTYNET_ANCHOR_BUNDLE_PULL_ADDR` default in the unit template).
/// Loopback-only, identical on every OS.
const ANCHOR_BUNDLE_PULL_ADDR: &str = "127.0.0.1:51822";

/// Per-anchor runtime parameters for the bundle-pull substages, lifted
/// from the bin's `Config` but carrying only the orchestrator's per-OS
/// install-path defaults (the SSH transport is the `RemoteShellHost` the
/// stage already builds). The enrollment-endpoint substage is NOT driven
/// from here yet: the capability's authorisation gate is enforced in the
/// daemon (D-3), but the LAN-exposed enrollment listener it names is not
/// built, so there is no endpoint for a positive substage to probe. See
/// `documents/operations/active/AnchorEnrollmentEndpointEnforcementDesign_2026-08-27.md`
/// §7-§8.
pub struct AnchorRuntimeParams {
    pub platform: VmGuestPlatform,
    pub anchor_bundle_pull_addr: String,
    pub anchor_token_path: String,
    pub membership_snapshot_path: String,
}

impl AnchorRuntimeParams {
    /// Build from the orchestrator's per-OS install-path defaults. The
    /// membership snapshot path reuses [`anchor_list_invocation`] so it
    /// stays in lock-step with the capability-advertisement probe.
    pub fn for_platform(platform: VmGuestPlatform) -> Result<Self, String> {
        let (_, snapshot, _log) = anchor_list_invocation(platform)?;
        let anchor_token_path = match platform {
            VmGuestPlatform::Linux => LINUX_ANCHOR_BUNDLE_PULL_TOKEN_PATH.to_owned(),
            VmGuestPlatform::Macos => MACOS_ANCHOR_BUNDLE_PULL_TOKEN_PATH.to_owned(),
            VmGuestPlatform::Windows => WINDOWS_ANCHOR_BUNDLE_PULL_TOKEN_PATH.to_owned(),
            VmGuestPlatform::Ios | VmGuestPlatform::Android => {
                return Err(format!(
                    "anchor runtime validation is only implemented for Linux, macOS, and Windows (got {platform:?})"
                ));
            }
        };
        Ok(Self {
            platform,
            anchor_bundle_pull_addr: ANCHOR_BUNDLE_PULL_ADDR.to_owned(),
            anchor_token_path,
            membership_snapshot_path: snapshot,
        })
    }
}

/// Prove the anchor bundle-pull listener returns the signed membership
/// snapshot byte-for-byte for an authorised token. Copied from the bin's
/// `validate_bundle_pull_loopback`, re-keyed onto `AnchorRuntimeParams`.
/// Bundle-pull TCP probe retry budget and back-off. The daemon is restarted
/// repeatedly during setup, so a probe can legitimately land mid-restart.
const BUNDLE_PULL_PROBE_ATTEMPTS: u32 = 3;
const BUNDLE_PULL_PROBE_RETRY_SLEEP: Duration = Duration::from_secs(2);

/// Drive the anchor bundle-pull TCP probe with bounded retries, returning the
/// split `(header, body)` on success.
///
/// Two transient failure classes are retried within the same budget — both
/// occur while the orchestrator is restarting the daemon during setup:
///  1. an empty/malformed response (`split_bundle_pull_response` error) — the
///     listener wasn't ready (port not yet bound, or the daemon briefly between
///     restart cycles);
///  2. a transport-level probe error (`tcp_send_recv` `Err`) — a probe landing
///     mid-restart can be signal-killed ("exit None") when its bash `/dev/tcp`
///     connect hangs and the outer SSH timeout reaps it, or reset by a listener
///     socket that closed under it. This class was previously un-retried (a bare
///     `?`), which is the observed intermittent `anchor_validation` flake.
///
/// Fail-closed is preserved: the final attempt propagates whichever error it
/// hit — a listener that is genuinely down for the whole budget still fails.
///
/// `mint_request` is called once per attempt: the listener accepts a pull
/// token once, and an attempt that died in transport may already have spent
/// its token, so a retry never re-sends the same request.
fn probe_bundle_pull_response(
    shell: &dyn RemoteShellHost,
    addr: &str,
    mint_request: &dyn Fn() -> Result<Vec<u8>, String>,
    attempts: u32,
    retry_sleep: Duration,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let outcome = match mint_request() {
            Ok(request) => match shell.tcp_send_recv(addr, &request, Duration::from_secs(5)) {
                Ok(response) => split_bundle_pull_response(&response)
                    .map(|(header, body)| (header.to_vec(), body.to_vec())),
                Err(err) => Err(format!(
                    "anchor bundle-pull loopback: tcp probe failed: {err}"
                )),
            },
            Err(err) => Err(err),
        };
        match outcome {
            Ok(pair) => return Ok(pair),
            Err(err) => {
                if attempt >= attempts {
                    return Err(err);
                }
                std::thread::sleep(retry_sleep);
            }
        }
    }
}

/// Mint one bundle-pull token ON the anchor and return the request line
/// (`<token>\n`). The anchor's own `rustynet anchor mint-pull-token` runs
/// there, as root, with the anchor's clock and its key file: the listener
/// judges a token's times against that same clock, and the key never leaves
/// the anchor for this. The token's stdout is never put into an error text.
fn mint_pull_request_line(
    shell: &dyn RemoteShellHost,
    params: &AnchorRuntimeParams,
) -> Result<Vec<u8>, String> {
    let (program, _, _) = anchor_list_invocation(params.platform)?;
    let argv = [
        program,
        "anchor",
        "mint-pull-token",
        "--key-path",
        params.anchor_token_path.as_str(),
    ];
    let status = shell
        .run_argv(&argv, &[], &[])
        .map_err(|err| format!("anchor mint-pull-token run_argv failed: {err}"))?;
    if status.code != 0 {
        return Err(format!(
            "anchor mint-pull-token exited {} (stderr: {})",
            status.code,
            output_snippet(&status.stderr)
        ));
    }
    let token: Vec<u8> = status
        .stdout
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
    // `v1.<32 hex>.<issued>.<expires>.<64 hex>`, exactly. Anything else (the
    // key itself, a usage text) is not sent to the listener.
    let lower_hex = |field: &[u8], len: usize| {
        field.len() == len
            && field
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    let unix_time =
        |field: &[u8]| (1..=20).contains(&field.len()) && field.iter().all(u8::is_ascii_digit);
    let fields: Vec<&[u8]> = token.split(|byte| *byte == b'.').collect();
    let well_formed = matches!(
        fields.as_slice(),
        [version, id, issued, expires, tag]
            if *version == b"v1"
                && lower_hex(id, 32)
                && unix_time(issued)
                && unix_time(expires)
                && lower_hex(tag, 64)
    );
    if !well_formed {
        return Err("anchor mint-pull-token did not print a v1 pull token".to_owned());
    }
    let mut line = token;
    line.push(b'\n');
    Ok(line)
}

pub fn validate_bundle_pull_loopback(
    shell: &dyn RemoteShellHost,
    params: &AnchorRuntimeParams,
) -> Result<String, String> {
    let _ = parse_nc_addr(&params.anchor_bundle_pull_addr)?;
    let snapshot = shell
        .read_file(params.membership_snapshot_path.as_str())
        .map_err(|err| {
            format!(
                "anchor bundle-pull loopback: read snapshot {} failed: {err}",
                params.membership_snapshot_path
            )
        })?;
    let (header_vec, body_vec) = probe_bundle_pull_response(
        shell,
        &params.anchor_bundle_pull_addr,
        &|| mint_pull_request_line(shell, params),
        BUNDLE_PULL_PROBE_ATTEMPTS,
        BUNDLE_PULL_PROBE_RETRY_SLEEP,
    )?;
    if !header_vec.starts_with(b"OK ") {
        // Redact: a hostile or buggy endpoint can plant anything in the
        // served header line — including a minted pull token — and this
        // error reaches the lab report JSON. Describe the raw header
        // bytes by length plus the same token thumbprint the live bins
        // use, never the bytes themselves.
        return Err(format!(
            "anchor bundle-pull loopback: unexpected header len={} thumbprint={}",
            header_vec.len(),
            anchor_token_thumbprint(&header_vec)
        ));
    }
    if body_vec != snapshot.as_slice() {
        return Err(format!(
            "anchor bundle-pull loopback: response body ({} bytes) does not match snapshot ({} bytes) byte-for-byte",
            body_vec.len(),
            snapshot.len()
        ));
    }
    let digest = sha256_hex(&snapshot);
    Ok(format!(
        "bundle_digest={digest} bundle_bytes={}",
        body_vec.len()
    ))
}

/// Prove the listener rejects a syntactically well-shaped but
/// unauthenticated token. Fixed 32-byte printable payload (deterministic,
/// no RNG). Copied from the bin's `validate_invalid_token_rejected`.
pub fn validate_invalid_token_rejected(
    shell: &dyn RemoteShellHost,
    params: &AnchorRuntimeParams,
) -> Result<String, String> {
    let _ = parse_nc_addr(&params.anchor_bundle_pull_addr)?;
    let payload = format!("{INVALID_TOKEN_PROBE}\n");
    let response = shell
        .tcp_send_recv(
            &params.anchor_bundle_pull_addr,
            payload.as_bytes(),
            Duration::from_secs(5),
        )
        .map_err(|err| format!("invalid token rejection: tcp probe failed: {err}"))?;
    let header = first_line_bytes(&response);
    if header != b"ERR unauthorized" {
        // Same redaction as the loopback check above: this refusal
        // header is served bytes too and the error reaches the report
        // JSON. Length plus token thumbprint, never the raw bytes.
        return Err(format!(
            "invalid token was not rejected: len={} thumbprint={}",
            header.len(),
            anchor_token_thumbprint(header)
        ));
    }
    Ok("invalid_token_rejected=true".to_owned())
}

/// The token [`validate_invalid_token_rejected`] presents (without its
/// trailing newline). The redaction check asserts it never reaches the
/// journal either.
const INVALID_TOKEN_PROBE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";

/// What the anchor's bundle-pull journal lines prove. Since AQ-44
/// (6b08be403) the serve loop keeps no per-flow logs: a served pull writes
/// nothing, and a failure writes one identity-free reason line with no peer
/// address and no client pseudonym; the token thumbprint is gone entirely.
/// With the item-11 single-use pull tokens the failure line moved to the
/// listener tag (`anchor_listeners: bundle-pull token refused (<Reason>)`),
/// so both tags are scanned: the old `anchor_bundle_pull:` lines remain
/// covered for journals that still carry them.
#[derive(Debug, PartialEq, Eq)]
enum BundlePullJournalVerdict {
    /// A raw secret (the key, the minted pull token or the probe) appears
    /// in a line.
    TokenLeaked,
    /// A per-flow line (a served line, a peer address or a token thumbprint)
    /// appears, which AQ-44 removed.
    PerFlowLine(String),
    /// Nothing leaked and a rejection line is present: the journal was
    /// readable and covers the probe window (the positive control).
    Clean,
    /// No rejection line yet; journald may not have indexed it.
    NotYetVisible,
}

fn evaluate_bundle_pull_journal(body: &str, secrets: &[&str]) -> BundlePullJournalVerdict {
    let lines: Vec<&str> = body
        .lines()
        .filter(|line| line.contains("anchor_bundle_pull:") || line.contains("anchor_listeners:"))
        .collect();
    if lines.iter().any(|line| {
        secrets
            .iter()
            .any(|secret| !secret.is_empty() && line.contains(secret))
    }) {
        return BundlePullJournalVerdict::TokenLeaked;
    }
    if let Some(line) = lines.iter().find(|line| {
        line.contains("anchor_bundle_pull: served")
            || line.contains("peer=")
            || line.contains("token_thumbprint=")
    }) {
        return BundlePullJournalVerdict::PerFlowLine((*line).to_owned());
    }
    if lines.iter().any(|line| {
        line.contains("anchor_bundle_pull: request rejected")
            || line.contains("anchor_listeners: bundle-pull token refused")
    }) {
        return BundlePullJournalVerdict::Clean;
    }
    BundlePullJournalVerdict::NotYetVisible
}

/// Linux-only assertion that the daemon's journal keeps the anchor's
/// bundle-pull traffic out of the logs: no raw secret (the key, a minted
/// pull token, or the probe), and no per-flow line at all (AQ-44). One
/// fresh pull token is minted on the anchor for the scan: with the item-11
/// single-use tokens the minted token, not the key file, is the material a
/// misbehaving client is most likely to echo. The invalid-token probe's
/// identity-free rejection line is the positive control that the journal
/// was readable and covers the window, so an unreadable or empty journal
/// cannot pass. On any
/// other platform this returns `Err`: a validator that cannot look must not
/// answer "pass" (I4, NodeEngineAuditConsolidation_2026-09-08 §2-C). Whether
/// the substage is covered on macOS/Windows is the CALLER's explicit coverage
/// decision (`AnchorRuntimeCoverage`), never a skip hidden inside the
/// verdict. Mirrors the bin's `validate_bundle_pull_log_redaction`.
pub fn validate_bundle_pull_log_redaction(
    shell: &dyn RemoteShellHost,
    params: &AnchorRuntimeParams,
) -> Result<String, String> {
    if params.platform != VmGuestPlatform::Linux {
        return Err(format!(
            "log-redaction validation is not implemented for {:?} (journalctl is Linux-only); \
             the caller must gate this substage explicitly rather than let the validator skip",
            params.platform
        ));
    }
    let token = read_anchor_token(shell, params)?;
    let token_str = std::str::from_utf8(&token)
        .map_err(|err| format!("anchor token bytes not utf-8: {err}"))?;
    // Mint one fresh pull token on the anchor for the leak scan: under the
    // item-11 single-use tokens the minted token is the material a client
    // might echo into a log; the listener must refuse it silently.
    let minted = mint_pull_request_line(shell, params)?;
    let minted_str = String::from_utf8_lossy(&minted);
    let secrets = [token_str.trim(), INVALID_TOKEN_PROBE, minted_str.trim()];
    // journald indexes entries asynchronously after the daemon writes
    // them; retry up to 3 times with a 1s sleep. Leak and per-flow checks
    // run on every attempt (no retry for either).
    let max_attempts: u8 = 3;
    for attempt in 1..=max_attempts {
        let logs = shell
            .run_argv(
                &[
                    "journalctl",
                    "-u",
                    "rustynetd",
                    "--since",
                    "10 minutes ago",
                    "--no-pager",
                ],
                &[],
                &[],
            )
            .map_err(|err| format!("journalctl run failed: {err}"))?;
        if !logs.is_success() {
            return Err(format!(
                "journalctl exited {}: {}",
                logs.code,
                String::from_utf8_lossy(&logs.stderr).trim()
            ));
        }
        let body = String::from_utf8_lossy(&logs.stdout);
        match evaluate_bundle_pull_journal(&body, &secrets) {
            BundlePullJournalVerdict::TokenLeaked => {
                return Err("anchor bundle-pull journal leaked raw token material".to_owned());
            }
            BundlePullJournalVerdict::PerFlowLine(line) => {
                return Err(format!(
                    "anchor bundle-pull journal carries a per-flow line, which AQ-44 removed \
                     (a served pull must log nothing): {line}"
                ));
            }
            BundlePullJournalVerdict::Clean => {
                return Ok(
                    "raw_token_leaked=false per_flow_lines=0 rejection_logged=true".to_owned(),
                );
            }
            BundlePullJournalVerdict::NotYetVisible => {}
        }
        if attempt < max_attempts {
            let _ = shell.run_argv(&["sleep", "1"], &[], &[]);
        }
    }
    Err(
        "anchor bundle-pull journal shows no rejection line for the invalid-token probe: the \
         journal was not readable or does not cover the probe, so redaction cannot be judged"
            .to_owned(),
    )
}

// ── Bundle-pull helpers (copied verbatim from `live_linux_anchor_test`) ─

/// Read + shape-validate the anchor bundle-pull token from disk
/// (printable ASCII, >= 32 bytes, trailing CR/LF stripped).
fn read_anchor_token(
    shell: &dyn RemoteShellHost,
    params: &AnchorRuntimeParams,
) -> Result<Vec<u8>, String> {
    let raw = shell
        .read_file(params.anchor_token_path.as_str())
        .map_err(|err| {
            format!(
                "read anchor token at {} failed: {err}",
                params.anchor_token_path
            )
        })?;
    let trimmed: Vec<u8> = raw
        .into_iter()
        .filter(|b| !matches!(b, b'\r' | b'\n'))
        .collect();
    if trimmed.is_empty() {
        return Err("invalid token material shape: empty token".to_owned());
    }
    if !trimmed.iter().all(|b| matches!(b, 0x20..=0x7e)) {
        return Err("invalid token material shape: contains non-printable bytes".to_owned());
    }
    if trimmed.len() < 32 {
        return Err("invalid token material length".to_owned());
    }
    Ok(trimmed)
}

/// Hex-encode the SHA-256 digest of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// First 16 hex chars of the SHA-256 digest of `bytes` — the same
/// token-thumbprint scheme the live bins use (`anchor_token_thumbprint`
/// there), so error texts can describe opaque served bytes without
/// embedding them. Mirrored rather than shared because the bin helpers
/// are not library-visible; a unit test below pins this definition to
/// the documented form.
fn anchor_token_thumbprint(bytes: &[u8]) -> String {
    sha256_hex(bytes)[..16].to_owned()
}

/// Split a bundle-pull response into the header line and body bytes. The
/// server emits `OK <…>\n<bytes>` for success and `ERR <…>\n` for failure.
fn split_bundle_pull_response(response: &[u8]) -> Result<(&[u8], &[u8]), String> {
    if response.is_empty() {
        return Err("bundle-pull response was empty".to_owned());
    }
    let header = first_line_bytes(response);
    let body = if response.len() > header.len() {
        let mut body_start = header.len();
        if body_start < response.len() && response[body_start] == b'\r' {
            body_start += 1;
        }
        if body_start < response.len() && response[body_start] == b'\n' {
            body_start += 1;
        }
        &response[body_start..]
    } else {
        &[][..]
    };
    Ok((header, body))
}

/// Bytes of the first line (excluding trailing `\r\n` / `\n`).
fn first_line_bytes(bytes: &[u8]) -> &[u8] {
    if let Some(idx) = bytes.iter().position(|b| *b == b'\n') {
        let end = if idx > 0 && bytes[idx - 1] == b'\r' {
            idx - 1
        } else {
            idx
        };
        &bytes[..end]
    } else {
        bytes
    }
}

/// host:port validation for the bundle-pull address. The fields are kept
/// for parity with the bin (and future use); the substages only need the
/// format check.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NcAddr {
    host: String,
    port: String,
}

fn parse_nc_addr(value: &str) -> Result<NcAddr, String> {
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| "anchor-bundle-pull-addr must be host:port".to_owned())?;
    if host.is_empty()
        || port.is_empty()
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return Err("anchor-bundle-pull-addr must be host:port".to_owned());
    }
    Ok(NcAddr {
        host: host.to_owned(),
        port: port.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_lab::orchestrator::remote_shell::{
        MockShellHost, RemoteExitStatus, RemoteShellError,
    };

    fn ok(stdout: &str) -> RemoteExitStatus {
        RemoteExitStatus {
            code: 0,
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    // ── validate_anchor_capabilities (copied) ──

    #[test]
    fn anchor_lab_runtime_implemented_covers_linux_and_macos_only() {
        // MAC-D1: the runtime-capability predicate is decoupled from the
        // posture gate. macOS runtime is implemented (evidence path: the
        // macOS anchor validator set); Windows stays pending Phase 8;
        // iOS/Android have no adapter at all.
        assert!(anchor_lab_runtime_implemented(VmGuestPlatform::Linux));
        assert!(anchor_lab_runtime_implemented(VmGuestPlatform::Macos));
        assert!(!anchor_lab_runtime_implemented(VmGuestPlatform::Windows));
        assert!(!anchor_lab_runtime_implemented(VmGuestPlatform::Ios));
        assert!(!anchor_lab_runtime_implemented(VmGuestPlatform::Android));
    }

    #[test]
    fn validate_anchor_capabilities_requires_all_anchor_caps() {
        let output = "anchor nodes:\nexit-1 capabilities=anchor,relay_host,anchor.gossip_seed,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative\n";
        validate_anchor_capabilities(output, "exit-1").expect("all caps present");
        let err = validate_anchor_capabilities(output, "missing").expect_err("missing node");
        assert!(err.contains("missing"));
    }

    #[test]
    fn validate_anchor_capabilities_rejects_partial_cap_set() {
        // A row missing one required capability must fail closed,
        // naming the absent capability.
        let output = "anchor nodes:\nexit-1 capabilities=anchor,relay_host,anchor.gossip_seed\n";
        let err =
            validate_anchor_capabilities(output, "exit-1").expect_err("partial caps must fail");
        assert!(err.contains("anchor.bundle_pull"), "got: {err}");
    }

    // ── validate_anchor_gossip_seed (copied; config param → node_id) ──

    #[test]
    fn validate_anchor_gossip_seed_accepts_primary_carrying_capability() {
        let anchor_list = "anchor nodes:\n\
                           exit-1 capabilities=anchor,relay_host,anchor.gossip_seed,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative\n\
                           entry-2 capabilities=anchor,relay_host,anchor.gossip_seed\n";
        let summary = validate_anchor_gossip_seed(anchor_list, "exit-1").expect("must pass");
        assert!(
            summary.contains("seed_count=2"),
            "expected 2 seed nodes: {summary}"
        );
        assert!(summary.contains("primary=exit-1"));
        assert!(summary.contains("exit-1"));
        assert!(summary.contains("entry-2"));
    }

    #[test]
    fn validate_anchor_gossip_seed_rejects_when_no_node_carries_capability() {
        // A snapshot that has lost the anchor.gossip_seed capability
        // entirely must fail closed — gossip re-broadcast targeting
        // would otherwise silently degrade to no targeted seeds.
        let anchor_list = "anchor nodes:\n\
                           exit-1 capabilities=anchor,relay_host\n";
        let err = validate_anchor_gossip_seed(anchor_list, "exit-1").expect_err("must fail closed");
        assert!(
            err.contains("no node in anchor list advertises anchor.gossip_seed"),
            "got: {err}"
        );
    }

    #[test]
    fn validate_anchor_gossip_seed_rejects_when_primary_missing_capability() {
        // The primary anchor must always carry gossip_seed. A
        // snapshot where a SECONDARY anchor carries it but the
        // primary does not is a configuration drift that must
        // surface as a failure rather than be silently accepted.
        let anchor_list = "anchor nodes:\n\
                           exit-1 capabilities=anchor,relay_host\n\
                           entry-2 capabilities=anchor,relay_host,anchor.gossip_seed\n";
        let err = validate_anchor_gossip_seed(anchor_list, "exit-1").expect_err("must fail closed");
        assert!(
            err.contains("primary anchor exit-1 is missing anchor.gossip_seed"),
            "got: {err}"
        );
    }

    #[test]
    fn validate_anchor_gossip_seed_rejects_when_primary_absent_from_list() {
        let anchor_list = "anchor nodes:\n\
                           other-node capabilities=anchor,relay_host,anchor.gossip_seed\n";
        let err = validate_anchor_gossip_seed(anchor_list, "exit-1").expect_err("must fail closed");
        assert!(
            err.contains("primary anchor exit-1 missing from anchor list"),
            "got: {err}"
        );
    }

    #[test]
    fn validate_anchor_gossip_seed_rejects_prefix_collision_capability() {
        // Concrete end-to-end regression — a node carrying only
        // anchor.gossip_seed_v2 must NOT satisfy the substage.
        let anchor_list = "anchor nodes:\n\
                           exit-1 capabilities=anchor,relay_host,anchor.gossip_seed_v2,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative\n";
        let err = validate_anchor_gossip_seed(anchor_list, "exit-1")
            .expect_err("must fail closed on prefix-collision");
        assert!(
            err.contains("no node in anchor list advertises anchor.gossip_seed"),
            "got: {err}"
        );
    }

    // ── row_has_capability (copied) ──

    #[test]
    fn row_has_capability_matches_exact_csv_entry() {
        let row = "exit-1 capabilities=anchor,relay_host,anchor.gossip_seed,anchor.bundle_pull";
        assert!(row_has_capability(row, "anchor"));
        assert!(row_has_capability(row, "relay_host"));
        assert!(row_has_capability(row, "anchor.gossip_seed"));
        assert!(row_has_capability(row, "anchor.bundle_pull"));
    }

    #[test]
    fn row_has_capability_rejects_prefix_only_match() {
        // A future capability named `anchor.gossip_seed_v2` must NOT
        // satisfy a `anchor.gossip_seed` check — that would mask a
        // real loss of the original capability. Pre-fix the matcher
        // used `line.contains(capability)` which accepted this.
        let row = "exit-1 capabilities=anchor,relay_host,anchor.gossip_seed_v2";
        assert!(
            !row_has_capability(row, "anchor.gossip_seed"),
            "substring-only matcher would accept anchor.gossip_seed_v2"
        );
    }

    #[test]
    fn row_has_capability_rejects_suffix_only_match() {
        let row = "exit-1 capabilities=anchor,relay_host,extra.anchor.gossip_seed";
        assert!(
            !row_has_capability(row, "anchor.gossip_seed"),
            "substring-only matcher would accept extra.anchor.gossip_seed"
        );
    }

    #[test]
    fn row_has_capability_returns_false_when_capabilities_column_missing() {
        let row = "anchor nodes:";
        assert!(!row_has_capability(row, "anchor.gossip_seed"));
    }

    #[test]
    fn row_has_capability_handles_trailing_whitespace_after_csv() {
        let row = "exit-1 capabilities=anchor,anchor.gossip_seed\t\n";
        assert!(row_has_capability(row, "anchor.gossip_seed"));
    }

    // ── Per-OS invocation pins ──

    #[test]
    fn anchor_list_invocation_uses_per_os_paths_and_program() {
        let (prog, snap, log) = anchor_list_invocation(VmGuestPlatform::Linux).unwrap();
        assert_eq!(prog, "/usr/local/bin/rustynet");
        assert_eq!(snap, "/var/lib/rustynet/membership.snapshot");
        assert_eq!(log, "/var/lib/rustynet/membership.log");

        let (prog, snap, log) = anchor_list_invocation(VmGuestPlatform::Macos).unwrap();
        assert_eq!(prog, "/usr/local/bin/rustynet");
        assert_eq!(
            snap,
            "/usr/local/var/rustynet/membership/membership.snapshot"
        );
        assert_eq!(log, "/usr/local/var/rustynet/membership/membership.log");

        let (prog, snap, log) = anchor_list_invocation(VmGuestPlatform::Windows).unwrap();
        assert_eq!(prog, "rustynet.exe");
        assert_eq!(
            snap,
            rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_SNAPSHOT_PATH
        );
        assert_eq!(
            log,
            rustynetd::windows_paths::DEFAULT_WINDOWS_MEMBERSHIP_LOG_PATH
        );

        assert!(anchor_list_invocation(VmGuestPlatform::Ios).is_err());
        assert!(anchor_list_invocation(VmGuestPlatform::Android).is_err());
    }

    // ── End-to-end advertisement check over the in-process mock shell ──

    const SAMPLE_PULL_TOKEN: &str = "v1.abababababababababababababababab.1800000000.1800000060.\
         cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    /// Program one `anchor mint-pull-token` run on the anchor.
    fn program_mint(
        mock: &MockShellHost,
        params: &AnchorRuntimeParams,
        response: RemoteExitStatus,
    ) {
        let (prog, _, _) = anchor_list_invocation(params.platform).unwrap();
        mock.program_run_response(
            &[
                prog,
                "anchor",
                "mint-pull-token",
                "--key-path",
                params.anchor_token_path.as_str(),
            ],
            response,
        );
    }

    #[test]
    fn mint_pull_request_line_is_the_anchors_token_and_nothing_else() {
        let params = linux_params();
        let mock = MockShellHost::new();
        program_mint(&mock, &params, ok(&format!("{SAMPLE_PULL_TOKEN}\n")));
        let line = mint_pull_request_line(&mock, &params).expect("mint");
        assert_eq!(line, format!("{SAMPLE_PULL_TOKEN}\n").into_bytes());

        // The key itself, a usage text, a token with a stray field, an
        // over-long line: none is sent.
        let long = format!("{SAMPLE_PULL_TOKEN}ab");
        let extra = format!("{SAMPLE_PULL_TOKEN}.x");
        let upper = SAMPLE_PULL_TOKEN.replace("abab", "ABAB");
        let no_time = SAMPLE_PULL_TOKEN.replace(".1800000000.", "..");
        let no_expiry = SAMPLE_PULL_TOKEN.replace(".1800000060.", "..");
        let other_version = SAMPLE_PULL_TOKEN.replacen("v1.", "v2.", 1);
        for stdout in [
            "abcdefghijklmnopqrstuvwxyz012345\n",
            "usage: rustynet anchor ...\n",
            "",
            long.as_str(),
            extra.as_str(),
            "v1.ab cd.1.2.ef\n",
            upper.as_str(),
            no_time.as_str(),
            no_expiry.as_str(),
            other_version.as_str(),
        ] {
            let mock = MockShellHost::new();
            program_mint(&mock, &params, ok(stdout));
            let err = mint_pull_request_line(&mock, &params).expect_err("not a token");
            assert_eq!(err, "anchor mint-pull-token did not print a v1 pull token");
        }

        // A failed mint fails the probe, and what it printed is not quoted.
        let mock = MockShellHost::new();
        program_mint(
            &mock,
            &params,
            RemoteExitStatus {
                code: 1,
                stdout: SAMPLE_PULL_TOKEN.as_bytes().to_vec(),
                stderr: b"key file unreadable".to_vec(),
            },
        );
        let err = mint_pull_request_line(&mock, &params).expect_err("exit 1");
        assert!(
            err.contains("exited 1") && err.contains("key file unreadable"),
            "{err}"
        );
        assert!(!err.contains("abab"), "{err}");
    }

    /// Program the `anchor list` argv response for `platform` on `mock`.
    fn program_anchor_list(
        mock: &MockShellHost,
        platform: VmGuestPlatform,
        response: RemoteExitStatus,
    ) {
        let (prog, snap, log) = anchor_list_invocation(platform).unwrap();
        let argv = [
            prog,
            "anchor",
            "list",
            "--snapshot",
            snap.as_str(),
            "--log",
            log.as_str(),
        ];
        mock.program_run_response(&argv, response);
    }

    #[test]
    fn advertisement_passes_when_anchor_row_is_complete() {
        let mock = MockShellHost::new();
        let anchor_list = "anchor nodes:\n\
                           exit-1 capabilities=anchor,relay_host,anchor.gossip_seed,anchor.bundle_pull,anchor.enrollment_endpoint,anchor.relay_colocation,anchor.port_mapping_authoritative\n";
        program_anchor_list(&mock, VmGuestPlatform::Linux, ok(anchor_list));
        let summary =
            validate_anchor_capability_advertisement(&mock, VmGuestPlatform::Linux, "exit-1")
                .expect("complete anchor row must pass");
        assert!(summary.contains("primary=exit-1"), "got: {summary}");
        assert!(summary.contains("seed_count=1"), "got: {summary}");
    }

    #[test]
    fn advertisement_fails_closed_on_nonzero_anchor_list_exit() {
        // A non-zero `anchor list` exit (e.g. unreadable membership
        // snapshot) must surface as a failure, not a silent pass.
        let mock = MockShellHost::new();
        program_anchor_list(
            &mock,
            VmGuestPlatform::Linux,
            RemoteExitStatus {
                code: 1,
                stdout: b"usage: rustynet anchor list --snapshot <path>".to_vec(),
                stderr: b"membership snapshot unreadable".to_vec(),
            },
        );
        let err = validate_anchor_capability_advertisement(&mock, VmGuestPlatform::Linux, "exit-1")
            .expect_err("non-zero anchor list exit must fail closed");
        assert!(err.contains("anchor list exited 1"), "got: {err}");
        assert!(err.contains("usage: rustynet anchor list"), "got: {err}");
        assert!(err.contains("membership snapshot unreadable"), "got: {err}");
    }

    #[test]
    fn advertisement_fails_closed_on_transport_error() {
        // No programmed response → the mock returns a Transport error;
        // the validator must surface it rather than swallow it.
        let mock = MockShellHost::new();
        let err = validate_anchor_capability_advertisement(&mock, VmGuestPlatform::Linux, "exit-1")
            .expect_err("transport error must fail closed");
        assert!(err.contains("anchor list run_argv failed"), "got: {err}");
    }

    #[test]
    fn advertisement_fails_when_required_capability_absent() {
        // Transport + exit are fine but the row is missing a required
        // capability → the parser must fail.
        let mock = MockShellHost::new();
        let anchor_list =
            "anchor nodes:\nexit-1 capabilities=anchor,relay_host,anchor.gossip_seed\n";
        program_anchor_list(&mock, VmGuestPlatform::Linux, ok(anchor_list));
        let err = validate_anchor_capability_advertisement(&mock, VmGuestPlatform::Linux, "exit-1")
            .expect_err("incomplete capability set must fail");
        assert!(err.contains("anchor.bundle_pull"), "got: {err}");
    }

    #[test]
    fn advertisement_fails_closed_on_mobile_platform() {
        let mock = MockShellHost::new();
        assert!(
            validate_anchor_capability_advertisement(&mock, VmGuestPlatform::Ios, "exit-1")
                .is_err()
        );
        assert!(
            validate_anchor_capability_advertisement(&mock, VmGuestPlatform::Android, "exit-1")
                .is_err()
        );
    }

    // ── Bundle-pull substage + helper coverage (Phase 29 port) ──

    fn linux_params() -> AnchorRuntimeParams {
        AnchorRuntimeParams::for_platform(VmGuestPlatform::Linux).unwrap()
    }

    #[test]
    fn parse_nc_addr_accepts_host_port_and_rejects_malformed() {
        assert!(parse_nc_addr("127.0.0.1:51822").is_ok());
        assert!(parse_nc_addr("anchor-host.local:4500").is_ok());
        assert!(parse_nc_addr("no-port").is_err());
        assert!(parse_nc_addr("127.0.0.1:").is_err());
        assert!(parse_nc_addr(":51822").is_err());
        assert!(parse_nc_addr("127.0.0.1:port").is_err());
    }

    #[test]
    fn split_bundle_pull_response_separates_header_body_and_crlf() {
        let mut resp = b"OK 5\n".to_vec();
        resp.extend_from_slice(b"hello");
        let (header, body) = split_bundle_pull_response(&resp).unwrap();
        assert_eq!(header, b"OK 5");
        assert_eq!(body, b"hello");

        let mut crlf = b"OK 3\r\n".to_vec();
        crlf.extend_from_slice(b"abc");
        let (header, body) = split_bundle_pull_response(&crlf).unwrap();
        assert_eq!(header, b"OK 3");
        assert_eq!(body, b"abc");

        assert!(split_bundle_pull_response(b"").is_err());
    }

    #[test]
    fn first_line_bytes_strips_terminators() {
        assert_eq!(first_line_bytes(b"ERR unauthorized\n"), b"ERR unauthorized");
        assert_eq!(
            first_line_bytes(b"ERR unauthorized\r\n"),
            b"ERR unauthorized"
        );
        assert_eq!(first_line_bytes(b"no-newline"), b"no-newline");
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        // SHA-256("") known digest.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn for_platform_uses_per_os_token_paths() {
        assert_eq!(
            linux_params().anchor_token_path,
            "/var/lib/rustynet/anchor-bundle-pull.token"
        );
        assert_eq!(linux_params().anchor_bundle_pull_addr, "127.0.0.1:51822");
        assert_eq!(
            AnchorRuntimeParams::for_platform(VmGuestPlatform::Macos)
                .unwrap()
                .anchor_token_path,
            "/usr/local/var/rustynet/anchor-bundle-pull.token"
        );
        assert!(AnchorRuntimeParams::for_platform(VmGuestPlatform::Ios).is_err());
    }

    #[test]
    fn read_anchor_token_validates_shape() {
        let params = linux_params();
        let mock = MockShellHost::new();
        mock.write_file(&params.anchor_token_path, &[b'a'; 64], 0o600)
            .unwrap();
        assert_eq!(read_anchor_token(&mock, &params).unwrap().len(), 64);

        // Too short → fail closed.
        let short = MockShellHost::new();
        short
            .write_file(&params.anchor_token_path, b"short", 0o600)
            .unwrap();
        assert!(
            read_anchor_token(&short, &params)
                .unwrap_err()
                .contains("length")
        );

        // Non-printable → fail closed.
        let binv = MockShellHost::new();
        binv.write_file(&params.anchor_token_path, &[0u8; 64], 0o600)
            .unwrap();
        assert!(
            read_anchor_token(&binv, &params)
                .unwrap_err()
                .contains("non-printable")
        );
    }

    #[test]
    fn validate_bundle_pull_loopback_passes_when_body_matches_snapshot() {
        let params = linux_params();
        let mock = MockShellHost::new();
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        let snapshot = b"signed-membership-snapshot-bytes";
        mock.write_file(&params.membership_snapshot_path, snapshot, 0o600)
            .unwrap();
        let mut resp = b"OK 32\n".to_vec();
        resp.extend_from_slice(snapshot);
        mock.program_tcp_response(&params.anchor_bundle_pull_addr, resp);
        let summary = validate_bundle_pull_loopback(&mock, &params).expect("loopback must pass");
        assert!(summary.contains("bundle_digest="), "got: {summary}");
        assert!(
            summary.contains(&format!("bundle_bytes={}", snapshot.len())),
            "got: {summary}"
        );
    }

    #[test]
    fn validate_bundle_pull_loopback_fails_when_body_mismatches_snapshot() {
        let params = linux_params();
        let mock = MockShellHost::new();
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        mock.write_file(&params.membership_snapshot_path, b"real-snapshot", 0o600)
            .unwrap();
        let mut resp = b"OK 5\n".to_vec();
        resp.extend_from_slice(b"WRONG");
        mock.program_tcp_response(&params.anchor_bundle_pull_addr, resp);
        let err =
            validate_bundle_pull_loopback(&mock, &params).expect_err("body mismatch must fail");
        assert!(err.contains("does not match snapshot"), "got: {err}");
    }

    #[test]
    fn validate_bundle_pull_loopback_retries_transient_transport_error() {
        // A probe that lands while the daemon is mid-restart can be
        // signal-killed ("exit None"). The prior code hit a bare `?` and
        // hard-failed on the first such error — the observed flake. It must
        // now be retried like an empty response.
        let params = linux_params();
        let mock = MockShellHost::new();
        // One mint per attempt: the retry must not re-send a spent token.
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        let snapshot = b"signed-membership-snapshot-bytes";
        mock.write_file(&params.membership_snapshot_path, snapshot, 0o600)
            .unwrap();
        // First attempt: signal-killed transport error. Second: success.
        mock.program_tcp_error(
            &params.anchor_bundle_pull_addr,
            RemoteShellError::Network {
                message:
                    "tcp_send_recv to 127.0.0.1:51822 failed: remote command failed (exit None)"
                        .to_owned(),
            },
        );
        let mut resp = b"OK 32\n".to_vec();
        resp.extend_from_slice(snapshot);
        mock.program_tcp_response(&params.anchor_bundle_pull_addr, resp);
        let summary = validate_bundle_pull_loopback(&mock, &params)
            .expect("transient probe error must retry");
        assert!(summary.contains("bundle_digest="), "got: {summary}");
        assert_eq!(mock.tcp_log().len(), 2, "expected exactly one retry");
        assert_eq!(mock.run_log().len(), 2, "one mint per attempt");
    }

    #[test]
    fn probe_bundle_pull_response_fails_closed_when_transport_error_persists() {
        // Fail-closed: a listener that is down for the whole retry budget
        // still surfaces the error rather than being silently tolerated.
        let params = linux_params();
        let mock = MockShellHost::new();
        for _ in 0..3 {
            mock.program_tcp_error(
                &params.anchor_bundle_pull_addr,
                RemoteShellError::Network {
                    message: "exit None".to_owned(),
                },
            );
        }
        let err = probe_bundle_pull_response(
            &mock,
            &params.anchor_bundle_pull_addr,
            &|| Ok(b"token\n".to_vec()),
            3,
            Duration::ZERO,
        )
        .expect_err("persistent transport error must fail closed");
        assert!(err.contains("tcp probe failed"), "got: {err}");
        assert_eq!(mock.tcp_log().len(), 3, "must exhaust the full budget");
    }

    #[test]
    fn probe_bundle_pull_response_retries_empty_then_succeeds() {
        // The pre-existing empty/malformed-response retry class still works
        // through the extracted helper.
        let params = linux_params();
        let mock = MockShellHost::new();
        // First attempt: empty response (listener not yet bound). Second: OK.
        mock.program_tcp_response(&params.anchor_bundle_pull_addr, Vec::new());
        let mut resp = b"OK 3\n".to_vec();
        resp.extend_from_slice(b"abc");
        mock.program_tcp_response(&params.anchor_bundle_pull_addr, resp);
        let (header, body) = probe_bundle_pull_response(
            &mock,
            &params.anchor_bundle_pull_addr,
            &|| Ok(b"token\n".to_vec()),
            3,
            Duration::ZERO,
        )
        .expect("empty response must retry then succeed");
        assert_eq!(header, b"OK 3");
        assert_eq!(body, b"abc");
        assert_eq!(mock.tcp_log().len(), 2);
    }

    #[test]
    fn validate_invalid_token_rejected_passes_on_err_unauthorized() {
        let params = linux_params();
        let mock = MockShellHost::new();
        mock.program_tcp_response(
            &params.anchor_bundle_pull_addr,
            b"ERR unauthorized\n".to_vec(),
        );
        assert!(validate_invalid_token_rejected(&mock, &params).is_ok());
    }

    #[test]
    fn validate_invalid_token_rejected_fails_when_listener_accepts() {
        // A listener that returns OK for the fixed fake token must fail closed.
        let params = linux_params();
        let mock = MockShellHost::new();
        mock.program_tcp_response(&params.anchor_bundle_pull_addr, b"OK 0\n".to_vec());
        let err = validate_invalid_token_rejected(&mock, &params)
            .expect_err("listener accepting a bad token must fail");
        assert!(err.contains("not rejected"), "got: {err}");
    }

    #[test]
    fn anchor_token_thumbprint_matches_documented_sha256_form() {
        // The documented definition (live_linux_anchor_test.rs
        // `anchor_token_thumbprint`): first 16 hex chars of the SHA-256
        // digest of the raw bytes. Pinned against an independent known
        // vector — SHA-256("abc") =
        // ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.
        assert_eq!(anchor_token_thumbprint(b"abc"), "ba7816bf8f01cfea");
        // And equality with the documented form for other inputs.
        for input in [
            &b""[..],
            b"ERR unauthorized",
            INVALID_TOKEN_PROBE.as_bytes(),
        ] {
            assert_eq!(anchor_token_thumbprint(input), sha256_hex(input)[..16]);
        }
    }

    #[test]
    fn validate_invalid_token_rejected_redacts_token_shaped_header() {
        // A hostile endpoint saw the loopback's minted token on the wire
        // and can plant it in ANY served header, including this probe's
        // refusal line. The error reaching the report JSON must describe
        // the served bytes by length + thumbprint only.
        let token_shaped = "Zx9Qw2Er8Tt5Yu1Io0Pp3Lk7Jj6Hh4Gf"; // 32 printable chars
        let params = linux_params();
        let mock = MockShellHost::new();
        let mut resp = token_shaped.as_bytes().to_vec();
        resp.push(b'\n');
        mock.program_tcp_response(&params.anchor_bundle_pull_addr, resp);
        let err = validate_invalid_token_rejected(&mock, &params)
            .expect_err("non-ERR header must fail closed");
        assert!(err.contains("invalid token was not rejected"), "got: {err}");
        assert!(err.contains("len=32"), "got: {err}");
        assert!(
            err.contains(&anchor_token_thumbprint(token_shaped.as_bytes())),
            "got: {err}"
        );
        assert!(!err.contains(token_shaped), "raw echo survived: {err}");
    }

    #[test]
    fn validate_invalid_token_rejected_error_len_and_thumbprint_use_raw_bytes() {
        // The refusal header carries an invalid-UTF-8 byte on purpose: a
        // length or thumbprint computed on a lossy rendering would differ
        // from the raw bytes (U+FFFD is 3 bytes where the raw byte is 1),
        // so this pins that the S2 call site describes the RAW bytes.
        let params = linux_params();
        let mock = MockShellHost::new();
        let served = b"v1.\xff.bad.actor.refusal\n";
        mock.program_tcp_response(&params.anchor_bundle_pull_addr, served.to_vec());
        let err = validate_invalid_token_rejected(&mock, &params)
            .expect_err("a non-ERR header must fail closed");
        let header = &served[..served.len() - 1];
        assert!(err.contains(&format!("len={}", header.len())), "got: {err}");
        assert!(err.contains(&anchor_token_thumbprint(header)), "got: {err}");
        assert!(!err.contains("bad.actor"), "raw echo survived: {err}");
    }

    #[test]
    fn validate_bundle_pull_loopback_redacts_unexpected_header() {
        // S1: a header not starting with `OK ` must still fail closed,
        // but the error must carry a redacted rendering of the served
        // bytes (length of the raw bytes + thumbprint), never the bytes.
        // The served line includes an invalid-UTF-8 byte on purpose: a
        // length computed on the lossy string instead of the raw bytes
        // would differ (U+FFFD is 3 bytes where the raw byte is 1).
        let params = linux_params();
        let mock = MockShellHost::new();
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        mock.write_file(
            &params.membership_snapshot_path,
            b"signed-membership-snapshot-bytes",
            0o600,
        )
        .unwrap();
        let served = b"NOPE v1.\xff.bad.actor.served.line\n";
        mock.program_tcp_response(&params.anchor_bundle_pull_addr, served.to_vec());
        let err = validate_bundle_pull_loopback(&mock, &params)
            .expect_err("non-OK header must fail closed");
        let header = &served[..served.len() - 1];
        assert!(
            err.contains("anchor bundle-pull loopback: unexpected header"),
            "got: {err}"
        );
        assert!(err.contains(&format!("len={}", header.len())), "got: {err}");
        assert!(err.contains(&anchor_token_thumbprint(header)), "got: {err}");
        assert!(!err.contains("NOPE"), "raw echo survived: {err}");
        assert!(!err.contains("bad.actor"), "raw echo survived: {err}");
    }

    #[test]
    fn log_redaction_errs_on_non_linux_instead_of_skipping() {
        // I4: fail-open polarity. Mutation caught: restoring the
        // `Ok("log_redaction_check=skipped …")` arm.
        let params = AnchorRuntimeParams::for_platform(VmGuestPlatform::Macos).unwrap();
        let mock = MockShellHost::new();
        let err = validate_bundle_pull_log_redaction(&mock, &params)
            .expect_err("a validator that cannot look must not pass");
        assert!(err.contains("not implemented"), "got: {err}");
        assert!(err.contains("journalctl"), "got: {err}");
    }

    // AQ-44 (6b08be403): a served pull logs nothing, the probe's rejection
    // logs one identity-free line. That line is the positive control.
    #[test]
    fn log_redaction_passes_on_identity_free_rejection_line_only() {
        let params = linux_params();
        let mock = MockShellHost::new();
        let token = [b'a'; 64];
        mock.write_file(&params.anchor_token_path, &token, 0o600)
            .unwrap();
        let journal = "Sep 27 rustynetd[1]: [INFO] anchor_bundle_pull: listening addr=127.0.0.1:51822 tls=false\n\
                       Sep 27 rustynetd[1]: [WARN] anchor_bundle_pull: request rejected reason=state error: anchor bundle-pull token rejected\n"
            .to_owned();
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        mock.program_run_response(
            &[
                "journalctl",
                "-u",
                "rustynetd",
                "--since",
                "10 minutes ago",
                "--no-pager",
            ],
            ok(&journal),
        );
        let summary = validate_bundle_pull_log_redaction(&mock, &params).expect("must pass");
        assert!(summary.contains("raw_token_leaked=false"), "got: {summary}");
    }

    // Item 11: the refusal now comes from the listener tag
    // (`anchor_listeners: bundle-pull token refused (<Reason>)`); the scan
    // must treat that line as the positive control too.
    #[test]
    fn log_redaction_passes_on_listener_refusal_line() {
        let params = linux_params();
        let mock = MockShellHost::new();
        let token = [b'a'; 64];
        mock.write_file(&params.anchor_token_path, &token, 0o600)
            .unwrap();
        let journal = "Sep 27 anchor_listeners: bundle-pull token refused (bad mac)\n".to_owned();
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        mock.program_run_response(
            &[
                "journalctl",
                "-u",
                "rustynetd",
                "--since",
                "10 minutes ago",
                "--no-pager",
            ],
            ok(&journal),
        );
        let summary = validate_bundle_pull_log_redaction(&mock, &params).expect("must pass");
        assert!(summary.contains("rejection_logged=true"), "got: {summary}");
    }

    // Item 11: the minted single-use pull token is a secret too; a journal
    // that echoes it must fail the leak scan.
    #[test]
    fn log_redaction_fails_when_journal_leaks_the_minted_pull_token() {
        let params = linux_params();
        let mock = MockShellHost::new();
        let token = [b'a'; 64];
        mock.write_file(&params.anchor_token_path, &token, 0o600)
            .unwrap();
        let journal = format!(
            "Jun 04 anchor_listeners: bundle-pull token refused token={SAMPLE_PULL_TOKEN}\n"
        );
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        mock.program_run_response(
            &[
                "journalctl",
                "-u",
                "rustynetd",
                "--since",
                "10 minutes ago",
                "--no-pager",
            ],
            ok(&journal),
        );
        let err = validate_bundle_pull_log_redaction(&mock, &params)
            .expect_err("a minted pull token in the journal must fail");
        assert!(err.contains("leaked raw token"), "got: {err}");
    }

    #[test]
    fn log_redaction_fails_when_journal_leaks_raw_token() {
        let params = linux_params();
        let mock = MockShellHost::new();
        let token = [b'a'; 64];
        mock.write_file(&params.anchor_token_path, &token, 0o600)
            .unwrap();
        let token_str = std::str::from_utf8(&token).unwrap();
        let journal = format!("Jun 04 anchor_bundle_pull: raw token {token_str} served\n");
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        mock.program_run_response(
            &[
                "journalctl",
                "-u",
                "rustynetd",
                "--since",
                "10 minutes ago",
                "--no-pager",
            ],
            ok(&journal),
        );
        let err = validate_bundle_pull_log_redaction(&mock, &params)
            .expect_err("raw token leak must fail");
        assert!(err.contains("leaked raw token"), "got: {err}");
    }

    // AQ-44: the old served line (peer address + token thumbprint) is exactly
    // the per-flow logging that was removed; if it ever comes back, fail.
    #[test]
    fn log_redaction_fails_on_a_per_flow_served_line() {
        let params = linux_params();
        let mock = MockShellHost::new();
        let token = [b'a'; 64];
        mock.write_file(&params.anchor_token_path, &token, 0o600)
            .unwrap();
        let journal = "Sep 27 anchor_bundle_pull: served peer=10.0.0.5:40000 token_thumbprint=ffffffffffffffff\n\
                       Sep 27 anchor_bundle_pull: request rejected reason=state error: anchor bundle-pull token rejected\n"
            .to_owned();
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        mock.program_run_response(
            &[
                "journalctl",
                "-u",
                "rustynetd",
                "--since",
                "10 minutes ago",
                "--no-pager",
            ],
            ok(&journal),
        );
        let err = validate_bundle_pull_log_redaction(&mock, &params)
            .expect_err("a per-flow line must fail");
        assert!(err.contains("per-flow"), "got: {err}");
    }

    // Positive control: a journal with no rejection line (unreadable, empty,
    // or not covering the probe) must not pass on the absence of leaks alone.
    #[test]
    fn log_redaction_fails_without_the_rejection_line() {
        let params = linux_params();
        let mock = MockShellHost::new();
        let token = [b'a'; 64];
        mock.write_file(&params.anchor_token_path, &token, 0o600)
            .unwrap();
        program_mint(&mock, &params, ok(SAMPLE_PULL_TOKEN));
        mock.program_default_run_response(ok(""));
        for _ in 0..3 {
            mock.program_run_response(
                &[
                    "journalctl",
                    "-u",
                    "rustynetd",
                    "--since",
                    "10 minutes ago",
                    "--no-pager",
                ],
                ok("Sep 27 anchor_bundle_pull: listening addr=127.0.0.1:51822 tls=false\n"),
            );
        }
        let err = validate_bundle_pull_log_redaction(&mock, &params)
            .expect_err("no rejection line means the journal proves nothing");
        assert!(err.contains("no rejection line"), "got: {err}");
    }

    #[test]
    fn bundle_pull_journal_verdicts() {
        let served = "tok_served_0123456789abcdef0123456789";
        let secrets = [served, INVALID_TOKEN_PROBE];
        let rejected = "anchor_bundle_pull: request rejected reason=state error: anchor bundle-pull token rejected";
        assert_eq!(
            evaluate_bundle_pull_journal(rejected, &secrets),
            BundlePullJournalVerdict::Clean
        );
        assert_eq!(
            evaluate_bundle_pull_journal(
                &format!("anchor_bundle_pull: request rejected token={INVALID_TOKEN_PROBE}"),
                &secrets
            ),
            BundlePullJournalVerdict::TokenLeaked,
            "the probe token must not reach the journal either"
        );
        assert_eq!(
            evaluate_bundle_pull_journal(&format!("anchor_bundle_pull: x {served}"), &secrets),
            BundlePullJournalVerdict::TokenLeaked
        );
        assert!(matches!(
            evaluate_bundle_pull_journal(
                &format!("{rejected}\nanchor_bundle_pull: TLS setup failed peer=1.2.3.4:5"),
                &secrets
            ),
            BundlePullJournalVerdict::PerFlowLine(_)
        ));
        assert_eq!(
            evaluate_bundle_pull_journal("anchor_bundle_pull: listening addr=x", &secrets),
            BundlePullJournalVerdict::NotYetVisible
        );
        // Item 11: the listener-tag refusal is the new positive control, and
        // a refusal line that echoes the minted token is still a leak.
        assert_eq!(
            evaluate_bundle_pull_journal(
                "anchor_listeners: bundle-pull token refused (bad mac)",
                &secrets
            ),
            BundlePullJournalVerdict::Clean
        );
        assert_eq!(
            evaluate_bundle_pull_journal(
                &format!("anchor_listeners: bundle-pull token refused token={served}"),
                &secrets
            ),
            BundlePullJournalVerdict::TokenLeaked
        );
        // A token in a non-anchor line is out of this check's scope (other
        // gates cover the rest of the journal); an empty secret never matches.
        assert_eq!(
            evaluate_bundle_pull_journal(rejected, &["", INVALID_TOKEN_PROBE]),
            BundlePullJournalVerdict::Clean
        );
    }

    #[test]
    fn bundle_pull_journal_clean_needs_tag_and_phrase() {
        // The Clean verdict is pinned to the EXACT tag+phrase literals the
        // anchor emits today; none of the components alone may grant it.
        let secrets = ["tok_served_0123456789abcdef0123456789", INVALID_TOKEN_PROBE];
        // The refusal PHRASE under a different tag: not the listener
        // refusal control (some other component's log line).
        assert_eq!(
            evaluate_bundle_pull_journal(
                "anchor_bundle_pull: bundle-pull token refused (bad mac)",
                &secrets
            ),
            BundlePullJournalVerdict::NotYetVisible,
            "the refusal phrase alone must not be a Clean verdict"
        );
        // The listener tag with a DIFFERENT phrase: not the refusal line.
        assert_eq!(
            evaluate_bundle_pull_journal("anchor_listeners: listener reloaded", &secrets),
            BundlePullJournalVerdict::NotYetVisible,
            "the listener tag alone must not be a Clean verdict"
        );
        // The phrase embedded in a longer, different word: not a refusal.
        assert_eq!(
            evaluate_bundle_pull_journal(
                "anchor_listeners: bundle-pull token unrefused (warm-up)",
                &secrets
            ),
            BundlePullJournalVerdict::NotYetVisible,
            "a longer word containing the phrase must not be a Clean verdict"
        );
    }
}
