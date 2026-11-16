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

use std::fmt;
use std::net::IpAddr;
#[cfg(not(windows))]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
// `Path` is only referenced from the unix helper server / exec path and the
// unix PF helpers; Windows uses only `PathBuf` (socket-path config fields).
#[cfg(not(windows))]
use std::path::Path;
use std::time::Duration;
// The helper *server*, its wire protocol, and subprocess exec are unix-only:
// on Windows the client/server both fail closed via `windows_ipc_blocker_reason`
// before touching any of this. Gate the supporting imports to match so Windows
// does not see them as unused.
#[cfg(not(windows))]
use std::fs;
#[cfg(not(windows))]
use std::io::{Read, Write};
#[cfg(not(windows))]
use std::net::Shutdown;
#[cfg(not(windows))]
use std::process::{Command, ExitStatus, Stdio};
#[cfg(not(windows))]
use std::thread::sleep;
#[cfg(not(windows))]
use std::time::Instant;

#[cfg(not(windows))]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(not(windows))]
use std::os::unix::net::{UnixListener, UnixStream};

#[cfg(windows)]
use crate::windows_ipc::{
    DEFAULT_WINDOWS_PRIVILEGED_HELPER_PIPE_PATH, WindowsLocalIpcRole, validate_windows_pipe_path,
    windows_ipc_blocker_reason,
};
#[cfg(not(windows))]
use nix::sys::socket::getsockopt;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos"
))]
use nix::sys::socket::sockopt::LocalPeerCred;
#[cfg(any(target_os = "linux", target_os = "android"))]
use nix::sys::socket::sockopt::PeerCredentials;
#[cfg(not(windows))]
use nix::unistd::{Gid, Group, Uid, chown};
// Socket-security validators are used only by the `#[cfg(not(windows))]`
// `validate_privileged_helper_socket_security`; Windows validates its named-pipe
// path separately and never binds a unix socket.
#[cfg(not(windows))]
use rustynet_local_security::{
    validate_owner_only_socket, validate_root_managed_shared_runtime_socket,
};

// macOS: the launchd plists pass `PRIVILEGED_HELPER_SOCKET="/private/var/run/rustynet/rustynetd-privileged.sock"`
// (`Install-RustyNetMacosService.sh:35`), so the default must resolve to the
// macOS runtime dir rather than inherit Linux's `/run/rustynet`.
#[cfg(target_os = "macos")]
pub const DEFAULT_PRIVILEGED_HELPER_SOCKET_PATH: &str =
    "/private/var/run/rustynet/rustynetd-privileged.sock";
#[cfg(all(not(windows), not(target_os = "macos")))]
pub const DEFAULT_PRIVILEGED_HELPER_SOCKET_PATH: &str = "/run/rustynet/rustynetd-privileged.sock";
#[cfg(windows)]
pub const DEFAULT_PRIVILEGED_HELPER_SOCKET_PATH: &str = DEFAULT_WINDOWS_PRIVILEGED_HELPER_PIPE_PATH;
/// The helper *server's* I/O + subprocess-watchdog budget (`privileged-helper
/// --timeout-ms`).
///
/// One value drives three server-side waits: the accepted socket's read
/// timeout, its write timeout, and the `run_privileged_subprocess` execution
/// watchdog in `handle_request_with_timeout`. So the worst case a well-behaved
/// client must wait for a response is bounded by this value plus the write.
/// An in-helper builtin that runs external tools (the protected-DNS floor, the
/// conntrack flush, the pf load, the firewalld bus calls) gets the same value
/// as ONE budget for all its tool runs; only the helper-less direct path, which
/// has no request to take a budget from, supplies this default itself.
/// The exec path additionally bounds its post-exit pipe drain with a fixed
/// deadline (`SUBPROCESS_DRAIN_DEADLINE`), so the exec worst case grows by
/// that deadline.
pub const DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS: u64 = 2_000;

/// Slack added to the server budget to derive the daemon-side (client) read
/// wait (`rustynetd daemon --privileged-helper-timeout-ms`).
///
/// The client's socket read timeout must outlast the server's processing
/// window, otherwise a privileged command that the helper completes *inside*
/// its own budget still fails on the daemon side with
/// `Resource temporarily unavailable (os error 35)`. Deriving the client value
/// from the server value — rather than letting the two be configured
/// independently — is what keeps them coherent.
pub const PRIVILEGED_HELPER_CLIENT_TIMEOUT_MARGIN_MS: u64 = 1_000;

/// launchd's per-service exit timeout on macOS, measured on `macos-utm-1`
/// (macOS 26.5, build 25F71) 2026-08-27 via `launchctl print`: `exit timeout
/// = 5` for every rustynet LaunchDaemon and for Apple's own `sshd`. No
/// rustynet plist declares `ExitTimeOut`, so this is the platform default.
///
/// Anything the daemon does between `SIGTERM` and exit — including every
/// privileged-helper call the shutdown rollback makes — dies by `SIGKILL` once
/// this elapses. A helper client timeout above the ceiling can therefore never
/// complete during shutdown, which is why the macOS service renderers reject
/// one.
pub const MACOS_LAUNCHD_EXIT_TIMEOUT_MS: u64 = 5_000;

/// Derive the daemon-side client timeout from the helper-side server timeout.
#[must_use]
pub const fn privileged_helper_client_timeout_ms(server_timeout_ms: u64) -> u64 {
    server_timeout_ms.saturating_add(PRIVILEGED_HELPER_CLIENT_TIMEOUT_MARGIN_MS)
}

/// Fail closed on an incoherent helper timeout pair.
///
/// The daemon process cannot perform this check itself: it is the client half
/// and never learns the helper's `--timeout-ms` (there is no protocol field
/// carrying it). The only place both numbers exist at once is the installer /
/// service renderer that emits both unit files, so that is where the invariant
/// is enforced — and it is enforced by rejection, not by a warning, because a
/// silently accepted mismatch reproduces exactly the defect this check exists
/// to prevent (QH-40: helper serving at 30000 ms, daemon reading at 2000 ms).
pub fn validate_privileged_helper_timeout_pair(
    server_timeout_ms: u64,
    client_timeout_ms: u64,
) -> Result<(), String> {
    if server_timeout_ms == 0 {
        return Err("privileged helper server timeout must be greater than zero".to_owned());
    }
    if client_timeout_ms == 0 {
        return Err("privileged helper client timeout must be greater than zero".to_owned());
    }
    if client_timeout_ms < server_timeout_ms {
        return Err(format!(
            "privileged helper timeout mismatch: the daemon's client read timeout \
             ({client_timeout_ms} ms) is shorter than the helper's server processing \
             window ({server_timeout_ms} ms). Any privileged command slower than the \
             client timeout would fail daemon-side while the helper is still serving \
             it. Set --privileged-helper-timeout-ms to at least the helper's \
             --timeout-ms (recommended: helper + \
             {PRIVILEGED_HELPER_CLIENT_TIMEOUT_MARGIN_MS} ms)"
        ));
    }
    Ok(())
}

/// Fail closed on a macOS helper timeout pair that cannot finish before
/// launchd's `SIGKILL`.
///
/// macOS-specific and therefore separate from
/// [`validate_privileged_helper_timeout_pair`]: Linux has no equivalent
/// ceiling, and the historically useful 10000 ms helper timeout stays legal
/// there.
pub fn validate_macos_privileged_helper_shutdown_budget(
    client_timeout_ms: u64,
) -> Result<(), String> {
    if client_timeout_ms > MACOS_LAUNCHD_EXIT_TIMEOUT_MS {
        return Err(format!(
            "privileged helper client timeout {client_timeout_ms} ms exceeds launchd's \
             measured {MACOS_LAUNCHD_EXIT_TIMEOUT_MS} ms per-service exit timeout, so a \
             shutdown-path helper call could not complete or fail before SIGKILL. Lower \
             the helper --timeout-ms so that helper + \
             {PRIVILEGED_HELPER_CLIENT_TIMEOUT_MARGIN_MS} ms stays within the ceiling"
        ));
    }
    Ok(())
}

// The frame/size constants below describe the unix helper wire protocol, which
// Windows never speaks (the IPC path fails closed first). Gate them to match.
#[cfg(not(windows))]
const HELPER_FRAME_MAGIC: [u8; 4] = *b"RNHF";
#[cfg(not(windows))]
const HELPER_FRAME_VERSION: u8 = 1;
#[cfg(not(windows))]
const HELPER_FRAME_TYPE_REQUEST: u8 = 1;
#[cfg(not(windows))]
const HELPER_FRAME_TYPE_RESPONSE: u8 = 2;
#[cfg(not(windows))]
const HELPER_FRAME_HEADER_BYTES: usize = 10;
#[cfg(not(windows))]
const MAX_MESSAGE_BYTES: usize = 16_384;
#[cfg(not(windows))]
const MAX_OUTPUT_BYTES: usize = 65_536;

// Every response the helper can CONSTRUCT must be deliverable in one
// MAX_MESSAGE_BYTES frame: write_frame refuses oversized payloads, so an
// undeliverable response makes the server drop the connection silently
// (`let _ = write_response`) while the daemon misreads the EOF mid-frame as
// "truncated frame header" -- annotated as the helper's own I/O timeout. Two
// construction sites can exceed the encoder's per-field cap if left unclamped:
// the exec side's lossy truncation of captured subprocess streams, and the
// argv-naming nft schema-refusal diagnostic (`args.join(" ")`, up to
// MAX_ARGS * MAX_ARG_BYTES ~ 32KB of request-controlled text).
//
// RESPONSE_FIELD_BUDGET_BYTES is the pre-marker byte cap applied at those
// sites, derived from the worst-case success response wire cost so the
// derivation cannot drift from the codec:
//
//   ok flag (1) + present i32 status (1 tag + 4 bytes)
//     + stdout (1 present-flag + 2 length prefix + N)
//     + stderr (1 present-flag + 2 length prefix + N)
//     + error ABSENT (encode_optional_string_field still writes its 1-byte
//       present-flag for None -- an empty optional is not free)
//
// with N = budget + truncate_lossy's appended marker. Requiring that total to
// stay within MAX_MESSAGE_BYTES pins the budget; the tests assert the bound
// end-to-end through encode_helper_response and a live UnixStream round trip.
#[cfg(not(windows))]
const RESPONSE_TRUNCATION_MARKER_BYTES: usize = "...[truncated]".len();
// ok (1) + present status (5) + both field prefixes (3+3) + absent-error
// present-flag (1).
#[cfg(not(windows))]
const HELPER_RESPONSE_SUCCESS_FIXED_WIRE_BYTES: usize = 13;
#[cfg(not(windows))]
const HELPER_RESPONSE_MAX_POPULATED_STRING_FIELDS: usize = 2;
#[cfg(not(windows))]
const RESPONSE_FIELD_BUDGET_BYTES: usize = (MAX_MESSAGE_BYTES
    - HELPER_RESPONSE_SUCCESS_FIXED_WIRE_BYTES
    - 2 * RESPONSE_TRUNCATION_MARKER_BYTES)
    / HELPER_RESPONSE_MAX_POPULATED_STRING_FIELDS;
pub(crate) const MAX_ARGS: usize = 128;
pub(crate) const MAX_ARG_BYTES: usize = 256;
#[cfg(not(windows))]
const MAX_PROGRAM_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegedCommandProgram {
    Ip,
    Nft,
    Wg,
    Sysctl,
    Ifconfig,
    Route,
    Pfctl,
    /// External macOS `networksetup` binary at its fixed Apple-installed path
    /// (`/usr/sbin/networksetup`). Implements the owner-approved M1 System
    /// Configuration DNS fail-closed enforcement
    /// (`MacosDnsFailclosedEnforcementGap_2026-08-28.md` §4): enumerate network
    /// services, read per-service DNS servers for backup, force loopback, and
    /// restore. The per-service argument schema is allowlisted below; service
    /// names are host-derived but cross the privileged argv boundary, so they
    /// are re-validated here against the same validator the daemon-side argv
    /// builders use (defense in depth).
    NetworkSetup,
    WireguardGo,
    /// In-helper file-write builtin for protected-mode DNS fail-closed
    /// (`linux_dns_protect`). NOT an external binary: the single argument is a
    /// fixed selector and the helper owns the path→content mapping, so no path
    /// or file content ever crosses the privileged boundary.
    DnsFailclosedFile,
    /// In-helper macOS `pf` anchor load builtin (`macos_pf_load_spec`). NOT an
    /// external binary: the arguments are a validated STRUCTURED spec; the
    /// helper re-renders the `pf` rule text from the reviewed builders, derives
    /// the anchor name itself, and owns the temp file + `pfctl` invocation. No
    /// rule text, file path, or anchor name supplied by the daemon is ever
    /// loaded — this closes the `pfctl -f` boundary (audit major #5).
    MacosPfLoad,
    /// In-helper firewalld zone builtin (`linux_firewalld_zone`). NOT an
    /// external binary. Binds the tunnel interface to firewalld's EFFECTIVE
    /// DEFAULT ZONE at runtime, over the D-Bus zone API, so that firewalld's own
    /// forward chain (which runs AFTER ours and ends in a reject) stops
    /// destroying traffic this daemon already authorised. The zone name is not
    /// expressible by the caller: the helper always sends the empty string and
    /// firewalld resolves the default server-side, so `trusted` and every other
    /// zone are unrepresentable rather than merely validated against (QH-46).
    LinuxFirewalldZone,
    /// In-helper conntrack flush builtin (`linux_conntrack_flush`). NOT an
    /// external binary from the daemon's point of view: the arguments are a
    /// validated STRUCTURED spec, and the helper — not the caller — builds the
    /// `conntrack` argv, resolves the binary and interprets the result.
    ///
    /// The grammar expresses exactly one operation, `conntrack -D` filtered by
    /// original source network, and the network must be a canonical, bounded
    /// private/CGNAT IPv4 range. `-F` (flush every conntrack entry on the host,
    /// which would kill the operator's own SSH session and every unrelated
    /// long-lived flow) is therefore unrepresentable rather than merely
    /// validated against, as are `-L`, `-E`, and any second filter (QH-47).
    LinuxConntrackFlush,
    /// In-helper protected-DNS floor builtin (`linux_protected_dns_floor`,
    /// ki-0001 floor-first slice 2). NOT an external binary from the daemon's
    /// point of view: the single argument is one of three fixed selectors
    /// (`install`, `verify`, `remove`) and the helper owns everything else. It
    /// renders the reviewed nft batch itself, feeds it to its own resolved
    /// `nft` on stdin, lists the table and checks the effective listing with
    /// the strict verifier, all inside the root process. No table name, rule
    /// text, interface, address or file path crosses the boundary, so the
    /// daemon cannot weaken the floor, and the generic `nft` program still
    /// cannot touch it: `rustynet_protected_dns` is not an owned-table token,
    /// so `nft delete table inet rustynet_protected_dns` stays refused.
    ProtectedDnsFloor,
    /// In-helper wireguard-go termination builtin (`wireguard_go_terminate`,
    /// RSA-0033). NOT an external binary from the daemon's point of view: the
    /// single argument is the validated utun interface name, and the helper —
    /// never the client — enumerates processes with its own absolute-path
    /// `ps`, selects only the allowlisted wireguard-go binary serving exactly
    /// that interface, and signals those alone. The generic `kill` program
    /// this builtin replaces let a peer-credential-authorized client have the
    /// root helper SIGTERM any pid > 1 (CWE-250); after this variant there is
    /// no way for a client to name a pid to the helper at all.
    TerminateWireguardGo,
}

impl PrivilegedCommandProgram {
    pub fn as_str(self) -> &'static str {
        match self {
            PrivilegedCommandProgram::Ip => "ip",
            PrivilegedCommandProgram::Nft => "nft",
            PrivilegedCommandProgram::Wg => "wg",
            PrivilegedCommandProgram::Sysctl => "sysctl",
            PrivilegedCommandProgram::Ifconfig => "ifconfig",
            PrivilegedCommandProgram::Route => "route",
            PrivilegedCommandProgram::Pfctl => "pfctl",
            PrivilegedCommandProgram::NetworkSetup => "networksetup",
            PrivilegedCommandProgram::WireguardGo => "wireguard-go",
            PrivilegedCommandProgram::TerminateWireguardGo => {
                crate::wireguard_go_terminate::TERMINATE_WIREGUARD_GO_PROGRAM
            }
            PrivilegedCommandProgram::DnsFailclosedFile => {
                crate::linux_dns_protect::DNS_FAILCLOSED_FILE_PROGRAM
            }
            PrivilegedCommandProgram::MacosPfLoad => {
                crate::macos_pf_load_spec::MACOS_PF_LOAD_PROGRAM
            }
            PrivilegedCommandProgram::LinuxFirewalldZone => {
                crate::linux_firewalld_zone::LINUX_FIREWALLD_ZONE_PROGRAM
            }
            PrivilegedCommandProgram::LinuxConntrackFlush => {
                crate::linux_conntrack_flush::LINUX_CONNTRACK_FLUSH_PROGRAM
            }
            PrivilegedCommandProgram::ProtectedDnsFloor => {
                crate::linux_protected_dns_floor::PROTECTED_DNS_FLOOR_PROGRAM
            }
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ip" => Some(PrivilegedCommandProgram::Ip),
            "nft" => Some(PrivilegedCommandProgram::Nft),
            "wg" => Some(PrivilegedCommandProgram::Wg),
            "sysctl" => Some(PrivilegedCommandProgram::Sysctl),
            "ifconfig" => Some(PrivilegedCommandProgram::Ifconfig),
            "route" => Some(PrivilegedCommandProgram::Route),
            "pfctl" => Some(PrivilegedCommandProgram::Pfctl),
            "networksetup" => Some(PrivilegedCommandProgram::NetworkSetup),
            "wireguard-go" => Some(PrivilegedCommandProgram::WireguardGo),
            _ if value == crate::wireguard_go_terminate::TERMINATE_WIREGUARD_GO_PROGRAM => {
                Some(PrivilegedCommandProgram::TerminateWireguardGo)
            }
            _ if value == crate::linux_dns_protect::DNS_FAILCLOSED_FILE_PROGRAM => {
                Some(PrivilegedCommandProgram::DnsFailclosedFile)
            }
            _ if value == crate::macos_pf_load_spec::MACOS_PF_LOAD_PROGRAM => {
                Some(PrivilegedCommandProgram::MacosPfLoad)
            }
            _ if value == crate::linux_firewalld_zone::LINUX_FIREWALLD_ZONE_PROGRAM => {
                Some(PrivilegedCommandProgram::LinuxFirewalldZone)
            }
            _ if value == crate::linux_conntrack_flush::LINUX_CONNTRACK_FLUSH_PROGRAM => {
                Some(PrivilegedCommandProgram::LinuxConntrackFlush)
            }
            _ if value == crate::linux_protected_dns_floor::PROTECTED_DNS_FLOOR_PROGRAM => {
                Some(PrivilegedCommandProgram::ProtectedDnsFloor)
            }
            _ => None,
        }
    }

    /// True for in-helper builtins that have no external binary to exec. The
    /// exec path (`resolve_binary` / `run_privileged_subprocess`) must never run
    /// for these — the dispatcher routes them to their in-process handler.
    fn is_builtin(self) -> bool {
        matches!(
            self,
            PrivilegedCommandProgram::DnsFailclosedFile
                | PrivilegedCommandProgram::MacosPfLoad
                | PrivilegedCommandProgram::LinuxFirewalldZone
                | PrivilegedCommandProgram::LinuxConntrackFlush
                | PrivilegedCommandProgram::ProtectedDnsFloor
                | PrivilegedCommandProgram::TerminateWireguardGo
        )
    }

    // Binary resolution + the privileged exec path only run inside the unix
    // helper server; Windows fails closed before any command is dispatched.
    #[cfg(not(windows))]
    fn binary_candidates(self) -> &'static [&'static str] {
        match self {
            PrivilegedCommandProgram::Ip => &["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"],
            PrivilegedCommandProgram::Nft => &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"],
            PrivilegedCommandProgram::Wg => &["/usr/bin/wg", "/usr/sbin/wg", "/sbin/wg"],
            PrivilegedCommandProgram::Sysctl => {
                &["/usr/sbin/sysctl", "/sbin/sysctl", "/usr/bin/sysctl"]
            }
            PrivilegedCommandProgram::Ifconfig => {
                &["/sbin/ifconfig", "/usr/sbin/ifconfig", "/usr/bin/ifconfig"]
            }
            PrivilegedCommandProgram::Route => {
                &["/sbin/route", "/usr/sbin/route", "/usr/bin/route"]
            }
            PrivilegedCommandProgram::Pfctl => &["/sbin/pfctl", "/usr/sbin/pfctl"],
            // Single fixed Apple-installed path: no PATH search, no candidate
            // drift. macOS-only in practice, but the variant exists on every
            // target so the enum and its validators stay platform-uniform.
            PrivilegedCommandProgram::NetworkSetup => {
                &[crate::macos_dns_sc_protect::NETWORKSETUP_BINARY_PATH]
            }
            PrivilegedCommandProgram::WireguardGo => &[
                "/usr/local/bin/wireguard-go",
                "/opt/homebrew/bin/wireguard-go",
                "/usr/bin/wireguard-go",
            ],
            // In-helper builtins: no external binary for the program itself.
            // Routed to their in-process handler before exec; the empty
            // candidate set fails closed if it ever reaches binary resolution.
            // (The macOS pf-load builtin internally resolves `pfctl` via the
            // Pfctl candidate set, not this one; the terminate-wireguard-go
            // builtin internally resolves `ps` and `kill` inside
            // `wireguard_go_terminate` — the client can never name or redirect
            // either.)
            PrivilegedCommandProgram::DnsFailclosedFile
            | PrivilegedCommandProgram::MacosPfLoad
            | PrivilegedCommandProgram::LinuxFirewalldZone
            | PrivilegedCommandProgram::LinuxConntrackFlush
            | PrivilegedCommandProgram::ProtectedDnsFloor
            | PrivilegedCommandProgram::TerminateWireguardGo => &[],
        }
    }

    #[cfg(not(windows))]
    pub(crate) fn resolve_binary(self) -> Result<PathBuf, String> {
        if self.is_builtin() {
            return Err(format!(
                "{self} is an in-helper builtin and has no external binary to execute"
            ));
        }
        for candidate in self.binary_candidates() {
            let candidate_path = Path::new(candidate);
            if !candidate_path.exists() {
                continue;
            }
            return validate_privileged_program_binary(candidate_path, self.as_str());
        }
        Err(format!("no supported binary path found for {self}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegedCommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl PrivilegedCommandOutput {
    pub fn success(&self) -> bool {
        self.status == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegedCommandClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl PrivilegedCommandClient {
    pub fn new(socket_path: PathBuf, timeout: Duration) -> Result<Self, String> {
        if socket_path.as_os_str().is_empty() {
            return Err("privileged helper socket path must not be empty".to_owned());
        }
        #[cfg(windows)]
        {
            validate_windows_pipe_path(&socket_path, WindowsLocalIpcRole::PrivilegedHelper)?;
        }
        #[cfg(not(windows))]
        if !socket_path.is_absolute() {
            return Err("privileged helper socket path must be absolute".to_owned());
        }
        Ok(Self {
            socket_path,
            timeout,
        })
    }

    pub fn run_capture(
        &self,
        program: PrivilegedCommandProgram,
        args: &[&str],
    ) -> Result<PrivilegedCommandOutput, String> {
        validate_request(program, args)?;
        #[cfg(windows)]
        {
            validate_windows_pipe_path(&self.socket_path, WindowsLocalIpcRole::PrivilegedHelper)?;
            let _ = program;
            let _ = args;
            let _ = self.timeout;
            Err(windows_ipc_blocker_reason(
                WindowsLocalIpcRole::PrivilegedHelper,
            ))
        }
        #[cfg(not(windows))]
        {
            validate_privileged_helper_socket_security(&self.socket_path)?;
            let mut stream = UnixStream::connect(&self.socket_path).map_err(|err| {
                format!(
                    "privileged helper connect failed ({}): {err}",
                    self.socket_path.display()
                )
            })?;
            stream
                .set_read_timeout(Some(self.timeout))
                .map_err(|err| format!("privileged helper read-timeout failed: {err}"))?;
            stream
                .set_write_timeout(Some(self.timeout))
                .map_err(|err| format!("privileged helper write-timeout failed: {err}"))?;

            // RN-17: re-verify the connected peer on the established fd, not
            // just the pre-connect path metadata. This closes the
            // connect-after-validate TOCTOU: if the socket inode was swapped
            // between the security check and connect(), we would be talking to
            // an impostor. The helper runs as root (uid 0) in production; we
            // also accept a peer with the client's own uid (a non-privilege-
            // separated / same-user deployment, and the in-process test
            // harness). A peer owned by any *other* uid — the cross-uid swap
            // that is the actual threat — is rejected (fail closed).
            let own_uid = nix::unistd::getuid().as_raw();
            match peer_uid(&stream) {
                Some(uid) if uid == 0 || uid == own_uid => {}
                other => {
                    return Err(format!(
                        "privileged helper peer uid {other:?} is neither root nor the \
                         client uid ({own_uid}); refusing to send privileged command"
                    ));
                }
            }

            let request = HelperRequest {
                program: program.as_str().to_owned(),
                args: args
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect::<Vec<_>>(),
            };
            write_request_frame(&mut stream, &request)?;
            let response = read_response_frame(&mut stream)?;
            if !response.ok {
                return Err(response.error.unwrap_or_else(|| {
                    "privileged helper reported an unknown failure".to_owned()
                }));
            }
            Ok(PrivilegedCommandOutput {
                status: response.status.unwrap_or(-1),
                stdout: response.stdout.unwrap_or_default(),
                stderr: response.stderr.unwrap_or_default(),
            })
        }
    }
}

#[cfg(not(windows))]
fn rustynetd_service_gid_for_socket(path: &Path) -> Option<u32> {
    let shared_runtime = path.starts_with("/run/rustynet")
        || path.starts_with("/var/run/rustynet")
        || path.starts_with("/private/var/run/rustynet");
    if !shared_runtime {
        return None;
    }
    Group::from_name("rustynetd")
        .ok()
        .flatten()
        .map(|group| group.gid.as_raw())
}

#[cfg(not(windows))]
fn validate_privileged_helper_socket_security(path: &Path) -> Result<(), String> {
    let expected_uid = Uid::effective().as_raw();
    let allowed_owner_uids = [expected_uid, 0];
    if let Some(service_gid) = rustynetd_service_gid_for_socket(path) {
        return validate_root_managed_shared_runtime_socket(
            path,
            "privileged helper socket",
            &allowed_owner_uids,
            &allowed_owner_uids,
            service_gid,
        );
    }
    validate_owner_only_socket(
        path,
        "privileged helper socket",
        &allowed_owner_uids,
        &allowed_owner_uids,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegedHelperConfig {
    pub socket_path: PathBuf,
    pub allowed_uid: u32,
    pub allowed_gid: Option<u32>,
    pub io_timeout: Duration,
}

impl Default for PrivilegedHelperConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_PRIVILEGED_HELPER_SOCKET_PATH),
            allowed_uid: 0,
            allowed_gid: None,
            io_timeout: Duration::from_millis(DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS),
        }
    }
}

/// What the privileged helper's serve loop should do after `listener.accept()`
/// fails. A transient accept error must not end the root helper: systemd
/// restarts it on failure, but repeated quick exits trip `StartLimitBurst`
/// (scripts/systemd/rustynetd-privileged-helper.service) and leave the
/// privileged path dead until a manual `systemctl reset-failed`.
#[cfg(not(windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptErrorAction {
    /// Loop again immediately (interrupted syscall, client reset its pending
    /// connection before accept, listener not ready).
    Retry,
    /// Resource pressure or an in-flight connection the kernel dropped:
    /// pause for a bounded, doubling interval, then loop again.
    Backoff,
    /// Everything else: return the error and let systemd restart the helper.
    Fatal,
}

#[cfg(not(windows))]
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(50);
#[cfg(not(windows))]
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);
/// Give up (and let systemd restart the helper with fresh descriptors) after
/// this many consecutive failed accepts with no successful accept in between,
/// so a persistent error storm cannot spin the helper forever either.
#[cfg(not(windows))]
const MAX_CONSECUTIVE_ACCEPT_FAILURES: u32 = 100;

/// Pure classifier for accept errors: no I/O, no sleeping, fully table-tested.
#[cfg(not(windows))]
fn classify_accept_error(err: &std::io::Error) -> AcceptErrorAction {
    match err.kind() {
        std::io::ErrorKind::Interrupted
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::WouldBlock
        | std::io::ErrorKind::TimedOut => AcceptErrorAction::Retry,
        _ => match err.raw_os_error() {
            Some(code) => match nix::errno::Errno::from_raw(code) {
                nix::errno::Errno::EMFILE
                | nix::errno::Errno::ENFILE
                | nix::errno::Errno::ENOBUFS
                | nix::errno::Errno::ENOMEM
                | nix::errno::Errno::ECONNRESET
                | nix::errno::Errno::EPROTO => AcceptErrorAction::Backoff,
                _ => AcceptErrorAction::Fatal,
            },
            None => AcceptErrorAction::Fatal,
        },
    }
}

/// Retry bookkeeping for the serve loop: how many consecutive accepts have
/// failed (reset on every success) and the current backoff interval.
#[cfg(not(windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AcceptRetryState {
    consecutive_failures: u32,
    backoff: Duration,
}

#[cfg(not(windows))]
impl AcceptRetryState {
    const fn fresh() -> Self {
        Self {
            consecutive_failures: 0,
            backoff: Duration::ZERO,
        }
    }

    fn note_success(self) -> Self {
        Self::fresh()
    }
}

#[cfg(not(windows))]
const fn accept_failure_cap_reached(consecutive_failures: u32) -> bool {
    consecutive_failures >= MAX_CONSECUTIVE_ACCEPT_FAILURES
}

/// Pure counter for the consecutive-failure cap: a successful accept resets
/// the count, a failed one bumps it (saturating, so it cannot overflow).
#[cfg(not(windows))]
const fn next_accept_failure_count(previous: u32, accept_succeeded: bool) -> u32 {
    if accept_succeeded {
        0
    } else {
        previous.saturating_add(1)
    }
}

/// Pure backoff schedule: 50 ms for the first backoff, doubling, capped at 1 s.
#[cfg(not(windows))]
fn next_backoff(previous: Duration) -> Duration {
    let doubled = if previous.is_zero() {
        ACCEPT_BACKOFF_INITIAL
    } else {
        previous.checked_mul(2).unwrap_or(ACCEPT_BACKOFF_MAX)
    };
    doubled.min(ACCEPT_BACKOFF_MAX)
}

/// Pure accept-failure handler for the serve loop: returns the next retry
/// state and how long to sleep before the next accept (`Duration::ZERO` = no
/// sleep), or the error string to return to the caller. Fatal errors return
/// exactly the message the helper returned before transient-error handling
/// existed; the cap turns a persistent storm into a restartable failure.
#[cfg(not(windows))]
fn handle_accept_error(
    state: AcceptRetryState,
    err: &std::io::Error,
) -> Result<(AcceptRetryState, Duration), String> {
    match classify_accept_error(err) {
        AcceptErrorAction::Fatal => {
            Err(format!("accept privileged helper connection failed: {err}"))
        }
        action => {
            let next = AcceptRetryState {
                consecutive_failures: next_accept_failure_count(state.consecutive_failures, false),
                backoff: match action {
                    AcceptErrorAction::Backoff => next_backoff(state.backoff),
                    _ => state.backoff,
                },
            };
            if accept_failure_cap_reached(next.consecutive_failures) {
                return Err(format!(
                    "accept privileged helper connection failed: {err} \
                     (giving up after {} consecutive failed accepts; restart to retry)",
                    next.consecutive_failures
                ));
            }
            let pause = match action {
                AcceptErrorAction::Backoff => next.backoff,
                _ => Duration::ZERO,
            };
            Ok((next, pause))
        }
    }
}

pub fn run_privileged_helper(config: PrivilegedHelperConfig) -> Result<(), String> {
    if config.socket_path.as_os_str().is_empty() {
        return Err("privileged helper socket path must not be empty".to_owned());
    }
    #[cfg(windows)]
    {
        validate_windows_pipe_path(&config.socket_path, WindowsLocalIpcRole::PrivilegedHelper)?;
        let _ = config.allowed_uid;
        let _ = config.allowed_gid;
        let _ = config.io_timeout;
        Err(windows_ipc_blocker_reason(
            WindowsLocalIpcRole::PrivilegedHelper,
        ))
    }
    #[cfg(not(windows))]
    if !config.socket_path.is_absolute() {
        return Err("privileged helper socket path must be absolute".to_owned());
    }

    #[cfg(not(windows))]
    {
        if let Some(parent) = config.socket_path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "create privileged helper socket parent {} failed: {err}",
                    parent.display()
                )
            })?;
            if let Some(gid) = config.allowed_gid {
                chown(parent, None, Some(Gid::from_raw(gid))).map_err(|err| {
                    format!(
                        "set privileged helper socket parent group {} failed: {err}",
                        parent.display()
                    )
                })?;
            }
            let parent_mode = if config.allowed_gid.is_some() {
                0o770
            } else {
                0o700
            };
            fs::set_permissions(parent, fs::Permissions::from_mode(parent_mode)).map_err(
                |err| {
                    format!(
                        "set privileged helper socket parent permissions {} failed: {err}",
                        parent.display()
                    )
                },
            )?;
        }

        if config.socket_path.exists() {
            let metadata = fs::symlink_metadata(&config.socket_path).map_err(|err| {
                format!(
                    "inspect existing privileged helper socket {} failed: {err}",
                    config.socket_path.display()
                )
            })?;
            if metadata.file_type().is_symlink() {
                return Err("privileged helper socket path must not be a symlink".to_owned());
            }
            if !metadata.file_type().is_socket() {
                return Err(format!(
                    "privileged helper socket path exists but is not a socket: {}",
                    config.socket_path.display()
                ));
            }
            fs::remove_file(&config.socket_path).map_err(|err| {
                format!(
                    "remove existing privileged helper socket {} failed: {err}",
                    config.socket_path.display()
                )
            })?;
        }

        let listener = UnixListener::bind(&config.socket_path).map_err(|err| {
            format!(
                "bind privileged helper socket {} failed: {err}",
                config.socket_path.display()
            )
        })?;
        fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o660)).map_err(
            |err| {
                format!(
                    "set privileged helper socket permissions {} failed: {err}",
                    config.socket_path.display()
                )
            },
        )?;
        if let Some(gid) = config.allowed_gid {
            chown(&config.socket_path, None, Some(Gid::from_raw(gid))).map_err(|err| {
                format!(
                    "set privileged helper socket group {} failed: {err}",
                    config.socket_path.display()
                )
            })?;
        }

        // The serve loop survives transient accept errors (ECONNABORTED,
        // EINTR, EMFILE/ENFILE class): see `classify_accept_error`. Only a
        // fatal error or the consecutive-failure cap returns from the loop.
        let mut accept_retry = AcceptRetryState::fresh();
        loop {
            let (mut stream, _) = match listener.accept() {
                Ok(accepted) => {
                    accept_retry = accept_retry.note_success();
                    accepted
                }
                Err(err) => {
                    let (next, pause) = handle_accept_error(accept_retry, &err)?;
                    accept_retry = next;
                    if !pause.is_zero() {
                        sleep(pause);
                    }
                    continue;
                }
            };
            stream
                .set_read_timeout(Some(config.io_timeout))
                .map_err(|err| format!("set privileged helper read-timeout failed: {err}"))?;
            stream
                .set_write_timeout(Some(config.io_timeout))
                .map_err(|err| format!("set privileged helper write-timeout failed: {err}"))?;

            let authorized = peer_is_authorized(peer_uid(&stream), config.allowed_uid);
            if !authorized {
                let _ = write_response(
                    &mut stream,
                    HelperResponse::error("unauthorized privileged helper peer".to_owned()),
                );
                continue;
            }

            // On macOS, peek first 4 bytes to dispatch RNUF (utun open) vs
            // RNHF (command). On other Unixes there is no utun helper so
            // the peek + dispatch is unconditional RNHF and we skip the peek.
            // The peek uses libc::recv with MSG_PEEK (in
            // macos_utun_helper_unsafe) because UnixStream::peek is still
            // nightly-only (unix_socket_peek).
            #[cfg(target_os = "macos")]
            {
                let peek_buf = crate::macos_utun_helper_unsafe::peek_first_4_bytes(&stream)
                    .unwrap_or([0u8; 4]);
                if peek_buf == crate::macos_utun_helper::RNUF_MAGIC {
                    let _ = crate::macos_utun_helper_server::handle_utun_open_request(stream);
                    continue;
                }
            }

            let response = match read_request(&mut stream) {
                Ok(request) => handle_request_with_timeout(request, config.io_timeout),
                Err(err) => HelperResponse::error(err),
            };
            let _ = write_response(&mut stream, response);
        }
    }
}

// The request/response value types are the in-memory form of the unix helper
// wire protocol; Windows never constructs them (its IPC path fails closed).
// pub(crate): the phase10.rs test-only mock helper server reuses these plus
// read_request/write_response below (rather than hand-rolling its own copy of
// the wire format) so the mock can never drift from the real codec again —
// see the iproute2-6.19-fib-table-fix triage that found the mock speaking a
// stale pre-framing JSON-line protocol.
#[cfg(not(windows))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HelperRequest {
    pub(crate) program: String,
    pub(crate) args: Vec<String>,
}

#[cfg(not(windows))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HelperResponse {
    ok: bool,
    status: Option<i32>,
    stdout: Option<String>,
    stderr: Option<String>,
    error: Option<String>,
}

#[cfg(not(windows))]
impl HelperResponse {
    pub(crate) fn error(message: String) -> Self {
        Self {
            ok: false,
            status: None,
            stdout: None,
            stderr: None,
            error: Some(message),
        }
    }

    pub(crate) fn success(status: i32, stdout: String, stderr: String) -> Self {
        Self {
            ok: true,
            status: Some(status),
            stdout: Some(stdout),
            stderr: Some(stderr),
            error: None,
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn read_request(stream: &mut UnixStream) -> Result<HelperRequest, String> {
    let request_bytes = read_frame(stream, HELPER_FRAME_TYPE_REQUEST)?;
    decode_helper_request(&request_bytes).map_err(|err| format!("request decode failed: {err}"))
}

#[cfg(not(windows))]
pub(crate) fn write_response(
    stream: &mut UnixStream,
    response: HelperResponse,
) -> Result<(), String> {
    let response_bytes = encode_helper_response(&response)
        .map_err(|err| format!("encode response failed: {err}"))?;
    write_frame(stream, HELPER_FRAME_TYPE_RESPONSE, &response_bytes)
}

#[cfg(not(windows))]
fn write_request_frame(stream: &mut UnixStream, request: &HelperRequest) -> Result<(), String> {
    let request_bytes = encode_helper_request(request)
        .map_err(|err| format!("privileged helper request encode failed: {err}"))?;
    write_frame(stream, HELPER_FRAME_TYPE_REQUEST, &request_bytes)
        .map_err(|err| format!("privileged helper request write failed: {err}"))
}

#[cfg(not(windows))]
fn read_response_frame(stream: &mut UnixStream) -> Result<HelperResponse, String> {
    let response_bytes = read_frame(stream, HELPER_FRAME_TYPE_RESPONSE)
        .map_err(|err| format!("privileged helper response read failed: {err}"))
        .map_err(annotate_helper_response_read_error)?;
    decode_helper_response(&response_bytes)
        .map_err(|err| format!("privileged helper response decode failed: {err}"))
}

/// Add the operational cause to a truncated-response error.
///
/// On a length-prefixed IPC, an `UnexpectedEof` mid-frame means the peer went
/// away — it is never data corruption.
///
/// This annotation used to assert the cause was the helper's own I/O timeout
/// elapsing mid-command. **That causal claim was refuted by live measurement**
/// on `macos-utm-1`, 2026-08-27 (`MacOsHelperShutdownOrderingDesign_2026-08-27.md`
/// §8.2): an idle connection against the deployed helper was held for the full
/// two timeout windows and then answered with a *well-formed* error response
/// frame, with the helper still alive. Every timeout path — the request-read
/// timeout and the `run_privileged_subprocess` execution watchdog — returns a
/// response; none of them closes silently, and a client-side read timeout
/// surfaces as `Resource temporarily unavailable (os error 35)`, a different
/// string entirely.
///
/// The two paths that actually produce zero response bytes are named below.
/// The timeout knobs are still worth naming — a too-tight budget is what pushes
/// execution onto the long error path in the first place — but they are listed
/// as a contributing factor, not as the cause.
#[cfg(not(windows))]
fn annotate_helper_response_read_error(message: String) -> String {
    if !message.contains("truncated") {
        return message;
    }
    format!(
        "{message} (the helper closed the connection having sent zero response bytes -- \
         this is not protocol corruption. Two paths do that: the helper process went away \
         mid-request (launchd booted it out, e.g. a teardown that stopped the helper while \
         the daemon was still rolling back), or it built a response too large to frame and \
         dropped the connection rather than send it. A helper I/O timeout does NOT cause \
         this -- every timeout path answers with a well-formed error frame, and a \
         client-side read timeout reports `Resource temporarily unavailable (os error 35)` \
         instead. Check helper liveness first; --timeout-ms / \
         RUSTYNET_PRIVILEGED_HELPER_TIMEOUT_MS remain worth raising on a slow host because \
         a watchdog kill is what routes execution onto the long error path)"
    )
}

#[cfg(not(windows))]
fn write_frame(stream: &mut UnixStream, message_type: u8, payload: &[u8]) -> Result<(), String> {
    if payload.is_empty() {
        return Err("frame payload must not be empty".to_owned());
    }
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err("frame payload exceeds maximum size".to_owned());
    }
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| "frame payload length overflow".to_owned())?;
    let mut header = [0u8; HELPER_FRAME_HEADER_BYTES];
    header[..4].copy_from_slice(&HELPER_FRAME_MAGIC);
    header[4] = HELPER_FRAME_VERSION;
    header[5] = message_type;
    header[6..10].copy_from_slice(&payload_len.to_be_bytes());
    stream
        .write_all(&header)
        .map_err(|err| format!("write frame header failed: {err}"))?;
    stream
        .write_all(payload)
        .map_err(|err| format!("write frame payload failed: {err}"))?;
    stream
        .flush()
        .map_err(|err| format!("flush frame failed: {err}"))?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(|err| format!("shutdown frame writer failed: {err}"))
}

#[cfg(not(windows))]
fn read_frame(stream: &mut UnixStream, expected_message_type: u8) -> Result<Vec<u8>, String> {
    let mut header = [0u8; HELPER_FRAME_HEADER_BYTES];
    stream
        .read_exact(&mut header)
        .map_err(|err| map_read_exact_error(err, "frame header"))?;
    if header[..4] != HELPER_FRAME_MAGIC {
        return Err("invalid frame magic".to_owned());
    }
    if header[4] != HELPER_FRAME_VERSION {
        return Err(format!(
            "unsupported frame version {}; expected {}",
            header[4], HELPER_FRAME_VERSION
        ));
    }
    if header[5] != expected_message_type {
        return Err(format!(
            "unexpected frame type {}; expected {}",
            header[5], expected_message_type
        ));
    }
    let payload_len = u32::from_be_bytes([header[6], header[7], header[8], header[9]]) as usize;
    if payload_len == 0 {
        return Err("frame payload must not be empty".to_owned());
    }
    if payload_len > MAX_MESSAGE_BYTES {
        return Err("frame payload exceeds maximum size".to_owned());
    }
    let mut payload = vec![0u8; payload_len];
    stream
        .read_exact(&mut payload)
        .map_err(|err| map_read_exact_error(err, "frame payload"))?;
    let mut trailing = [0u8; 1];
    match stream.read(&mut trailing) {
        Ok(0) => Ok(payload),
        Ok(_) => Err("trailing bytes after frame payload".to_owned()),
        Err(err) => Err(format!("read frame trailer failed: {err}")),
    }
}

// The helper wire-protocol codec (request/response encode + decode and its
// primitive field helpers) is unix-only — Windows never frames a helper message.
#[cfg(not(windows))]
fn map_read_exact_error(err: std::io::Error, label: &str) -> String {
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        return format!("truncated {label}");
    }
    format!("read {label} failed: {err}")
}

#[cfg(not(windows))]
fn encode_helper_request(request: &HelperRequest) -> Result<Vec<u8>, String> {
    let mut payload = Vec::new();
    encode_string_field(
        &mut payload,
        request.program.as_str(),
        "program",
        MAX_PROGRAM_BYTES,
    )?;
    let arg_count = u16::try_from(request.args.len())
        .map_err(|_| "argument count exceeds protocol limit".to_owned())?;
    payload.extend_from_slice(&arg_count.to_be_bytes());
    for arg in &request.args {
        encode_string_field(&mut payload, arg.as_str(), "arg", MAX_ARG_BYTES)?;
    }
    Ok(payload)
}

#[cfg(not(windows))]
fn decode_helper_request(payload: &[u8]) -> Result<HelperRequest, String> {
    let mut cursor = 0usize;
    let program = decode_string_field(payload, &mut cursor, "program", MAX_PROGRAM_BYTES)?;
    let arg_count = decode_u16(payload, &mut cursor, "arg_count")? as usize;
    if arg_count > MAX_ARGS {
        return Err(format!("argument count exceeds maximum ({MAX_ARGS})"));
    }
    let mut args = Vec::with_capacity(arg_count);
    for _ in 0..arg_count {
        args.push(decode_string_field(
            payload,
            &mut cursor,
            "arg",
            MAX_ARG_BYTES,
        )?);
    }
    ensure_payload_consumed(payload, cursor)?;
    Ok(HelperRequest { program, args })
}

#[cfg(not(windows))]
fn encode_helper_response(response: &HelperResponse) -> Result<Vec<u8>, String> {
    let mut payload = Vec::new();
    payload.push(u8::from(response.ok));
    encode_optional_i32(&mut payload, response.status);
    encode_optional_string_field(&mut payload, response.stdout.as_deref(), "stdout")?;
    encode_optional_string_field(&mut payload, response.stderr.as_deref(), "stderr")?;
    encode_optional_string_field(&mut payload, response.error.as_deref(), "error")?;
    Ok(payload)
}

#[cfg(not(windows))]
fn decode_helper_response(payload: &[u8]) -> Result<HelperResponse, String> {
    let mut cursor = 0usize;
    let ok = decode_bool(payload, &mut cursor, "ok")?;
    let status = decode_optional_i32(payload, &mut cursor, "status")?;
    let stdout = decode_optional_string_field(payload, &mut cursor, "stdout", MAX_OUTPUT_BYTES)?;
    let stderr = decode_optional_string_field(payload, &mut cursor, "stderr", MAX_OUTPUT_BYTES)?;
    let error = decode_optional_string_field(payload, &mut cursor, "error", MAX_OUTPUT_BYTES)?;
    ensure_payload_consumed(payload, cursor)?;
    Ok(HelperResponse {
        ok,
        status,
        stdout,
        stderr,
        error,
    })
}

#[cfg(not(windows))]
fn encode_optional_i32(payload: &mut Vec<u8>, value: Option<i32>) {
    match value {
        Some(value) => {
            payload.push(1);
            payload.extend_from_slice(&value.to_be_bytes());
        }
        None => payload.push(0),
    }
}

#[cfg(not(windows))]
fn decode_optional_i32(
    payload: &[u8],
    cursor: &mut usize,
    label: &str,
) -> Result<Option<i32>, String> {
    match decode_bool_flag(payload, cursor, label)? {
        false => Ok(None),
        true => Ok(Some(decode_i32(payload, cursor, label)?)),
    }
}

#[cfg(not(windows))]
fn encode_optional_string_field(
    payload: &mut Vec<u8>,
    value: Option<&str>,
    label: &str,
) -> Result<(), String> {
    match value {
        Some(value) => {
            payload.push(1);
            encode_string_field(payload, value, label, MAX_MESSAGE_BYTES)?;
        }
        None => payload.push(0),
    }
    Ok(())
}

#[cfg(not(windows))]
fn decode_optional_string_field(
    payload: &[u8],
    cursor: &mut usize,
    label: &str,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    match decode_bool_flag(payload, cursor, label)? {
        false => Ok(None),
        true => Ok(Some(decode_string_field(
            payload, cursor, label, max_bytes,
        )?)),
    }
}

#[cfg(not(windows))]
fn encode_string_field(
    payload: &mut Vec<u8>,
    value: &str,
    label: &str,
    max_bytes: usize,
) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() > max_bytes {
        return Err(format!("{label} exceeds maximum size ({max_bytes} bytes)"));
    }
    let value_len =
        u16::try_from(bytes.len()).map_err(|_| format!("{label} length exceeds protocol limit"))?;
    payload.extend_from_slice(&value_len.to_be_bytes());
    payload.extend_from_slice(bytes);
    Ok(())
}

#[cfg(not(windows))]
fn decode_string_field(
    payload: &[u8],
    cursor: &mut usize,
    label: &str,
    max_bytes: usize,
) -> Result<String, String> {
    let len = decode_u16(payload, cursor, label)? as usize;
    if len > max_bytes {
        return Err(format!("{label} exceeds maximum size ({max_bytes} bytes)"));
    }
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| format!("{label} length overflow"))?;
    let value_bytes = payload
        .get(*cursor..end)
        .ok_or_else(|| format!("truncated {label}"))?;
    *cursor = end;
    std::str::from_utf8(value_bytes)
        .map_err(|err| format!("{label} is not valid utf-8: {err}"))
        .map(str::to_string)
}

#[cfg(not(windows))]
fn decode_bool(payload: &[u8], cursor: &mut usize, label: &str) -> Result<bool, String> {
    match decode_u8(payload, cursor, label)? {
        0 => Ok(false),
        1 => Ok(true),
        value => Err(format!("invalid {label} flag {value}")),
    }
}

#[cfg(not(windows))]
fn decode_bool_flag(payload: &[u8], cursor: &mut usize, label: &str) -> Result<bool, String> {
    decode_bool(payload, cursor, label)
}

#[cfg(not(windows))]
fn decode_u8(payload: &[u8], cursor: &mut usize, label: &str) -> Result<u8, String> {
    let byte = *payload
        .get(*cursor)
        .ok_or_else(|| format!("truncated {label}"))?;
    *cursor += 1;
    Ok(byte)
}

#[cfg(not(windows))]
fn decode_u16(payload: &[u8], cursor: &mut usize, label: &str) -> Result<u16, String> {
    let bytes = decode_fixed::<2>(payload, cursor, label)?;
    Ok(u16::from_be_bytes(bytes))
}

#[cfg(not(windows))]
fn decode_i32(payload: &[u8], cursor: &mut usize, label: &str) -> Result<i32, String> {
    let bytes = decode_fixed::<4>(payload, cursor, label)?;
    Ok(i32::from_be_bytes(bytes))
}

#[cfg(not(windows))]
fn decode_fixed<const N: usize>(
    payload: &[u8],
    cursor: &mut usize,
    label: &str,
) -> Result<[u8; N], String> {
    let end = cursor
        .checked_add(N)
        .ok_or_else(|| format!("{label} length overflow"))?;
    let bytes = payload
        .get(*cursor..end)
        .ok_or_else(|| format!("truncated {label}"))?;
    *cursor = end;
    bytes
        .try_into()
        .map_err(|_| format!("invalid fixed-width payload for {label}"))
}

#[cfg(not(windows))]
fn ensure_payload_consumed(payload: &[u8], cursor: usize) -> Result<(), String> {
    if cursor != payload.len() {
        return Err("trailing bytes after helper payload".to_owned());
    }
    Ok(())
}

#[cfg(all(test, not(windows)))]
fn handle_request(request: HelperRequest) -> HelperResponse {
    handle_request_with_timeout(
        request,
        Duration::from_millis(DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS),
    )
}

// Helper-side request dispatch + exec only run on unix; Windows fails closed.
#[cfg(not(windows))]
fn handle_request_with_timeout(request: HelperRequest, timeout: Duration) -> HelperResponse {
    let program = match PrivilegedCommandProgram::parse(&request.program) {
        Some(program) => program,
        None => {
            return HelperResponse::error(format!(
                "unsupported privileged command program: {}",
                request.program
            ));
        }
    };
    let args = request.args.iter().map(String::as_str).collect::<Vec<_>>();
    if let Err(err) = validate_request(program, &args) {
        return HelperResponse::error(err);
    }

    // In-helper builtins do not exec an external binary. They are dispatched to
    // their in-process handler after the same allowlist validation as every
    // exec'd command.
    if program.is_builtin() {
        return match execute_builtin(program, &args, timeout) {
            Ok(output) => builtin_success_response(output),
            Err(err) => HelperResponse::error(err),
        };
    }

    let binary = match program.resolve_binary() {
        Ok(path) => path,
        Err(err) => return HelperResponse::error(err),
    };

    match run_privileged_subprocess(&binary, &request.args, timeout) {
        Ok(output) => success_response_from_exec_output(
            exit_status_code(output.status),
            &output.stdout,
            &output.stderr,
        ),
        Err(err) => HelperResponse::error(format!(
            "{program} command execution failed ({}): {err}",
            binary.display(),
        )),
    }
}

/// Run an in-helper builtin (no external binary). The caller must have already
/// validated `args` via [`validate_request`]. Returns a captured-output value so
/// both the IPC helper and the helper-less direct path can surface the result
/// uniformly.
fn execute_builtin(
    program: PrivilegedCommandProgram,
    args: &[&str],
    timeout: Duration,
) -> Result<PrivilegedCommandOutput, String> {
    match program {
        PrivilegedCommandProgram::DnsFailclosedFile => {
            // `args` validated as exactly `[selector]`; the executor owns the
            // path→content mapping and re-validates the selector defensively.
            let [selector] = args else {
                // Unreachable: both execute_builtin callers run
                // validate_request first, and validate_dns_failclosed_file_args
                // accepts only an exact one-argument `[selector]` shape for
                // this program — so `args` has exactly one element here.
                return Err(
                    "unsupported dns-failclosed-file argument schema (expected exactly one reviewed selector)"
                        .to_owned(),
                );
            };
            crate::linux_dns_protect::apply_dns_failclosed_file(selector).map(|()| {
                PrivilegedCommandOutput {
                    status: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            })
        }
        PrivilegedCommandProgram::MacosPfLoad => execute_macos_pf_load(args, timeout),
        #[cfg(not(windows))]
        PrivilegedCommandProgram::LinuxConntrackFlush => {
            execute_linux_conntrack_flush(args, timeout)
        }
        #[cfg(not(windows))]
        PrivilegedCommandProgram::ProtectedDnsFloor => execute_protected_dns_floor(args, timeout),
        #[cfg(not(windows))]
        PrivilegedCommandProgram::LinuxFirewalldZone => execute_linux_firewalld_zone(args, timeout),
        PrivilegedCommandProgram::TerminateWireguardGo => {
            crate::wireguard_go_terminate::execute_terminate_wireguard_go(args)
        }
        // No other builtins exist; fail closed if one is added without a handler.
        _ => Err(format!("no in-process handler for builtin {program}")),
    }
}

/// The ONE construction site for an in-helper builtin's success response. The
/// builtin's captured stdout/stderr travel back as `HelperResponse::success`
/// over the helper IPC channel on every path that reaches the
/// privilege-separated helper, so both fields are clamped to the deliverable
/// field budget here — the same invariant `success_response_from_exec_output`
/// enforces for exec-side streams. Builtin stdout is NOT guaranteed helper-
/// derived: the linux-firewalld-zone builtin embeds the effective default zone
/// it read from a `busctl --json=short` reply, which is externally derived and
/// unbounded at extraction, so clamping only where exec output is captured let
/// a long enough reply build a success field the codec refuses to encode, and
/// the helper then dropped the connection silently.
#[cfg(not(windows))]
fn builtin_success_response(output: PrivilegedCommandOutput) -> HelperResponse {
    success_response_from_exec_output(
        output.status,
        output.stdout.as_bytes(),
        output.stderr.as_bytes(),
    )
}

/// Run the macOS `pf` anchor load builtin. The `args` were already validated as
/// a decodable spec; we re-decode (defensive), re-render the rule text from the
/// reviewed builders, derive the anchor name from the spec kind, write the rules
/// to a ROOT-OWNED temp in a root-only directory, and load it with `pfctl`.
/// Nothing the daemon supplied — rule text, file path, or anchor — reaches
/// `pfctl`.
fn execute_macos_pf_load(
    args: &[&str],
    timeout: Duration,
) -> Result<PrivilegedCommandOutput, String> {
    let spec = crate::macos_pf_load_spec::MacosPfLoadSpec::decode(args)?;
    let anchor = spec.anchor_name();
    let rules = spec.render()?;
    load_macos_pf_anchor_with_timeout(&anchor, &rules, timeout)?;
    Ok(PrivilegedCommandOutput {
        status: 0,
        stdout: String::new(),
        stderr: String::new(),
    })
}

/// Run the `linux-firewalld-zone` builtin (QH-46).
///
/// # Why D-Bus and not `firewall-cmd`
///
/// `firewall-cmd --add-interface` routes through a path that writes
/// `connection.zone` into `/etc/NetworkManager/system-connections/*.nmconnection`
/// — a third daemon's on-disk configuration, which then outlives this daemon's
/// uninstall and role demotion. The D-Bus `addInterface` method has no such
/// branch. Going through the bus removes that persistence hazard by mechanism
/// rather than mitigating it afterwards, and keeps a python CLI out of a
/// privileged exec path.
///
/// # What crosses the boundary
///
/// Every token in every argv below is a helper-owned constant except the
/// interface name, which `validate_request` already constrained to a plausible
/// device name that is not the loopback, and which is re-checked here against
/// sysfs so that only a VIRTUAL device (a tunnel, not a physical NIC) can be
/// bound. The zone is always the empty string, which firewalld resolves to the
/// effective default zone server-side, so no zone name is expressible at all.
#[cfg(not(windows))]
fn execute_linux_firewalld_zone(
    args: &[&str],
    timeout: Duration,
) -> Result<PrivilegedCommandOutput, String> {
    use crate::linux_firewalld_zone::{
        FirewalldPosture, FirewalldPresence, FirewalldZoneOp, FirewalldZoneSpec,
    };

    let spec = FirewalldZoneSpec::decode(args)?;
    let busctl = resolve_busctl_binary()?;
    // One budget for the whole sequence (up to five bus calls), like the floor.
    let deadline = Instant::now() + timeout;

    // 1. Presence. This is backend-independent: it asks the bus who owns the
    //    name, so it is correct whether firewalld drives nftables or iptables.
    let owner = run_busctl(
        &busctl,
        &[
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameHasOwner",
            "s",
            "org.fedoraproject.FirewallD1",
        ],
        deadline,
    );
    let presence = match owner {
        Ok(out) if out.contains("true") => FirewalldPresence::Running,
        Ok(out) if out.contains("false") => FirewalldPresence::Absent,
        // A probe that could not be completed must NOT be reported as absence:
        // that is precisely the fail-open this builtin exists to prevent.
        _ => FirewalldPresence::Unknown,
    };

    if presence == FirewalldPresence::Absent {
        // Nothing to coexist with. Report and mutate nothing.
        let posture = FirewalldPosture {
            presence,
            default_zone: None,
            interface_bound: None,
        };
        return Ok(PrivilegedCommandOutput {
            status: 0,
            stdout: posture.encode(),
            stderr: String::new(),
        });
    }

    let default_zone = run_busctl(
        &busctl,
        &[
            "call",
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1",
            "getDefaultZone",
        ],
        deadline,
    )
    .ok()
    .and_then(|out| extract_busctl_string(out.as_str()));

    if spec.op == FirewalldZoneOp::Bind {
        // Only a virtual device may be bound. A physical NIC is already in a
        // zone by the operator's own configuration and is none of our business.
        require_virtual_network_device(spec.interface.as_str())?;
        // `addInterface` is idempotent from our side: ZONE_ALREADY_SET means the
        // desired end state already holds, which the verification below settles
        // authoritatively either way.
        let _ = run_busctl(
            &busctl,
            &[
                "call",
                "org.fedoraproject.FirewallD1",
                "/org/fedoraproject/FirewallD1",
                "org.fedoraproject.FirewallD1.zone",
                "addInterface",
                "ss",
                "",
                spec.interface.as_str(),
            ],
            deadline,
        );
    } else if spec.op == FirewalldZoneOp::Unbind {
        let _ = run_busctl(
            &busctl,
            &[
                "call",
                "org.fedoraproject.FirewallD1",
                "/org/fedoraproject/FirewallD1",
                "org.fedoraproject.FirewallD1.zone",
                "removeInterface",
                "ss",
                "",
                spec.interface.as_str(),
            ],
            deadline,
        );
    }

    // Re-read the binding rather than trusting the mutation's exit status. The
    // question the caller actually needs answered is "is it bound NOW", and a
    // command that succeeded but had no effect must not read as success.
    let bound = run_busctl(
        &busctl,
        &[
            "call",
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1.zone",
            "queryInterface",
            "ss",
            "",
            spec.interface.as_str(),
        ],
        deadline,
    )
    .ok()
    .and_then(|out| {
        if out.contains("true") {
            Some(true)
        } else if out.contains("false") {
            Some(false)
        } else {
            None
        }
    });

    let posture = FirewalldPosture {
        presence,
        default_zone,
        interface_bound: bound,
    };
    Ok(PrivilegedCommandOutput {
        status: 0,
        stdout: posture.encode(),
        stderr: String::new(),
    })
}

/// Resolve `busctl` from a fixed private candidate list.
///
/// Deliberately NOT a nameable `PrivilegedCommandProgram`: the daemon must never
/// be able to ask the helper to run `busctl` with arguments of its choosing, so
/// the only argv that ever reaches it are the constants above.
/// Run the `linux-conntrack-flush` builtin (QH-47).
///
/// # What crosses the boundary
///
/// One value: the source network, already constrained by
/// [`crate::linux_conntrack_flush::ConntrackFlushSpec`] to the canonical
/// network address of a bounded private/CGNAT IPv4 range. Every other token in
/// the `conntrack` argv is a helper-owned literal produced by
/// `ConntrackFlushSpec::conntrack_argv`, so the caller cannot name an
/// operation: `-D` filtered by original source is the only thing this builtin
/// can do, and a table-wide `-F` — which would destroy the operator's own SSH
/// session and every other unrelated flow on the host — is not expressible.
///
/// # Why the tool being absent is a reported OUTCOME, not an error
///
/// `conntrack-tools` is not installed by default on most distributions. If it
/// is missing, the flush genuinely did not happen and the caller must know
/// that — but the condition is not a failure of the privileged boundary and
/// must not be indistinguishable from "the selector matched nothing". So it
/// returns a distinct structured outcome the daemon logs loudly, rather than an
/// error string the daemon would have to pattern-match, or a fabricated
/// zero-entry success.
///
/// # Why a non-zero exit is not automatically a failure
///
/// `conntrack -D` exits non-zero when it deleted nothing, which is the normal
/// result on a node with no established mesh flows. The deleted-entry count in
/// its summary line is the success signal; the absence of that line is the
/// failure signal.
#[cfg(not(windows))]
fn execute_linux_conntrack_flush(
    args: &[&str],
    timeout: Duration,
) -> Result<PrivilegedCommandOutput, String> {
    run_linux_conntrack_flush(args, resolve_conntrack_binary, timeout)
}

/// The flush itself, with the `conntrack` lookup and the time budget injected
/// so a test can run it against a stand-in binary.
#[cfg(not(windows))]
fn run_linux_conntrack_flush(
    args: &[&str],
    resolve: impl FnOnce() -> Option<PathBuf>,
    timeout: Duration,
) -> Result<PrivilegedCommandOutput, String> {
    use crate::linux_conntrack_flush::{
        ConntrackFlushOutcome, ConntrackFlushSpec, parse_deleted_entry_count,
    };

    let spec = ConntrackFlushSpec::decode(args)?;
    let Some(conntrack) = resolve() else {
        return Ok(PrivilegedCommandOutput {
            status: 0,
            stdout: ConntrackFlushOutcome::ToolAbsent.encode(),
            stderr: String::new(),
        });
    };

    let argv = spec.conntrack_argv();
    let output = run_privileged_subprocess(&conntrack, &argv, timeout).map_err(|err| {
        format!(
            "conntrack flush execution failed ({}): {err}",
            conntrack.display()
        )
    })?;

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let entries = parse_deleted_entry_count(&stderr)
        .or_else(|| parse_deleted_entry_count(&stdout))
        .ok_or_else(|| {
            format!(
                "conntrack flush reported no deletion summary: status={} stderr={}",
                exit_status_code(output.status),
                truncate_lossy(&output.stderr, 256)
            )
        })?;

    Ok(PrivilegedCommandOutput {
        status: 0,
        stdout: ConntrackFlushOutcome::Flushed { entries }.encode(),
        stderr: String::new(),
    })
}

/// Run the protected-DNS floor builtin.
///
/// * `install`: one atomic `nft -f -` transaction with the reviewed batch,
///   then a listing that must be EXACTLY the reviewed floor. A non-zero nft
///   exit or any verifier violation is an error: the caller must not treat
///   the node as protected.
/// * `verify`: the listing must be exactly the reviewed floor. A missing
///   table is an error (nft exits non-zero), never "nothing to check".
/// * `remove`: one atomic transaction that deletes the table (idempotent).
///
/// The nft binary is the helper's own audited `nft` (same candidate paths and
/// ownership checks as the `nft` program); the daemon names nothing.
#[cfg(not(windows))]
fn execute_protected_dns_floor(
    args: &[&str],
    timeout: Duration,
) -> Result<PrivilegedCommandOutput, String> {
    use crate::linux_protected_dns_floor::FloorOp;

    // `validate_request` has already refused everything but one fixed selector
    // (both the helper path and the direct path run it first). This second
    // parse is defence in depth, and its text differs from the gate's on
    // purpose: seeing THIS text means the gate was not run.
    let op = match args {
        [selector] => FloorOp::parse(selector),
        _ => None,
    }
    .ok_or_else(|| PROTECTED_DNS_FLOOR_UNVALIDATED_ARGS.to_owned())?;
    // `nft` is resolved per call, after the sequence's budget check, so a spent
    // budget refuses a call before anything is looked up or run.
    let mut run_nft = |argv: &[String], stdin: Option<&[u8]>, remaining: Duration| {
        let nft = PrivilegedCommandProgram::Nft.resolve_binary()?;
        match stdin {
            Some(bytes) => run_privileged_subprocess_with_stdin(&nft, argv, bytes, remaining),
            None => run_privileged_subprocess(&nft, argv, remaining),
        }
        .map_err(|err| format!("{}: {err}", nft.display()))
    };
    run_protected_dns_floor_sequence(op, timeout, &mut run_nft)?;
    Ok(PrivilegedCommandOutput {
        status: 0,
        stdout: op.selector().to_owned(),
        stderr: String::new(),
    })
}

/// How the floor builtin's `verify` says that there is no floor table (the
/// listing failed). `rustynet ops release-dns-floor` matches on it to confirm
/// a removal, so it is one constant and not two spellings.
pub const PROTECTED_DNS_FLOOR_NOT_INSTALLED: &str = "protected-dns-floor is not installed";

/// Run one operation of the floor builtin in this process, as root, without
/// the helper. For `rustynet ops release-dns-floor` when the helper service is
/// stopped too: the operator is root already and the helper would run exactly
/// this. The selector passes the same validation gate as a helper request
/// first, and a caller that is not root is refused before anything runs.
#[cfg(not(windows))]
pub fn run_protected_dns_floor_as_root(selector: &str) -> Result<(), String> {
    validate_request(PrivilegedCommandProgram::ProtectedDnsFloor, &[selector])?;
    if !nix::unistd::Uid::effective().is_root() {
        return Err(PROTECTED_DNS_FLOOR_IN_PROCESS_NEEDS_ROOT.to_owned());
    }
    // The helper-less in-process path has no request to take a budget from, so it
    // supplies the helper's default, the same as `try_execute_builtin_program`.
    execute_protected_dns_floor(
        &[selector],
        Duration::from_millis(DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS),
    )
    .map(|_| ())
}

#[cfg(not(windows))]
const PROTECTED_DNS_FLOOR_IN_PROCESS_NEEDS_ROOT: &str =
    "the protected-dns-floor builtin runs in process only as root";

/// Error of the floor executor's own (second) argument check. Never the same
/// text as the validation gate's, so a log tells the two apart.
#[cfg(not(windows))]
const PROTECTED_DNS_FLOOR_UNVALIDATED_ARGS: &str =
    "protected-dns-floor executor refused an argument the validation gate did not see";

/// One nft invocation of the floor sequence: argv, optional stdin, and the
/// time it may take. The production runner execs the audited nft binary; the
/// tests pass a recorder.
#[cfg(not(windows))]
type FloorNftRunner<'a> =
    dyn FnMut(&[String], Option<&[u8]>, Duration) -> Result<std::process::Output, String> + 'a;

/// The floor sequence for one operation, against a given nft runner.
///
/// Rules that hold whatever the runner does:
///
/// * `install` is not done until the listing AFTER the transaction is exactly
///   the reviewed floor. A transaction that nft accepted but whose result is
///   not the reviewed floor is an error.
/// * A runner error, a non-zero nft exit and a verifier violation are all
///   `Err`. There is no path that returns `Ok` without the check its
///   operation names.
/// * The whole operation has ONE time budget. Each nft call gets what is left
///   of it, and a call is not started once it is spent (two calls can no
///   longer take twice the helper's timeout between them).
#[cfg(not(windows))]
fn run_protected_dns_floor_sequence(
    op: crate::linux_protected_dns_floor::FloorOp,
    budget: Duration,
    run_nft: &mut FloorNftRunner<'_>,
) -> Result<(), String> {
    use crate::linux_protected_dns_floor::{
        FloorOp, assert_effective_floor, floor_list_argv, render_floor_install_batch,
        render_floor_remove_batch,
    };

    struct FloorRun<'a, 'b> {
        deadline: Instant,
        budget: Duration,
        run_nft: &'a mut FloorNftRunner<'b>,
    }
    impl FloorRun<'_, '_> {
        fn nft(
            &mut self,
            what: &str,
            argv: &[String],
            stdin: Option<&[u8]>,
        ) -> Result<std::process::Output, String> {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "protected-dns-floor {what} not started: the operation's time budget ({} ms) is spent",
                    self.budget.as_millis()
                ));
            }
            (self.run_nft)(argv, stdin, remaining)
                .map_err(|err| format!("protected-dns-floor {what} failed ({err})"))
        }

        fn apply(&mut self, what: &str, batch: &str) -> Result<(), String> {
            let argv = ["-f".to_owned(), "-".to_owned()];
            let output = self.nft(what, &argv, Some(batch.as_bytes()))?;
            if output.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "protected-dns-floor {what} failed: nft status={} stderr={}",
                    exit_status_code(output.status),
                    truncate_lossy(&output.stderr, 256)
                ))
            }
        }

        fn verify(&mut self) -> Result<(), String> {
            let argv: Vec<String> = floor_list_argv().iter().map(|s| (*s).to_owned()).collect();
            let output = self.nft("listing", &argv, None)?;
            if !output.status.success() {
                return Err(format!(
                    "{PROTECTED_DNS_FLOOR_NOT_INSTALLED}: nft list status={} stderr={}",
                    exit_status_code(output.status),
                    truncate_lossy(&output.stderr, 256)
                ));
            }
            assert_effective_floor(&String::from_utf8_lossy(&output.stdout)).map_err(|violation| {
                format!("protected-dns-floor is not the reviewed floor: {violation}")
            })
        }
    }

    let mut run = FloorRun {
        deadline: Instant::now() + budget,
        budget,
        run_nft,
    };
    match op {
        FloorOp::Install => {
            run.apply("install", &render_floor_install_batch())?;
            run.verify()
        }
        FloorOp::Verify => run.verify(),
        FloorOp::Remove => run.apply("remove", &render_floor_remove_batch()),
    }
}

/// Resolve `conntrack` from the audited candidate paths, applying the same
/// root-owned / non-group-writable / executable checks every other privileged
/// binary gets. `None` means "not installed", which is a reportable outcome
/// here rather than an error (see [`execute_linux_conntrack_flush`]).
#[cfg(not(windows))]
fn resolve_conntrack_binary() -> Option<PathBuf> {
    for candidate in [
        "/usr/sbin/conntrack",
        "/sbin/conntrack",
        "/usr/bin/conntrack",
    ] {
        let path = Path::new(candidate);
        if path.exists()
            && let Ok(validated) = validate_privileged_program_binary(path, "conntrack")
        {
            return Some(validated);
        }
    }
    None
}

#[cfg(not(windows))]
fn resolve_busctl_binary() -> Result<PathBuf, String> {
    for candidate in ["/usr/bin/busctl", "/bin/busctl"] {
        let path = Path::new(candidate);
        if path.exists()
            && let Ok(validated) = validate_privileged_program_binary(path, "busctl")
        {
            return Ok(validated);
        }
    }
    Err("busctl not available for firewalld zone management".to_owned())
}

#[cfg(not(windows))]
fn run_busctl(busctl: &Path, args: &[&str], deadline: Instant) -> Result<String, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("busctl call not started: the operation's time budget is spent".to_owned());
    }
    let mut argv: Vec<String> = vec!["--system".to_owned(), "--json=short".to_owned()];
    argv.extend(args.iter().map(|arg| (*arg).to_owned()));
    let output = run_privileged_subprocess(busctl, &argv, remaining)
        .map_err(|err| format!("busctl invocation failed: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "busctl call failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Extract the first string payload from a `busctl --json=short` reply.
#[cfg(not(windows))]
fn extract_busctl_string(payload: &str) -> Option<String> {
    let marker = "\"data\":[";
    let start = payload.find(marker)? + marker.len();
    let rest = &payload[start..];
    let open = rest.find('"')? + 1;
    let rest = &rest[open..];
    let close = rest.find('"')?;
    let value = &rest[..close];
    if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    }
}

/// Refuse to touch anything that is not a virtual network device.
///
/// A tunnel this daemon created lives under `devices/virtual/net/` in sysfs; a
/// physical NIC does not. Binding a physical interface is never something this
/// builtin should do, so it is refused at the boundary rather than trusted to
/// never be requested.
#[cfg(not(windows))]
fn require_virtual_network_device(interface: &str) -> Result<(), String> {
    let link = std::fs::canonicalize(format!("/sys/class/net/{interface}"))
        .map_err(|err| format!("interface {interface:?} not present in sysfs: {err}"))?;
    let path = link.to_string_lossy();
    if !path.contains("devices/virtual/net/") {
        return Err(format!(
            "refusing firewalld zone bind for non-virtual interface {interface:?}"
        ));
    }
    Ok(())
}

/// Path of the root-only spool directory the helper writes rendered `pf`
/// rulesets into. Lives under `/var/run` (a root-owned system directory a
/// non-root user cannot write to), so the helper-owned, `O_EXCL`-created temp
/// inside it cannot be pre-planted or symlink-swapped by an unprivileged
/// attacker.
#[cfg(unix)]
const MACOS_PF_SPOOL_DIR: &str = "/var/run/rustynet-pf";

/// Render-to-load tail for the macOS pf builtin: own a root-only temp file and
/// run `pfctl` against the helper-derived anchor. Unix-only; fails closed
/// elsewhere.
///
/// `pub(crate)` rather than private because there is a SECOND root
/// `pfctl -f` in this tree: the macOS exit-killswitch precedence validator has
/// to restore the anchor's baseline rules after deliberately tampering with
/// them (PF-10). That path had its own `write_restore_file` doing a plain
/// `fs::write` to a predictable `$TMPDIR` name — no `O_EXCL`, no `O_NOFOLLOW`,
/// no mode, no ownership check — and then handed the path to a root
/// `pfctl -f`. Sharing this function instead of hardening that copy is
/// deliberate: artifact custody for a root `pfctl -f` should have exactly one
/// implementation, or the two drift and only the audited one stays correct.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn load_macos_pf_anchor(anchor: &str, rules: &str) -> Result<(), String> {
    load_macos_pf_anchor_with_timeout(
        anchor,
        rules,
        Duration::from_millis(DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS),
    )
}

/// [`load_macos_pf_anchor`] with the caller's time budget for the two `pfctl`
/// runs (parse-check, then load), instead of the helper default.
#[cfg(unix)]
fn load_macos_pf_anchor_with_timeout(
    anchor: &str,
    rules: &str,
    timeout: Duration,
) -> Result<(), String> {
    let dir = ensure_macos_pf_spool_dir()?;
    let path = write_root_owned_pf_temp(&dir, rules)?;
    let result = run_macos_pfctl_load(anchor, &path, timeout);
    let _ = fs::remove_file(&path);
    result
}

#[cfg(not(unix))]
pub(crate) fn load_macos_pf_anchor(anchor: &str, rules: &str) -> Result<(), String> {
    let _ = (anchor, rules);
    Err("macOS pf anchor load is only supported on Unix".to_owned())
}

#[cfg(not(unix))]
fn load_macos_pf_anchor_with_timeout(
    anchor: &str,
    rules: &str,
    timeout: Duration,
) -> Result<(), String> {
    let _ = timeout;
    load_macos_pf_anchor(anchor, rules)
}

/// Create (if absent) and verify the root-only pf spool directory. Fails closed
/// unless it is a real directory (not a symlink), root-owned, and not
/// group/other accessible.
#[cfg(unix)]
fn ensure_macos_pf_spool_dir() -> Result<PathBuf, String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    let dir = PathBuf::from(MACOS_PF_SPOOL_DIR);
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(format!(
                "create macOS pf spool dir {}: {err}",
                dir.display()
            ));
        }
    }
    let meta = fs::symlink_metadata(&dir)
        .map_err(|err| format!("stat macOS pf spool dir {}: {err}", dir.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!(
            "macOS pf spool dir {} must be a directory (not a symlink)",
            dir.display()
        ));
    }
    if meta.uid() != 0 {
        return Err(format!(
            "macOS pf spool dir {} must be root-owned (uid={})",
            dir.display(),
            meta.uid()
        ));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "macOS pf spool dir {} must not be group/other accessible ({:03o})",
            dir.display(),
            meta.mode() & 0o777
        ));
    }
    Ok(dir)
}

/// Write `rules` to a fresh, unpredictably-named, `0600` file in `dir`, opened
/// `O_CREAT|O_EXCL` so any pre-existing inode (including a symlink) aborts the
/// open. The helper owns this file end-to-end; the daemon never sees the path.
#[cfg(unix)]
fn write_root_owned_pf_temp(dir: &Path, rules: &str) -> Result<PathBuf, String> {
    use rand::TryRngCore;
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;

    let mut nonce_bytes = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|err| format!("pf rules tempfile nonce CSPRNG unavailable: {err}"))?;
    let mut nonce = String::with_capacity(nonce_bytes.len() * 2);
    for byte in nonce_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut nonce, "{byte:02x}");
    }
    let path = dir.join(format!("pf-{}-{nonce}.conf", std::process::id()));
    // Best-effort sweep of a temp leaked by a crashed prior run; the O_EXCL open
    // below is the real guard against a hostile pre-plant.
    let _ = fs::remove_file(&path);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|err| format!("create pf rules temp {}: {err}", path.display()))?;
    file.write_all(rules.as_bytes()).map_err(|err| {
        let _ = fs::remove_file(&path);
        format!("write pf rules temp {}: {err}", path.display())
    })?;
    file.flush()
        .map_err(|err| format!("flush pf rules temp {}: {err}", path.display()))?;
    Ok(path)
}

/// Parse-check (`-n`) then load (`-f`) the rendered ruleset into the
/// helper-derived `anchor`. The anchor and path are helper-controlled — never
/// daemon-supplied — so this internal invocation is constructed entirely from
/// trusted values and intentionally does NOT route through `validate_pfctl_args`
/// (which no longer accepts `-f` from the boundary).
#[cfg(unix)]
fn run_macos_pfctl_load(anchor: &str, path: &Path, timeout: Duration) -> Result<(), String> {
    let binary = PrivilegedCommandProgram::Pfctl.resolve_binary()?;
    let path_str = path
        .to_str()
        .ok_or_else(|| "pf rules temp path is not valid UTF-8".to_owned())?;
    run_macos_pfctl_check_then_load(&binary, anchor, path_str, timeout)
}

/// The parse-check (`-n`) and then the load (`-f`) under ONE budget: the
/// parse-check takes what it needs and the load gets what is left.
#[cfg(unix)]
fn run_macos_pfctl_check_then_load(
    binary: &Path,
    anchor: &str,
    path_str: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    run_macos_pfctl(binary, &["-n", "-a", anchor, "-f", path_str], timeout)?;
    run_macos_pfctl(
        binary,
        &["-a", anchor, "-f", path_str],
        deadline.saturating_duration_since(Instant::now()),
    )
}

#[cfg(unix)]
fn run_macos_pfctl(binary: &Path, args: &[&str], timeout: Duration) -> Result<(), String> {
    let owned: Vec<String> = args.iter().map(|value| (*value).to_owned()).collect();
    let output = run_privileged_subprocess(binary, &owned, timeout)?;
    if output.status.success() {
        return Ok(());
    }
    Err(pfctl_failure_message(
        args,
        output.status.code(),
        &output.stderr,
    ))
}

/// The ONE construction site for the macOS pf-load builtin's failure message.
/// The message travels back as `HelperResponse::error` over the helper IPC
/// channel on every path that reaches the privilege-separated helper, so its
/// embedded stderr is clamped to the deliverable field budget here — the same
/// invariant `success_response_from_exec_output` enforces for exec-side
/// streams. Clamping only at MAX_OUTPUT_BYTES (the old bound) let a verbosely
/// failing `pfctl` build an error field the codec refuses to encode, and the
/// helper then dropped the connection silently.
#[cfg(unix)]
fn pfctl_failure_message(args: &[&str], code: Option<i32>, stderr: &[u8]) -> String {
    format!(
        "pfctl {:?} failed: status={:?} stderr={}",
        args,
        code,
        truncate_lossy(stderr, RESPONSE_FIELD_BUDGET_BYTES)
    )
}

/// If `program` is an in-helper builtin, validate its arguments and run the
/// in-process handler, returning the captured output. Returns `None` for
/// programs that exec an external binary, so the helper-less direct path can
/// fall through to its exec logic. This keeps the builtin behaving identically
/// whether or not a privilege-separated helper is in use.
pub(crate) fn try_execute_builtin_program(
    program: PrivilegedCommandProgram,
    args: &[&str],
) -> Option<Result<PrivilegedCommandOutput, String>> {
    if !program.is_builtin() {
        return None;
    }
    if let Err(err) = validate_request(program, args) {
        return Some(Err(err));
    }
    Some(execute_builtin(
        program,
        args,
        Duration::from_millis(DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS),
    ))
}

#[cfg(not(windows))]
pub(crate) fn validate_privileged_program_binary(
    path: &Path,
    label: &str,
) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!(
            "{label} binary path must be absolute: {}",
            path.display()
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|err| format!("{label} binary canonicalization failed: {err}"))?;
    let metadata =
        fs::metadata(&canonical).map_err(|err| format!("{label} binary metadata failed: {err}"))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "{label} binary path must be a regular file: {}",
            canonical.display()
        ));
    }
    let mode = metadata.mode() & 0o777;
    if mode & 0o111 == 0 {
        return Err(format!(
            "{label} binary is not executable: {} ({mode:03o})",
            canonical.display()
        ));
    }
    if mode & 0o022 != 0 {
        return Err(format!(
            "{label} binary must not be group/other writable: {} ({mode:03o})",
            canonical.display()
        ));
    }
    let owner_uid = metadata.uid();
    if owner_uid != 0 {
        return Err(format!(
            "{label} binary must be root-owned: {} (uid={owner_uid})",
            canonical.display()
        ));
    }
    // Linux: system install dirs are root-owned, so the full ancestor chain
    // is enforced (sweep-b01-09 F1). macOS: deliberately NOT enforced — the
    // Homebrew prefix is owned by the installing user, so enforcing here
    // would refuse the standard Homebrew wireguard-go/wg. Enforcement waits
    // for an installer that provides root-owned copies of the binaries
    // (owner decision recorded in the sweep triage CORRECTION for
    // sweep-b01-09). This is an added check on one platform; nothing
    // existing is weakened.
    #[cfg(target_os = "linux")]
    validate_binary_ancestor_directories(&canonical, 0, label)?;
    Ok(canonical)
}

/// Ancestor-directory hardening for exec'd binaries (sweep-b01-09 F1). Walks
/// every ancestor directory of `canonical`, nearest first, up to `/`, and
/// requires each one to be a directory owned by `trusted_uid` with no
/// group/other write bit (`mode & 0o022 == 0`; a sticky bit is NOT an
/// exception here). Without this, an unprivileged user who controls any
/// ancestor directory can `rename()` a swapped binary over the validated one
/// between validation and spawn. Pure function: the platform gate lives at
/// the call site.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn validate_binary_ancestor_directories(
    canonical: &Path,
    trusted_uid: u32,
    label: &str,
) -> Result<(), String> {
    // The walk is only meaningful on a canonical path (no symlink, `.` or
    // `..` components): `fs::metadata` follows symlinks, so a symlinked
    // ancestor would have its TARGET checked rather than the link's parent.
    // Reject anything lexically non-canonical instead of relying on the
    // caller; a relative path used to fail only by accident at the empty
    // path.
    // `Path::components` silently drops an interior `.` (`/usr/./bin/tool`), so
    // the raw byte segments are checked as well.
    let has_dot_segment = canonical
        .as_os_str()
        .as_encoded_bytes()
        .split(|byte| *byte == b'/')
        .any(|segment| segment == b"." || segment == b"..");
    if !canonical.is_absolute()
        || has_dot_segment
        || canonical.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(format!(
            "{label} binary ancestor walk requires an absolute canonical path: {}",
            canonical.display()
        ));
    }
    let mut current = canonical;
    while let Some(dir) = current.parent() {
        let metadata = fs::metadata(dir).map_err(|err| {
            format!(
                "{label} binary ancestor directory metadata failed: {} ({err})",
                dir.display()
            )
        })?;
        if !metadata.is_dir() {
            return Err(format!(
                "{label} binary ancestor is not a directory: {}",
                dir.display()
            ));
        }
        let owner_uid = metadata.uid();
        if owner_uid != trusted_uid {
            return Err(format!(
                "{label} binary ancestor directory must be owned by uid {trusted_uid}: {} (uid={owner_uid})",
                dir.display()
            ));
        }
        let mode = metadata.mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(format!(
                "{label} binary ancestor directory must not be group/other writable (a sticky bit is not an exception): {} ({mode:03o})",
                dir.display()
            ));
        }
        current = dir;
    }
    Ok(())
}

// NOTE: a `#[cfg(windows)]` `validate_privileged_program_binary` stub previously
// lived here to satisfy the (now `#[cfg(not(windows))]`-gated) `resolve_binary`
// reference on Windows. With binary resolution and the exec path gated to unix,
// the Windows stub had no caller and was dead code, so it was removed.

// Privileged subprocess exec + its output helpers run only inside the unix
// helper server; Windows never reaches the exec path (IPC fails closed first).
#[cfg(not(windows))]
const SUBPROCESS_DRAIN_CAP_BYTES: usize = 1024 * 1024;
#[cfg(not(windows))]
const SUBPROCESS_DRAIN_DEADLINE: Duration = Duration::from_secs(2);
#[cfg(not(windows))]
const SUBPROCESS_DRAIN_TRUNCATED_MARKER: &[u8] = b"\n...[truncated]";

/// Environment names the privileged child must never inherit (sweep-b01-09
/// F2): a leaked `LOG_LEVEL` makes wireguard-go log to the helper's
/// stdout/stderr instead of /dev/null when it daemonizes without `-f`, and
/// any `WG_*` leak changes the behaviour of the allow-listed wireguard
/// tools. The helper itself sets neither.
#[cfg(not(windows))]
fn is_scrubbable_privileged_env_name(name: &std::ffi::OsStr) -> bool {
    name == std::ffi::OsStr::new("LOG_LEVEL") || name.as_encoded_bytes().starts_with(b"WG_")
}

/// Scrub `LOG_LEVEL` and every inherited `WG_*` variable from the child
/// environment via `Command::env_remove`.
#[cfg(not(windows))]
fn scrub_privileged_child_environment(command: &mut Command) {
    command.env_remove("LOG_LEVEL");
    let scrubbable: Vec<std::ffi::OsString> = std::env::vars_os()
        .map(|(name, _)| name)
        .filter(|name| is_scrubbable_privileged_env_name(name))
        .collect();
    for name in scrubbable {
        command.env_remove(name);
    }
}

/// One drained stream: the channel delivering the reader thread's
/// `(captured bytes, truncated)` outcome. The thread is detached on purpose
/// (accepted residual: it is never joined beyond the deadline).
#[cfg(not(windows))]
type SubprocessDrainOutcome = Result<(Vec<u8>, bool), String>;
#[cfg(not(windows))]
type SubprocessDrainChannel = std::sync::mpsc::Receiver<SubprocessDrainOutcome>;

/// Fixed PATH for every privileged child. The child environment is cleared
/// (`env_clear`) and this is the ONLY variable it receives, so nothing the
/// helper itself inherited (EnvironmentFile contents, LD_PRELOAD,
/// LD_LIBRARY_PATH, DYLD_*, RUST_LOG, ...) can reach an allow-listed binary.
#[cfg(not(windows))]
const PRIVILEGED_CHILD_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Reader thread body for one post-exit pipe: read at most
/// `SUBPROCESS_DRAIN_CAP_BYTES + 1` bytes, report `(bytes, truncated)`; the
/// `+ 1` distinguishes an exactly-full capture from a cap hit.
#[cfg(not(windows))]
fn drain_privileged_subprocess_output_pipe(
    pipe: Option<impl std::io::Read + Send + 'static>,
) -> Option<SubprocessDrainChannel> {
    let pipe = pipe?;
    let (tx, rx) = std::sync::mpsc::channel();
    // `Builder::spawn` returns Err instead of panicking when the OS refuses a
    // thread (the plain `thread::spawn` panics inside the root helper). On Err
    // the closure, which owns `tx` and the pipe, is dropped: the receiver
    // reports Disconnected at once and `collect_drained_stream` marks the
    // stream truncated, so the failure is visible and fail-closed.
    let _detached = std::thread::Builder::new()
        .name("rn-helper-drain".to_owned())
        .stack_size(128 * 1024)
        .spawn(move || {
            let mut captured = Vec::new();
            let outcome = match pipe
                .take(SUBPROCESS_DRAIN_CAP_BYTES as u64 + 1)
                .read_to_end(&mut captured)
            {
                Ok(read_bytes) => {
                    let truncated = read_bytes > SUBPROCESS_DRAIN_CAP_BYTES;
                    if truncated {
                        captured.truncate(SUBPROCESS_DRAIN_CAP_BYTES);
                    }
                    Ok((captured, truncated))
                }
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(outcome);
        });
    Some(rx)
}

#[cfg(not(windows))]
fn append_drain_truncation_marker(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.extend_from_slice(SUBPROCESS_DRAIN_TRUNCATED_MARKER);
    bytes
}

/// Collect one drained stream by its deadline-bounded channel. Accepted
/// residuals (sweep-b01-09 F2): a reader thread still parked at the deadline
/// is abandoned; its handle is NOT joined beyond the deadline, and the thread
/// stays parked in `read()` until every holder of the pipe's write end exits
/// — a silent daemonized grandchild parks it for the grandchild's whole
/// lifetime (it does NOT "finish shortly after"). A non-clean outcome (read
/// error, deadline, thread-spawn refusal) returns ONLY the truncation marker
/// on an EMPTY capture: the bytes an abandoned thread already read are lost
/// with it, so the response never claims completeness it does not have.
#[cfg(not(windows))]
fn collect_drained_stream(drained: Option<SubprocessDrainChannel>, deadline: Instant) -> Vec<u8> {
    let Some(rx) = drained else {
        return Vec::new();
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(remaining) {
        Ok(Ok((bytes, false))) => bytes,
        Ok(Ok((bytes, true))) => append_drain_truncation_marker(bytes),
        Ok(Err(_)) | Err(_) => append_drain_truncation_marker(Vec::new()),
    }
}

/// Drain both pipes after the child has been reaped, bounded in total by
/// `SUBPROCESS_DRAIN_DEADLINE` and per stream by
/// `SUBPROCESS_DRAIN_CAP_BYTES`. Replaces the unbounded `wait_with_output`:
/// a grandchild that inherited the pipes (wireguard-go daemonizing without
/// `-f`) never sends EOF, and waiting for it wedged the helper's sequential
/// accept loop (sweep-b01-09 F2/F3). This bounds ONLY the post-exit pipe
/// drain; the child deadline+kill watchdog in `run_privileged_subprocess` is
/// unchanged and is not replaced or extended by it.
#[cfg(not(windows))]
fn drain_privileged_subprocess_output(
    mut child: std::process::Child,
    status: ExitStatus,
) -> Result<std::process::Output, String> {
    let deadline = Instant::now() + SUBPROCESS_DRAIN_DEADLINE;
    let stdout_drain = drain_privileged_subprocess_output_pipe(child.stdout.take());
    let stderr_drain = drain_privileged_subprocess_output_pipe(child.stderr.take());
    let stdout = collect_drained_stream(stdout_drain, deadline);
    let stderr = collect_drained_stream(stderr_drain, deadline);
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(not(windows))]
fn run_privileged_subprocess(
    binary: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    let mut command = Command::new(binary);
    command.args(args);
    // Minimal, fixed child environment: clear everything inherited, then set
    // only PATH. The denylist scrub below stays as defence in depth (it also
    // documents why LOG_LEVEL / WG_* must never come back).
    command.env_clear();
    command.env("PATH", PRIVILEGED_CHILD_PATH);
    scrub_privileged_child_environment(&mut command);
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| err.to_string())?;
    let deadline = Instant::now() + timeout;

    loop {
        match child.try_wait().map_err(|err| err.to_string())? {
            Some(status) => {
                // The child is reaped, but a grandchild may still hold the
                // pipes open: drain with a deadline instead of the unbounded
                // wait_with_output (sweep-b01-09 F2/F3).
                return drain_privileged_subprocess_output(child, status);
            }
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("timed out after {} ms", timeout.as_millis()));
            }
            None => sleep(Duration::from_millis(10)),
        }
    }
}

/// [`run_privileged_subprocess`] with a fixed byte string on the child's
/// stdin. Only in-helper builtins use it, and only with text the helper
/// rendered itself (never bytes from a request). The write happens on a
/// helper thread so a child that does not read cannot block the deadline loop;
/// dropping the handle closes stdin, which is what ends `nft -f -`.
#[cfg(not(windows))]
fn run_privileged_subprocess_with_stdin(
    binary: &Path,
    args: &[String],
    stdin_bytes: &[u8],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    use std::io::Write;

    let mut command = Command::new(binary);
    command.args(args);
    command.env_clear();
    command.env("PATH", PRIVILEGED_CHILD_PATH);
    scrub_privileged_child_environment(&mut command);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| err.to_string())?;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("child stdin was not captured".to_owned());
    };
    let payload = stdin_bytes.to_vec();
    let writer = std::thread::Builder::new()
        .name("privileged-stdin".to_owned())
        .spawn(move || stdin.write_all(&payload).and_then(|()| stdin.flush()));
    let writer = match writer {
        Ok(handle) => handle,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("stdin writer thread could not start: {err}"));
        }
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().map_err(|err| err.to_string())? {
            Some(status) => {
                // A failed or panicked write means the child did not get the
                // whole batch: never report its exit status as the result.
                match writer.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => return Err(format!("stdin write failed: {err}")),
                    Err(_) => return Err("stdin writer thread panicked".to_owned()),
                }
                return drain_privileged_subprocess_output(child, status);
            }
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("timed out after {} ms", timeout.as_millis()));
            }
            None => sleep(Duration::from_millis(10)),
        }
    }
}

#[cfg(not(windows))]
fn exit_status_code(status: ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}

/// The ONE construction site for exec-side success responses: captured raw
/// subprocess streams are clamped to the deliverable field budget here, so
/// every response this helper emits for a command that ran encodes and fits
/// one frame. The deliverability pins call THIS function rather than
/// re-implementing the construction, so a reverted clamp fails them.
/// Ungated: the builtin success path shares it on every platform the helper
/// compiles on.
#[cfg(not(windows))]
fn success_response_from_exec_output(status: i32, stdout: &[u8], stderr: &[u8]) -> HelperResponse {
    let stdout = truncate_lossy(stdout, RESPONSE_FIELD_BUDGET_BYTES);
    let stderr = truncate_lossy(stderr, RESPONSE_FIELD_BUDGET_BYTES);
    HelperResponse::success(status, stdout, stderr)
}

#[cfg(not(windows))]
fn truncate_lossy(bytes: &[u8], max_bytes: usize) -> String {
    // Bound the POST-conversion length, not the input: from_utf8_lossy
    // replaces each isolated ill-formed byte with a 3-byte U+FFFD and a
    // codepoint split by the cut adds its own replacement, so lossy output
    // can exceed `max_bytes` even when the input did not. Every caller relies
    // on the result fitting max_bytes + marker in ONE response field.
    let mut out = String::from_utf8_lossy(bytes).to_string();
    if out.len() <= max_bytes {
        return out;
    }
    let mut cut = max_bytes;
    while !out.is_char_boundary(cut) {
        cut -= 1;
    }
    out.truncate(cut);
    out.push_str("...[truncated]");
    out
}

pub fn validate_request(program: PrivilegedCommandProgram, args: &[&str]) -> Result<(), String> {
    if args.len() > MAX_ARGS {
        return Err(format!(
            "too many arguments for privileged command {program}",
        ));
    }
    if args.is_empty() {
        return Err(format!(
            "missing arguments for privileged command {program}",
        ));
    }
    for arg in args {
        if arg.is_empty() {
            return Err(format!("empty argument in privileged command {program}"));
        }
        if arg.len() > MAX_ARG_BYTES {
            return Err(format!("argument too long in privileged command {program}",));
        }
    }
    match program {
        PrivilegedCommandProgram::Ip => validate_ip_args(args),
        PrivilegedCommandProgram::Nft => validate_nft_args(args),
        PrivilegedCommandProgram::Wg => validate_wg_args(args),
        PrivilegedCommandProgram::Sysctl => validate_sysctl_args(args),
        PrivilegedCommandProgram::Ifconfig => validate_ifconfig_args(args),
        PrivilegedCommandProgram::Route => validate_route_args(args),
        PrivilegedCommandProgram::Pfctl => validate_pfctl_args(args),
        PrivilegedCommandProgram::NetworkSetup => validate_networksetup_args(args),
        PrivilegedCommandProgram::WireguardGo => validate_wireguard_go_args(args),
        PrivilegedCommandProgram::TerminateWireguardGo => {
            crate::wireguard_go_terminate::validate_terminate_wireguard_go_args(args)
        }
        PrivilegedCommandProgram::DnsFailclosedFile => validate_dns_failclosed_file_args(args),
        PrivilegedCommandProgram::MacosPfLoad => validate_macos_pf_load_args(args),
        PrivilegedCommandProgram::LinuxFirewalldZone => validate_linux_firewalld_zone_args(args),
        PrivilegedCommandProgram::LinuxConntrackFlush => validate_linux_conntrack_flush_args(args),
        PrivilegedCommandProgram::ProtectedDnsFloor => validate_protected_dns_floor_args(args),
    }
}

/// The protected-DNS floor builtin takes exactly one argument, and it must be
/// one of the three fixed selectors. There is no free position at all.
fn validate_protected_dns_floor_args(args: &[&str]) -> Result<(), String> {
    match args {
        [selector]
            if crate::linux_protected_dns_floor::FloorOp::parse(selector).is_some() =>
        {
            Ok(())
        }
        _ => Err(
            "unsupported protected-dns-floor argument schema (expected exactly one of: install, verify, remove)"
                .to_owned(),
        ),
    }
}

/// Validate the `linux-conntrack-flush` builtin (QH-47). Decode success IS the
/// validation, exactly as for `macos-pf-load` and `linux-firewalld-zone`: the
/// grammar is two `key=value` tokens (`family`, `orig-src`) with duplicate and
/// unknown-key rejection, the family is an exact match against a single literal
/// with no default arm, and the source must be the canonical network address of
/// a bounded private/CGNAT IPv4 range.
///
/// There is no operation token to validate, because `conntrack -D` filtered by
/// original source is the only thing the grammar can express — a table-wide
/// `-F` is not a value the caller can name.
fn validate_linux_conntrack_flush_args(args: &[&str]) -> Result<(), String> {
    crate::linux_conntrack_flush::ConntrackFlushSpec::decode(args).map(|_| ())
}

/// Validate the `linux-firewalld-zone` builtin. Decode success IS the
/// validation, exactly as for `macos-pf-load`: the grammar is two `key=value`
/// tokens (`op`, `interface`) with duplicate and unknown-key rejection, the op
/// is an exact match against three literals with no default arm, and the
/// interface must be a plausible device name that is not the loopback.
///
/// There is no zone token to validate, because the caller cannot express one.
fn validate_linux_firewalld_zone_args(args: &[&str]) -> Result<(), String> {
    crate::linux_firewalld_zone::FirewalldZoneSpec::decode(args).map(|_| ())
}

/// Validate the `macos-pf-load` builtin: the arguments must decode into a
/// well-formed [`crate::macos_pf_load_spec::MacosPfLoadSpec`]. `decode` re-parses
/// every field through a typed validator and bounds list lengths, so a
/// successful decode IS the validation — the daemon can choose only spec
/// parameters, never inject rule text, a file path, or an anchor name.
fn validate_macos_pf_load_args(args: &[&str]) -> Result<(), String> {
    crate::macos_pf_load_spec::MacosPfLoadSpec::decode(args).map(|_| ())
}

/// Validate the `dns-failclosed-file` builtin: EXACTLY one argument, and that
/// argument must be one of the four reviewed selectors. The selector is the only
/// value that crosses the privileged boundary — the helper supplies the path and
/// content — so this is the entire attack surface of the builtin.
fn validate_dns_failclosed_file_args(args: &[&str]) -> Result<(), String> {
    match args {
        [selector] if crate::linux_dns_protect::is_valid_dns_failclosed_file_selector(selector) => {
            Ok(())
        }
        _ => Err(
            "unsupported dns-failclosed-file argument schema (expected exactly one reviewed selector)"
                .to_owned(),
        ),
    }
}

fn is_safe_token(value: &str) -> bool {
    value.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '/' | ':' | ',' | '=' | '+')
    })
}

#[cfg(all(test, not(windows)))]
fn is_nft_token(value: &str) -> bool {
    matches!(value, "{" | "}" | ";" | "!=") || is_safe_token(value)
}

/// Accept an `ip link set mtu` value only inside the audited bring-up range.
///
/// Bounded by `rustynet_backend_wireguard`'s own constants so the helper and
/// the backend can never drift apart: the ceiling is the audited default, the
/// floor is the smallest tunnel MTU that still clears a 1280-byte outer hop.
/// Anything outside the range -- or not a plain u16 -- is refused, so this
/// stays a narrow capability grant rather than "any numeric MTU".
fn is_bringup_tunnel_mtu_token(value: &str) -> bool {
    value.parse::<u16>().is_ok_and(|mtu| {
        (rustynet_backend_wireguard::MIN_BRINGUP_TUNNEL_MTU
            ..=rustynet_backend_wireguard::SAFE_BRINGUP_TUNNEL_MTU)
            .contains(&mtu)
    })
}

fn is_interface_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
}

fn is_path_token(value: &str) -> bool {
    if !value.starts_with('/') || !is_safe_token(value) {
        return false;
    }
    // Reject parent-directory traversal in any segment so that an attacker who
    // can speak the IPC cannot redirect a privileged binary (wg, pfctl, etc.)
    // at a file outside the path the daemon expected.
    !value.split('/').any(|segment| segment == "..")
}

fn is_u16_token(value: &str) -> bool {
    value
        .parse::<u16>()
        .map(|parsed| parsed != 0)
        .unwrap_or(false)
}

fn is_u32_token(value: &str) -> bool {
    value.parse::<u32>().is_ok()
}

fn is_ipv4_or_ipv6(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
}

fn is_cidr_token(value: &str) -> bool {
    let Some((base, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(addr) = base.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix_value) = prefix.parse::<u8>() else {
        return false;
    };
    match addr {
        IpAddr::V4(_) => prefix_value <= 32,
        IpAddr::V6(_) => prefix_value <= 128,
    }
}

fn is_v4_host_route_token(value: &str) -> bool {
    value
        .split_once('/')
        .is_some_and(|(base, prefix)| prefix == "32" && base.parse::<std::net::Ipv4Addr>().is_ok())
}

fn is_v6_host_route_token(value: &str) -> bool {
    value
        .split_once('/')
        .is_some_and(|(base, prefix)| prefix == "128" && base.parse::<std::net::Ipv6Addr>().is_ok())
}

/// A next-hop gateway must be a plain unicast address: never unspecified,
/// multicast, broadcast or loopback.
fn is_v4_unicast_gateway(value: &str) -> bool {
    value.parse::<std::net::Ipv4Addr>().is_ok_and(|addr| {
        !(addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast() || addr.is_loopback())
    })
}

fn is_v6_unicast_gateway(value: &str) -> bool {
    value.parse::<std::net::Ipv6Addr>().is_ok_and(|addr| {
        !(addr.is_unspecified()
            || addr.is_multicast()
            || addr.is_loopback()
            || addr.to_ipv4_mapped().is_some())
    })
}

fn is_wg_public_key_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '='))
}

fn is_wg_endpoint_token(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || !is_u16_token(port) {
        return false;
    }
    host.chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '-' | '[' | ']'))
}

fn is_allowed_ips_token(value: &str) -> bool {
    !value.is_empty() && value.split(',').all(is_cidr_token)
}

/// `wg set ... persistent-keepalive <interval>` interval token (FIS-0015).
///
/// Deliberately NOT [`is_u16_token`]: that helper rejects `0` because a port of
/// zero is meaningless, whereas `0` is wg's documented "disable keepalive"
/// value and `PeerConfig::persistent_keepalive_secs` is an `Option<u16>` whose
/// `Some(0)` renders exactly that. Rejecting it here would reproduce the very
/// failure this arm exists to prevent — a fail-closed denial of peer
/// configuration rather than a degraded keepalive.
///
/// The permitted domain is therefore wg's own: decimal `0..=65535`. Requiring
/// every byte to be an ASCII digit additionally rejects the sign-prefixed forms
/// Rust's integer parser would otherwise accept (`+21`), keeping the token
/// canonical.
fn is_wg_keepalive_secs_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u16>().is_ok()
}

fn is_anchor_name_token(value: &str) -> bool {
    if !(value.starts_with("com.apple/rustynet_g")
        || value == "com.rustynet/blind_exit"
        || value == "com.rustynet/nat")
    {
        return false;
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '/' | '.'))
    {
        return false;
    }
    // Reject parent-directory traversal segments so the anchor name cannot
    // redirect pfctl outside the rustynet anchor namespace.
    !value.split('/').any(|segment| segment == "..")
}

fn is_owned_nft_table_token(value: &str) -> bool {
    (value.starts_with("rustynet_g")
        || value.starts_with("rustynet_nat_g")
        || is_owned_tandem_dns_table_token(value)
        || is_owned_gossip_scope_table_token(value))
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
}

/// True ONLY for the tandem-DNS transparent redirect tables built by
/// `linux_tandem_dns_redirect` (`rustynet_tdns_nat4_g<gen>` and
/// `rustynet_tdns_filter_g<gen>`). Deliberately distinct from the base
/// killswitch (`rustynet_g`), exit masquerade (`rustynet_nat_g`), and
/// protected-mode DNS-redirect (`rustynet_g<gen>_dns`) ownership families so
/// tandem generation-scoped tables can never be confused with (or slip rules
/// into) any other reviewed table.
fn is_owned_tandem_dns_table_token(value: &str) -> bool {
    value.starts_with("rustynet_tdns_")
}

/// True ONLY for the single gossip-port scope table
/// (`crate::linux_runtime_nftables::GOSSIP_SCOPE_TABLE`). An exact match, not
/// a prefix: the `input`-hook chain and its two rules are permitted on this
/// one fixed name and nowhere else, so an input-hook chain can never be slipped
/// into the killswitch (`rustynet_g…`), NAT or DNS tables.
fn is_owned_gossip_scope_table_token(value: &str) -> bool {
    value == crate::linux_runtime_nftables::GOSSIP_SCOPE_TABLE
}

/// The gossip UDP port token (the only port the scope table may name).
#[cfg(not(windows))]
fn is_gossip_scope_port_token(value: &str) -> bool {
    value == crate::gossip_transport::RUSTYNET_GOSSIP_PORT.to_string()
}

fn is_owned_failclosed_table_token(value: &str) -> bool {
    value.starts_with("rustynet_g")
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
}

fn is_owned_nat_table_token(value: &str) -> bool {
    value.starts_with("rustynet_nat_g")
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
}

/// True ONLY for the dedicated protected-mode DNS-redirect table
/// (`rustynet_g<gen>_dns`, built by `linux_dns_protect`). Deliberately distinct
/// from `is_owned_failclosed_table_token` (the filter-drop killswitch tables)
/// and `is_owned_nat_table_token` (the exit masquerade tables): the
/// `nat`/`redirect` chain+rule are permitted ONLY on this table, so a redirect
/// can never be slipped into the killswitch's default-deny filter table.
fn is_owned_dns_redirect_table_token(value: &str) -> bool {
    value.starts_with("rustynet_g")
        && value.ends_with("_dns")
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
}

/// True for an nft `redirect to :<port>` target that stays on the local host:
/// a bare `:<port>` with a non-zero port and no address. The protected-mode DNS
/// redirect points loopback `:53` at the rustynet resolver's unprivileged bind
/// port; an address-bearing target (e.g. `1.2.3.4:53`) is rejected so the rule
/// can only ever redirect to a local socket.
#[cfg(not(windows))]
fn is_loopback_dns_redirect_target(value: &str) -> bool {
    value
        .strip_prefix(':')
        .and_then(|port| port.parse::<u16>().ok())
        .is_some_and(|port| port != 0)
}

fn is_nft_family_token(value: &str) -> bool {
    matches!(value, "inet" | "ip" | "ip6")
}

fn is_nft_chain_token(value: &str) -> bool {
    matches!(
        value,
        "killswitch" | "forward" | "input" | "output" | "prerouting" | "postrouting"
    )
}

#[cfg(not(windows))]
fn is_nft_daddr_family_token(value: &str) -> bool {
    matches!(value, "ip" | "ip6")
}

#[cfg(not(windows))]
fn is_cidr_for_nft_family(cidr: &str, family: &str) -> bool {
    let Some((base, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(addr) = base.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix_value) = prefix.parse::<u8>() else {
        return false;
    };
    match (family, addr) {
        ("ip", IpAddr::V4(_)) => prefix_value <= 32,
        ("ip6", IpAddr::V6(_)) => prefix_value <= 128,
        _ => false,
    }
}

#[cfg(not(windows))]
fn is_exact_ip_for_nft_family(address: &str, family: &str) -> bool {
    match family {
        "ip" => address.parse::<Ipv4Addr>().is_ok(),
        "ip6" => address.parse::<Ipv6Addr>().is_ok(),
        _ => false,
    }
}

fn validate_nft_add_chain_args(args: &[&str]) -> Result<(), String> {
    match args {
        [
            "add",
            "chain",
            "inet",
            table,
            "killswitch",
            "{",
            "type",
            "filter",
            "hook",
            "output",
            "priority",
            "0",
            ";",
            "policy",
            "drop",
            ";",
            "}",
        ] if is_owned_failclosed_table_token(table) => Ok(()),
        [
            "add",
            "chain",
            "inet",
            table,
            "forward",
            "{",
            "type",
            "filter",
            "hook",
            "forward",
            "priority",
            "0",
            ";",
            "policy",
            "drop",
            ";",
            "}",
        ] if is_owned_failclosed_table_token(table) => Ok(()),
        [
            "add",
            "chain",
            "ip",
            table,
            "postrouting",
            "{",
            "type",
            "nat",
            "hook",
            "postrouting",
            "priority",
            "100",
            ";",
            "policy",
            "accept",
            ";",
            "}",
        ] if is_owned_nat_table_token(table) => Ok(()),
        // Protected-mode DNS fail-closed: a nat/output chain on the dedicated
        // DNS-redirect table ONLY (scoped by is_owned_dns_redirect_table_token).
        // Lets `linux_dns_protect`'s loopback :53 -> resolver redirect install
        // without permitting nat on the filter-drop killswitch tables.
        [
            "add",
            "chain",
            "inet",
            table,
            "dns_redirect",
            "{",
            "type",
            "nat",
            "hook",
            "output",
            "priority",
            "dstnat",
            ";",
            "policy",
            "accept",
            ";",
            "}",
        ] if is_owned_dns_redirect_table_token(table) => Ok(()),
        // Gossip-port scope table ONLY (exact table name): an ACCEPT-policy
        // input-hook filter chain that can only ever carry drops/loopback
        // accepts for the gossip port. `policy accept` is the only policy
        // admitted here, so this chain can never become a default-deny input
        // policy.
        [
            "add",
            "chain",
            "inet",
            table,
            "input",
            "{",
            "type",
            "filter",
            "hook",
            "input",
            "priority",
            "-10",
            ";",
            "policy",
            "accept",
            ";",
            "}",
        ] if is_owned_gossip_scope_table_token(table) => Ok(()),
        _ => Err("unsupported nft add chain argument schema".to_owned()),
    }
}

/// Rejections name the offending argv, deliberately.
///
/// A refusal that says only "unsupported nft add rule argument schema" tells an
/// operator that the privileged boundary held, and nothing about WHAT was
/// refused — which left a real defect (an `entry`-role rule shape this allowlist
/// does not carry) diagnosable only by reading the daemon source and guessing.
///
/// Safe for THESE arguments specifically, and the scope is the point: `nft` rule
/// argv carries table/chain names, addresses, ports, protocols and marks — rule
/// SHAPE, never key material. `wg` argv can carry private keys, so its validator
/// must NOT copy this; it is left disclosing nothing.
#[cfg(not(windows))]
fn validate_nft_add_rule_args(args: &[&str]) -> Result<(), String> {
    match args {
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "oifname",
            "lo",
            "accept",
        ] if is_owned_failclosed_table_token(table) => Ok(()),
        // AQ-70/F2: the established/related accepts are THREE scoped rules —
        // tcp and udp with `dport != { 53, 853 }` so an established DNS/DoT/
        // DoQ flow can never be accepted ahead of the (later) DNS drops by
        // first-match, plus a non-tcp/udp rule preserving established ICMP/
        // PMTU-style v4 traffic. All three are `meta nfproto ipv4`-scoped:
        // the historical unqualified `ct state established,related accept`
        // shape admitted established IPv6 in an IPv4-only posture and is
        // deliberately NOT in this allowlist (RN-12 precedent — the helper
        // refuses the legacy shape instead of carrying it).
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "ct",
            "state",
            "established,related",
            "meta",
            "nfproto",
            "ipv4",
            "tcp",
            "dport",
            "!=",
            "{",
            "53,",
            "853",
            "}",
            "accept",
        ] if is_owned_failclosed_table_token(table) => Ok(()),
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "ct",
            "state",
            "established,related",
            "meta",
            "nfproto",
            "ipv4",
            "udp",
            "dport",
            "!=",
            "{",
            "53,",
            "853",
            "}",
            "accept",
        ] if is_owned_failclosed_table_token(table) => Ok(()),
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "ct",
            "state",
            "established,related",
            "meta",
            "nfproto",
            "ipv4",
            "meta",
            "l4proto",
            "!=",
            "{",
            "tcp,",
            "udp",
            "}",
            "accept",
        ] if is_owned_failclosed_table_token(table) => Ok(()),
        // RN-12/IPV-01/RN-29: scoped exit-node egress rules. The historical
        // wide-open arm (`oifname <iface> accept`) is deliberately REMOVED —
        // the helper now refuses that shape, so a regression back to the
        // unqualified accept fails closed at the privileged boundary instead
        // of silently reinstalling the hole.
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "oifname",
            interface,
            "meta",
            "nfproto",
            "ipv4",
            "udp",
            "dport",
            "{",
            "53,",
            "853",
            "}",
            "drop",
        ] if is_owned_failclosed_table_token(table) && is_interface_name(interface) => Ok(()),
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "oifname",
            interface,
            "meta",
            "nfproto",
            "ipv4",
            "tcp",
            "dport",
            "{",
            "53,",
            "853",
            "}",
            "drop",
        ] if is_owned_failclosed_table_token(table) && is_interface_name(interface) => Ok(()),
        // RN-12/IPV-01/RN-29: the former `dport != 53` / `dport != { 53, 853
        // }` accept arms are gone — those rules were dead (the IPv4 catch-all
        // below already accepted the same packets first-match) and were
        // removed from the emitter.
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "oifname",
            interface,
            "meta",
            "nfproto",
            "ipv4",
            "accept",
        ] if is_owned_failclosed_table_token(table) && is_interface_name(interface) => Ok(()),
        // AQ-70/F2: forward-chain established/related accepts, scoped exactly
        // like their killswitch siblings above (same rationale).
        [
            "add",
            "rule",
            "inet",
            table,
            "forward",
            "ct",
            "state",
            "established,related",
            "meta",
            "nfproto",
            "ipv4",
            "tcp",
            "dport",
            "!=",
            "{",
            "53,",
            "853",
            "}",
            "accept",
        ] if is_owned_failclosed_table_token(table) => Ok(()),
        [
            "add",
            "rule",
            "inet",
            table,
            "forward",
            "ct",
            "state",
            "established,related",
            "meta",
            "nfproto",
            "ipv4",
            "udp",
            "dport",
            "!=",
            "{",
            "53,",
            "853",
            "}",
            "accept",
        ] if is_owned_failclosed_table_token(table) => Ok(()),
        [
            "add",
            "rule",
            "inet",
            table,
            "forward",
            "ct",
            "state",
            "established,related",
            "meta",
            "nfproto",
            "ipv4",
            "meta",
            "l4proto",
            "!=",
            "{",
            "tcp,",
            "udp",
            "}",
            "accept",
        ] if is_owned_failclosed_table_token(table) => Ok(()),
        [
            "add",
            "rule",
            "inet",
            table,
            "forward",
            "iifname",
            incoming_interface,
            "oifname",
            outgoing_interface,
            "accept",
        ] if is_owned_failclosed_table_token(table)
            && is_interface_name(incoming_interface)
            && is_interface_name(outgoing_interface) =>
        {
            Ok(())
        }
        // As above, with a `counter` statement. The entry/relay hop emits this
        // shape (`iifname rustynet0 oifname rustynet0 counter accept`) so a
        // two-hop path can be observed; without this arm the helper refused it,
        // the daemon failed closed, and live_two_hop_validation could not run
        // (QH-45).
        //
        // This grants NO additional authority, which is why it is a separate,
        // equally-narrow arm rather than a loosening of the one above. `counter`
        // is a pure nftables statement: it increments packet/byte counters and
        // affects neither the match nor the verdict. The semantically identical
        // rule WITHOUT `counter` is already permitted directly above, under the
        // same three constraints — owned fail-closed table, and both interface
        // names well-formed — all of which are re-applied here unchanged.
        [
            "add",
            "rule",
            "inet",
            table,
            "forward",
            "iifname",
            incoming_interface,
            "oifname",
            outgoing_interface,
            "counter",
            "accept",
        ] if is_owned_failclosed_table_token(table)
            && is_interface_name(incoming_interface)
            && is_interface_name(outgoing_interface)
            // Hairpin only. The emitter passes one interface into both slots, so
            // requiring equality matches the caller exactly and keeps this arm a
            // SHAPE rather than a pattern. It reduces no authority — the sibling
            // arm above still grants the more general A→B form without `counter`
            // — so this is intent, not a boundary tightening; claiming otherwise
            // would overstate it.
            && incoming_interface == outgoing_interface =>
        {
            Ok(())
        }
        // blind_exit mesh-scoped final-hop allow: forward from the tunnel to
        // the egress interface ONLY when the source address is inside the
        // bounded mesh CIDR (`ip`/`ip6 saddr <cidr>`). The daemon
        // (`linux_blind_exit`) additionally pins `<cidr>` to a private/CGNAT/ULA
        // range before this is reached; here we enforce the argv shape +
        // family/CIDR agreement as defense-in-depth.
        [
            "add",
            "rule",
            "inet",
            table,
            "forward",
            "iifname",
            incoming_interface,
            "oifname",
            outgoing_interface,
            family,
            "saddr",
            cidr,
            "accept",
        ] if is_owned_failclosed_table_token(table)
            && is_interface_name(incoming_interface)
            && is_interface_name(outgoing_interface)
            && is_nft_daddr_family_token(family)
            && is_cidr_for_nft_family(cidr, family) =>
        {
            Ok(())
        }
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "oifname",
            interface,
            family,
            "daddr",
            address,
            "udp",
            "dport",
            port,
            "accept",
            "comment",
            "rustynet_traversal_bootstrap",
        ] if is_owned_failclosed_table_token(table)
            && is_interface_name(interface)
            && is_nft_daddr_family_token(family)
            && is_exact_ip_for_nft_family(address, family)
            && is_u16_token(port) =>
        {
            Ok(())
        }
        // LAB-ONLY (AQ-256, design D): the vxlan substrate transit rule, and
        // only in a `lab-substrate` build — a default helper refuses this
        // shape like any other. Modelled on the traversal-bootstrap arm above
        // but narrower: both ports are FIXED to 4789 (the source-port match is
        // what limits the rule to the kernel vxlan socket), the comment is
        // fixed, the destination is one exact IPv4 address in the attestable
        // private/CGNAT classes, the interface is never a rustynet* link, and
        // `counter` (pure observability, no authority) is optional. It adds no
        // authority a compromised daemon lacks: the scoped catch-all arm above
        // already admits `oifname <any> meta nfproto ipv4 accept`.
        #[cfg(all(target_os = "linux", feature = "lab-substrate"))]
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "oifname",
            interface,
            "ip",
            "daddr",
            address,
            "udp",
            "sport",
            "4789",
            "udp",
            "dport",
            "4789",
            "counter",
            "accept",
            "comment",
            "rustynet_substrate_transit",
        ]
        | [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "oifname",
            interface,
            "ip",
            "daddr",
            address,
            "udp",
            "sport",
            "4789",
            "udp",
            "dport",
            "4789",
            "accept",
            "comment",
            "rustynet_substrate_transit",
        ] if is_owned_failclosed_table_token(table)
            && crate::lab_substrate_transit::is_attestable_underlay_interface(interface)
            && address.parse::<Ipv4Addr>().is_ok_and(|peer| {
                peer.to_string() == *address
                    && crate::lab_substrate_transit::is_attestable_transit_peer(peer)
            }) =>
        {
            Ok(())
        }
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            family,
            "daddr",
            cidr,
            "tcp",
            "dport",
            "22",
            "accept",
        ] if is_owned_failclosed_table_token(table)
            && is_nft_daddr_family_token(family)
            && is_cidr_for_nft_family(cidr, family) =>
        {
            Ok(())
        }
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            family,
            "daddr",
            cidr,
            "tcp",
            "sport",
            "22",
            "accept",
        ] if is_owned_failclosed_table_token(table)
            && is_nft_daddr_family_token(family)
            && is_cidr_for_nft_family(cidr, family) =>
        {
            Ok(())
        }
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            protocol,
            "dport",
            "53",
            "oifname",
            "!=",
            interface,
            "drop",
        ] if is_owned_failclosed_table_token(table)
            && matches!(*protocol, "udp" | "tcp")
            && is_interface_name(interface) =>
        {
            Ok(())
        }
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            protocol,
            "dport",
            "53",
            "accept",
        ] if is_owned_failclosed_table_token(table) && matches!(*protocol, "udp" | "tcp") => Ok(()),
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "counter",
            "drop",
            "comment",
            "rustynet_fail_closed_drop",
        ] if is_owned_failclosed_table_token(table) => Ok(()),
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "oifname",
            interface,
            // AQ-70/F3: IPv4-only, mirroring the scoped emitter shape.
            "meta",
            "nfproto",
            "ipv4",
            "udp",
            "dport",
            port,
            "accept",
        ] if is_owned_failclosed_table_token(table)
            && is_interface_name(interface)
            && is_u16_token(port) =>
        {
            Ok(())
        }
        // Same shape, matched on the SOURCE port. Outbound WireGuard leaves the
        // daemon's bound socket with the listen port as its source, whatever
        // port the peer's NAT mapped it to; without this a peer reached at its
        // server-reflexive candidate is unreachable and NAT traversal cannot
        // complete. Bounded identically to the dport form: an owned fail-closed
        // table, a real interface name, and a u16 port.
        [
            "add",
            "rule",
            "inet",
            table,
            "killswitch",
            "oifname",
            interface,
            // AQ-70/F3: IPv4-only, mirroring the scoped emitter shape.
            "meta",
            "nfproto",
            "ipv4",
            "udp",
            "sport",
            port,
            "accept",
        ] if is_owned_failclosed_table_token(table)
            && is_interface_name(interface)
            && is_u16_token(port) =>
        {
            Ok(())
        }
        [
            "add",
            "rule",
            "ip",
            table,
            "postrouting",
            "oifname",
            interface,
            "masquerade",
        ] if is_owned_nat_table_token(table) && is_interface_name(interface) => Ok(()),
        [
            "add",
            "rule",
            "ip",
            table,
            "postrouting",
            "iifname",
            incoming_interface,
            "oifname",
            outgoing_interface,
            "masquerade",
        ] if is_owned_nat_table_token(table)
            && is_interface_name(incoming_interface)
            && is_interface_name(outgoing_interface) =>
        {
            Ok(())
        }
        // As above, with a `counter` statement — the NAT half of the same
        // entry/relay hairpin. Adding only the `forward` counter arm left this
        // one refused, so the run simply died one step later in
        // `apply_nat_forwarding` instead of `apply_firewall_killswitch`, with the
        // error string changing and nothing else. Both emitters are gated by the
        // same `allow_tunnel_relay_forward` flag, so they always appear together.
        //
        // Grants no authority the arm above did not: same table and interface
        // guards, same fixed arity, and `counter` affects neither match nor
        // verdict. Hairpin-only for the same reason as the forward arm — the
        // emitter passes one interface into both slots.
        [
            "add",
            "rule",
            "ip",
            table,
            "postrouting",
            "iifname",
            incoming_interface,
            "oifname",
            outgoing_interface,
            "counter",
            "masquerade",
        ] if is_owned_nat_table_token(table)
            && is_interface_name(incoming_interface)
            && is_interface_name(outgoing_interface)
            && incoming_interface == outgoing_interface =>
        {
            Ok(())
        }
        // Protected-mode DNS fail-closed redirect: loopback (127.0.0.1) :53 ->
        // the rustynet resolver's local bind port, udp+tcp, on the dedicated DNS
        // table ONLY. Tightly bounded: fixed daddr 127.0.0.1, fixed dport 53,
        // matching l4proto, and a local-only `:<port>` redirect target — so it
        // can only ever divert loopback DNS to a local socket.
        [
            "add",
            "rule",
            "inet",
            table,
            "dns_redirect",
            "meta",
            "l4proto",
            proto,
            "ip",
            "daddr",
            "127.0.0.1",
            proto2,
            "dport",
            "53",
            "redirect",
            "to",
            target,
        ] if is_owned_dns_redirect_table_token(table)
            && matches!(*proto, "udp" | "tcp")
            && proto == proto2
            && is_loopback_dns_redirect_target(target) =>
        {
            Ok(())
        }
        // Gossip-port scope table ONLY: loopback accept, then drop on every
        // interface but the tunnel. Port fixed to the gossip port; the tunnel
        // interface is a validated name and can never be `lo` (that would
        // scope the port to loopback and drop the tunnel's own traffic).
        [
            "add",
            "rule",
            "inet",
            table,
            "input",
            "udp",
            "dport",
            port,
            "iifname",
            "lo",
            "accept",
        ] if is_owned_gossip_scope_table_token(table) && is_gossip_scope_port_token(port) => Ok(()),
        [
            "add",
            "rule",
            "inet",
            table,
            "input",
            "udp",
            "dport",
            port,
            "iifname",
            "!=",
            tunnel_iface,
            "drop",
        ] if is_owned_gossip_scope_table_token(table)
            && is_gossip_scope_port_token(port)
            && *tunnel_iface != "lo"
            && is_interface_name(tunnel_iface) =>
        {
            Ok(())
        }
        _ => Err(format!(
            "unsupported nft add rule argument schema: {}",
            // The joined argv is request-controlled text up to
            // MAX_ARGS * MAX_ARG_BYTES; clamp it to the deliverable response
            // budget so the refusal itself can always be encoded and sent.
            truncate_lossy(args.join(" ").as_bytes(), RESPONSE_FIELD_BUDGET_BYTES)
        )),
    }
}

fn validate_ip_args(args: &[&str]) -> Result<(), String> {
    match args {
        ["-V"] => Ok(()),
        ["link", "add", "dev", interface, "type", "wireguard"] if is_interface_name(interface) => {
            Ok(())
        }
        [
            "tuntap",
            "add",
            "dev",
            interface,
            "mode",
            "tun",
            "user",
            owner_uid,
            "group",
            owner_gid,
        ] if is_interface_name(interface) && is_u32_token(owner_uid) && is_u32_token(owner_gid) => {
            Ok(())
        }
        ["link", "set", "up", "dev", interface] if is_interface_name(interface) => Ok(()),
        ["link", "set", "down", "dev", interface] if is_interface_name(interface) => Ok(()),
        // FIS-0027 Phase 2 (fef40bb) made the Linux WireGuard bring-up set a safe
        // tunnel MTU (`ip link set mtu <mtu> dev <iface>`) right after interface
        // creation. This was originally matched as an EXACT LITERAL because the
        // only caller sent one constant, with a note to widen it to a validated
        // bounded range once the value became dynamic.
        //
        // That time has come: a NAT-traversed path can ride a carrier with a
        // smaller MTU than the 1500-byte underlay the default assumes, so the
        // bring-up value is now resolved per host and can legitimately be lower.
        // The range is still tightly bounded and, critically, its CEILING is the
        // audited default -- so this can only ever make a tunnel more
        // conservative, never grant a larger MTU than the exact-literal form
        // allowed. A compromised daemon gains no reach it did not already have.
        ["link", "set", "mtu", mtu, "dev", interface]
            if is_bringup_tunnel_mtu_token(mtu) && is_interface_name(interface) =>
        {
            Ok(())
        }
        ["link", "del", "dev", interface] if is_interface_name(interface) => Ok(()),
        ["address", "add", cidr, "dev", interface]
            if is_cidr_token(cidr) && is_interface_name(interface) =>
        {
            Ok(())
        }
        ["route", "del", cidr, "dev", interface]
            if is_cidr_token(cidr) && is_interface_name(interface) =>
        {
            Ok(())
        }
        ["route", "replace", cidr, "dev", interface]
            if is_cidr_token(cidr) && is_interface_name(interface) =>
        {
            Ok(())
        }
        ["route", "replace", cidr, "dev", interface, "table", "51820"]
            if is_cidr_token(cidr) && is_interface_name(interface) =>
        {
            Ok(())
        }
        // Off-link peer-endpoint / management bypass pin: the same table-51820
        // host route carrying the kernel's next hop. Only host routes are ever
        // emitted (/32 here, /128 below), and the gateway must be a unicast
        // address of the route's own family (the unprefixed form is IPv4).
        [
            "route",
            "replace",
            cidr,
            "via",
            gateway,
            "dev",
            interface,
            "table",
            "51820",
        ] if is_v4_host_route_token(cidr)
            && is_v4_unicast_gateway(gateway)
            && is_interface_name(interface) =>
        {
            Ok(())
        }
        [
            "-6",
            "route",
            "replace",
            cidr,
            "via",
            gateway,
            "dev",
            interface,
            "table",
            "51820",
        ] if is_v6_host_route_token(cidr)
            && is_v6_unicast_gateway(gateway)
            && is_interface_name(interface) =>
        {
            Ok(())
        }
        ["-4", "route", "show", "table", "51820"] => Ok(()),
        ["-6", "route", "show", "table", "51820"] => Ok(()),
        // QH-60: read-only egress address observation for the management
        // bypass anchoring check.
        ["-4", "-o", "addr", "show", "dev", interface] if is_interface_name(interface) => Ok(()),
        ["-6", "-o", "addr", "show", "dev", interface] if is_interface_name(interface) => Ok(()),
        [
            "-6",
            "route",
            "replace",
            cidr,
            "dev",
            interface,
            "table",
            "51820",
        ] if is_cidr_token(cidr) && is_interface_name(interface) => Ok(()),
        ["route", "flush", "table", "51820"] => Ok(()),
        ["rule", "show"] => Ok(()),
        ["-4", "route", "get", target] if target.parse::<std::net::Ipv4Addr>().is_ok() => Ok(()),
        ["-6", "route", "flush", "table", "51820"] => Ok(()),
        ["route", "get", target] if is_ipv4_or_ipv6(target) => Ok(()),
        ["-6", "route", "get", target] if target.parse::<std::net::Ipv6Addr>().is_ok() => Ok(()),
        ["rule", "del", "table", "51820"] => Ok(()),
        ["rule", "del", "priority", priority, "table", "51820"] if is_u32_token(priority) => Ok(()),
        ["rule", "add", "priority", priority, "table", "51820"] if is_u32_token(priority) => Ok(()),
        // Relay bypass (`linux_relay_bypass`): exactly one rule shape, at one
        // fixed priority, from ONE host address, UDP, one port or port range,
        // to the main table. Every literal is matched; the two free tokens
        // are validated (no prefix, no `all`, canonical ports). The delete
        // arm names no selector on purpose: it is how rules of an earlier
        // configuration are cleared, and it can only hit a rule at this
        // priority that looks up `main`.
        //
        // Measured (private network namespace, kernel 6.8, P3 review F2):
        // with an administrator's `9990: from all lookup main` and a bypass
        // rule both present, ONE `rule del priority 9990 table main` removed
        // the `from all` rule. The kernel matches only the attributes given,
        // so the selector-free delete removes ANY rule at this priority that
        // looks up `main`, one rule per call. That is the intent (the
        // priority is reserved for the bypass, and the daemon's self-check
        // treats every rule at it as its business), and it is bounded: the
        // daemon clears in a loop of at most RELAY_BYPASS_CLEAR_ATTEMPTS (8)
        // calls that stops at the first failure.
        //
        // The add arm checks the SHAPE of its two free tokens only. The
        // helper does not know the relay's control port or this node's
        // WireGuard port, so it admits any ordered non-zero port range from
        // any unicast host address (`1-65535` included, as the token test
        // asserts); the exclusions of `RelayBypassSpec::new` belong to the
        // daemon. A caller that can talk to this helper is therefore trusted
        // to send only the rules the daemon renders (P3 review F1: a tighter
        // helper needs the daemon's ports as input).
        [
            "rule",
            "add",
            "priority",
            crate::linux_relay_bypass::RELAY_BYPASS_RULE_PRIORITY_TOKEN,
            "from",
            source,
            "ipproto",
            "udp",
            "sport",
            ports,
            "lookup",
            "main",
        ] if crate::linux_relay_bypass::is_valid_rule_source_token(source)
            && crate::linux_relay_bypass::is_valid_rule_ports_token(ports) =>
        {
            Ok(())
        }
        [
            "rule",
            "del",
            "priority",
            crate::linux_relay_bypass::RELAY_BYPASS_RULE_PRIORITY_TOKEN,
            "table",
            "main",
        ] => Ok(()),
        _ => Err("unsupported ip argument schema".to_owned()),
    }
}

fn validate_nft_args(args: &[&str]) -> Result<(), String> {
    match args {
        ["--version"] => Ok(()),
        ["list", "tables"] => Ok(()),
        ["list", "table", family, table]
            if is_nft_family_token(family) && is_owned_nft_table_token(table) =>
        {
            Ok(())
        }
        ["list", "chain", family, table, chain]
            if is_nft_family_token(family)
                && is_owned_nft_table_token(table)
                && is_nft_chain_token(chain) =>
        {
            Ok(())
        }
        ["add", "table", family, table]
            if is_nft_family_token(family) && is_owned_nft_table_token(table) =>
        {
            Ok(())
        }
        ["delete", "table", family, table]
            if is_nft_family_token(family) && is_owned_nft_table_token(table) =>
        {
            Ok(())
        }
        // Flush the `forward` chain only (keeps the chain's `policy drop`),
        // used by the blind_exit hardened-egress path to clear the regular-exit
        // unrestricted tunnel->egress allow before re-authoring the
        // mesh-scoped final-hop rule. Restricted to `forward` so it can never
        // be used to clear the killswitch chain.
        ["flush", "chain", "inet", table, "forward"] if is_owned_failclosed_table_token(table) => {
            Ok(())
        }
        _ if args.starts_with(&["add", "chain"]) => validate_nft_add_chain_args(args),
        #[cfg(not(windows))]
        _ if args.starts_with(&["add", "rule"]) => validate_nft_add_rule_args(args),
        _ => Err("unsupported nft argument schema".to_owned()),
    }
}

fn validate_wg_args(args: &[&str]) -> Result<(), String> {
    match args {
        ["--version"] => Ok(()),
        ["show", interface, "latest-handshakes"] if is_interface_name(interface) => Ok(()),
        [
            "set",
            interface,
            "private-key",
            private_key_path,
            "listen-port",
            port,
        ] if is_interface_name(interface)
            && is_path_token(private_key_path)
            && is_u16_token(port) =>
        {
            Ok(())
        }
        ["set", interface, "private-key", private_key_path]
            if is_interface_name(interface) && is_path_token(private_key_path) =>
        {
            Ok(())
        }
        [
            "set",
            interface,
            "peer",
            public_key,
            "endpoint",
            endpoint,
            "allowed-ips",
            allowed_ips,
        ] if is_interface_name(interface)
            && is_wg_public_key_token(public_key)
            && is_wg_endpoint_token(endpoint)
            && is_allowed_ips_token(allowed_ips) =>
        {
            Ok(())
        }
        // Same peer-configure shape with the FIS-0015 adaptive-keepalive tail.
        // `configure_peer` appends `persistent-keepalive <interval>` in all
        // three command backends the moment
        // `PeerConfig::persistent_keepalive_secs` is `Some`, so without this arm
        // switching the adaptive-keepalive rollout on would fail peer
        // configuration outright on the Linux and macOS production backends
        // (both validate here, client-side, before the helper socket) rather
        // than merely forgo the keepalive.
        [
            "set",
            interface,
            "peer",
            public_key,
            "endpoint",
            endpoint,
            "allowed-ips",
            allowed_ips,
            "persistent-keepalive",
            keepalive_secs,
        ] if is_interface_name(interface)
            && is_wg_public_key_token(public_key)
            && is_wg_endpoint_token(endpoint)
            && is_allowed_ips_token(allowed_ips)
            && is_wg_keepalive_secs_token(keepalive_secs) =>
        {
            Ok(())
        }
        // Endpoint-only re-point, with no `allowed-ips` tail: the shape
        // `update_peer_endpoint` emits when NAT traversal promotes a peer to a
        // directly reachable address. It deliberately does not carry the
        // keepalive tail, because no backend emits that combination.
        ["set", interface, "peer", public_key, "endpoint", endpoint]
            if is_interface_name(interface)
                && is_wg_public_key_token(public_key)
                && is_wg_endpoint_token(endpoint) =>
        {
            Ok(())
        }
        ["set", interface, "peer", public_key, "remove"]
            if is_interface_name(interface) && is_wg_public_key_token(public_key) =>
        {
            Ok(())
        }
        _ => Err("unsupported wg argument schema".to_owned()),
    }
}

fn validate_sysctl_args(args: &[&str]) -> Result<(), String> {
    match args {
        ["--version"] => Ok(()),
        ["-w", "net.ipv4.ip_forward=1" | "net.ipv4.ip_forward=0"] => Ok(()),
        [
            "-w",
            "net.ipv6.conf.all.disable_ipv6=1" | "net.ipv6.conf.all.disable_ipv6=0",
        ] => Ok(()),
        // macOS IPv4/IPv6 forwarding toggles for the regular exit NAT
        // dataplane. The read form (`-n net.inet{,6}.ip{,6}.forwarding`) caches
        // the prior value for fail-closed restore on teardown. The exit enables
        // the forwarding family matching its mesh prefix (v4 mesh -> IPv4, v6
        // mesh -> IPv6). Only the exact `=1`/`=0` writes are permitted —
        // arbitrary values stay default-denied.
        [
            "-w",
            "net.inet.ip.forwarding=1" | "net.inet.ip.forwarding=0",
        ] => Ok(()),
        ["-n", "net.inet.ip.forwarding"] => Ok(()),
        [
            "-w",
            "net.inet6.ip6.forwarding=1" | "net.inet6.ip6.forwarding=0",
        ] => Ok(()),
        ["-n", "net.inet6.ip6.forwarding"] => Ok(()),
        _ => Err("unsupported sysctl argument schema".to_owned()),
    }
}

/// Validate the M1 `networksetup` argv surface (macOS System Configuration DNS
/// fail-closed enforcement). The helper accepts ONLY:
///   * `-listallnetworkservices` (read/enumerate),
///   * `-getdnsservers <service>` (read, backup capture),
///   * `-setdnsservers <service> <server...>` with every server a valid IP
///     literal — the single-entry loopback apply and the exact-list restore
///     share this arm, and the "no servers set" restore uses the literal
///     `Empty` keyword.
///
/// Service names are host-derived but cross the privileged argv boundary, so
/// they are re-validated here against the same validator the daemon uses.
/// Everything else (interface flags, locations, proxies, PPPoE, …) is default-denied.
fn validate_networksetup_args(args: &[&str]) -> Result<(), String> {
    match args {
        ["-listallnetworkservices"] => Ok(()),
        ["-getdnsservers", service] => {
            crate::macos_dns_sc_protect::is_valid_networksetup_service_name(service)
                .then_some(())
                .ok_or_else(|| "unsupported networksetup service name".to_owned())
        }
        ["-setdnsservers", service, servers @ ..]
            if !servers.is_empty()
                && crate::macos_dns_sc_protect::is_valid_networksetup_service_name(service)
                && (servers == ["Empty"]
                    || crate::macos_dns_sc_protect::is_valid_networksetup_dns_server_list(
                        servers,
                    )) =>
        {
            Ok(())
        }
        _ => Err("unsupported networksetup argument schema".to_owned()),
    }
}

fn validate_ifconfig_args(args: &[&str]) -> Result<(), String> {
    match args {
        ["-l"] => Ok(()),
        [interface, "up"] if is_interface_name(interface) => Ok(()),
        [interface, "down"] if is_interface_name(interface) => Ok(()),
        [
            interface,
            "inet",
            local_ip,
            peer_ip,
            "netmask",
            "255.255.255.255",
        ] if is_interface_name(interface)
            && is_ipv4_or_ipv6(local_ip)
            && is_ipv4_or_ipv6(peer_ip) =>
        {
            Ok(())
        }
        _ => Err("unsupported ifconfig argument schema".to_owned()),
    }
}

fn validate_route_args(args: &[&str]) -> Result<(), String> {
    match args {
        ["-n", "get", "default"] => Ok(()),
        // Read-only per-endpoint route lookup issued by the macOS WireGuard
        // backend's on-link/off-link probe
        // (`macos_endpoint_needs_gateway_bypass`): `route -n get
        // -inet|-inet6 <endpoint>`. It installs no state; it only reads the
        // current routing decision for a literal IP so the backend can tell
        // whether a peer's underlay endpoint is reached via the default
        // gateway (off-subnet — needs a /32 bypass installed BEFORE the
        // split-default halves capture it) or on-link (reachable via the
        // intact connected route — bypass must be skipped). Without this
        // schema the helper rejects the probe; the backend then treated
        // every endpoint as on-link and installed the `0.0.0.0/1` +
        // `128.0.0.0/1` halves with no bypass routes at all, which
        // blackholed the WireGuard underlay for every off-subnet peer
        // (observed live: a macOS node in full-tunnel exit mode could not
        // complete a single handshake to its Linux exit peer on a
        // neighbouring UTM subnet).
        ["-n", "get", "-inet" | "-inet6", target] if is_ipv4_or_ipv6(target) => Ok(()),
        [
            "-n",
            "add" | "change",
            "-inet",
            "default",
            "-interface",
            interface,
        ] if is_interface_name(interface) => Ok(()),
        ["-n", "change", "-inet", "default", gateway] if is_ipv4_or_ipv6(gateway) => Ok(()),
        [
            "-n",
            "add",
            "-inet" | "-inet6",
            "-host",
            endpoint,
            gateway,
            "-ifscope",
            interface,
        ] if is_ipv4_or_ipv6(endpoint)
            && is_ipv4_or_ipv6(gateway)
            && is_interface_name(interface) =>
        {
            Ok(())
        }
        // Endpoint bypass route without `-ifscope`. The macOS WireGuard
        // backend installs the per-peer endpoint bypass route in the
        // default (non-scoped) flavor so the daemon's unbound
        // authoritative UDP socket actually consults it; an ifscope'd
        // route is invisible to unbound sockets and lets the encrypted
        // handshake frames loop back into the utun after full-tunnel
        // exit mode flips the default route.
        ["-n", "add", "-inet" | "-inet6", "-host", endpoint, gateway]
            if is_ipv4_or_ipv6(endpoint) && is_ipv4_or_ipv6(gateway) =>
        {
            Ok(())
        }
        ["-n", "delete", "-inet" | "-inet6", "-host", endpoint] if is_ipv4_or_ipv6(endpoint) => {
            Ok(())
        }
        [
            "-n",
            "add",
            "-inet" | "-inet6",
            "-net",
            cidr,
            "-interface",
            interface,
        ] if is_cidr_token(cidr) && is_interface_name(interface) => Ok(()),
        ["-n", "delete", "-inet" | "-inet6", "-net", cidr] if is_cidr_token(cidr) => Ok(()),
        _ => Err("unsupported route argument schema".to_owned()),
    }
}

fn validate_pfctl_args(args: &[&str]) -> Result<(), String> {
    for arg in args {
        if !is_safe_token(arg) {
            return Err(format!("unsupported pfctl token: {arg}"));
        }
    }
    match args {
        ["-E"] => Ok(()),
        ["-s", "info"] => Ok(()),
        ["-s", "Anchors"] => Ok(()),
        // Read-only enumeration of Apple's `com.apple` parent anchor's nested
        // sub-anchors (`pfctl -a com.apple -s Anchors`). Top-level `-s Anchors`
        // does not recurse, so the generation-numbered killswitch anchors nested
        // under `com.apple` are invisible without this; the owned-anchor prune
        // sweep needs it to see the stale generations it must flush. Matched as
        // an EXACT LITERAL parent, NOT via `is_anchor_name_token` — that
        // predicate by design accepts only rustynet-owned LEAF anchors
        // (`com.apple/rustynet_g*`, `com.rustynet/nat`, `com.rustynet/blind_exit`)
        // and never the bare `com.apple` parent, so a guarded arm could never
        // admit this query. `com.apple` is the only parent the daemon ever
        // enumerates, so the literal is the tightest possible allowlist. Read-only
        // — no rule mutation, no `-f` path.
        ["-a", "com.apple", "-s", "Anchors"] => Ok(()),
        ["-a", anchor, "-F", "all"] if is_anchor_name_token(anchor) => Ok(()),
        // NOTE: `-f <path>` / `-n -a <anchor> -f <path>` are DELIBERATELY NOT
        // accepted from the privileged boundary. Loading a daemon-authored rules
        // file let a compromised daemon inject arbitrary `pf` rules (e.g.
        // `pass out quick all`) into the killswitch anchor (audit major #5). All
        // rule loading now goes through the `macos-pf-load` builtin, which
        // re-renders the rule text in the helper from a validated structured
        // spec and owns the temp file + `pfctl -f` itself. Do not re-add a
        // boundary-supplied `-f` arm.
        ["-a", anchor, "-s", "rules"] if is_anchor_name_token(anchor) => Ok(()),
        // Read-only NAT-rule show, used to verify the exit NAT anchor after
        // load (the filter `-s rules` show is empty for a translation anchor).
        ["-a", anchor, "-s", "nat"] if is_anchor_name_token(anchor) => Ok(()),
        _ => Err("unsupported pfctl argument schema".to_owned()),
    }
}

fn validate_wireguard_go_args(args: &[&str]) -> Result<(), String> {
    match args {
        [interface] if is_interface_name(interface) => Ok(()),
        _ => Err("unsupported wireguard-go argument schema".to_owned()),
    }
}

#[cfg(not(windows))]
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        return getsockopt(stream, PeerCredentials)
            .ok()
            .map(|cred| cred.uid());
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos"
    ))]
    return getsockopt(stream, LocalPeerCred)
        .ok()
        .map(|cred| cred.uid());

    #[allow(unreachable_code)]
    None
}

/// Whether a connected peer may use the helper: its uid must be the uid the
/// helper was configured to serve (`--allowed-uid`), and no other. Root is NOT
/// admitted on top of that. The installers configure the daemon's own uid, so
/// root has no reason to be served, and a helper configured for uid 0 (the
/// unit-file default) serves root because 0 IS the configured uid. A peer
/// whose credential cannot be read is never authorized.
#[cfg(not(windows))]
fn peer_is_authorized(peer: Option<u32>, allowed_uid: u32) -> bool {
    peer.is_some_and(|uid| uid == allowed_uid)
}

impl fmt::Display for PrivilegedCommandProgram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use std::io::Write;
    use std::net::Shutdown;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{
        HELPER_FRAME_MAGIC, HELPER_FRAME_TYPE_REQUEST, HELPER_FRAME_TYPE_RESPONSE,
        HELPER_FRAME_VERSION, HelperRequest, HelperResponse, MAX_ARG_BYTES, MAX_ARGS,
        MAX_MESSAGE_BYTES, MAX_PROGRAM_BYTES, PrivilegedCommandOutput, PrivilegedCommandProgram,
        decode_helper_request, encode_helper_request, handle_request, is_anchor_name_token,
        is_nft_token, is_path_token, is_safe_token, peer_uid, read_request, read_response_frame,
        run_privileged_subprocess, validate_binary_ancestor_directories,
        validate_networksetup_args, validate_pfctl_args,
        validate_privileged_helper_socket_security, validate_privileged_program_binary,
        validate_request, validate_sysctl_args, write_request_frame, write_response,
    };

    #[test]
    fn privileged_argv_token_validators_enforce_allowlists() {
        use super::{
            is_cidr_token, is_interface_name, is_owned_nft_table_token, is_wg_public_key_token,
        };

        // Interface names: non-empty, <=15 chars (IFNAMSIZ), alnum + '_' '-'.
        assert!(is_interface_name("rustynet0"));
        assert!(is_interface_name("eth0-1"));
        assert!(!is_interface_name(""));
        assert!(!is_interface_name(&"a".repeat(16)));
        assert!(!is_interface_name("eth 0"));
        assert!(!is_interface_name("eth;rm"));

        // nft table tokens must be rustynet-owned (prefix anchored) and free of
        // any character that could break the argv into a second command.
        assert!(is_owned_nft_table_token("rustynet_g5"));
        assert!(is_owned_nft_table_token("rustynet_nat_g12"));
        assert!(is_owned_nft_table_token("rustynet_tdns_nat4_g1"));
        assert!(is_owned_nft_table_token("rustynet_tdns_filter_g3"));
        assert!(!is_owned_nft_table_token("filter"));
        assert!(!is_owned_nft_table_token("rustynet_g5; nft flush ruleset"));
        assert!(!is_owned_nft_table_token("evil_rustynet_g5"));
        assert!(!is_owned_nft_table_token("evil_rustynet_tdns_g1"));

        // WireGuard public keys: base64 alphabet, non-empty, <=128.
        assert!(is_wg_public_key_token("abcDEF123+/="));
        assert!(!is_wg_public_key_token(""));
        assert!(!is_wg_public_key_token(&"a".repeat(129)));
        assert!(!is_wg_public_key_token("has space"));
        assert!(!is_wg_public_key_token("semi;colon"));

        // CIDR tokens: parseable base address + in-range family prefix.
        assert!(is_cidr_token("10.0.0.0/8"));
        assert!(is_cidr_token("::/0"));
        assert!(is_cidr_token("fd00::/64"));
        assert!(!is_cidr_token("10.0.0.0")); // no prefix
        assert!(!is_cidr_token("10.0.0.0/33")); // v4 prefix out of range
        assert!(!is_cidr_token("::1/129")); // v6 prefix out of range
        assert!(!is_cidr_token("notanip/8"));
        assert!(!is_cidr_token("10.0.0.0/x"));
    }

    #[test]
    fn privileged_argv_table_and_family_validators_enforce_allowlists() {
        use super::{
            is_loopback_dns_redirect_target, is_nft_daddr_family_token, is_nft_family_token,
            is_owned_dns_redirect_table_token, is_owned_failclosed_table_token,
            is_owned_nat_table_token, is_wg_endpoint_token,
        };

        // Fail-closed (killswitch) tables are anchored to the rustynet_g prefix;
        // the NAT prefix is deliberately a different owner and must not match.
        assert!(is_owned_failclosed_table_token("rustynet_g5"));
        assert!(!is_owned_failclosed_table_token("rustynet_nat_g5"));
        assert!(!is_owned_failclosed_table_token("filter"));
        assert!(!is_owned_failclosed_table_token("rustynet_g5; x"));

        // D5/H10: the gossip scope table is its own exact-name carve-out and
        // must never satisfy the failclosed predicate — otherwise the
        // killswitch-chain and flush-forward schemas would accept it.
        assert!(!is_owned_failclosed_table_token("rustynet_svc_gossip"));

        // NAT tables require the rustynet_nat_g prefix.
        assert!(is_owned_nat_table_token("rustynet_nat_g5"));
        assert!(!is_owned_nat_table_token("rustynet_g5"));

        // DNS-redirect tables require both the prefix and the _dns suffix.
        assert!(is_owned_dns_redirect_table_token("rustynet_g5_dns"));
        assert!(!is_owned_dns_redirect_table_token("rustynet_g5"));
        assert!(!is_owned_dns_redirect_table_token("other_dns"));

        // nft family allowlists (daddr excludes "inet").
        assert!(is_nft_family_token("inet"));
        assert!(is_nft_family_token("ip"));
        assert!(is_nft_family_token("ip6"));
        assert!(!is_nft_family_token("arp"));
        assert!(!is_nft_family_token("IP"));
        assert!(!is_nft_family_token(""));
        assert!(is_nft_daddr_family_token("ip"));
        assert!(is_nft_daddr_family_token("ip6"));
        assert!(!is_nft_daddr_family_token("inet"));

        // Loopback DNS-redirect target: ":<nonzero u16>".
        assert!(is_loopback_dns_redirect_target(":53535"));
        assert!(!is_loopback_dns_redirect_target(":0"));
        assert!(!is_loopback_dns_redirect_target("53535"));
        assert!(!is_loopback_dns_redirect_target(":99999"));

        // WireGuard endpoints: non-empty host + in-range port.
        assert!(is_wg_endpoint_token("1.2.3.4:51820"));
        assert!(is_wg_endpoint_token("[fd00::1]:51820"));
        assert!(!is_wg_endpoint_token("nocolon"));
        assert!(!is_wg_endpoint_token(":51820"));
        assert!(!is_wg_endpoint_token("host:notaport"));
        assert!(!is_wg_endpoint_token("host:70000"));
    }

    #[test]
    fn privileged_argv_ip_and_chain_validators_enforce_allowlists() {
        use super::{
            is_allowed_ips_token, is_cidr_for_nft_family, is_exact_ip_for_nft_family,
            is_nft_chain_token,
        };

        // Allowed-IPs list: non-empty, and every comma-separated part is a CIDR.
        assert!(is_allowed_ips_token("10.0.0.0/8"));
        assert!(is_allowed_ips_token("10.0.0.0/8,fd00::/64"));
        assert!(!is_allowed_ips_token(""));
        assert!(!is_allowed_ips_token("10.0.0.0/8,notacidr"));
        assert!(!is_allowed_ips_token("10.0.0.0/8,")); // trailing empty part

        // Exact IP must match the declared nft family.
        assert!(is_exact_ip_for_nft_family("10.0.0.1", "ip"));
        assert!(is_exact_ip_for_nft_family("fd00::1", "ip6"));
        assert!(!is_exact_ip_for_nft_family("10.0.0.1", "ip6"));
        assert!(!is_exact_ip_for_nft_family("fd00::1", "ip"));
        assert!(!is_exact_ip_for_nft_family("10.0.0.1", "inet"));
        assert!(!is_exact_ip_for_nft_family("notanip", "ip"));

        // CIDR must match the family and stay within the prefix range.
        assert!(is_cidr_for_nft_family("10.0.0.0/8", "ip"));
        assert!(is_cidr_for_nft_family("fd00::/64", "ip6"));
        assert!(!is_cidr_for_nft_family("10.0.0.0/8", "ip6"));
        assert!(!is_cidr_for_nft_family("fd00::/64", "ip"));
        assert!(!is_cidr_for_nft_family("10.0.0.0/33", "ip"));

        // nft chain names are an exact allowlist.
        for chain in [
            "killswitch",
            "forward",
            "input",
            "output",
            "prerouting",
            "postrouting",
        ] {
            assert!(is_nft_chain_token(chain), "{chain} should be allowed");
        }
        assert!(!is_nft_chain_token("INPUT"));
        assert!(!is_nft_chain_token("evil"));
        assert!(!is_nft_chain_token(""));
    }

    #[test]
    fn peer_uid_reports_connected_socket_owner_uid() {
        // RN-17 gate primitive: the client re-checks `peer_uid(&stream) == Some(0)`
        // on the *connected* fd to reject a swapped, non-root socket. Verify the
        // primitive reports this process's own uid for a locally-created pair, so
        // a non-root server is correctly identified (and would be rejected).
        let (a, _b) = UnixStream::pair().expect("socket pair");
        let me = nix::unistd::getuid().as_raw();
        assert_eq!(peer_uid(&a), Some(me));
    }

    #[test]
    fn dns_redirect_commands_from_linux_dns_protect_are_all_permitted() {
        // The privileged helper must permit EXACTLY the nft commands the daemon
        // builds for the protected-mode DNS redirect (and the teardown).
        let table = crate::linux_dns_protect::dns_redirect_table_name(1);
        for argv in crate::linux_dns_protect::dns_redirect_nft_apply_argvs(&table, 53535) {
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            assert!(
                super::validate_nft_args(&refs).is_ok(),
                "helper must permit DNS-redirect apply command: {refs:?}"
            );
        }
        let teardown = crate::linux_dns_protect::dns_redirect_nft_teardown_argv(&table);
        let refs: Vec<&str> = teardown.iter().map(String::as_str).collect();
        assert!(
            super::validate_nft_args(&refs).is_ok(),
            "helper must permit DNS-redirect teardown: {refs:?}"
        );
    }

    // ---- dns-failclosed-file builtin: privileged-boundary negative tests ----

    #[test]
    fn dns_failclosed_file_builtin_permits_exactly_the_reviewed_selectors() {
        for selector in crate::linux_dns_protect::DNS_FAILCLOSED_FILE_SELECTORS {
            assert!(
                validate_request(PrivilegedCommandProgram::DnsFailclosedFile, &[selector]).is_ok(),
                "helper must permit reviewed selector {selector:?}"
            );
        }
    }

    #[test]
    fn dns_failclosed_file_builtin_rejects_every_non_selector_argument() {
        // The selector is the entire attack surface: no path, no content, no
        // traversal, no shell metacharacters, no second argument may pass.
        for bad in [
            "",
            "resolv-conf",
            "resolv-conf-apply ",
            " resolv-conf-apply",
            "RESOLV-CONF-APPLY",
            "/etc/resolv.conf",
            "/etc/shadow",
            "../../etc/passwd",
            "resolv-conf-apply\n",
            "resolv-conf-apply;rm -rf /",
            "nameserver 8.8.8.8",
            "dns-failclosed-file",
        ] {
            assert!(
                validate_request(PrivilegedCommandProgram::DnsFailclosedFile, &[bad]).is_err(),
                "helper must reject non-selector argument {bad:?}"
            );
        }
    }

    #[test]
    fn dns_failclosed_file_builtin_requires_exactly_one_argument() {
        // Zero args (empty) is caught by the generic arity guard; two args and a
        // second-path smuggling attempt must both be rejected.
        assert!(
            validate_request(PrivilegedCommandProgram::DnsFailclosedFile, &[]).is_err(),
            "no argument must be rejected"
        );
        assert!(
            validate_request(
                PrivilegedCommandProgram::DnsFailclosedFile,
                &["resolv-conf-apply", "resolv-conf-restore"],
            )
            .is_err(),
            "two selectors must be rejected"
        );
        assert!(
            validate_request(
                PrivilegedCommandProgram::DnsFailclosedFile,
                &["resolv-conf-apply", "/etc/passwd"],
            )
            .is_err(),
            "a smuggled path as a second argument must be rejected"
        );
    }

    #[test]
    fn dns_failclosed_file_builtin_never_resolves_an_external_binary() {
        // The builtin must never reach the exec path; resolve_binary must fail
        // closed and is_builtin must classify it as in-process.
        assert!(PrivilegedCommandProgram::DnsFailclosedFile.is_builtin());
        let err = PrivilegedCommandProgram::DnsFailclosedFile
            .resolve_binary()
            .expect_err("builtin must have no external binary");
        assert!(err.contains("builtin"), "{err}");
    }

    #[test]
    fn dns_failclosed_file_program_token_round_trips() {
        let program = PrivilegedCommandProgram::DnsFailclosedFile;
        assert_eq!(
            program.as_str(),
            crate::linux_dns_protect::DNS_FAILCLOSED_FILE_PROGRAM
        );
        assert_eq!(
            PrivilegedCommandProgram::parse(program.as_str()),
            Some(program)
        );
    }

    #[test]
    fn generic_kill_program_is_removed_from_helper_allowlist() {
        // RSA-0033: no client may ever name a pid to the helper again. The
        // generic kill program must fail to parse on every execution path.
        assert_eq!(PrivilegedCommandProgram::parse("kill"), None);
    }

    #[test]
    fn terminate_wireguard_go_builtin_never_resolves_an_external_binary() {
        // The builtin must never reach the exec path for the PROGRAM itself;
        // is_builtin classifies it as in-process and resolve_binary must fail
        // closed. (It execs ps/kill internally, inside wireguard_go_terminate,
        // with fixed validated paths the client cannot name.)
        assert!(PrivilegedCommandProgram::TerminateWireguardGo.is_builtin());
        let err = PrivilegedCommandProgram::TerminateWireguardGo
            .resolve_binary()
            .expect_err("builtin must have no external binary");
        assert!(err.contains("builtin"), "{err}");
    }

    #[test]
    fn terminate_wireguard_go_program_token_round_trips() {
        let program = PrivilegedCommandProgram::TerminateWireguardGo;
        assert_eq!(
            program.as_str(),
            crate::wireguard_go_terminate::TERMINATE_WIREGUARD_GO_PROGRAM
        );
        assert_eq!(
            PrivilegedCommandProgram::parse(program.as_str()),
            Some(program)
        );
    }

    #[test]
    fn terminate_wireguard_go_bad_interface_is_refused_before_execution() {
        // handle_request path: a bad interface is refused at validation and
        // never reaches the in-process executor (no ps, no kill).
        let response = handle_request(HelperRequest {
            program: crate::wireguard_go_terminate::TERMINATE_WIREGUARD_GO_PROGRAM.to_owned(),
            args: vec!["en0".to_owned()],
        });
        assert!(!response.ok, "non-utun interface must fail");
        assert!(
            response
                .error
                .as_deref()
                .is_some_and(|err| err.contains("utun")),
            "refusal must cite the interface rule: {:?}",
            response.error
        );

        let response = handle_request(HelperRequest {
            program: crate::wireguard_go_terminate::TERMINATE_WIREGUARD_GO_PROGRAM.to_owned(),
            args: vec!["utun7".to_owned(), "extra".to_owned()],
        });
        assert!(!response.ok, "extra arguments must fail");
    }

    #[test]
    fn handle_request_rejects_bad_selector_before_any_side_effect() {
        // A bad selector is rejected at validation — it never reaches the
        // in-process executor, so no file is ever touched.
        let response = handle_request(HelperRequest {
            program: crate::linux_dns_protect::DNS_FAILCLOSED_FILE_PROGRAM.to_owned(),
            args: vec!["/etc/resolv.conf".to_owned()],
        });
        assert!(!response.ok, "bad selector must fail");
        assert!(
            response
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("dns-failclosed-file argument schema"),
            "must be the validation rejection, not an executor/exec error: {:?}",
            response.error
        );
    }

    #[test]
    fn handle_request_dispatches_valid_selector_to_in_process_executor() {
        // `resolv-conf-restore` with no backup present is a no-op, so this is
        // side-effect-free everywhere. The point is that a VALID selector is
        // dispatched to the builtin executor rather than rejected at validation
        // or sent down the binary-exec path.
        let response = handle_request(HelperRequest {
            program: crate::linux_dns_protect::DNS_FAILCLOSED_FILE_PROGRAM.to_owned(),
            args: vec!["resolv-conf-restore".to_owned()],
        });
        let error = response.error.clone().unwrap_or_default();
        assert!(
            !error.contains("argument schema"),
            "valid selector must pass validation and dispatch: {error:?}"
        );
        assert!(
            !error.contains("binary") && !error.contains("no supported binary path"),
            "builtin must never attempt to exec an external binary: {error:?}"
        );
    }

    // ---- linux-firewalld-zone builtin: privileged-boundary negative tests ----
    //
    // QH-46: the D-Bus executor itself (`execute_linux_firewalld_zone`) is
    // exercised only in the live lab — these pin the D-Bus-free boundary
    // layers: the argv grammar the helper enforces, the builtin classification,
    // and the binary-resolution refusal.

    #[test]
    fn linux_firewalld_zone_builtin_permits_exactly_the_two_token_grammar() {
        for op in ["query", "bind", "unbind"] {
            let op_token = format!("op={op}");
            assert!(
                validate_request(
                    PrivilegedCommandProgram::LinuxFirewalldZone,
                    &[op_token.as_str(), "interface=rustynet0"],
                )
                .is_ok(),
                "helper must permit the reviewed grammar for op {op:?}"
            );
        }
    }

    #[test]
    fn linux_firewalld_zone_builtin_rejects_zone_and_malformed_tokens() {
        // The ZONE is deliberately unrepresentable in this grammar — it is
        // always resolved server-side to the effective default zone. A caller
        // that could name a zone could name `trusted`, which would disable
        // firewalld's inbound filtering on the tunnel entirely (the exact
        // decision QH-46 documents rejecting). Every argv below must be
        // refused at validation.
        for bad in [
            &["op=bind", "interface=rustynet0", "zone=trusted"][..],
            &["op=bind", "interface=rustynet0", "zone=public"][..],
            &["op=bind", "interface=lo"][..],
            &["op=bind", "interface=../etc"][..],
            &["op=bind", "interface="][..],
            &["op=bind"][..],
            &["interface=rustynet0"][..],
            &["op=BIND", "interface=rustynet0"][..],
            &["op=detach", "interface=rustynet0"][..],
            &["op=bind", "op=bind", "interface=rustynet0"][..],
            &["op=bind", "interface=rustynet0", "interface=rustynet0"][..],
            &["op bind", "interface=rustynet0"][..],
        ] {
            assert!(
                validate_request(PrivilegedCommandProgram::LinuxFirewalldZone, bad).is_err(),
                "helper must reject firewalld zone argv {bad:?}"
            );
        }
    }

    #[test]
    fn linux_firewalld_zone_builtin_never_resolves_an_external_binary() {
        // The builtin must never reach the exec path; resolve_binary must fail
        // closed and is_builtin must classify it as in-process.
        assert!(PrivilegedCommandProgram::LinuxFirewalldZone.is_builtin());
        let err = PrivilegedCommandProgram::LinuxFirewalldZone
            .resolve_binary()
            .expect_err("builtin must have no external binary");
        assert!(err.contains("builtin"), "{err}");
    }

    // QH-47: the conntrack-flush builtin. The privileged boundary here is the
    // grammar itself — the daemon can name a mesh source network and nothing
    // else, so `conntrack -F` (which would destroy the operator's own SSH
    // session and every unrelated long-lived flow on the host) is
    // unrepresentable rather than merely rejected.

    #[test]
    fn linux_conntrack_flush_builtin_permits_exactly_the_two_token_grammar() {
        for cidr in ["100.64.0.0/10", "10.0.0.0/8", "192.168.7.0/24"] {
            let source = format!("orig-src={cidr}");
            assert!(
                validate_request(
                    PrivilegedCommandProgram::LinuxConntrackFlush,
                    &["family=ipv4", source.as_str()],
                )
                .is_ok(),
                "helper must permit the reviewed grammar for {cidr:?}"
            );
        }
    }

    /// The QH-45 near-miss pattern applied at the HELPER boundary: an argv one
    /// token off the allowed shape is refused by `validate_request`, which is
    /// the gate both the IPC helper and the helper-less direct path share.
    #[test]
    fn linux_conntrack_flush_builtin_rejects_near_miss_argv() {
        for bad in [
            // the blanket flush, in every spelling a caller might reach for
            &["family=ipv4", "orig-src=0.0.0.0/0"][..],
            &["family=ipv4", "orig-src=100.64.0.0/10", "-F"][..],
            &["family=ipv4", "orig-src=100.64.0.0/10", "op=flush"][..],
            &["-F"][..],
            &["--flush"][..],
            // one character off in a key
            &["famly=ipv4", "orig-src=100.64.0.0/10"][..],
            &["family=ipv4", "orig_src=100.64.0.0/10"][..],
            &["family=ipv4", "--orig-src=100.64.0.0/10"][..],
            // one character off in a value
            &["family=IPv4", "orig-src=100.64.0.0/10"][..],
            &["family=ipv6", "orig-src=100.64.0.0/10"][..],
            &["family=ipv4", "orig-src=100.64.0.0/9"][..],
            &["family=ipv4", "orig-src=100.64.0.1/10"][..],
            // one token missing, duplicated, or unseparated
            &["family=ipv4"][..],
            &["orig-src=100.64.0.0/10"][..],
            &["family=ipv4", "family=ipv4", "orig-src=100.64.0.0/10"][..],
            &[
                "family=ipv4",
                "orig-src=100.64.0.0/10",
                "orig-src=10.0.0.0/8",
            ][..],
            &["family ipv4", "orig-src=100.64.0.0/10"][..],
            // a globally routable source, which would flush unrelated traffic
            &["family=ipv4", "orig-src=8.8.8.0/24"][..],
            &["family=ipv4", "orig-src=128.0.0.0/1"][..],
            // shell/path smuggling attempts in the one free position
            &["family=ipv4", "orig-src=100.64.0.0/10;reboot"][..],
            &["family=ipv4", "orig-src=$MESH"][..],
            &["family=ipv4", "orig-src="][..],
        ] {
            assert!(
                validate_request(PrivilegedCommandProgram::LinuxConntrackFlush, bad).is_err(),
                "helper must reject conntrack flush argv {bad:?}"
            );
        }
    }

    /// The daemon must not be able to reach `conntrack` through the generic
    /// exec path: the program is a builtin, the helper owns the argv, and
    /// binary resolution fails closed if it is ever reached.
    #[test]
    fn linux_conntrack_flush_builtin_never_resolves_an_external_binary() {
        assert!(PrivilegedCommandProgram::LinuxConntrackFlush.is_builtin());
        let err = PrivilegedCommandProgram::LinuxConntrackFlush
            .resolve_binary()
            .expect_err("builtin must have no external binary");
        assert!(err.contains("builtin"), "{err}");
    }

    #[test]
    fn linux_conntrack_flush_program_token_round_trips() {
        let program = PrivilegedCommandProgram::LinuxConntrackFlush;
        assert_eq!(
            program.as_str(),
            crate::linux_conntrack_flush::LINUX_CONNTRACK_FLUSH_PROGRAM
        );
        assert_eq!(
            PrivilegedCommandProgram::parse(program.as_str()),
            Some(program)
        );
    }

    /// The helper-less direct path must apply the identical gate, so running
    /// the daemon as root without a privilege-separated helper cannot bypass
    /// the grammar (RN-19).
    #[test]
    fn linux_conntrack_flush_direct_path_applies_the_same_allowlist() {
        let refused = crate::privileged_helper::try_execute_builtin_program(
            PrivilegedCommandProgram::LinuxConntrackFlush,
            &["family=ipv4", "orig-src=0.0.0.0/0"],
        )
        .expect("the builtin must be dispatched, not fall through to exec");
        assert!(
            refused.is_err(),
            "the direct path must refuse a blanket source network too"
        );
    }

    /// The floor builtin's whole grammar: exactly one of three fixed selectors.
    /// Anything else — a second argument, an nft keyword, a table name, shell
    /// or batch smuggling — is refused before any nft runs.
    #[test]
    fn protected_dns_floor_accepts_only_its_three_fixed_selectors() {
        for op in crate::linux_protected_dns_floor::FloorOp::ALL {
            assert!(
                validate_request(
                    PrivilegedCommandProgram::ProtectedDnsFloor,
                    &[op.selector()]
                )
                .is_ok(),
                "{op:?}"
            );
        }
        for bad in [
            &[][..],
            &["install", "verify"][..],
            &["install", "inet", "rustynet_protected_dns"][..],
            &["Install"][..],
            &["install "][..],
            &["flush"][..],
            &["delete"][..],
            &["-f"][..],
            &["-f", "-"][..],
            &["install;delete table inet rustynet_g1"][..],
            &["install\ndelete table inet rustynet_g1"][..],
            &["table inet rustynet_protected_dns { }"][..],
            &["$(reboot)"][..],
            &[""][..],
        ] {
            assert!(
                validate_request(PrivilegedCommandProgram::ProtectedDnsFloor, bad).is_err(),
                "helper must reject protected-dns-floor argv {bad:?}"
            );
        }
    }

    /// The floor is reachable ONLY through its builtin. It has no external
    /// binary of its own, and the generic nft program cannot list, add to or
    /// delete the floor table (it is not an owned-table token), so removing
    /// the floor needs the reviewed `remove` selector.
    #[test]
    fn the_floor_table_is_unreachable_through_the_generic_nft_program() {
        let program = PrivilegedCommandProgram::ProtectedDnsFloor;
        assert!(program.is_builtin());
        let err = program
            .resolve_binary()
            .expect_err("builtin must have no external binary");
        assert!(err.contains("builtin"), "{err}");
        assert_eq!(
            program.as_str(),
            crate::linux_protected_dns_floor::PROTECTED_DNS_FLOOR_PROGRAM
        );
        assert_eq!(
            PrivilegedCommandProgram::parse(program.as_str()),
            Some(program)
        );
        let table = crate::linux_protected_dns_floor::FLOOR_TABLE;
        for argv in [
            &["delete", "table", "inet", table][..],
            &["list", "table", "inet", table][..],
            &["add", "table", "inet", table][..],
            &["flush", "chain", "inet", table, "forward"][..],
            &["add", "chain", "inet", table, "origin_dns"][..],
            &["add", "rule", "inet", table, "origin_dns", "accept"][..],
            &["-f", "-"][..],
        ] {
            assert!(
                validate_request(PrivilegedCommandProgram::Nft, argv).is_err(),
                "the generic nft program must not reach the floor table: {argv:?}"
            );
        }
    }

    /// The helper-less direct path applies the identical gate (RN-19).
    #[test]
    fn protected_dns_floor_direct_path_applies_the_same_allowlist() {
        let refused = crate::privileged_helper::try_execute_builtin_program(
            PrivilegedCommandProgram::ProtectedDnsFloor,
            &["delete"],
        )
        .expect("the builtin must be dispatched, not fall through to exec");
        let err = refused.expect_err("an unknown selector is refused");
        // Refused by the validation GATE, before the executor is entered. The
        // executor's own second check has a different text; seeing that one
        // here would mean the direct path skipped the gate.
        assert!(
            err.contains("unsupported protected-dns-floor argument schema"),
            "{err}"
        );
        assert!(!err.contains("executor refused"), "{err}");
        // And the executor's own check, reached without the gate, refuses too
        // and says which check it was.
        for bad in [&["delete"][..], &[][..], &["install", "verify"][..]] {
            let err = super::execute_protected_dns_floor(bad, Duration::from_secs(30))
                .expect_err("the executor re-checks its argument");
            assert_eq!(err, super::PROTECTED_DNS_FLOOR_UNVALIDATED_ARGS);
        }
    }

    /// The in-process entry (for the operator command) applies the validation
    /// gate first and then refuses a caller that is not root, before any nft
    /// is resolved or run. MUTANT: drop the root check and the second
    /// assertion sees an nft error instead.
    #[test]
    fn the_in_process_floor_entry_validates_and_then_requires_root() {
        let err = super::run_protected_dns_floor_as_root("flush")
            .expect_err("an unknown selector is refused");
        assert!(
            err.contains("unsupported protected-dns-floor argument schema"),
            "{err}"
        );
        if nix::unistd::Uid::effective().is_root() {
            return; // the refusal below cannot be staged as root
        }
        for selector in ["remove", "verify", "install"] {
            let err = super::run_protected_dns_floor_as_root(selector)
                .expect_err("a caller that is not root is refused");
            assert_eq!(err, super::PROTECTED_DNS_FLOOR_IN_PROCESS_NEEDS_ROOT);
        }
        assert!(
            "protected-dns-floor is not installed: nft list status=1"
                .starts_with(super::PROTECTED_DNS_FLOOR_NOT_INSTALLED)
        );
    }

    /// The floor sequence, against a recording nft runner: what is sent to
    /// nft, in which order, and that no outcome but "the listing after the
    /// transaction is exactly the reviewed floor" lets `install` succeed.
    #[cfg(unix)]
    mod floor_sequence {
        use super::super::run_protected_dns_floor_sequence;
        use crate::linux_protected_dns_floor::{
            FloorOp, render_floor_install_batch, render_floor_remove_batch,
        };
        use std::os::unix::process::ExitStatusExt;
        use std::process::{ExitStatus, Output};
        use std::time::Duration;

        const GOOD_LISTING: &str = "table inet rustynet_protected_dns {\n\
\tchain origin_dns {\n\
\t\ttype filter hook output priority -300; policy accept;\n\
\t\toifname \"lo\" ip daddr { 127.0.0.1, 127.0.0.53, 127.0.0.54 } udp dport 53 return\n\
\t\toifname \"lo\" ip daddr { 127.0.0.1, 127.0.0.53, 127.0.0.54 } tcp dport 53 return\n\
\t\tudp dport { 53, 853 } counter packets 7 bytes 490 drop\n\
\t\ttcp dport { 53, 853 } counter packets 0 bytes 0 drop\n\
\t}\n\
}\n";

        fn output(exit_code: i32, stdout: &str, stderr: &str) -> Output {
            Output {
                status: ExitStatus::from_raw(exit_code << 8),
                stdout: stdout.as_bytes().to_vec(),
                stderr: stderr.as_bytes().to_vec(),
            }
        }

        /// One recorded nft call: argv and the stdin it was given.
        type Call = (Vec<String>, Option<String>);

        /// Run `op` against scripted nft answers (one per call, in order).
        /// Returns the result and the calls that were made.
        fn run(
            op: FloorOp,
            answers: Vec<Result<Output, String>>,
        ) -> (Result<(), String>, Vec<Call>) {
            let mut calls: Vec<Call> = Vec::new();
            let mut answers = answers.into_iter();
            let mut runner = |argv: &[String], stdin: Option<&[u8]>, _timeout: Duration| {
                calls.push((
                    argv.to_vec(),
                    stdin.map(|bytes| String::from_utf8_lossy(bytes).into_owned()),
                ));
                answers
                    .next()
                    .unwrap_or_else(|| Err("unexpected extra nft call".to_owned()))
            };
            let result = run_protected_dns_floor_sequence(op, Duration::from_secs(30), &mut runner);
            (result, calls)
        }

        fn apply_call(batch: String) -> Call {
            (vec!["-f".to_owned(), "-".to_owned()], Some(batch))
        }

        fn list_call() -> Call {
            (
                ["list", "table", "inet", "rustynet_protected_dns"]
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
                None,
            )
        }

        #[test]
        fn install_sends_the_reviewed_batch_then_lists_and_passes_only_on_the_reviewed_floor() {
            let (result, calls) = run(
                FloorOp::Install,
                vec![Ok(output(0, "", "")), Ok(output(0, GOOD_LISTING, ""))],
            );
            assert_eq!(result, Ok(()));
            assert_eq!(
                calls,
                vec![apply_call(render_floor_install_batch()), list_call()]
            );
        }

        /// MUTANT: drop the `run.verify()` after the install transaction and
        /// every case here returns Ok.
        #[test]
        fn install_fails_when_the_listing_after_it_is_not_the_reviewed_floor() {
            // nft accepted the transaction, but what is installed is not the floor.
            let widened = GOOD_LISTING.replace("udp dport { 53, 853 }", "udp dport 853");
            for (label, listing_answer, expect) in [
                (
                    "a different ruleset",
                    Ok(output(0, &widened, "")),
                    "is not the reviewed floor",
                ),
                (
                    "an empty listing",
                    Ok(output(0, "", "")),
                    "is not the reviewed floor",
                ),
                (
                    "the table is missing",
                    Ok(output(1, "", "Error: No such file or directory")),
                    "is not installed",
                ),
                (
                    "nft could not be run",
                    Err("spawn failed".to_owned()),
                    "listing failed (spawn failed)",
                ),
            ] {
                let (result, calls) = run(
                    FloorOp::Install,
                    vec![Ok(output(0, "", "")), listing_answer],
                );
                let err = result.expect_err(label);
                assert!(err.contains(expect), "{label}: {err}");
                assert_eq!(calls.len(), 2, "{label}");
            }
        }

        #[test]
        fn a_refused_transaction_is_an_error_and_is_not_followed_by_a_listing() {
            for op in [FloorOp::Install, FloorOp::Remove] {
                let (result, calls) = run(op, vec![Ok(output(1, "", "Error: syntax error"))]);
                let err = result.expect_err("a non-zero nft exit is an error");
                assert!(err.contains("nft status=1"), "{err}");
                assert!(err.contains("syntax error"), "{err}");
                assert_eq!(calls.len(), 1, "nothing runs after a refused transaction");

                let (result, calls) = run(op, vec![Err("timed out".to_owned())]);
                let err = result.expect_err("a runner error is an error");
                assert!(err.contains("timed out"), "{err}");
                assert_eq!(calls.len(), 1);
            }
        }

        #[test]
        fn verify_only_lists_and_remove_only_sends_the_remove_batch() {
            let (result, calls) = run(FloorOp::Verify, vec![Ok(output(0, GOOD_LISTING, ""))]);
            assert_eq!(result, Ok(()));
            assert_eq!(calls, vec![list_call()]);

            let (result, calls) = run(FloorOp::Verify, vec![Ok(output(1, "", "no such table"))]);
            assert!(
                result
                    .expect_err("missing table")
                    .contains("is not installed")
            );
            assert_eq!(calls, vec![list_call()]);

            let (result, calls) = run(FloorOp::Remove, vec![Ok(output(0, "", ""))]);
            assert_eq!(result, Ok(()));
            assert_eq!(calls, vec![apply_call(render_floor_remove_batch())]);
        }

        /// One budget for the whole operation. MUTANT: give every call the
        /// full budget again and the second timeout equals the first.
        #[test]
        fn the_two_nft_calls_of_an_install_share_one_time_budget() {
            let budget = Duration::from_secs(5);
            let spent_by_first = Duration::from_millis(120);
            let mut timeouts: Vec<Duration> = Vec::new();
            let mut runner = |_argv: &[String], stdin: Option<&[u8]>, timeout: Duration| {
                timeouts.push(timeout);
                if stdin.is_some() {
                    std::thread::sleep(spent_by_first);
                    Ok(output(0, "", ""))
                } else {
                    Ok(output(0, GOOD_LISTING, ""))
                }
            };
            run_protected_dns_floor_sequence(FloorOp::Install, budget, &mut runner)
                .expect("install");
            let [first, second] = *timeouts.as_slice() else {
                panic!("expected two nft calls, got {timeouts:?}");
            };
            assert!(first <= budget);
            assert!(
                second <= budget.saturating_sub(spent_by_first),
                "the listing may only use what the transaction left: {second:?}"
            );

            // A spent budget starts nothing.
            let mut called = false;
            let mut runner = |_argv: &[String], _stdin: Option<&[u8]>, _timeout: Duration| {
                called = true;
                Ok(output(0, GOOD_LISTING, ""))
            };
            let err =
                run_protected_dns_floor_sequence(FloorOp::Verify, Duration::ZERO, &mut runner)
                    .expect_err("no budget, no call");
            assert!(err.contains("time budget"), "{err}");
            assert!(!called);
        }
    }

    /// The stdin runner delivers exactly the bytes it was given, closes stdin
    /// (the child sees EOF), reports a non-zero exit as a status rather than an
    /// error, and enforces its deadline on a child that never exits.
    #[test]
    fn privileged_subprocess_with_stdin_feeds_the_child_and_enforces_its_deadline() {
        let cat = Path::new("/bin/cat");
        let sh = Path::new("/bin/sh");
        if !cat.exists() || !sh.exists() {
            return;
        }
        let batch = "table inet rustynet_protected_dns\ndelete table inet rustynet_protected_dns\n";
        let output = super::run_privileged_subprocess_with_stdin(
            cat,
            &[],
            batch.as_bytes(),
            Duration::from_secs(10),
        )
        .expect("cat echoes stdin and exits at EOF");
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout), batch);

        let failing = super::run_privileged_subprocess_with_stdin(
            sh,
            &["-c".to_owned(), "cat >/dev/null; exit 3".to_owned()],
            b"x",
            Duration::from_secs(10),
        )
        .expect("a non-zero exit is an Output, not an Err");
        assert_eq!(super::exit_status_code(failing.status), 3);

        let err = super::run_privileged_subprocess_with_stdin(
            sh,
            &["-c".to_owned(), "sleep 30".to_owned()],
            b"x",
            Duration::from_millis(200),
        )
        .expect_err("a child that outlives the deadline is killed");
        assert!(err.contains("timed out"), "{err}");
    }

    /// F-5 of the 41-patch review: a child that did not get the whole batch
    /// must never report success, even when it exits 0. The child here closes
    /// its stdin at once and exits 0; the payload is larger than a pipe
    /// buffer, so the write fails with a broken pipe. MUTANT M11d (a failed
    /// stdin write is ignored) returned this child's exit status as the
    /// result; it now fails here.
    #[test]
    fn a_child_that_did_not_read_the_whole_stdin_batch_is_an_error_even_when_it_exits_zero() {
        let sh = Path::new("/bin/sh");
        if !sh.exists() {
            return;
        }
        let payload = vec![b'x'; 1024 * 1024];
        let err = super::run_privileged_subprocess_with_stdin(
            sh,
            &["-c".to_owned(), "exec 0<&-; sleep 0.3; exit 0".to_owned()],
            &payload,
            Duration::from_secs(10),
        )
        .expect_err("a batch the child did not read is not a success");
        assert!(err.contains("stdin write failed"), "{err}");
    }

    /// The two relay-bypass arms of the `ip` allowlist: the exact argv the
    /// daemon renders is admitted, and nothing near it is. MUTANT: drop the
    /// source or the port validation, or match the priority loosely, and a
    /// wide rule below is admitted.
    #[test]
    fn ip_rule_allowlist_admits_only_the_exact_relay_bypass_shapes() {
        let spec = crate::linux_relay_bypass::RelayBypassSpec::parse(
            "198.18.10.4:4500,40000-49999",
            51820,
        )
        .expect("valid setting");
        for argv in spec.add_rule_argvs() {
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            validate_request(PrivilegedCommandProgram::Ip, &argv)
                .unwrap_or_else(|err| panic!("{argv:?} must be admitted: {err}"));
        }
        validate_request(
            PrivilegedCommandProgram::Ip,
            &crate::linux_relay_bypass::clear_rule_argv(),
        )
        .expect("the clear argv is admitted");

        let add = |from: &'static str, proto: &'static str, ports: &'static str| {
            vec![
                "rule", "add", "priority", "9990", "from", from, "ipproto", proto, "sport", ports,
                "lookup", "main",
            ]
        };
        let refused: Vec<Vec<&str>> = vec![
            add("all", "udp", "4500"),
            add("0.0.0.0/0", "udp", "4500"),
            add("198.18.0.0/16", "udp", "4500"),
            add("198.18.10.4/32", "udp", "4500"),
            add("127.0.0.1", "udp", "4500"),
            add("2001:db8::1", "udp", "4500"),
            add("198.18.10.4", "tcp", "4500"),
            add("198.18.10.4", "udp", "0"),
            add("198.18.10.4", "udp", "9-8"),
            add("198.18.10.4", "udp", "04500"),
            add("198.18.10.4", "udp", "4500,4501"),
            // near misses of the shape itself
            vec![
                "rule",
                "add",
                "priority",
                "9990",
                "from",
                "198.18.10.4",
                "lookup",
                "main",
            ],
            vec!["rule", "add", "priority", "9990", "lookup", "main"],
            vec!["rule", "add", "priority", "9990", "table", "main"],
            vec![
                "rule",
                "add",
                "priority",
                "9991",
                "from",
                "198.18.10.4",
                "ipproto",
                "udp",
                "sport",
                "4500",
                "lookup",
                "main",
            ],
            vec![
                "rule",
                "add",
                "priority",
                "9990",
                "from",
                "198.18.10.4",
                "ipproto",
                "udp",
                "dport",
                "4500",
                "lookup",
                "main",
            ],
            vec![
                "rule",
                "add",
                "priority",
                "9990",
                "from",
                "198.18.10.4",
                "ipproto",
                "udp",
                "sport",
                "4500",
                "lookup",
                "local",
            ],
            vec![
                "rule",
                "add",
                "priority",
                "9990",
                "from",
                "198.18.10.4",
                "ipproto",
                "udp",
                "sport",
                "4500",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ],
            vec![
                "rule",
                "add",
                "priority",
                "9990",
                "not",
                "from",
                "198.18.10.4",
                "ipproto",
                "udp",
                "sport",
                "4500",
                "lookup",
                "main",
            ],
            // deletes: only the bypass priority, only the main table
            vec!["rule", "del", "priority", "32766", "table", "main"],
            vec!["rule", "del", "priority", "0", "table", "local"],
            vec!["rule", "del", "priority", "9990", "table", "local"],
            vec!["rule", "del", "table", "main"],
            vec!["rule", "del", "priority", "9990"],
            vec!["rule", "flush"],
        ];
        for argv in refused {
            assert!(
                validate_request(PrivilegedCommandProgram::Ip, &argv).is_err(),
                "{argv:?} must be refused"
            );
        }
        // The full-tunnel arms are untouched.
        for argv in [
            &["rule", "add", "priority", "10000", "table", "51820"][..],
            &["rule", "del", "priority", "10000", "table", "51820"][..],
            &["rule", "del", "table", "51820"][..],
        ] {
            validate_request(PrivilegedCommandProgram::Ip, argv).expect("existing arm");
        }
    }

    #[test]
    fn linux_firewalld_zone_program_token_round_trips() {
        let program = PrivilegedCommandProgram::LinuxFirewalldZone;
        assert_eq!(
            program.as_str(),
            crate::linux_firewalld_zone::LINUX_FIREWALLD_ZONE_PROGRAM
        );
        assert_eq!(
            PrivilegedCommandProgram::parse(program.as_str()),
            Some(program)
        );
    }

    #[test]
    fn handle_request_rejects_zone_token_before_any_side_effect() {
        // A zone-bearing argv is rejected at validation — it never reaches the
        // in-process executor, so no D-Bus call is ever attempted.
        let response = handle_request(HelperRequest {
            program: crate::linux_firewalld_zone::LINUX_FIREWALLD_ZONE_PROGRAM.to_owned(),
            args: vec![
                "op=bind".to_owned(),
                "interface=rustynet0".to_owned(),
                "zone=trusted".to_owned(),
            ],
        });
        assert!(!response.ok, "zone-bearing argv must fail");
        assert!(
            response
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("unknown firewalld zone token"),
            "must be the grammar rejection, not an executor/D-Bus error: {:?}",
            response.error
        );
    }

    #[test]
    fn dns_redirect_validation_is_tightly_scoped() {
        use super::validate_nft_args;
        // nat/output chain permitted ONLY on a *_dns table — never the
        // filter-drop killswitch table (a redirect must not be slippable into
        // default-deny).
        assert!(
            validate_nft_args(&[
                "add",
                "chain",
                "inet",
                "rustynet_g1",
                "dns_redirect",
                "{",
                "type",
                "nat",
                "hook",
                "output",
                "priority",
                "dstnat",
                ";",
                "policy",
                "accept",
                ";",
                "}",
            ])
            .is_err(),
            "nat chain on the killswitch table must be rejected"
        );
        // redirect rule on a non-_dns table -> rejected.
        assert!(
            validate_nft_args(&[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "dns_redirect",
                "meta",
                "l4proto",
                "udp",
                "ip",
                "daddr",
                "127.0.0.1",
                "udp",
                "dport",
                "53",
                "redirect",
                "to",
                ":53535",
            ])
            .is_err(),
            "redirect on a non-_dns table must be rejected"
        );
        // off-loopback destination -> rejected (can't capture arbitrary DNS).
        assert!(
            validate_nft_args(&[
                "add",
                "rule",
                "inet",
                "rustynet_g1_dns",
                "dns_redirect",
                "meta",
                "l4proto",
                "udp",
                "ip",
                "daddr",
                "8.8.8.8",
                "udp",
                "dport",
                "53",
                "redirect",
                "to",
                ":53535",
            ])
            .is_err(),
            "off-loopback daddr must be rejected"
        );
        // non-DNS destination port -> rejected.
        assert!(
            validate_nft_args(&[
                "add",
                "rule",
                "inet",
                "rustynet_g1_dns",
                "dns_redirect",
                "meta",
                "l4proto",
                "udp",
                "ip",
                "daddr",
                "127.0.0.1",
                "udp",
                "dport",
                "80",
                "redirect",
                "to",
                ":53535",
            ])
            .is_err(),
            "non-53 dport must be rejected"
        );
        // redirect target carrying an address (not a local socket) -> rejected.
        assert!(
            validate_nft_args(&[
                "add",
                "rule",
                "inet",
                "rustynet_g1_dns",
                "dns_redirect",
                "meta",
                "l4proto",
                "udp",
                "ip",
                "daddr",
                "127.0.0.1",
                "udp",
                "dport",
                "53",
                "redirect",
                "to",
                "1.2.3.4:53",
            ])
            .is_err(),
            "address-bearing redirect target must be rejected"
        );
        // l4proto / dport protocol mismatch -> rejected.
        assert!(
            validate_nft_args(&[
                "add",
                "rule",
                "inet",
                "rustynet_g1_dns",
                "dns_redirect",
                "meta",
                "l4proto",
                "udp",
                "ip",
                "daddr",
                "127.0.0.1",
                "tcp",
                "dport",
                "53",
                "redirect",
                "to",
                ":53535",
            ])
            .is_err(),
            "proto mismatch must be rejected"
        );
        // Regression: the killswitch filter-drop chain still validates.
        assert!(
            validate_nft_args(&[
                "add",
                "chain",
                "inet",
                "rustynet_g1",
                "killswitch",
                "{",
                "type",
                "filter",
                "hook",
                "output",
                "priority",
                "0",
                ";",
                "policy",
                "drop",
                ";",
                "}",
            ])
            .is_ok(),
            "existing killswitch chain must still validate"
        );
    }

    #[test]
    fn blind_exit_nft_validation_is_tightly_scoped() {
        use super::validate_nft_args;
        // The blind_exit forward-chain flush is permitted (it keeps policy
        // drop while clearing the regular-exit unrestricted allow)...
        assert!(
            validate_nft_args(&["flush", "chain", "inet", "rustynet_g0", "forward"]).is_ok(),
            "blind_exit forward-chain flush must validate"
        );
        // ...but flushing the killswitch chain (or any non-forward chain) is
        // rejected so the default-deny posture can never be cleared this way.
        assert!(
            validate_nft_args(&["flush", "chain", "inet", "rustynet_g0", "killswitch"]).is_err(),
            "flushing the killswitch chain must be rejected"
        );
        // A flush on a non-owned table is rejected.
        assert!(
            validate_nft_args(&["flush", "chain", "inet", "evil_table", "forward"]).is_err(),
            "flush on a non-owned table must be rejected"
        );
        // The mesh-scoped final-hop forward allow validates for IPv4 + IPv6
        // mesh CIDRs.
        assert!(
            validate_nft_args(&[
                "add",
                "rule",
                "inet",
                "rustynet_g0",
                "forward",
                "iifname",
                "rustynet0",
                "oifname",
                "eth0",
                "ip",
                "saddr",
                "100.64.0.0/10",
                "accept",
            ])
            .is_ok(),
            "IPv4 mesh-scoped forward allow must validate"
        );
        assert!(
            validate_nft_args(&[
                "add",
                "rule",
                "inet",
                "rustynet_g0",
                "forward",
                "iifname",
                "rustynet0",
                "oifname",
                "eth0",
                "ip6",
                "saddr",
                "fd7a::/48",
                "accept",
            ])
            .is_ok(),
            "IPv6 mesh-scoped forward allow must validate"
        );
        // Family/CIDR disagreement is rejected (no `ip saddr <v6>` slippage).
        assert!(
            validate_nft_args(&[
                "add",
                "rule",
                "inet",
                "rustynet_g0",
                "forward",
                "iifname",
                "rustynet0",
                "oifname",
                "eth0",
                "ip",
                "saddr",
                "fd7a::/48",
                "accept",
            ])
            .is_err(),
            "family/CIDR mismatch must be rejected"
        );
        // A non-owned table is rejected.
        assert!(
            validate_nft_args(&[
                "add",
                "rule",
                "inet",
                "evil_table",
                "forward",
                "iifname",
                "rustynet0",
                "oifname",
                "eth0",
                "ip",
                "saddr",
                "100.64.0.0/10",
                "accept",
            ])
            .is_err(),
            "mesh-scoped forward allow on a non-owned table must be rejected"
        );
    }

    fn helper_request_frame_bytes(payload: &[u8], version: u8) -> Vec<u8> {
        let mut frame = Vec::with_capacity(10 + payload.len());
        frame.extend_from_slice(&HELPER_FRAME_MAGIC);
        frame.push(version);
        frame.push(HELPER_FRAME_TYPE_REQUEST);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn write_frame_and_close(stream: &mut UnixStream, frame: &[u8]) {
        stream
            .write_all(frame)
            .expect("frame should be written successfully");
        stream
            .shutdown(Shutdown::Write)
            .expect("frame writer should shut down cleanly");
    }

    #[test]
    fn privileged_program_parser_rejects_unknown() {
        assert!(PrivilegedCommandProgram::parse("nft").is_some());
        assert!(PrivilegedCommandProgram::parse("not-real").is_none());
    }

    #[test]
    fn safe_token_rejects_unsafe_characters() {
        assert!(is_safe_token("established,related"));
        assert!(!is_safe_token("!="));
        assert!(!is_safe_token("$(id)"));
        assert!(!is_safe_token("a|b"));
        assert!(!is_safe_token("contains space"));
        assert!(is_nft_token("!="));
        assert!(is_nft_token("{"));
    }

    #[test]
    fn validate_request_rejects_invalid_nft_tokens() {
        let err = validate_request(
            PrivilegedCommandProgram::Nft,
            &["list", "table", "inet", "$(id)"],
        )
        .expect_err("unsafe token should be rejected");
        assert!(err.contains("unsupported nft argument schema"));
    }

    #[test]
    fn validate_request_accepts_killswitch_established_related_rule() {
        // Cross-pins the emitter-side QH-29 regression pin in `phase10`
        // (`established_related_rule_argv_is_helper_allowlist_shaped`): the
        // established/related killswitch rules must reach this allowlist as
        // per-token nft keywords. The 2026-08-29 live-lab failure shipped an
        // emitter that sent `"ct state established,related"` as ONE argv
        // element — this arm refused it, every Linux reconcile apply failed,
        // and the node restricted permanently — while a `join(" ")` of the
        // refused argv rendered identically to this accepted spelling.
        //
        // AQ-70/F2: the emitter now sends THREE scoped rules (tcp/udp
        // `dport != { 53, 853 }` + non-tcp/udp), each accepted here.
        let head = [
            "add",
            "rule",
            "inet",
            "rustynet_g1",
            "killswitch",
            "ct",
            "state",
            "established,related",
            "meta",
            "nfproto",
            "ipv4",
        ];
        let scoped_rules: Vec<Vec<&str>> = vec![
            [
                head.as_slice(),
                &["tcp", "dport", "!=", "{", "53,", "853", "}", "accept"],
            ]
            .concat(),
            [
                head.as_slice(),
                &["udp", "dport", "!=", "{", "53,", "853", "}", "accept"],
            ]
            .concat(),
            [
                head.as_slice(),
                &["meta", "l4proto", "!=", "{", "tcp,", "udp", "}", "accept"],
            ]
            .concat(),
        ];
        for argv in &scoped_rules {
            validate_request(PrivilegedCommandProgram::Nft, argv).unwrap_or_else(|err| {
                panic!("scoped established/related rule {argv:?} should be accepted: {err}")
            });
        }
        // The same three shapes are accepted on the `forward` chain.
        for argv in &scoped_rules {
            let mut forward_argv = argv.clone();
            forward_argv[4] = "forward";
            validate_request(PrivilegedCommandProgram::Nft, &forward_argv).unwrap_or_else(|err| {
                panic!("forward scoped rule {forward_argv:?} should be accepted: {err}")
            });
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn validate_request_admits_only_the_exact_gossip_scope_shapes() {
        let admit = |args: &[&str]| validate_request(PrivilegedCommandProgram::Nft, args);
        // Accepted: table ops, the accept-policy input chain, the two rules.
        admit(&["add", "table", "inet", "rustynet_svc_gossip"]).expect("add table");
        admit(&["list", "table", "inet", "rustynet_svc_gossip"]).expect("list table");
        admit(&["list", "chain", "inet", "rustynet_svc_gossip", "input"]).expect("list chain");
        admit(&["delete", "table", "inet", "rustynet_svc_gossip"]).expect("delete table");
        admit(&[
            "add",
            "chain",
            "inet",
            "rustynet_svc_gossip",
            "input",
            "{",
            "type",
            "filter",
            "hook",
            "input",
            "priority",
            "-10",
            ";",
            "policy",
            "accept",
            ";",
            "}",
        ])
        .expect("accept-policy input chain");
        admit(&[
            "add",
            "rule",
            "inet",
            "rustynet_svc_gossip",
            "input",
            "udp",
            "dport",
            "51821",
            "iifname",
            "lo",
            "accept",
        ])
        .expect("loopback accept");
        admit(&[
            "add",
            "rule",
            "inet",
            "rustynet_svc_gossip",
            "input",
            "udp",
            "dport",
            "51821",
            "iifname",
            "!=",
            "rustynet0",
            "drop",
        ])
        .expect("tunnel scope drop");

        // The helper allowlist's output must be exactly what the daemon
        // emits: every install argv the renderer produces is admitted.
        for argv in crate::linux_runtime_nftables::gossip_scope_install_argvs(51821, "rustynet0")
            .expect("install argvs")
        {
            let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            admit(&refs).unwrap_or_else(|err| panic!("{argv:?} must be admitted: {err}"));
        }

        // Refused: every deviation.
        let rule_head = ["add", "rule", "inet", "rustynet_svc_gossip", "input"];
        let denied: Vec<Vec<&str>> = vec![
            // wrong / extended table names
            vec!["add", "table", "inet", "rustynet_svc_nas"],
            vec!["add", "table", "inet", "rustynet_svc_gossip2"],
            vec!["add", "table", "inet", "rustynet_svc_gossip;x"],
            // input chain on any other table
            vec![
                "add",
                "chain",
                "inet",
                "rustynet_g1",
                "input",
                "{",
                "type",
                "filter",
                "hook",
                "input",
                "priority",
                "-10",
                ";",
                "policy",
                "accept",
                ";",
                "}",
            ],
            // default-deny, other hook, other priority, other chain name
            vec![
                "add",
                "chain",
                "inet",
                "rustynet_svc_gossip",
                "input",
                "{",
                "type",
                "filter",
                "hook",
                "input",
                "priority",
                "-10",
                ";",
                "policy",
                "drop",
                ";",
                "}",
            ],
            vec![
                "add",
                "chain",
                "inet",
                "rustynet_svc_gossip",
                "input",
                "{",
                "type",
                "filter",
                "hook",
                "forward",
                "priority",
                "-10",
                ";",
                "policy",
                "accept",
                ";",
                "}",
            ],
            vec![
                "add",
                "chain",
                "inet",
                "rustynet_svc_gossip",
                "input",
                "{",
                "type",
                "filter",
                "hook",
                "input",
                "priority",
                "-300",
                ";",
                "policy",
                "accept",
                ";",
                "}",
            ],
            vec![
                "add",
                "chain",
                "inet",
                "rustynet_svc_gossip",
                "output",
                "{",
                "type",
                "filter",
                "hook",
                "output",
                "priority",
                "-10",
                ";",
                "policy",
                "accept",
                ";",
                "}",
            ],
        ];
        for args in &denied {
            assert!(
                validate_request(PrivilegedCommandProgram::Nft, args).is_err(),
                "{args:?} must be refused"
            );
        }
        let rules_denied: Vec<Vec<&str>> = vec![
            // another port / proto
            [
                &rule_head[..],
                &["udp", "dport", "22", "iifname", "!=", "rustynet0", "drop"],
            ]
            .concat(),
            [
                &rule_head[..],
                &[
                    "tcp",
                    "dport",
                    "51821",
                    "iifname",
                    "!=",
                    "rustynet0",
                    "drop",
                ],
            ]
            .concat(),
            // scope to loopback = drop the tunnel's own gossip
            [
                &rule_head[..],
                &["udp", "dport", "51821", "iifname", "!=", "lo", "drop"],
            ]
            .concat(),
            // unvalidated interface names
            [
                &rule_head[..],
                &["udp", "dport", "51821", "iifname", "!=", "a;b", "drop"],
            ]
            .concat(),
            [
                &rule_head[..],
                &["udp", "dport", "51821", "iifname", "!=", "", "drop"],
            ]
            .concat(),
            // accept for a non-loopback interface = an allow hole
            [
                &rule_head[..],
                &["udp", "dport", "51821", "iifname", "eth0", "accept"],
            ]
            .concat(),
            [&rule_head[..], &["udp", "dport", "51821", "accept"]].concat(),
            // trailing tokens
            [
                &rule_head[..],
                &[
                    "udp",
                    "dport",
                    "51821",
                    "iifname",
                    "!=",
                    "rustynet0",
                    "drop",
                    "counter",
                ],
            ]
            .concat(),
            // the same shape on a killswitch table
            vec![
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "input",
                "udp",
                "dport",
                "51821",
                "iifname",
                "!=",
                "rustynet0",
                "drop",
            ],
        ];
        for args in &rules_denied {
            assert!(
                validate_request(PrivilegedCommandProgram::Nft, args).is_err(),
                "{args:?} must be refused"
            );
        }
    }

    /// AQ-70/F2 fail-closed pin: the historical UNQUALIFIED
    /// `ct state established,related accept` shape is no longer in this
    /// allowlist — it admitted established IPv6 in an IPv4-only posture and
    /// first-match-shadowed the DNS drops. The helper must refuse it so a
    /// regression back to the unscoped form fails at the privileged boundary
    /// (RN-12 precedent) instead of silently reinstalling the hole.
    #[test]
    fn validate_request_rejects_unscoped_established_related_rule() {
        for chain in ["killswitch", "forward"] {
            let err = validate_request(
                PrivilegedCommandProgram::Nft,
                &[
                    "add",
                    "rule",
                    "inet",
                    "rustynet_g1",
                    chain,
                    "ct",
                    "state",
                    "established,related",
                    "accept",
                ],
            )
            .expect_err("unscoped established/related accept should be refused");
            assert!(err.contains("unsupported nft add rule argument schema"));
        }
    }

    /// RN-12/IPV-01/RN-29: every scoped exit-node egress rule the emitter
    /// installs must reach this allowlist as per-token nft keywords. The
    /// brace-delimited anonymous set is spelled `{`, `53,`, `853`, `}` — one
    /// argv element per token, the comma carried by the element. The former
    /// `dport != …` accept rules are gone (dead behind the catch-all).
    #[test]
    fn validate_request_accepts_scoped_egress_killswitch_rules() {
        let head = [
            "add",
            "rule",
            "inet",
            "rustynet_g1",
            "killswitch",
            "oifname",
            "enp0s9",
            "meta",
            "nfproto",
            "ipv4",
        ];
        let scoped_rules: Vec<Vec<&str>> = vec![
            [
                head.as_slice(),
                &["udp", "dport", "{", "53,", "853", "}", "drop"],
            ]
            .concat(),
            [
                head.as_slice(),
                &["tcp", "dport", "{", "53,", "853", "}", "drop"],
            ]
            .concat(),
            [head.as_slice(), &["accept"]].concat(),
        ];
        for argv in &scoped_rules {
            validate_request(PrivilegedCommandProgram::Nft, argv).unwrap_or_else(|err| {
                panic!("scoped egress rule {argv:?} should be accepted: {err}")
            });
        }
    }

    /// RN-12/IPV-01/RN-29 fail-closed pin: the historical WIDE-OPEN
    /// `oifname <underlay> accept` egress rule is no longer in this
    /// allowlist — the helper must refuse it so a regression back to the
    /// unqualified shape fails at the privileged boundary instead of
    /// silently reinstalling the hole.
    #[test]
    fn validate_request_rejects_wide_open_egress_accept_rule() {
        let err = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "killswitch",
                "oifname",
                "enp0s9",
                "accept",
            ],
        )
        .expect_err("wide-open egress accept should be refused by the allowlist");
        assert!(err.contains("unsupported nft add rule argument schema"));
    }

    /// The pinned scoped-egress argv tokens must each satisfy the nft token
    /// checker (braces included), so the cfg(test) token gate above
    /// stays honest about the shapes.
    #[cfg(not(windows))]
    #[test]
    fn scoped_egress_tokens_pass_is_nft_token() {
        for token in ["{", "}", "53,", "853", "53", "nfproto", "ipv4"] {
            assert!(
                is_nft_token(token),
                "token {token:?} must pass is_nft_token for the scoped egress rules"
            );
        }
    }

    #[test]
    fn validate_request_refuses_phrase_token_established_related_rule() {
        // The exact defect shape: the phrase packed into a single argv
        // element. Same rendering after join, different (refused) argv.
        let err = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "killswitch",
                "ct state established,related",
                "accept",
            ],
        )
        .expect_err("phrase-token rule argv must stay refused");
        assert!(err.contains("unsupported nft add rule argument schema"));
        assert!(err.contains("ct state established,related"));
    }

    #[test]
    fn validate_request_accepts_known_ip_schema() {
        validate_request(
            PrivilegedCommandProgram::Ip,
            &[
                "route",
                "replace",
                "192.0.2.1/32",
                "dev",
                "rustynet0",
                "table",
                "51820",
            ],
        )
        .expect("known ip schema should be accepted");
    }

    // The off-link peer-endpoint / management bypass pin carries the kernel's
    // next hop. Without this arm every off-link apply is refused by the helper.
    #[test]
    fn validate_request_accepts_via_bypass_route_schema_strictly() {
        validate_request(
            PrivilegedCommandProgram::Ip,
            &[
                "route",
                "replace",
                "203.0.113.30/32",
                "via",
                "192.168.122.1",
                "dev",
                "ens3",
                "table",
                "51820",
            ],
        )
        .expect("ipv4 via bypass route should be accepted");
        validate_request(
            PrivilegedCommandProgram::Ip,
            &[
                "-6",
                "route",
                "replace",
                "2001:db8::7/128",
                "via",
                "fe80::1",
                "dev",
                "ens3",
                "table",
                "51820",
            ],
        )
        .expect("ipv6 via bypass route should be accepted");
        let rejected: &[&[&str]] = &[
            // no table pin: would touch the main table
            &[
                "route",
                "replace",
                "0.0.0.0/0",
                "via",
                "192.0.2.1",
                "dev",
                "ens3",
            ],
            // other table
            &[
                "route",
                "replace",
                "192.0.2.7/32",
                "via",
                "192.0.2.1",
                "dev",
                "ens3",
                "table",
                "main",
            ],
            // gateway is not an address
            &[
                "route",
                "replace",
                "192.0.2.7/32",
                "via",
                "192.0.2.1;id",
                "dev",
                "ens3",
                "table",
                "51820",
            ],
            &[
                "route",
                "replace",
                "192.0.2.7/32",
                "via",
                "gw",
                "dev",
                "ens3",
                "table",
                "51820",
            ],
            // gateway family differs from the route family
            &[
                "route",
                "replace",
                "192.0.2.7/32",
                "via",
                "fe80::1",
                "dev",
                "ens3",
                "table",
                "51820",
            ],
            &[
                "-6",
                "route",
                "replace",
                "2001:db8::7/128",
                "via",
                "192.0.2.1",
                "dev",
                "ens3",
                "table",
                "51820",
            ],
            // unprefixed form is IPv4 only; v6 destination needs -6
            &[
                "route",
                "replace",
                "2001:db8::7/128",
                "via",
                "fe80::1",
                "dev",
                "ens3",
                "table",
                "51820",
            ],
            // bad interface / extra flag
            &[
                "route",
                "replace",
                "192.0.2.7/32",
                "via",
                "192.0.2.1",
                "dev",
                "en s3",
                "table",
                "51820",
            ],
            &[
                "route",
                "replace",
                "192.0.2.7/32",
                "via",
                "192.0.2.1",
                "dev",
                "ens3",
                "onlink",
                "table",
                "51820",
            ],
        ];
        for args in rejected {
            validate_request(PrivilegedCommandProgram::Ip, args)
                .expect_err("malformed via bypass route must be rejected");
        }
    }

    // Emitters only ever produce host-route pins with a unicast gateway; the
    // allowlist refuses everything wider or stranger so a compromised daemon
    // cannot use the via arms to steer a prefix or a default route.
    #[test]
    fn validate_request_via_bypass_route_requires_host_route_and_unicast_gateway() {
        let ip = |line: &str| {
            let args = line.split_whitespace().collect::<Vec<_>>();
            validate_request(PrivilegedCommandProgram::Ip, &args)
        };
        ip("route replace 192.0.2.7/32 via 192.0.2.1 dev ens3 table 51820")
            .expect("v4 host route via unicast gateway");
        ip("-6 route replace 2001:db8::7/128 via 2001:db8::1 dev ens3 table 51820")
            .expect("v6 host route via global gateway");
        for line in [
            "route replace 0.0.0.0/0 via 192.0.2.1 dev ens3 table 51820",
            "route replace 192.0.2.0/24 via 192.0.2.1 dev ens3 table 51820",
            "route replace 192.0.2.7/31 via 192.0.2.1 dev ens3 table 51820",
            "-6 route replace ::/0 via fe80::1 dev ens3 table 51820",
            "-6 route replace 2001:db8::/64 via fe80::1 dev ens3 table 51820",
            "route replace 192.0.2.7/32 via 192.0.2.1 dev ens3 table 51820 onlink",
            "route replace 192.0.2.7/32 via 192.0.2.1 onlink dev ens3 table 51820",
            "-6 route replace 2001:db8::7/128 via fe80::1%ens3 dev ens3 table 51820",
            "route replace 192.0.2.7/32 via inet6 fe80::1 dev ens3 table 51820",
            "-6 route replace 2001:db8::7/128 via 192.0.2.1 dev ens3 table 51820",
            "route replace 192.0.2.7/32 via 0.0.0.0 dev ens3 table 51820",
            "route replace 192.0.2.7/32 via 224.0.0.1 dev ens3 table 51820",
            "route replace 192.0.2.7/32 via 255.255.255.255 dev ens3 table 51820",
            "route replace 192.0.2.7/32 via 127.0.0.1 dev ens3 table 51820",
            "-6 route replace 2001:db8::7/128 via :: dev ens3 table 51820",
            "-6 route replace 2001:db8::7/128 via ff02::1 dev ens3 table 51820",
            "-6 route replace 2001:db8::7/128 via ::1 dev ens3 table 51820",
            "-6 route replace 2001:db8::7/128 via ::ffff:192.0.2.1 dev ens3 table 51820",
        ] {
            ip(line).expect_err(line);
        }
    }

    #[test]
    fn validate_request_accepts_ipv6_route_flush_table_schema() {
        validate_request(
            PrivilegedCommandProgram::Ip,
            &["-6", "route", "flush", "table", "51820"],
        )
        .expect("ipv6 route flush schema should be accepted");
    }

    #[test]
    fn validate_request_accepts_phase1_route_truth_probe_schemas() {
        validate_request(PrivilegedCommandProgram::Ip, &["rule", "show"])
            .expect("ip rule show schema should be accepted");
        validate_request(
            PrivilegedCommandProgram::Ip,
            &["-4", "route", "show", "table", "51820"],
        )
        .expect("ip -4 route show table 51820 schema should be accepted");
        validate_request(
            PrivilegedCommandProgram::Ip,
            &["-4", "route", "get", "1.1.1.1"],
        )
        .expect("ip -4 route get schema should be accepted");
    }

    // Mirrors validate_request_accepts_phase1_route_truth_probe_schemas' -4
    // case: assert_expected_bypass_routes' RouteTableFamily::V6 path (used
    // whenever a peer endpoint is IPv6) sends this exact argv, so it must be
    // allowlisted symmetrically with -4, not just the -6 replace/flush/get
    // variants already covered above.
    #[test]
    fn validate_request_accepts_ipv6_route_show_table_schema() {
        validate_request(
            PrivilegedCommandProgram::Ip,
            &["-6", "route", "show", "table", "51820"],
        )
        .expect("ip -6 route show table 51820 schema should be accepted");
    }

    // QH-60: the anchoring check in apply_fail_closed_management_bypass_routes
    // observes egress addresses through the helper; the scripted-helper test
    // harness bypasses this validator, so this pin is what fails if the arm is
    // deleted (the daemon would then fail closed on every full-tunnel apply).
    #[test]
    fn validate_request_accepts_egress_addr_show_schema_for_anchoring() {
        validate_request(
            PrivilegedCommandProgram::Ip,
            &["-4", "-o", "addr", "show", "dev", "enp0s9"],
        )
        .expect("ip -4 -o addr show dev <iface> schema should be accepted");
        validate_request(
            PrivilegedCommandProgram::Ip,
            &["-6", "-o", "addr", "show", "dev", "enp0s9"],
        )
        .expect("ip -6 -o addr show dev <iface> schema should be accepted");
        validate_request(
            PrivilegedCommandProgram::Ip,
            &["-4", "-o", "addr", "show", "dev", "bad name"],
        )
        .expect_err("non-interface token must be rejected");
        validate_request(PrivilegedCommandProgram::Ip, &["-4", "-o", "addr", "show"])
            .expect_err("addr show without an explicit dev pin must be rejected");
    }

    #[test]
    fn validate_request_accepts_linux_userspace_shared_tuntap_schema() {
        validate_request(
            PrivilegedCommandProgram::Ip,
            &[
                "tuntap",
                "add",
                "dev",
                "rustynet0",
                "mode",
                "tun",
                "user",
                "1001",
                "group",
                "1001",
            ],
        )
        .expect("tuntap schema should be accepted");
    }

    #[test]
    fn validate_request_rejects_unknown_ip_schema() {
        let err = validate_request(
            PrivilegedCommandProgram::Ip,
            &["route", "replace", "192.0.2.1/32", "via", "198.51.100.1"],
        )
        .expect_err("unknown ip schema should be rejected");
        assert!(err.contains("unsupported ip argument schema"));
    }

    #[test]
    fn validate_request_rejects_unknown_wg_schema() {
        let err = validate_request(
            PrivilegedCommandProgram::Wg,
            &["set", "rustynet0", "fwmark", "51820"],
        )
        .expect_err("unknown wg schema should be rejected");
        assert!(err.contains("unsupported wg argument schema"));
    }

    #[test]
    fn validate_request_accepts_latest_handshakes_schema() {
        validate_request(
            PrivilegedCommandProgram::Wg,
            &["show", "rustynet0", "latest-handshakes"],
        )
        .expect("wg latest-handshakes schema should be accepted");
    }

    /// The exact argv `configure_peer` builds once
    /// `PeerConfig::persistent_keepalive_secs` is `Some` (FIS-0015).
    fn wg_keepalive_args(keepalive_secs: &'static str) -> [&'static str; 10] {
        [
            "set",
            "rustynet0",
            "peer",
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
            "endpoint",
            "198.51.100.7:51820",
            "allowed-ips",
            "100.64.0.7/32",
            "persistent-keepalive",
            keepalive_secs,
        ]
    }

    #[test]
    fn validate_request_accepts_persistent_keepalive_schema() {
        for keepalive_secs in ["25", "0", "65535"] {
            validate_request(
                PrivilegedCommandProgram::Wg,
                &wg_keepalive_args(keepalive_secs),
            )
            .unwrap_or_else(|err| panic!("keepalive {keepalive_secs} should be accepted: {err}"));
        }
    }

    #[test]
    fn validate_request_rejects_out_of_schema_persistent_keepalive_value() {
        // Widening the allowlist must not weaken the token guard: anything that
        // is not a canonical decimal in wg's `0..=65535` domain stays denied,
        // including the sign-prefixed form Rust's integer parser accepts and the
        // shell/path metacharacters the boundary exists to keep out.
        for keepalive_secs in [
            "65536",      // above u16
            "-1",         // negative
            "+21",        // parses as 21, but is not canonical
            "21s",        // unit suffix
            "twenty-one", // non-numeric
            "2 1",        // embedded whitespace
            "21; rm -rf /",
            "$(id)",
            "../../etc/passwd",
        ] {
            let err = validate_request(
                PrivilegedCommandProgram::Wg,
                &wg_keepalive_args(keepalive_secs),
            )
            .expect_err("out-of-schema keepalive value should be rejected");
            assert!(
                err.contains("unsupported wg argument schema"),
                "keepalive {keepalive_secs:?} rejected with unexpected error: {err}"
            );
        }
    }

    #[test]
    fn validate_request_rejects_empty_persistent_keepalive_value() {
        // An empty interval is denied one layer earlier than the schema arm, by
        // the generic empty-argument guard, so it carries that message instead.
        // Pinned separately rather than folded into the schema cases above so a
        // regression that moved the empty token past the hygiene check and into
        // the token guard would still have to be a deliberate change.
        let err = validate_request(PrivilegedCommandProgram::Wg, &wg_keepalive_args(""))
            .expect_err("empty keepalive value should be rejected");
        assert!(
            err.contains("empty argument"),
            "empty keepalive rejected with unexpected error: {err}"
        );
    }

    #[test]
    fn validate_request_rejects_unknown_trailing_token_after_allowed_ips() {
        // The keepalive arm is exact, not a prefix match: an unreviewed tail
        // attached to the same peer-configure shape stays default-denied.
        let err = validate_request(
            PrivilegedCommandProgram::Wg,
            &[
                "set",
                "rustynet0",
                "peer",
                "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
                "endpoint",
                "198.51.100.7:51820",
                "allowed-ips",
                "100.64.0.7/32",
                "preshared-key",
                "/etc/rustynet/psk",
            ],
        )
        .expect_err("unreviewed trailing wg tokens should be rejected");
        assert!(err.contains("unsupported wg argument schema"));
    }

    /// Drives the REAL command backend through the REAL allowlist.
    ///
    /// The defect this pins was a coupling failure, not a logic error in either
    /// half: the backend appended `persistent-keepalive <n>` while the allowlist
    /// had no arm for it, and each side's own tests passed. Only a test that
    /// runs one against the other can catch that, so this runner validates every
    /// argv the backend emits instead of recording it.
    use rustynet_backend_api::BackendError;
    use rustynet_backend_wireguard::{
        LinuxWireguardBackend, WireguardCommandOutput, WireguardCommandRunner,
    };

    /// Rejections are recorded through a shared handle because the backend owns
    /// its runner and exposes no accessor.
    type RejectedArgv = std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<String>, String)>>>;

    #[derive(Default)]
    struct AllowlistValidatingRunner {
        rejected: RejectedArgv,
    }

    impl WireguardCommandRunner for AllowlistValidatingRunner {
        fn run(&mut self, program: &str, args: &[String]) -> Result<(), BackendError> {
            let _ = self.run_capture(program, args)?;
            Ok(())
        }

        fn run_capture(
            &mut self,
            program: &str,
            args: &[String],
        ) -> Result<WireguardCommandOutput, BackendError> {
            // Mirrors `PrivilegedHelperWireguardRunner`'s program mapping and
            // its validate-before-socket ordering, minus the socket.
            let helper_program = match program {
                "ip" => PrivilegedCommandProgram::Ip,
                "wg" => PrivilegedCommandProgram::Wg,
                "ifconfig" => PrivilegedCommandProgram::Ifconfig,
                "route" => PrivilegedCommandProgram::Route,
                "wireguard-go" => PrivilegedCommandProgram::WireguardGo,
                "terminate-wireguard-go" => PrivilegedCommandProgram::TerminateWireguardGo,
                other => {
                    return Err(BackendError::invalid_input(format!(
                        "unexpected program {other}"
                    )));
                }
            };
            let arg_refs = args.iter().map(String::as_str).collect::<Vec<_>>();
            if let Err(err) = validate_request(helper_program, &arg_refs) {
                self.rejected
                    .lock()
                    .expect("rejection log should not be poisoned")
                    .push((program.to_owned(), args.to_vec(), err.clone()));
                return Err(BackendError::internal(err));
            }
            Ok(WireguardCommandOutput {
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn allowlist_accepts_every_argv_the_linux_backend_emits_with_keepalive_enabled() {
        use rustynet_backend_api::{
            NodeId, PeerConfig, RuntimeContext, SocketEndpoint, TunnelBackend,
        };

        let rejected: RejectedArgv = RejectedArgv::default();
        let mut backend = LinuxWireguardBackend::new(
            AllowlistValidatingRunner {
                rejected: std::sync::Arc::clone(&rejected),
            },
            "rustynet0",
            "/etc/rustynet/wg.key",
            51820,
        )
        .expect("backend should construct");
        backend
            .start(RuntimeContext {
                local_node: NodeId::new("local-node").expect("valid node id"),
                interface_name: "rustynet0".to_owned(),
                mesh_cidr: "100.64.0.1/32".to_owned(),
                local_cidr: "100.64.0.1/32".to_owned(),
            })
            .expect("start argv should be allowlisted");

        let node_id = NodeId::new("peer-a").expect("valid node id");
        let endpoint = SocketEndpoint {
            addr: "203.0.113.10".parse().expect("valid ip"),
            port: 51820,
        };
        // FIS-0015 switched ON: this is the case that fails without the
        // persistent-keepalive arm.
        backend
            .configure_peer(PeerConfig {
                node_id: node_id.clone(),
                endpoint,
                public_key: [7; 32],
                allowed_ips: vec!["100.64.1.0/24".to_owned()],
                persistent_keepalive_secs: Some(25),
                preshared_key: None,
            })
            .expect("keepalive-enabled peer configure argv should be allowlisted");

        // Traversal promoting the peer to a direct address — the endpoint-only
        // shape, which carries no `allowed-ips` tail.
        backend
            .update_peer_endpoint(
                &node_id,
                SocketEndpoint {
                    addr: "198.51.100.7".parse().expect("valid ip"),
                    port: 51820,
                },
            )
            .expect("endpoint-only update argv should be allowlisted");

        backend
            .remove_peer(&node_id)
            .expect("peer removal argv should be allowlisted");

        let rejected = rejected
            .lock()
            .expect("rejection log should not be poisoned");
        assert!(
            rejected.is_empty(),
            "backend emitted argv the allowlist denies: {rejected:?}"
        );
    }

    #[test]
    fn validate_request_accepts_endpoint_only_peer_update_schema() {
        // `update_peer_endpoint`'s shape, emitted when NAT traversal promotes a
        // peer to a direct address.
        validate_request(
            PrivilegedCommandProgram::Wg,
            &[
                "set",
                "rustynet0",
                "peer",
                "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
                "endpoint",
                "198.51.100.7:51820",
            ],
        )
        .expect("endpoint-only peer update schema should be accepted");
    }

    #[test]
    fn validate_request_rejects_endpoint_only_peer_update_with_bad_endpoint() {
        for endpoint in ["198.51.100.7", "198.51.100.7:0", "198.51.100.7:51820; id"] {
            let err = validate_request(
                PrivilegedCommandProgram::Wg,
                &[
                    "set",
                    "rustynet0",
                    "peer",
                    "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
                    "endpoint",
                    endpoint,
                ],
            )
            .expect_err("malformed endpoint should be rejected");
            assert!(
                err.contains("unsupported wg argument schema"),
                "endpoint {endpoint:?} rejected with unexpected error: {err}"
            );
        }
    }

    #[test]
    fn validate_request_accepts_known_nft_list_table_schema() {
        validate_request(
            PrivilegedCommandProgram::Nft,
            &["list", "table", "inet", "rustynet_g1"],
        )
        .expect("known nft list table schema should be accepted");
    }

    #[test]
    fn validate_request_accepts_management_ssh_fail_closed_rule_schema() {
        validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "killswitch",
                "ip",
                "daddr",
                "192.168.18.0/24",
                "tcp",
                "dport",
                "22",
                "accept",
            ],
        )
        .expect("management ssh fail-closed rule schema should be accepted");
    }

    #[test]
    fn validate_request_accepts_traversal_bootstrap_allow_rule_schema() {
        validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "killswitch",
                "oifname",
                "enp0s1",
                "ip",
                "daddr",
                "203.0.113.10",
                "udp",
                "dport",
                "3478",
                "accept",
                "comment",
                "rustynet_traversal_bootstrap",
            ],
        )
        .expect("traversal bootstrap allow rule schema should be accepted");
    }

    #[test]
    fn validate_request_accepts_wireguard_listen_port_egress_allow_rule() {
        // AQ-70/F3: the scoped emitter shape (`meta nfproto ipv4`) is the
        // accepted form; the unscoped legacy shape is refused below.
        validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "killswitch",
                "oifname",
                "enp0s1",
                "meta",
                "nfproto",
                "ipv4",
                "udp",
                "dport",
                "51820",
                "accept",
            ],
        )
        .expect("wireguard listen port egress allow rule schema should be accepted");
        validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "killswitch",
                "oifname",
                "enp0s1",
                "meta",
                "nfproto",
                "ipv4",
                "udp",
                "sport",
                "51820",
                "accept",
            ],
        )
        .expect("wireguard source port egress allow rule schema should be accepted");
        let err = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "killswitch",
                "oifname",
                "enp0s1",
                "udp",
                "dport",
                "51820",
                "accept",
            ],
        )
        .expect_err("unscoped wireguard port allow should be refused");
        assert!(err.contains("unsupported nft add rule argument schema"));
    }

    #[test]
    fn validate_request_rejects_wireguard_listen_port_rule_with_non_port() {
        let err = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "killswitch",
                "oifname",
                "enp0s1",
                "meta",
                "nfproto",
                "ipv4",
                "udp",
                "dport",
                "notaport",
                "accept",
            ],
        )
        .expect_err("non-numeric port in wg listen rule must be rejected");
        assert!(err.contains("unsupported nft add rule argument schema"));
    }

    /// The nft refusal must NAME the rejected argv, and `wg` must NOT.
    ///
    /// Both halves are the point. Without the argv, a refusal says only that the
    /// privileged boundary held — which left a real `entry`-role rule shape
    /// diagnosable only by reading daemon source and guessing (QH-45). But `wg`
    /// argv can carry a private key, so the same disclosure there would be a
    /// secrets leak out of the most sensitive surface in the daemon. The
    /// The entry/relay hairpin forward rule is accepted, and near-misses are not.
    ///
    /// The accepted shape is the exact argv the helper refused in QH-45, which
    /// stopped fedora's daemon and made live_two_hop_validation unrunnable. It
    /// grants no authority the sibling arm did not already grant — `counter` is a
    /// pure statement affecting neither match nor verdict — so the negative cases
    /// below are what prove the arm is narrow rather than a loosening: an
    /// unowned table, a malformed interface name, and `counter` without a verdict
    /// The NAT half of the same hairpin, and its near-misses.
    ///
    /// Allowlisting only the `forward` counter arm did not fix QH-45: both
    /// emitters are gated by the same flag, so the run merely died one step later
    /// in NAT apply instead of firewall apply. A fix that moves an error string
    /// is not a fix, and this test is what would have caught that.
    #[test]
    fn postrouting_counter_masquerade_is_allowed_only_as_a_hairpin() {
        validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "ip",
                "rustynet_nat_g2",
                "postrouting",
                "iifname",
                "rustynet0",
                "oifname",
                "rustynet0",
                "counter",
                "masquerade",
            ],
        )
        .expect("the entry/relay NAT hairpin must be accepted");

        let cross_iface = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "ip",
                "rustynet_nat_g2",
                "postrouting",
                "iifname",
                "rustynet0",
                "oifname",
                "eth0",
                "counter",
                "masquerade",
            ],
        )
        .expect_err("this arm is hairpin-only; differing interfaces must not match it");
        assert!(cross_iface.contains("unsupported nft add rule argument schema"));

        let unowned = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "ip",
                "not_ours",
                "postrouting",
                "iifname",
                "rustynet0",
                "oifname",
                "rustynet0",
                "counter",
                "masquerade",
            ],
        )
        .expect_err("a table we do not own must still be refused");
        assert!(unowned.contains("unsupported nft add rule argument schema"));

        let wildcard = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "ip",
                "rustynet_nat_g2",
                "postrouting",
                "iifname",
                "*",
                "oifname",
                "*",
                "counter",
                "masquerade",
            ],
        )
        .expect_err("an nft wildcard interface must never be accepted");
        assert!(wildcard.contains("unsupported nft add rule argument schema"));
    }

    /// must all still be refused.
    #[test]
    fn forward_counter_accept_is_allowed_only_in_its_exact_narrow_shape() {
        validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g2",
                "forward",
                "iifname",
                "rustynet0",
                "oifname",
                "rustynet0",
                "counter",
                "accept",
            ],
        )
        .expect("the entry/relay hairpin forward rule must be accepted");

        let unowned = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "not_ours",
                "forward",
                "iifname",
                "rustynet0",
                "oifname",
                "rustynet0",
                "counter",
                "accept",
            ],
        )
        .expect_err("a table we do not own must still be refused");
        assert!(unowned.contains("unsupported nft add rule argument schema"));

        let bad_iface = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g2",
                "forward",
                "iifname",
                "rustynet0; rm -rf /",
                "oifname",
                "rustynet0",
                "counter",
                "accept",
            ],
        )
        .expect_err("a malformed interface name must still be refused");
        assert!(bad_iface.contains("unsupported nft add rule argument schema"));

        let no_verdict = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g2",
                "forward",
                "iifname",
                "rustynet0",
                "oifname",
                "rustynet0",
                "counter",
            ],
        )
        .expect_err("counter without a verdict must still be refused");
        assert!(no_verdict.contains("unsupported nft add rule argument schema"));

        let drop_swapped = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g2",
                "forward",
                "iifname",
                "rustynet0",
                "oifname",
                "rustynet0",
                "counter",
                "masquerade",
            ],
        )
        .expect_err("a different verdict must not ride in on this arm");
        assert!(drop_swapped.contains("unsupported nft add rule argument schema"));
    }

    /// asymmetry is deliberate and this test is what keeps it.
    #[test]
    fn nft_refusal_names_the_argv_and_wg_refusal_never_does() {
        let nft_err = validate_request(
            PrivilegedCommandProgram::Nft,
            &["add", "rule", "inet", "bogus_table", "some_chain"],
        )
        .expect_err("an unknown nft rule shape must be refused");
        assert!(
            nft_err.contains("bogus_table") && nft_err.contains("some_chain"),
            "the nft refusal must name what was rejected so it can be diagnosed; got: {nft_err}"
        );

        let secret = "SECRETKEYMATERIAL0000000000000000000000000000";
        let wg_err = validate_request(
            PrivilegedCommandProgram::Wg,
            &["set", "wg0", "private-key", secret],
        )
        .expect_err("an unknown wg shape must be refused");
        assert!(
            !wg_err.contains(secret),
            "a wg refusal must never echo its arguments; got: {wg_err}"
        );
    }

    #[test]
    fn validate_request_rejects_traversal_bootstrap_allow_rule_with_cidr() {
        let err = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "killswitch",
                "oifname",
                "enp0s1",
                "ip",
                "daddr",
                "203.0.113.0/24",
                "udp",
                "dport",
                "3478",
                "accept",
                "comment",
                "rustynet_traversal_bootstrap",
            ],
        )
        .expect_err("cidr traversal bootstrap rule schema should be rejected");
        assert!(err.contains("unsupported nft add rule argument schema"));
    }

    #[test]
    fn validate_request_rejects_unknown_nft_rule_schema() {
        let err = validate_request(
            PrivilegedCommandProgram::Nft,
            &[
                "add",
                "rule",
                "inet",
                "rustynet_g1",
                "killswitch",
                "meta",
                "mark",
                "0x1",
                "accept",
            ],
        )
        .expect_err("unknown nft rule schema should be rejected");
        assert!(err.contains("unsupported nft add rule argument schema"));
    }

    #[test]
    fn validate_request_rejects_too_many_arguments() {
        let args = vec!["x"; MAX_ARGS + 1];
        let err = validate_request(PrivilegedCommandProgram::Ip, args.as_slice())
            .expect_err("argument-count overflow must be rejected");
        assert!(err.contains("too many arguments"));
    }

    #[test]
    fn validate_request_rejects_argument_over_max_bytes() {
        let oversized = "a".repeat(MAX_ARG_BYTES + 1);
        let args = vec![oversized.as_str()];
        let err = validate_request(PrivilegedCommandProgram::Ip, args.as_slice())
            .expect_err("oversized argument must be rejected");
        assert!(err.contains("argument too long"));
    }

    // ---- response deliverability: every response the helper can construct
    // MUST fit one frame. The exec side truncates captured streams and the
    // argv-naming nft refusal embeds request-controlled text; if either
    // exceeds what encode_helper_response accepts, write_response fails, the
    // server silently drops the connection (`let _ = write_response`), and the
    // daemon misreads the EOF as "truncated frame header" -- annotated as its
    // own I/O timeout. A command that RAN would then be reported as failed.

    #[test]
    fn success_response_from_full_budget_exec_output_is_always_deliverable() {
        // Exercises the PRODUCTION construction site
        // success_response_from_exec_output with raw subprocess streams at the
        // MAX_OUTPUT_BYTES capture bound; both fields populated at the cap is
        // the wire-cost worst case.
        let huge = vec![b'x'; super::MAX_OUTPUT_BYTES];
        let response = super::success_response_from_exec_output(0, &huge, &huge);
        let stdout = response
            .stdout
            .as_deref()
            .expect("success stdout populated");
        assert_eq!(stdout.len(), super::RESPONSE_FIELD_BUDGET_BYTES + 14);
        let encoded = super::encode_helper_response(&response)
            .expect("an exec-side-truncated success response must always encode");
        assert!(
            encoded.len() <= MAX_MESSAGE_BYTES,
            "encoded response {} exceeds one frame ({MAX_MESSAGE_BYTES})",
            encoded.len()
        );
    }

    #[test]
    fn invalid_utf8_exec_output_cannot_break_response_deliverability() {
        // Subprocess streams are raw bytes. String::from_utf8_lossy replaces
        // EACH isolated ill-formed byte with one 3-byte U+FFFD, so lossy
        // conversion can EXPAND the captured bytes up to 3x -- the pre-marker
        // byte clamp only bounds what goes IN, so the POST-conversion length
        // must be re-bounded too or the field blows past both the encoder's
        // per-field cap and the frame.
        let binary_noise = vec![0x80u8; super::MAX_OUTPUT_BYTES];
        let response = super::success_response_from_exec_output(0, &binary_noise, &binary_noise);
        let encoded = super::encode_helper_response(&response)
            .expect("an invalid-UTF-8-truncated success response must always encode");
        assert!(encoded.len() <= MAX_MESSAGE_BYTES);
    }

    #[test]
    fn short_invalid_utf8_output_cannot_break_response_deliverability() {
        // Output SHORTER than the budget used to take truncate_lossy's
        // no-marker branch -- which applied NO cap at all -- so a sub-budget
        // run of ill-formed bytes still expanded up to 3x; it must stay
        // deliverable through the production construction site.
        let binary_noise = vec![0x80u8; super::RESPONSE_FIELD_BUDGET_BYTES - 171];
        let response = super::success_response_from_exec_output(0, &binary_noise, &[]);
        let encoded = super::encode_helper_response(&response)
            .expect("a short-invalid-UTF-8 success response must always encode");
        assert!(encoded.len() <= MAX_MESSAGE_BYTES);
    }

    #[test]
    fn multibyte_boundary_split_cannot_break_response_deliverability() {
        // Purely VALID UTF-8 cut mid-codepoint: the orphaned lead byte becomes
        // a 3-byte U+FFFD replacing 1 byte (+2), so the naive budget+marker
        // bound is exceeded by 2 per field and two populated fields overflow
        // the FRAME (16387 > 16384) while each field still passes its own cap.
        let mut multibyte = vec![b'a'; super::RESPONSE_FIELD_BUDGET_BYTES - 1];
        multibyte.extend_from_slice("😀".as_bytes());
        multibyte.extend_from_slice(&[b'a'; 100]);
        let response = super::success_response_from_exec_output(0, &multibyte, &multibyte);
        let encoded = super::encode_helper_response(&response)
            .expect("a boundary-split success response must always encode");
        assert!(
            encoded.len() <= MAX_MESSAGE_BYTES,
            "encoded response {} exceeds one frame ({MAX_MESSAGE_BYTES})",
            encoded.len()
        );
    }

    #[test]
    fn builtin_pf_load_failure_message_is_always_deliverable() {
        // The macOS pf-load builtin reports a failing `pfctl` as
        // HelperResponse::error over the helper IPC channel. A verbosely
        // failing pfctl used to be clamped only at MAX_OUTPUT_BYTES, so the
        // error field could exceed the codec's per-field cap and the helper
        // would drop the connection silently. The failure message must be
        // bounded at the RESPONSE_FIELD_BUDGET_BYTES deliverability budget
        // through its production construction site.
        let verbose_stderr = vec![0x80u8; super::MAX_OUTPUT_BYTES];
        let err = super::pfctl_failure_message(
            &[
                "-n",
                "-a",
                "com.rustynet/dns",
                "-f",
                "/var/rustynet/pf/rules.conf",
            ],
            Some(1),
            &verbose_stderr,
        );
        // stderr contributes at most budget + marker; the fixed pfctl prefix
        // adds well under 200 bytes.
        assert!(err.len() <= super::RESPONSE_FIELD_BUDGET_BYTES + 14 + 200);
        let response = HelperResponse::error(err);
        let encoded = super::encode_helper_response(&response)
            .expect("a pf-load failure response must always encode");
        assert!(encoded.len() <= MAX_MESSAGE_BYTES);
    }

    #[test]
    fn firewalld_posture_success_message_is_always_deliverable() {
        // The linux-firewalld-zone builtin reports the effective default zone
        // it read over D-Bus as `default_zone=<zone>` inside the posture stdout
        // that travels back as HelperResponse::success. That zone comes from a
        // `busctl --json=short` reply, so it is externally derived and was NOT
        // bounded at extraction; a long enough reply produced a success field
        // the codec refuses to encode and the helper dropped the connection
        // silently. The response must be bounded at the
        // RESPONSE_FIELD_BUDGET_BYTES deliverability budget through its
        // production construction site.
        let hostile_zone = "Z".repeat(super::MAX_OUTPUT_BYTES);
        let mut payload = String::from("{\"type\":\"s\",\"data\":[\"");
        payload.push_str(&hostile_zone);
        payload.push_str("\"]}");
        let zone = super::extract_busctl_string(&payload)
            .expect("a hostile busctl reply still yields a zone string");
        assert_eq!(zone.len(), super::MAX_OUTPUT_BYTES);
        // Exactly what execute_linux_firewalld_zone emits on its success path.
        let output = PrivilegedCommandOutput {
            status: 0,
            stdout: crate::linux_firewalld_zone::FirewalldPosture {
                presence: crate::linux_firewalld_zone::FirewalldPresence::Running,
                default_zone: Some(zone),
                interface_bound: Some(false),
            }
            .encode(),
            stderr: String::new(),
        };
        let response = super::builtin_success_response(output);
        let encoded = super::encode_helper_response(&response)
            .expect("a firewalld posture response must always encode");
        assert!(encoded.len() <= MAX_MESSAGE_BYTES);
    }

    #[test]
    fn builtin_success_construction_stays_centralized_in_the_clamp_seam() {
        // The deliverability pin above exercises `builtin_success_response` in
        // isolation, so it stays green even if the production dispatch reverts
        // to constructing `HelperResponse::success` inline with unclamped
        // builtin output — the exact H2 regression this seam exists to close.
        // A naive revert is caught by dead_code (the fn would lose its only
        // non-test caller), but deleting the fn AND inlining the construction
        // escapes every behavioral test silently.
        //
        // This file interleaves production code with cfg-gated helpers before
        // one large `mod tests`, so no textual "production section" split is
        // reliable: an earlier revision split on a token that only matched its
        // own source string and silently audited half of the test module,
        // false-failing on any test-side mention. Audit the WHOLE file instead,
        // with an explicit census of every allowed occurrence:
        //   1 — the seam body's clamped construction (pinned positionally below)
        //   1 — helper_frame_round_trips_request_and_response's construction
        // Any NEW occurrence, production or test, shifts the census and fails
        // here, forcing a conscious review. The census is text-based, so even
        // a comment naming the constructor trips it; that over-trigger is the
        // accepted cost of a tripwire that formatting cannot fool. Both needles
        // are assembled from fragments so this audit's own source never
        // contains them verbatim and cannot count itself.
        let source = include_str!("privileged_helper.rs");
        let census_needle = ["HelperResponse", "::success("].concat();
        let prod_site = ["HelperResponse", "::success(status, stdout, stderr)"].concat();
        assert_eq!(
            source.matches(census_needle.as_str()).count(),
            2,
            "unexpected HelperResponse::success occurrence — review it and update \
             this audit's census deliberately; an unreviewed construction outside \
             the clamp seam reintroduces the unbounded-builtin-output \
             drop-the-connection bug"
        );
        let seam = "fn success_response_from_exec_output";
        let seam_start = source
            .find(seam)
            .unwrap_or_else(|| panic!("{seam} must exist"));
        assert_eq!(
            source.matches(prod_site.as_str()).count(),
            1,
            "the seam must construct HelperResponse::success exactly once, with \
             the raw (status, stdout, stderr) arguments, so every exec-side and \
             builtin response is clamped to the deliverability budget"
        );
        let prod_at = source
            .find(prod_site.as_str())
            .expect("count 1 implies a match");
        let truncate_at = source
            .find("fn truncate_lossy")
            .unwrap_or_else(|| panic!("fn truncate_lossy must follow the seam"));
        assert!(
            prod_at > seam_start && prod_at < truncate_at,
            "the single HelperResponse::success construction must sit inside \
             success_response_from_exec_output, between its signature and \
             truncate_lossy, so every caller is clamped"
        );
        // This needle is assembled from fragments like the censuses above: a
        // verbatim literal here would appear in its own include_str!'d source
        // and make contains() self-satisfying — proven vacuous by mutation
        // (rerouting the arm away from builtin_success_response stayed green).
        let arm_routing = ["Ok(output) => ", "builtin_success_response", "(output),"].concat();
        assert!(
            source.contains(arm_routing.as_str()),
            "the builtin dispatch arm must route through builtin_success_response; \
             reverting it to inline construction bypasses the deliverability clamp"
        );
        // The constructor census above only counts explicit success-call
        // spellings. A
        // struct-literal construction (`HelperResponse { ok, status, .. }` with
        // the ok flag hardcoded to true) or a `Self { .. }` inside any other fn
        // builds an unclamped success response while every count stays green —
        // the exact H2 regression through a different spelling. The ONLY
        // allowed success-state field assignment is inside the `success`
        // constructor itself (the `error` constructor and the decoder use the
        // false/shorthand forms).
        let ok_true = ["ok: ", "true,"].concat();
        assert_eq!(
            source.matches(ok_true.as_str()).count(),
            1,
            "HelperResponse success-state construction must stay centralized in \
             the `success` constructor; an inline success-state literal elsewhere \
             builds responses that skipped the deliverability clamp"
        );
        // The exact-spelling census above counts only the spaced,
        // comma-terminated spaced-literal form. Three more spellings build
        // unclamped success responses right past it: a compact literal with
        // the space removed, a LAST-FIELD literal with no trailing comma, and
        // a post-construction field assignment that flips an error response's
        // flag without ever spelling the literal (proven by mutation).
        // Normalize whitespace away and pin both remaining shapes; both
        // needles are assembled at runtime so this comment never matches.
        let compact_flag = ["ok:", "true"].concat();
        let compact_assign = ["ok=", "true"].concat();
        let compact: String = source.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(
            compact.matches(compact_flag.as_str()).count(),
            1,
            "HelperResponse success-state construction must stay centralized \
             in the `success` constructor under ANY spacing or comma placement"
        );
        assert!(
            !compact.contains(compact_assign.as_str()),
            "a post-construction assignment flipping the response flag builds \
             an unclamped success response without spelling the literal; \
             success state may only be produced inside the constructor"
        );
        // The whitespace-normalized censuses above still judge RAW source
        // text, so they are blind to two whole families (proven green by
        // mutation): an ok field initialized with any NON-literal expression
        // (a bool-from helper call, a const alias, a tautological comparison),
        // and compound / non-literal flag assignments (OR / AND / XOR into
        // the field, negation assignments). The needles below therefore judge
        // COMMENT- AND LITERAL-STRIPPED, whitespace-normalized source: exactly
        // THREE colon-suffixed ok sites may exist — the field declaration
        // (type position), the error constructor (false), and the success
        // constructor (true) — so ANY fourth construction site fails
        // regardless of its value spelling; no dot-prefixed flag assignment
        // may exist; and a local named ok may be bound only by the sanctioned
        // wire decoder (the one site that feeds the shorthand construction).
        // String-literal stripping also removes these needles' own spellings
        // from what is scanned, so none of them can self-match. NOTE: this
        // comment deliberately spells no needle verbatim — the raw-text
        // censuses above still read comments, so an adjacent mention here
        // would inflate their counts.
        fn strip_comments_and_string_literals(src: &str) -> String {
            let chars: Vec<char> = src.chars().collect();
            let mut out = String::with_capacity(src.len());
            let mut i = 0usize;
            while i < chars.len() {
                let c = chars[i];
                if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                } else if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 2;
                    while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                        i += 1;
                    }
                    i = (i + 2).min(chars.len());
                } else if c == '"' {
                    i += 1;
                    while i < chars.len() && chars[i] != '"' {
                        if chars[i] == '\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                    i += 1;
                } else if c == '\'' && i + 2 < chars.len() && chars[i + 2] == '\'' {
                    i += 3;
                } else if c == '\'' && i + 3 < chars.len() && chars[i + 1] == '\\' {
                    i += 4;
                } else {
                    out.push(c);
                    i += 1;
                }
            }
            out
        }
        let stripped = strip_comments_and_string_literals(source);
        let sc: String = stripped.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(
            sc.matches(["ok", ":"].concat().as_str()).count(),
            3,
            "exactly three ok: sites may exist (field declaration, error \
             constructor, success constructor); a fourth builds success state \
             outside the constructors under ANY expression spelling"
        );
        for (needle, why) in [
            (
                ["ok:", "bool"].concat(),
                "the HelperResponse struct field declaration",
            ),
            (["ok:", "false"].concat(), "the `error` constructor"),
            (["ok:", "true"].concat(), "the `success` constructor"),
        ] {
            assert_eq!(
                sc.matches(needle.as_str()).count(),
                1,
                "`{needle}` must appear exactly once — {why}; anything else \
                 produces response state outside the pinned constructors"
            );
        }
        for banned_assign in [".ok=", ".ok|=", ".ok&=", ".ok^="] {
            assert!(
                !sc.contains(banned_assign),
                "a post-construction flag assignment ({banned_assign}) flips an \
                 error response into an unclamped success without ever spelling \
                 the constructor literal"
            );
        }
        let let_ok = ["letok", "="].concat();
        let decode_site = ["letok=decode_bool("].concat();
        assert_eq!(
            sc.matches(let_ok.as_str()).count(),
            1,
            "a second local named ok bound from arbitrary state reintroduces \
             shorthand construction with attacker-controlled success flags"
        );
        assert_eq!(
            sc.matches(let_ok.as_str()).count(),
            sc.matches(decode_site.as_str()).count(),
            "the single `let ok =` binding must remain the wire decoder's \
             (`decode_bool`) binding feeding the shorthand construction"
        );
    }

    #[test]
    fn nft_schema_refusal_embedding_a_max_size_argv_still_encodes() {
        // The refusal NAMES the rejected argv (`args.join(" ")`). At
        // MAX_ARGS x MAX_ARG_BYTES the joined text alone (~32KB) exceeds both
        // the encoder's per-field cap and one frame, so the error response
        // could never be delivered.
        let mut args: Vec<&str> = vec!["add", "rule", "inet", "rustynet_g1", "killswitch"];
        while args.len() < MAX_ARGS {
            args.push("x");
        }
        let padded: Vec<String> = args
            .iter()
            .enumerate()
            .map(|(idx, a)| {
                if idx < 5 {
                    (*a).to_owned()
                } else {
                    format!("{a:<250}")
                }
            })
            .collect();
        let refs: Vec<&str> = padded.iter().map(String::as_str).collect();
        let err = validate_request(PrivilegedCommandProgram::Nft, &refs)
            .expect_err("an unreviewed nft shape must still be refused");
        let response = HelperResponse::error(err);
        let encoded = super::encode_helper_response(&response)
            .expect("a validation-refusal error response must always encode");
        assert!(encoded.len() <= MAX_MESSAGE_BYTES);
    }

    #[test]
    fn write_response_delivers_a_maximum_budget_success_end_to_end() {
        let (mut server_stream, mut client_stream) =
            UnixStream::pair().expect("unix stream pair should be created");
        server_stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("server write timeout should be set");
        client_stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("client read timeout should be set");

        let huge = vec![b'y'; super::MAX_OUTPUT_BYTES];
        let response = super::success_response_from_exec_output(0, &huge, &[]);
        let expected_stdout = response.stdout.clone().expect("success stdout populated");

        let server = std::thread::spawn(move || {
            write_response(&mut server_stream, response).expect("response must be writable")
        });
        let decoded = read_response_frame(&mut client_stream).expect("response frame must decode");
        server.join().expect("server thread should join cleanly");
        assert_eq!(decoded.status, Some(0));
        assert_eq!(decoded.stdout.as_deref(), Some(expected_stdout.as_str()));
    }

    #[test]
    fn fuzzgate_read_request_rejects_oversized_payload() {
        let (mut server_stream, mut client_stream) =
            UnixStream::pair().expect("unix stream pair should be created");
        server_stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("read timeout should be set");

        let mut frame = Vec::new();
        frame.extend_from_slice(&HELPER_FRAME_MAGIC);
        frame.push(HELPER_FRAME_VERSION);
        frame.push(HELPER_FRAME_TYPE_REQUEST);
        frame.extend_from_slice(&((MAX_MESSAGE_BYTES + 1) as u32).to_be_bytes());
        let writer = std::thread::spawn(move || {
            write_frame_and_close(&mut client_stream, &frame);
        });

        let err = read_request(&mut server_stream)
            .expect_err("oversized privileged helper request must be rejected");
        writer.join().expect("writer thread should complete");
        assert!(err.contains("frame payload exceeds maximum size"));
    }

    #[test]
    fn validate_request_accepts_macos_endpoint_route_get_schema() {
        // Regression coverage for the live-lab-verified full-tunnel
        // blackhole: the macOS WireGuard backend probes `route -n get
        // -inet|-inet6 <endpoint>` to decide whether a peer underlay
        // endpoint needs a /32 bypass before the split-default halves are
        // installed. When the helper rejected this schema, the probe's
        // error arm classified every endpoint as on-link and no bypass was
        // ever installed.
        validate_request(
            PrivilegedCommandProgram::Route,
            &["-n", "get", "-inet", "192.168.64.4"],
        )
        .expect("ipv4 endpoint route get schema should be accepted");
        validate_request(
            PrivilegedCommandProgram::Route,
            &["-n", "get", "-inet6", "fd7a:115c:a1e0::1"],
        )
        .expect("ipv6 endpoint route get schema should be accepted");
    }

    #[test]
    fn validate_request_rejects_macos_endpoint_route_get_non_ip_target() {
        let err = validate_request(
            PrivilegedCommandProgram::Route,
            &["-n", "get", "-inet", "default;sudo"],
        )
        .expect_err("non-IP endpoint route get target must be rejected");
        assert!(err.contains("unsupported route argument schema"));
    }

    #[test]
    fn validate_request_accepts_the_bring_up_mtu_set_only_inside_the_audited_range() {
        // Regression coverage for the live-lab-verified enforce_baseline_runtime
        // failure: FIS-0027 Phase 2 (fef40bb) made the Linux WireGuard bring-up
        // run `ip link set mtu <SAFE_BRINGUP_TUNNEL_MTU> dev <iface>`, but the
        // schema was never added to validate_ip_args, so the helper rejected it
        // on every Linux host -> reconcile-failure cascade -> rustynet0 never
        // appeared -> the managed-DNS unit's 20s wait timed out.

        // The exact schema linux_command.rs sends must be accepted.
        validate_request(
            PrivilegedCommandProgram::Ip,
            &["link", "set", "mtu", "1420", "dev", "rustynet0"],
        )
        .expect("the bring-up MTU-set schema linux_command sends must be accepted");

        // The bring-up value is now resolved per host (a NAT-traversed path can
        // ride a carrier with a smaller MTU than the 1500-byte underlay the
        // default assumes), so the entry is a bounded RANGE rather than an exact
        // literal. The bound is what keeps it a narrow capability grant instead
        // of a lazy `parse::<u16>().is_ok()`.

        // Above the ceiling must be REJECTED. The ceiling is the audited
        // default, so an override can only ever make the tunnel more
        // conservative -- never grant a larger MTU than before.
        for over in ["9999", "1421"] {
            let err = validate_request(
                PrivilegedCommandProgram::Ip,
                &["link", "set", "mtu", over, "dev", "rustynet0"],
            )
            .expect_err("an MTU above the audited bring-up ceiling must be rejected");
            assert!(err.contains("unsupported ip argument schema"));
        }

        // Below the floor must also be REJECTED, so a typo cannot cripple the
        // link to an unusable MTU.
        for under in ["576", "1199", "0"] {
            let err = validate_request(
                PrivilegedCommandProgram::Ip,
                &["link", "set", "mtu", under, "dev", "rustynet0"],
            )
            .expect_err("an MTU below the audited bring-up floor must be rejected");
            assert!(err.contains("unsupported ip argument schema"));
        }

        // A legitimate constrained-path value inside the range is accepted --
        // 1220 is what the measured 1280-byte cross-network path needs.
        validate_request(
            PrivilegedCommandProgram::Ip,
            &["link", "set", "mtu", "1220", "dev", "rustynet0"],
        )
        .expect("an in-range constrained-path MTU must be accepted");

        // Non-numeric junk must never reach `ip`.
        let err = validate_request(
            PrivilegedCommandProgram::Ip,
            &["link", "set", "mtu", "1420; rm -rf /", "dev", "rustynet0"],
        )
        .expect_err("a non-numeric MTU token must be rejected");
        assert!(err.contains("unsupported ip argument schema"));

        // A non-interface-name `dev` target must also be rejected.
        let err = validate_request(
            PrivilegedCommandProgram::Ip,
            &["link", "set", "mtu", "1420", "dev", "rustynet0;sudo"],
        )
        .expect_err("a non-interface-name dev target must be rejected");
        assert!(err.contains("unsupported ip argument schema"));
    }

    #[test]
    fn helper_frame_rejects_invalid_magic() {
        let (mut server_stream, mut client_stream) =
            UnixStream::pair().expect("unix stream pair should be created");
        server_stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("read timeout should be set");

        let payload = encode_helper_request(&HelperRequest {
            program: "ip".to_owned(),
            args: vec!["--version".to_owned()],
        })
        .expect("request payload should encode");
        let mut frame = helper_request_frame_bytes(&payload, HELPER_FRAME_VERSION);
        frame[..4].copy_from_slice(b"BAD!");
        write_frame_and_close(&mut client_stream, &frame);

        let err = read_request(&mut server_stream).expect_err("invalid magic must fail");
        assert!(err.contains("invalid frame magic"));
    }

    #[test]
    fn helper_frame_rejects_unknown_version() {
        let (mut server_stream, mut client_stream) =
            UnixStream::pair().expect("unix stream pair should be created");
        server_stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("read timeout should be set");

        let payload = encode_helper_request(&HelperRequest {
            program: "ip".to_owned(),
            args: vec!["--version".to_owned()],
        })
        .expect("request payload should encode");
        let frame = helper_request_frame_bytes(&payload, HELPER_FRAME_VERSION + 1);
        write_frame_and_close(&mut client_stream, &frame);

        let err = read_request(&mut server_stream).expect_err("unknown version must fail");
        assert!(err.contains("unsupported frame version"));
    }

    #[test]
    fn helper_frame_rejects_truncated_payload() {
        let (mut server_stream, mut client_stream) =
            UnixStream::pair().expect("unix stream pair should be created");
        server_stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("read timeout should be set");

        let mut frame = Vec::new();
        frame.extend_from_slice(&HELPER_FRAME_MAGIC);
        frame.push(HELPER_FRAME_VERSION);
        frame.push(HELPER_FRAME_TYPE_REQUEST);
        frame.extend_from_slice(&10u32.to_be_bytes());
        frame.extend_from_slice(b"short");
        write_frame_and_close(&mut client_stream, &frame);

        let err = read_request(&mut server_stream).expect_err("truncated payload must fail");
        assert!(err.contains("truncated frame payload"));
    }

    #[cfg(not(windows))]
    #[test]
    fn truncated_response_error_names_the_timeout_not_corruption() {
        // Regression pin for a live 2-core-guest failure: the daemon logged
        // `privileged helper response read failed: truncated frame header` in a
        // continuous loop, which reads as protocol corruption. On a
        // length-prefixed IPC an EOF mid-frame can only mean the peer went
        // away. The original annotation blamed the helper's own I/O timeout;
        // that mechanism was refuted by live measurement 2026-08-27 (the helper
        // answers every timeout with a well-formed error frame and stays
        // alive), so the text now names the two real zero-byte paths while
        // still pointing at the timeout knobs as a contributing factor.
        let annotated = super::annotate_helper_response_read_error(
            "privileged helper response read failed: truncated frame header".to_owned(),
        );
        assert!(
            annotated.contains("RUSTYNET_PRIVILEGED_HELPER_TIMEOUT_MS"),
            "a truncated response must name the timeout knob: {annotated}"
        );
        assert!(
            annotated.contains("not protocol corruption"),
            "a truncated response must steer the reader away from transport damage: {annotated}"
        );

        // A non-truncation read failure must be left exactly as-is, so this
        // cannot misattribute an unrelated I/O fault to the timeout.
        let untouched = "privileged helper response read failed: read frame header failed: \
             Connection reset by peer"
            .to_owned();
        assert_eq!(
            super::annotate_helper_response_read_error(untouched.clone()),
            untouched,
            "only truncation carries the timeout hint"
        );
    }

    #[test]
    fn helper_frame_rejects_trailing_payload_bytes() {
        let (mut server_stream, mut client_stream) =
            UnixStream::pair().expect("unix stream pair should be created");
        server_stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("read timeout should be set");

        let mut payload = encode_helper_request(&HelperRequest {
            program: "ip".to_owned(),
            args: vec!["--version".to_owned()],
        })
        .expect("request payload should encode");
        payload.push(0xff);
        let frame = helper_request_frame_bytes(&payload, HELPER_FRAME_VERSION);
        write_frame_and_close(&mut client_stream, &frame);

        let err = read_request(&mut server_stream).expect_err("trailing bytes must fail");
        assert!(err.contains("trailing bytes after helper payload"));
    }

    #[test]
    fn helper_frame_round_trips_request_and_response() {
        let (mut server_stream, mut client_stream) =
            UnixStream::pair().expect("unix stream pair should be created");
        server_stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("server read timeout should be set");
        server_stream
            .set_write_timeout(Some(Duration::from_secs(1)))
            .expect("server write timeout should be set");
        client_stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("client read timeout should be set");
        client_stream
            .set_write_timeout(Some(Duration::from_secs(1)))
            .expect("client write timeout should be set");

        let server = std::thread::spawn(move || {
            let request = read_request(&mut server_stream).expect("request should decode");
            assert_eq!(request.program, "ip");
            assert_eq!(request.args, vec!["--version".to_owned()]);
            write_response(
                &mut server_stream,
                HelperResponse::success(0, "ok".to_owned(), String::new()),
            )
            .expect("response should encode");
        });

        write_request_frame(
            &mut client_stream,
            &HelperRequest {
                program: "ip".to_owned(),
                args: vec!["--version".to_owned()],
            },
        )
        .expect("request should encode");
        let response = read_response_frame(&mut client_stream).expect("response should decode");
        assert!(response.ok);
        assert_eq!(response.status, Some(0));
        assert_eq!(response.stdout.as_deref(), Some("ok"));
        assert_eq!(response.stderr.as_deref(), Some(""));
        assert_eq!(response.error, None);

        server.join().expect("server thread should join cleanly");
    }

    #[test]
    fn fuzzgate_rejects_unknown_tokens_and_shell_metacharacters() {
        let unknown_program = handle_request(HelperRequest {
            program: "not-a-real-program".to_owned(),
            args: vec!["--version".to_owned()],
        });
        assert!(!unknown_program.ok);
        assert_eq!(unknown_program.status, None);
        assert!(unknown_program.error.is_some());
        assert!(
            unknown_program
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("unsupported privileged command program")
        );

        let shell_like_tokens = [
            "$(id)",
            "`id`",
            "a|b",
            "a;b",
            "a&&b",
            "a||b",
            "contains space",
            "$HOME",
            ">out",
            "<in",
        ];

        for token in shell_like_tokens {
            let ip_err = validate_request(
                PrivilegedCommandProgram::Ip,
                &["link", "set", "up", "dev", token],
            )
            .expect_err("ip schema should reject shell-like token");
            assert!(ip_err.contains("unsupported ip argument schema"));

            let wg_err = validate_request(
                PrivilegedCommandProgram::Wg,
                &["set", "rustynet0", "peer", token, "remove"],
            )
            .expect_err("wg schema should reject shell-like token");
            assert!(wg_err.contains("unsupported wg argument schema"));

            let pf_err = validate_request(
                PrivilegedCommandProgram::Pfctl,
                &["-a", token, "-s", "rules"],
            )
            .expect_err("pfctl schema should reject shell-like token");
            assert!(
                pf_err.contains("unsupported pfctl token")
                    || pf_err.contains("unsupported pfctl argument schema")
            );
        }
    }

    #[test]
    fn fuzzgate_malformed_inputs_never_panic() {
        let mut malformed_payloads = Vec::new();
        malformed_payloads.push(Vec::new());
        malformed_payloads.push(vec![0u8; 3]);
        malformed_payloads.push(helper_request_frame_bytes(
            b"\x00",
            HELPER_FRAME_VERSION + 1,
        ));
        malformed_payloads.push(helper_request_frame_bytes(b"\x00", HELPER_FRAME_VERSION));
        malformed_payloads.push({
            let mut frame = helper_request_frame_bytes(b"\x00", HELPER_FRAME_VERSION);
            frame[..4].copy_from_slice(b"BAD!");
            frame
        });
        malformed_payloads.push({
            let mut frame = Vec::new();
            frame.extend_from_slice(&HELPER_FRAME_MAGIC);
            frame.push(HELPER_FRAME_VERSION);
            frame.push(HELPER_FRAME_TYPE_REQUEST);
            frame.extend_from_slice(&10u32.to_be_bytes());
            frame.extend_from_slice(b"tiny");
            frame
        });
        malformed_payloads.push({
            let mut payload = encode_helper_request(&HelperRequest {
                program: "ip".to_owned(),
                args: vec!["link".to_owned()],
            })
            .expect("request payload should encode");
            payload.push(0x01);
            helper_request_frame_bytes(&payload, HELPER_FRAME_VERSION)
        });

        for payload in malformed_payloads {
            let (mut server_stream, mut client_stream) =
                UnixStream::pair().expect("unix stream pair should be created");
            server_stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("read timeout should be set");
            client_stream
                .write_all(&payload)
                .expect("malformed payload should be written");
            let _ = client_stream.shutdown(Shutdown::Write);

            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                read_request(&mut server_stream)
            }));
            assert!(
                outcome.is_ok(),
                "read_request panicked on malformed payload"
            );
        }

        let malformed_requests = vec![
            HelperRequest {
                program: String::new(),
                args: vec![],
            },
            HelperRequest {
                program: "not-real".to_owned(),
                args: vec!["--version".to_owned()],
            },
            HelperRequest {
                program: "ip".to_owned(),
                args: vec![],
            },
            HelperRequest {
                program: "ip".to_owned(),
                args: vec![
                    "route".to_owned(),
                    "replace".to_owned(),
                    "0.0.0.0/0".to_owned(),
                    "via".to_owned(),
                    "203.0.113.1".to_owned(),
                ],
            },
            HelperRequest {
                program: "nft".to_owned(),
                args: vec![
                    "list".to_owned(),
                    "table".to_owned(),
                    "inet".to_owned(),
                    "$(id)".to_owned(),
                ],
            },
            HelperRequest {
                program: "kill".to_owned(),
                args: vec!["-TERM".to_owned(), "1".to_owned()],
            },
        ];

        for request in malformed_requests {
            let outcome = std::panic::catch_unwind(|| handle_request(request.clone()));
            assert!(
                outcome.is_ok(),
                "handle_request panicked for malformed input"
            );
            let response = outcome.expect("panic already asserted absent");
            assert!(!response.ok);
            assert!(response.error.is_some());
        }
    }

    #[test]
    fn privileged_subprocess_times_out_and_is_killed() {
        if !Path::new("/bin/sh").exists() {
            return;
        }
        let err = run_privileged_subprocess(
            Path::new("/bin/sh"),
            &["-c".to_owned(), "sleep 1".to_owned()],
            Duration::from_millis(50),
        )
        .expect_err("sleeping subprocess should time out");
        assert!(err.contains("timed out after 50 ms"));
    }

    #[test]
    #[cfg(unix)]
    fn privileged_subprocess_drain_returns_despite_pipe_holding_grandchild() {
        if !Path::new("/bin/sh").exists() {
            return;
        }
        let unique = format!(
            "rnh-drain-pid-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let pid_path = std::env::temp_dir().join(unique);

        struct KillPidFileOnDrop(PathBuf);
        impl Drop for KillPidFileOnDrop {
            fn drop(&mut self) {
                if let Ok(pid) = std::fs::read_to_string(&self.0) {
                    let _ = std::process::Command::new("/bin/sh")
                        .arg("-c")
                        .arg(format!("kill -9 {} 2>/dev/null", pid.trim()))
                        .status();
                }
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _guard = KillPidFileOnDrop(pid_path.clone());

        // The child (sh) exits immediately; the backgrounded `sleep 30`
        // grandchild inherits stdout/stderr and keeps the pipes open, so a
        // plain wait-until-EOF blocks for the full 30 s (sweep-b01-09 F2).
        let script = format!("sleep 30 & echo $! > {}; exit 0", pid_path.display());
        let start = std::time::Instant::now();
        let output = run_privileged_subprocess(
            Path::new("/bin/sh"),
            &["-c".to_owned(), script],
            Duration::from_secs(10),
        )
        .expect("sh should exit immediately even with a pipe-holding grandchild");
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_secs(4),
            "drain must return at the 2 s deadline + slack, took {elapsed:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("...[truncated]"),
            "deadline-cut stream must be marked truncated: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[test]
    #[cfg(unix)]
    fn privileged_subprocess_caps_captured_output_streams() {
        if !Path::new("/bin/sh").exists() {
            return;
        }
        let unique = format!(
            "rnh-cap-pid-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let pid_path = std::env::temp_dir().join(unique);

        struct KillPidFileOnDrop(PathBuf);
        impl Drop for KillPidFileOnDrop {
            fn drop(&mut self) {
                if let Ok(pid) = std::fs::read_to_string(&self.0) {
                    let _ = std::process::Command::new("/bin/sh")
                        .arg("-c")
                        .arg(format!("kill -9 {} 2>/dev/null", pid.trim()))
                        .status();
                }
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _guard = KillPidFileOnDrop(pid_path.clone());

        // Backgrounded pipeline: `yes` feeds `head`, which writes 1 MiB +
        // 4096 bytes to the inherited stdout. The child (sh) has already
        // exited while more than the 1 MiB capture cap actually flows through
        // the pipe; `$!` is the pipeline's last member (head), killed by the
        // guard so nothing outlives the test.
        let total = 1024 * 1024 + 4096;
        let script = format!(
            "yes x | head -c {total} & echo $! > {}; exit 0",
            pid_path.display()
        );
        let start = std::time::Instant::now();
        let output = run_privileged_subprocess(
            Path::new("/bin/sh"),
            &["-c".to_owned(), script],
            Duration::from_secs(10),
        )
        .expect("sh should exit immediately after backgrounding the pipeline");
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_secs(4),
            "drain must not wait on the pipeline, took {elapsed:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("...[truncated]"),
            "cap-hit stream must be marked truncated"
        );
        // EXACT length: cap bytes (truncate to the cap, not cap + 1) plus the
        // fixed truncation marker. A tolerance here let a dropped
        // `captured.truncate(..)` (cap + 1 bytes + marker) pass.
        assert_eq!(
            output.stdout.len(),
            1024 * 1024 + "\n...[truncated]".len(),
            "captured stdout must be exactly the cap plus the marker"
        );
    }

    #[test]
    #[cfg(unix)]
    fn privileged_subprocess_child_env_omits_log_level_and_wg_names() {
        if !Path::new("/usr/bin/env").exists() {
            return;
        }
        let output =
            run_privileged_subprocess(Path::new("/usr/bin/env"), &[], Duration::from_secs(10))
                .expect("env should run");
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            assert!(
                !line.starts_with("LOG_LEVEL="),
                "LOG_LEVEL must not reach the privileged child env: {line}"
            );
            assert!(
                !line.starts_with("WG_"),
                "WG_* must not reach the privileged child env: {line}"
            );
        }
    }

    // Tie the literal used in the behavioral tests above to the production
    // constant; importing the constant itself would keep those tests from
    // compiling against the base tree as witnesses.
    const _: () = assert!(super::SUBPROCESS_DRAIN_CAP_BYTES == 1024 * 1024);

    #[test]
    #[cfg(unix)]
    fn privileged_env_name_scrubber_matches_log_level_and_wg_prefix_only() {
        let scrubbable =
            |name: &str| super::is_scrubbable_privileged_env_name(std::ffi::OsStr::new(name));
        assert!(scrubbable("LOG_LEVEL"));
        assert!(scrubbable("WG_FOO"));
        assert!(!scrubbable("WG"));
        assert!(!scrubbable("LOG_LEVELX"));
        assert!(!scrubbable("PATH"));
        assert!(!scrubbable("WGX_FOO"));
    }

    #[test]
    #[cfg(unix)]
    fn privileged_subprocess_scrub_marks_log_level_and_wg_names_for_removal() {
        let mut command = std::process::Command::new("/bin/true");
        super::scrub_privileged_child_environment(&mut command);
        let removed: Vec<std::ffi::OsString> = command
            .get_envs()
            .filter_map(|(name, value)| {
                if value.is_none() {
                    Some(name.to_os_string())
                } else {
                    None
                }
            })
            .collect();
        assert!(
            removed
                .iter()
                .any(|name| name == std::ffi::OsStr::new("LOG_LEVEL")),
            "scrub must env_remove LOG_LEVEL, got {removed:?}"
        );
        let inherited_wg: Vec<std::ffi::OsString> = std::env::vars_os()
            .map(|(name, _)| name)
            .filter(|name| name.as_encoded_bytes().starts_with(b"WG_"))
            .collect();
        for name in inherited_wg {
            assert!(
                removed.contains(&name),
                "inherited WG_* variable must be env_remove'd: {name:?}"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn validate_binary_ancestor_directories_rejects_relative_and_dotdot_paths() {
        let euid = nix::unistd::Uid::current().as_raw();
        for bad in ["bin/tool", "/usr/bin/../bin/tool", "/usr/./bin/tool"] {
            let err = validate_binary_ancestor_directories(Path::new(bad), euid, "test")
                .expect_err("non-canonical path must be rejected before any walk");
            assert!(err.contains("absolute canonical path"), "{bad}: {err}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn validate_binary_ancestor_directories_rejects_other_writable_only_ancestor_0757() {
        let (tool, root) = write_ancestor_tree("ow", 0o757);
        let euid = nix::unistd::Uid::current().as_raw();
        let offender = root.join("base");
        let err = validate_binary_ancestor_directories(&tool, euid, "test")
            .expect_err("other-writable ancestor must be rejected");
        assert!(
            err.contains(offender.to_str().expect("utf-8 temp path")),
            "error must name the offending ancestor: {err}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(unix)]
    fn privileged_subprocess_returns_small_output_intact_on_both_streams() {
        if !Path::new("/bin/sh").exists() {
            return;
        }
        let output = run_privileged_subprocess(
            Path::new("/bin/sh"),
            &["-c".to_owned(), "echo out; echo err >&2".to_owned()],
            Duration::from_secs(10),
        )
        .expect("sh should run");
        assert_eq!(output.stdout, b"out\n");
        assert_eq!(output.stderr, b"err\n");
        assert!(output.status.success());
    }

    #[test]
    #[cfg(unix)]
    fn privileged_subprocess_child_env_is_exactly_the_fixed_path() {
        if !Path::new("/usr/bin/env").exists() {
            return;
        }
        let output =
            run_privileged_subprocess(Path::new("/usr/bin/env"), &[], Duration::from_secs(10))
                .expect("env should run");
        // Independent of whatever the test runner exports: the child sees
        // PATH and nothing else.
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("PATH={}\n", super::PRIVILEGED_CHILD_PATH)
        );
    }

    #[test]
    fn validate_privileged_program_binary_calls_ancestor_walk_on_linux_with_root_uid() {
        // Source pin (same style as the clamp-seam census above): the Linux
        // call site is not reachable from an unprivileged unit test, so pin
        // its exact gated shape. Needles are assembled from fragments so this
        // test's own source never contains them verbatim.
        let source = include_str!("privileged_helper.rs");
        let call = [
            "validate_binary_ancestor",
            "_directories(&canonical, 0, label)?;",
        ]
        .concat();
        // The `Ok(canonical)` tail pins the call INSIDE
        // `validate_privileged_program_binary`, immediately before the
        // success return: a call moved after `Ok(canonical)` (unreachable,
        // silently dead validator) must fail this pin too.
        let gated = [
            "#[cfg(target_os = \"linux\")]\n    ",
            call.as_str(),
            "\n    Ok(canonical)",
        ]
        .concat();
        assert_eq!(
            source.matches(call.as_str()).count(),
            1,
            "exactly one production call site must walk the ancestors with trusted uid 0"
        );
        assert!(
            source.contains(gated.as_str()),
            "the ancestor walk must stay cfg(target_os = \"linux\")-gated and root-trusting"
        );
    }

    /// Creates `<tmp>/rnh-anc-<tag>-<nanos>/base(mode)/bin/tool`; the walk
    /// order is bin, base, root, then the ambient system ancestors.
    #[cfg(unix)]
    fn write_ancestor_tree(tag: &str, base_mode: u32) -> (PathBuf, PathBuf) {
        let unique = format!(
            "rnh-anc-{tag}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let base = root.join("base");
        let bin = base.join("bin");
        std::fs::create_dir_all(&bin).expect("ancestor tree should be created");
        let tool = bin.join("tool");
        std::fs::write(&tool, b"#!/bin/sh\nexit 0\n").expect("tool should be written");
        for dir in [&root, &base, &bin] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
                .expect("ancestor mode should be set");
        }
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(base_mode))
            .expect("base mode should be set");
        (tool, root)
    }

    #[test]
    #[cfg(unix)]
    fn validate_binary_ancestor_directories_accepts_compliant_ancestor_chain() {
        let euid = nix::unistd::Uid::current().as_raw();
        let unique = format!(
            "rnh-anc-ok-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let root = std::env::temp_dir().join(&unique);
        let base = root.join("base");
        let bin = base.join("bin");
        std::fs::create_dir_all(&bin).expect("compliant tree should be created");
        let tool = bin.join("tool");
        std::fs::write(&tool, b"#!/bin/sh\nexit 0\n").expect("tool should be written");
        for dir in [&root, &base, &bin] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
                .expect("compliant ancestor mode should be set");
        }

        // The walk runs to `/`, so on an unprivileged host it eventually hits
        // a root-owned system ancestor (/tmp, /var/folders, /) and fails
        // there. The compliant chain created here must pass: any error must
        // name an ancestor ABOVE this tree, never a path inside it.
        match validate_binary_ancestor_directories(&tool, euid, "test") {
            Ok(()) => {}
            Err(err) => assert!(
                !err.contains(&unique),
                "compliant ancestors must not be implicated: {err}"
            ),
        }

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(unix)]
    fn validate_binary_ancestor_directories_rejects_group_writable_ancestor_0775() {
        let (tool, root) = write_ancestor_tree("gw", 0o775);
        let euid = nix::unistd::Uid::current().as_raw();
        let offender = root.join("base");
        let err = validate_binary_ancestor_directories(&tool, euid, "test")
            .expect_err("group-writable ancestor must be rejected");
        assert!(err.contains("group/other writable"), "{err}");
        assert!(
            err.contains(offender.to_str().expect("utf-8 temp path")),
            "error must name the offending ancestor: {err}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(unix)]
    fn validate_binary_ancestor_directories_rejects_world_writable_ancestor_0777() {
        let (tool, root) = write_ancestor_tree("ww", 0o777);
        let euid = nix::unistd::Uid::current().as_raw();
        let offender = root.join("base");
        let err = validate_binary_ancestor_directories(&tool, euid, "test")
            .expect_err("world-writable ancestor must be rejected");
        assert!(err.contains("group/other writable"), "{err}");
        assert!(
            err.contains(offender.to_str().expect("utf-8 temp path")),
            "error must name the offending ancestor: {err}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(unix)]
    fn validate_binary_ancestor_directories_rejects_sticky_world_writable_ancestor() {
        let (tool, root) = write_ancestor_tree("sticky", 0o1777);
        let euid = nix::unistd::Uid::current().as_raw();
        let offender = root.join("base");
        let err = validate_binary_ancestor_directories(&tool, euid, "test")
            .expect_err("sticky world-writable ancestor must be rejected");
        assert!(err.contains("a sticky bit is not an exception"), "{err}");
        assert!(
            err.contains(offender.to_str().expect("utf-8 temp path")),
            "error must name the offending ancestor: {err}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[cfg(unix)]
    fn validate_binary_ancestor_directories_rejects_foreign_owned_ancestor() {
        let (tool, root) = write_ancestor_tree("own", 0o755);
        let euid = nix::unistd::Uid::current().as_raw();
        // Nearest ancestor (bin) is owned by the current euid, so a
        // different trusted_uid must fail the walk there.
        let offender = root.join("base").join("bin");
        let err = validate_binary_ancestor_directories(&tool, euid.wrapping_add(1), "test")
            .expect_err("ancestor owned by another uid must be rejected");
        assert!(err.contains("must be owned by uid"), "{err}");
        assert!(
            err.contains(offender.to_str().expect("utf-8 temp path")),
            "error must name the offending ancestor: {err}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn validate_privileged_program_binary_rejects_group_or_other_writable_binary() {
        let unique = format!(
            "rnh-bin-gw-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = PathBuf::from("/tmp").join(unique);
        std::fs::write(&path, b"#!/bin/sh\nexit 0\n").expect("test binary should be written");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777))
            .expect("test binary mode should be set");

        let err = validate_privileged_program_binary(&path, "test")
            .expect_err("group/other writable binary must be rejected");
        assert!(err.contains("must not be group/other writable"));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn validate_privileged_program_binary_rejects_non_root_owned_binary() {
        if nix::unistd::Uid::current().is_root() {
            return;
        }

        let unique = format!(
            "rnh-bin-owner-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = PathBuf::from("/tmp").join(unique);
        std::fs::write(&path, b"#!/bin/sh\nexit 0\n").expect("test binary should be written");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("test binary mode should be set");

        let err = validate_privileged_program_binary(&path, "test")
            .expect_err("non-root-owned binary must be rejected");
        assert!(err.contains("must be root-owned"));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn privileged_helper_socket_validator_rejects_regular_file_path() {
        let unique = format!(
            "rnh-sock-regular-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let dir = PathBuf::from("/tmp").join(unique);
        std::fs::create_dir_all(&dir).expect("test dir should exist");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("test dir permissions should be strict");
        let socket = dir.join("helper.sock");
        std::fs::write(&socket, b"not-a-socket").expect("regular file should exist");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
            .expect("regular file permissions should be owner-only");

        let err = validate_privileged_helper_socket_security(&socket)
            .expect_err("regular file must not validate as helper socket");
        assert!(err.contains("must be a Unix socket"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn privileged_helper_socket_validator_rejects_symlink_path() {
        use std::os::unix::fs::symlink;

        let unique = format!(
            "rnh-sock-link-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let dir = PathBuf::from("/tmp").join(unique);
        std::fs::create_dir_all(&dir).expect("test dir should exist");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("test dir permissions should be strict");
        let socket = dir.join("helper.sock.target");
        let symlink_path = dir.join("helper.sock.link");
        std::fs::write(&socket, b"not-a-socket").expect("target file should exist");
        symlink(&socket, &symlink_path).expect("symlink should be created");

        let err = validate_privileged_helper_socket_security(&symlink_path)
            .expect_err("symlink helper socket path must fail");
        assert!(err.contains("must not be a symlink"));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn helper_frame_rejects_zero_length_payload() {
        let (mut server_stream, mut client_stream) =
            UnixStream::pair().expect("unix stream pair should be created");
        server_stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("read timeout should be set");

        let mut frame = Vec::new();
        frame.extend_from_slice(&HELPER_FRAME_MAGIC);
        frame.push(HELPER_FRAME_VERSION);
        frame.push(HELPER_FRAME_TYPE_REQUEST);
        frame.extend_from_slice(&0u32.to_be_bytes());
        write_frame_and_close(&mut client_stream, &frame);

        let err = read_request(&mut server_stream)
            .expect_err("zero-length privileged helper frame must be rejected");
        assert!(err.contains("frame payload must not be empty"));
    }

    #[test]
    fn helper_frame_rejects_unknown_frame_type_failclosed() {
        let (mut server_stream, mut client_stream) =
            UnixStream::pair().expect("unix stream pair should be created");
        server_stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("read timeout should be set");

        // Build a well-formed payload but tag the frame as a RESPONSE so the
        // server-side request reader (which expects REQUEST) rejects it.
        let payload = encode_helper_request(&HelperRequest {
            program: "ip".to_owned(),
            args: vec!["--version".to_owned()],
        })
        .expect("request payload should encode");
        let mut frame = Vec::new();
        frame.extend_from_slice(&HELPER_FRAME_MAGIC);
        frame.push(HELPER_FRAME_VERSION);
        frame.push(HELPER_FRAME_TYPE_RESPONSE);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        write_frame_and_close(&mut client_stream, &frame);

        let err = read_request(&mut server_stream)
            .expect_err("mismatched frame type must be rejected fail-closed");
        assert!(err.contains("unexpected frame type"));
    }

    #[test]
    fn helper_frame_rejects_unknown_arbitrary_frame_type() {
        let (mut server_stream, mut client_stream) =
            UnixStream::pair().expect("unix stream pair should be created");
        server_stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("read timeout should be set");

        let mut frame = Vec::new();
        frame.extend_from_slice(&HELPER_FRAME_MAGIC);
        frame.push(HELPER_FRAME_VERSION);
        frame.push(0xAB); // unknown discriminant
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.push(0x00);
        write_frame_and_close(&mut client_stream, &frame);

        let err = read_request(&mut server_stream)
            .expect_err("arbitrary frame discriminant must be rejected");
        assert!(err.contains("unexpected frame type"));
    }

    #[test]
    fn helper_request_decoder_rejects_non_utf8_program_field() {
        // Build a payload with a length-prefixed program field whose bytes
        // are not valid UTF-8. The decoder must reject this rather than
        // treating it as a string.
        let mut payload = Vec::new();
        payload.extend_from_slice(&2u16.to_be_bytes());
        payload.extend_from_slice(&[0xFF, 0xFE]); // not valid utf-8
        payload.extend_from_slice(&0u16.to_be_bytes()); // 0 args
        let err =
            decode_helper_request(&payload).expect_err("non-utf-8 program field must be rejected");
        assert!(err.contains("not valid utf-8"));
    }

    #[test]
    fn helper_request_decoder_rejects_non_utf8_arg_field() {
        let mut payload = Vec::new();
        // program = "ip"
        payload.extend_from_slice(&2u16.to_be_bytes());
        payload.extend_from_slice(b"ip");
        // 1 arg
        payload.extend_from_slice(&1u16.to_be_bytes());
        // arg with invalid utf-8 continuation
        payload.extend_from_slice(&3u16.to_be_bytes());
        payload.extend_from_slice(&[0x80, 0x80, 0x80]);
        let err =
            decode_helper_request(&payload).expect_err("non-utf-8 arg field must be rejected");
        assert!(err.contains("not valid utf-8"));
    }

    #[test]
    fn helper_request_decoder_handles_adversarial_bytes_without_panic() {
        let mut seed = 0x726e_6866_5f64_6563u64;
        for len in 0..=512usize {
            let mut payload = Vec::with_capacity(len);
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                payload.push((seed >> 32) as u8);
            }
            let decoded = std::panic::catch_unwind(|| decode_helper_request(payload.as_slice()));
            let result = decoded.expect("decode_helper_request must not panic");
            if let Ok(request) = result {
                assert!(
                    request.program.len() <= MAX_PROGRAM_BYTES,
                    "decoded program exceeded max bytes"
                );
                assert!(
                    request.args.len() <= MAX_ARGS,
                    "decoded arg count exceeded max args"
                );
                for arg in request.args {
                    assert!(arg.len() <= MAX_ARG_BYTES, "decoded arg exceeded max bytes");
                }
            }
        }
    }

    #[test]
    fn validate_request_rejects_cidr_field_with_shell_metacharacters() {
        // Inject classic shell metacharacters into the CIDR slot of the most
        // common variable schema. The strict validator must reject every form
        // before the request can reach exec.
        let injection_attempts = [
            "; rm -rf /",
            "$(ls)",
            "`id`",
            "10.0.0.0/24; reboot",
            "10.0.0.0/24$(echo pwn)",
        ];
        for attempt in injection_attempts {
            let err = validate_request(
                PrivilegedCommandProgram::Ip,
                &["route", "replace", attempt, "dev", "rustynet0"],
            )
            .expect_err("shell-metachar CIDR must be rejected");
            assert!(err.contains("unsupported ip argument schema"));
        }
    }

    #[test]
    fn validate_request_rejects_interface_field_with_newline() {
        let err = validate_request(
            PrivilegedCommandProgram::Ip,
            &["link", "set", "up", "dev", "wg0\nrm -rf /"],
        )
        .expect_err("newline in interface name must be rejected");
        assert!(err.contains("unsupported ip argument schema"));

        // also via the wg endpoint variant
        let err = validate_request(
            PrivilegedCommandProgram::Wg,
            &["show", "wg0\nls", "latest-handshakes"],
        )
        .expect_err("newline in wg interface name must be rejected");
        assert!(err.contains("unsupported wg argument schema"));
    }

    #[test]
    fn validate_request_rejects_path_traversal_in_private_key_path() {
        // Direct token-level check: parent-directory traversal must not pass
        // is_path_token even though the dot character is otherwise allowed.
        assert!(!is_path_token("/etc/wg/../shadow"));
        assert!(!is_path_token("/etc/wg/.."));
        assert!(!is_path_token("/.."));
        assert!(is_path_token("/etc/wg/private.key"));
        // The valid case must still validate end-to-end.
        validate_request(
            PrivilegedCommandProgram::Wg,
            &[
                "set",
                "rustynet0",
                "private-key",
                "/etc/rustynet/private.key",
            ],
        )
        .expect("clean private-key path must validate");
        // And the traversal case must be rejected by the schema.
        let err = validate_request(
            PrivilegedCommandProgram::Wg,
            &[
                "set",
                "rustynet0",
                "private-key",
                "/etc/rustynet/../../etc/shadow",
            ],
        )
        .expect_err("private-key path traversal must be rejected");
        assert!(err.contains("unsupported wg argument schema"));
    }

    #[test]
    fn validate_request_rejects_path_traversal_in_pfctl_anchor_load() {
        let err = validate_request(
            PrivilegedCommandProgram::Pfctl,
            &[
                "-a",
                "com.apple/rustynet_g1",
                "-f",
                "/etc/rustynet/../../etc/shadow",
            ],
        )
        .expect_err("pfctl load-from path traversal must be rejected");
        assert!(err.contains("unsupported pfctl argument schema"));
    }

    #[test]
    fn validate_request_rejects_pfctl_boundary_rule_file_load() {
        // Audit major #5 boundary closure. The privileged boundary must NOT
        // accept a daemon-supplied pf rules file for ANY anchor — neither the
        // plain `-f` load nor the `-n -f` syntax check. A daemon compromised to
        // the helper's uid could otherwise author `pass out quick all` and have
        // the root helper load it into the killswitch anchor, defeating
        // default-deny egress. All rule loading now goes through the
        // `macos-pf-load` builtin, which re-renders the rule text in the helper.
        for argv in [
            [
                "-n",
                "-a",
                "com.rustynet/blind_exit",
                "-f",
                "/etc/rustynet/b.pf",
            ]
            .as_slice(),
            ["-a", "com.rustynet/blind_exit", "-f", "/etc/rustynet/b.pf"].as_slice(),
            ["-a", "com.apple/rustynet_g7", "-f", "/tmp/k.pf"].as_slice(),
            ["-n", "-a", "com.rustynet/nat", "-f", "/tmp/nat.pf"].as_slice(),
            ["-a", "com.rustynet/nat", "-f", "/tmp/nat.pf"].as_slice(),
        ] {
            let err = validate_request(PrivilegedCommandProgram::Pfctl, argv)
                .expect_err("pfctl -f rule-file load must be rejected at the boundary");
            assert!(
                err.contains("unsupported pfctl argument schema"),
                "got: {err}"
            );
        }

        // The replacement path — the macos-pf-load builtin carrying a validated
        // structured spec (no daemon-supplied path/anchor/rule-text) — IS
        // accepted at the boundary.
        let spec = crate::macos_pf_load_spec::MacosPfLoadSpec::ExitNat {
            config: crate::macos_exit_nat::MacosExitNatPfConfig::new(
                "en0",
                vec!["100.64.0.0/10".to_owned()],
            )
            .expect("exit nat config"),
        };
        let encoded = spec.encode();
        let refs: Vec<&str> = encoded.iter().map(String::as_str).collect();
        validate_request(PrivilegedCommandProgram::MacosPfLoad, &refs)
            .expect("a validated macos-pf-load spec is accepted at the boundary");

        // ...but a macos-pf-load request whose interface token carries an
        // injected rule line is rejected before any render.
        let tampered = [
            "kind=killswitch",
            "generation=1",
            "strict=false",
            "interface=utun9\npass out quick all",
            "egress=en0",
            "dns_protected=false",
            "allow_egress_interface=false",
            "fail_closed_ssh_allow=false",
            "ipv6_blocked=false",
        ];
        assert!(validate_request(PrivilegedCommandProgram::MacosPfLoad, &tampered).is_err());
    }

    #[test]
    fn validate_request_rejects_path_traversal_in_pfctl_anchor_name() {
        assert!(!is_anchor_name_token("com.apple/rustynet_g1/../foo"));
        assert!(!is_anchor_name_token("com.apple/rustynet_g1/.."));
        assert!(is_anchor_name_token("com.apple/rustynet_g1"));
        assert!(is_anchor_name_token("com.rustynet/blind_exit"));
        // The regular exit NAT anchor is permitted, but nothing else under the
        // com.rustynet/ namespace and no traversal off it.
        assert!(is_anchor_name_token("com.rustynet/nat"));
        assert!(!is_anchor_name_token("com.rustynet/nat/.."));
        assert!(!is_anchor_name_token("com.rustynet/other"));
        let err = validate_request(
            PrivilegedCommandProgram::Pfctl,
            &[
                "-a",
                "com.apple/rustynet_g1/../escape",
                "-f",
                "/etc/rustynet/anchor.conf",
            ],
        )
        .expect_err("pfctl anchor traversal must be rejected");
        assert!(err.contains("unsupported pfctl argument schema"));
    }

    #[test]
    fn validate_sysctl_args_permits_only_exact_macos_forwarding_toggles() {
        // The regular exit NAT toggles + reads the macOS IPv4 AND IPv6
        // forwarding sysctls (one family per mesh prefix); only the exact
        // `=1`/`=0` writes and the `-n` reads are permitted. Everything else
        // stays default-denied.
        assert!(validate_sysctl_args(&["-w", "net.inet.ip.forwarding=1"]).is_ok());
        assert!(validate_sysctl_args(&["-w", "net.inet.ip.forwarding=0"]).is_ok());
        assert!(validate_sysctl_args(&["-n", "net.inet.ip.forwarding"]).is_ok());
        assert!(validate_sysctl_args(&["-w", "net.inet6.ip6.forwarding=1"]).is_ok());
        assert!(validate_sysctl_args(&["-w", "net.inet6.ip6.forwarding=0"]).is_ok());
        assert!(validate_sysctl_args(&["-n", "net.inet6.ip6.forwarding"]).is_ok());
        // Arbitrary values, a malformed/near-miss key, and write-of-read-key
        // must all be rejected — default-deny holds.
        for bad in [
            vec!["-w", "net.inet.ip.forwarding=2"],
            vec!["-w", "net.inet.ip.forwarding=on"],
            vec!["-w", "net.inet.ip.forwarding"],
            vec!["-w", "net.inet6.ip6.forwarding=2"],
            vec!["-w", "net.inet.ip6.forwarding=1"], // malformed: `inet` not `inet6`
            vec!["-n", "net.inet.ip.forwarding=1"],
        ] {
            assert!(
                validate_sysctl_args(&bad).is_err(),
                "sysctl args must be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn validate_pfctl_args_permits_nat_anchor_show_and_flush_but_not_load() {
        // The exit NAT activation verifies + flushes the com.rustynet/nat anchor
        // via the still-allowed read/flush arms.
        assert!(validate_pfctl_args(&["-a", "com.rustynet/nat", "-F", "all"]).is_ok());
        assert!(validate_pfctl_args(&["-a", "com.rustynet/nat", "-s", "nat"]).is_ok());
        // Audit major #5: NO boundary-supplied `-f <path>` load is accepted on
        // ANY anchor, including the NAT anchor — rule loading goes exclusively
        // through the macos-pf-load builtin.
        assert!(validate_pfctl_args(&["-a", "com.rustynet/nat", "-f", "/tmp/nat.pf"]).is_err());
        assert!(validate_pfctl_args(&["-a", "com.apple/rustynet_g1", "-f", "/tmp/k.pf"]).is_err());
        assert!(
            validate_pfctl_args(&["-n", "-a", "com.rustynet/blind_exit", "-f", "/tmp/b.pf"])
                .is_err()
        );
        // A non-allowlisted anchor stays denied even for the read-only show.
        assert!(validate_pfctl_args(&["-a", "com.rustynet/other", "-s", "nat"]).is_err());
    }

    #[test]
    fn validate_pfctl_args_permits_nested_anchor_enumeration_read_only() {
        // The owned-anchor prune sweep enumerates com.apple's nested
        // sub-anchors (`pfctl -a com.apple -s Anchors`) to find the generation
        // killswitch anchors that top-level `-s Anchors` cannot list. Admitted
        // ONLY as the exact literal `com.apple` parent.
        assert!(validate_pfctl_args(&["-a", "com.apple", "-s", "Anchors"]).is_ok());
        // The literal is the whole allowlist: an arbitrary parent, a rustynet
        // leaf anchor, and a path-traversal token are all denied for `-s Anchors`
        // (the daemon never enumerates any of them).
        assert!(validate_pfctl_args(&["-a", "com.apple/rustynet_g3", "-s", "Anchors"]).is_err());
        assert!(validate_pfctl_args(&["-a", "com.rustynet/nat", "-s", "Anchors"]).is_err());
        assert!(validate_pfctl_args(&["-a", "com.apple/rustynet_g1/..", "-s", "Anchors"]).is_err());
        // The enumeration schema cannot smuggle a rule-loading `-f <path>`.
        assert!(validate_pfctl_args(&["-a", "com.apple", "-f", "/tmp/x.pf"]).is_err());
    }

    /// Tests-first item 5 of MacosDnsBackupRebootSurvivalPlan_2026-09-02:
    /// every backup entry shape the startup guard can restore (`None` →
    /// `Empty`; `Some(list)` → exact list) produces argv THIS module's
    /// validator admits, so moving the backup document to its durable path
    /// cannot silently desynchronize the backup→helper contract.
    #[test]
    fn restore_argv_contract_with_helper_validator() {
        let entries = vec![
            crate::macos_dns_sc_protect::NetworksetupDnsBackupEntry {
                service: "Wi-Fi".to_owned(),
                servers: Some(vec!["8.8.8.8".to_owned(), "1.1.1.1".to_owned()]),
            },
            crate::macos_dns_sc_protect::NetworksetupDnsBackupEntry {
                service: "Ethernet".to_owned(),
                servers: None,
            },
        ];
        for entry in &entries {
            let argv = crate::macos_dns_sc_protect::startup_restore_argv_for_entry(entry)
                .expect("backup entry must yield a valid restore argv");
            let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            validate_networksetup_args(&argv_refs).unwrap_or_else(|err| {
                panic!("restore argv {argv_refs:?} must be helper-admitted: {err}")
            });
        }
    }

    #[test]
    fn validate_networksetup_args_permits_only_the_m1_surface() {
        // The M1 surface: enumerate, read per service, pin loopback, restore
        // to none, restore an exact saved list.
        assert!(validate_networksetup_args(&["-listallnetworkservices"]).is_ok());
        assert!(validate_networksetup_args(&["-getdnsservers", "Wi-Fi"]).is_ok());
        assert!(validate_networksetup_args(&["-setdnsservers", "Wi-Fi", "127.0.0.1"]).is_ok());
        assert!(validate_networksetup_args(&["-setdnsservers", "Wi-Fi", "Empty"]).is_ok());
        assert!(
            validate_networksetup_args(&["-setdnsservers", "Wi-Fi", "8.8.8.8", "1.1.1.1"]).is_ok()
        );
        // Everything else is denied — unknown flags...
        assert!(validate_networksetup_args(&["-listallhardwareports"]).is_err());
        assert!(validate_networksetup_args(&["-getinfo", "Wi-Fi"]).is_err());
        // ...empty, control-charactered, or overlong service names...
        assert!(validate_networksetup_args(&["-getdnsservers", ""]).is_err());
        assert!(validate_networksetup_args(&["-setdnsservers", "Wi\n-Fi", "Empty"]).is_err());
        assert!(validate_networksetup_args(&["-getdnsservers", "Bad\x1B[1m"]).is_err());
        assert!(validate_networksetup_args(&["-getdnsservers", &"x".repeat(129)]).is_err());
        // ...wrong value payloads on -setdnsservers...
        assert!(validate_networksetup_args(&["-setdnsservers", "Wi-Fi"]).is_err());
        assert!(validate_networksetup_args(&["-setdnsservers", "Wi-Fi", "empty"]).is_err());
        assert!(validate_networksetup_args(&["-setdnsservers", "Wi-Fi", "not-an-ip"]).is_err());
        assert!(validate_networksetup_args(&["-setdnsservers", "Wi-Fi", "999.1.1.1"]).is_err());
        // ...and empty argv entirely.
        assert!(validate_networksetup_args(&[]).is_err());
    }

    #[test]
    fn validate_request_rejects_unknown_program_failclosed() {
        // Unknown opcode/program names must never quietly fall through to a
        // default. handle_request takes the request directly so the error
        // surface is exercised end-to-end.
        let response = handle_request(HelperRequest {
            program: "totally-unknown-program".to_owned(),
            args: vec!["--version".to_owned()],
        });
        assert!(!response.ok);
        assert!(response.status.is_none());
        assert!(
            response
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("unsupported privileged command program")
        );
    }

    #[test]
    fn helper_request_decoder_rejects_oversized_program_field() {
        // Length prefix declares a program field longer than MAX_PROGRAM_BYTES.
        let mut payload = Vec::new();
        let oversized_len: u16 = (super::MAX_PROGRAM_BYTES as u16) + 1;
        payload.extend_from_slice(&oversized_len.to_be_bytes());
        payload.extend(std::iter::repeat_n(b'a', oversized_len as usize));
        payload.extend_from_slice(&0u16.to_be_bytes());
        let err =
            decode_helper_request(&payload).expect_err("oversized program field must be rejected");
        assert!(err.contains("exceeds maximum size"));
    }

    #[test]
    fn validate_route_args_accepts_endpoint_bypass_with_and_without_ifscope() {
        // The macOS WireGuard backend installs endpoint bypass routes
        // in two reviewed shapes. Both must pass the helper's argv
        // whitelist; both must not require any other argument.
        super::validate_route_args(&[
            "-n",
            "add",
            "-inet",
            "-host",
            "192.168.65.3",
            "192.168.64.1",
        ])
        .expect("non-ifscope bypass form must be whitelisted");
        super::validate_route_args(&["-n", "add", "-inet6", "-host", "fd00::3", "fd00::1"])
            .expect("non-ifscope bypass form must support inet6");
        super::validate_route_args(&[
            "-n",
            "add",
            "-inet",
            "-host",
            "192.168.65.3",
            "192.168.64.1",
            "-ifscope",
            "en0",
        ])
        .expect("ifscope bypass form must remain whitelisted for legacy callers");
    }

    #[test]
    fn validate_route_args_rejects_endpoint_bypass_with_invalid_payload() {
        // Endpoint and gateway must both be IPs.
        super::validate_route_args(&["-n", "add", "-inet", "-host", "not-an-ip", "192.168.64.1"])
            .expect_err("non-IP endpoint must be rejected");
        super::validate_route_args(&["-n", "add", "-inet", "-host", "192.168.65.3", "not-an-ip"])
            .expect_err("non-IP gateway must be rejected");
    }

    // ── QH-40: the client/server privileged-helper timeout invariant ────────
    //
    // The invariant is: the daemon's CLIENT read timeout must be at least the
    // helper's SERVER processing window. Violating it makes a privileged
    // command that the helper COMPLETES fail anyway on the daemon side, and
    // during shutdown that is a rollback-step failure.

    #[test]
    fn default_client_timeout_is_at_least_the_default_server_timeout() {
        let server_ms = super::DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS;
        let client_ms = crate::daemon::DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS;

        assert!(
            client_ms >= server_ms,
            "daemon client timeout {client_ms} ms must be >= helper server timeout \
             {server_ms} ms; a shorter client wait fails commands the helper completes"
        );
        // The defaults are the values a deployment gets when it passes NO
        // flags, which is exactly how the daemon was deployed when QH-40
        // measured the mismatch. Pin the derivation, not just the ordering, so
        // the two cannot drift apart by an edit to only one of them.
        assert_eq!(
            client_ms,
            super::privileged_helper_client_timeout_ms(server_ms),
            "the daemon default must stay derived from the helper default"
        );
        const {
            assert!(
                super::PRIVILEGED_HELPER_CLIENT_TIMEOUT_MARGIN_MS > 0,
                "a zero margin leaves the client deadline racing the server's own watchdog"
            );
        }
        super::validate_privileged_helper_timeout_pair(server_ms, client_ms)
            .expect("the shipped defaults must satisfy their own validator");
    }

    #[test]
    fn default_timeouts_fit_under_the_measured_launchd_kill_ceiling() {
        // §8.1: launchd's per-service exit timeout measured at 5 s on macOS
        // 26.5. A shutdown-path helper call budgeted above it can only ever
        // end in SIGKILL, so the defaults must leave room for one call.
        let client_ms = crate::daemon::DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS;
        assert!(
            client_ms <= super::MACOS_LAUNCHD_EXIT_TIMEOUT_MS,
            "default client timeout {client_ms} ms must fit within launchd's {} ms \
             exit timeout so a shutdown-path call can complete or fail before SIGKILL",
            super::MACOS_LAUNCHD_EXIT_TIMEOUT_MS
        );
        super::validate_macos_privileged_helper_shutdown_budget(client_ms)
            .expect("the shipped defaults must satisfy the launchd shutdown budget");
    }

    #[test]
    fn mismatched_explicit_timeout_configuration_is_rejected_not_warned() {
        // The exact deployed mismatch QH-40 measured on macos-utm-1: helper
        // plist at 30000 ms, daemon plist passing nothing so the client sat at
        // the 2000 ms default. Fail closed — a warning would let the same
        // configuration ship again.
        let err = super::validate_privileged_helper_timeout_pair(30_000, 2_000)
            .expect_err("a client timeout below the server timeout must be rejected");
        assert!(
            err.contains("privileged helper timeout mismatch"),
            "the rejection must name the defect: {err}"
        );
        assert!(
            err.contains("--privileged-helper-timeout-ms") && err.contains("--timeout-ms"),
            "the rejection must name both knobs so the operator can act on it: {err}"
        );

        // Equal values satisfy the invariant (this is what the systemd unit
        // renders today, passing one env value to both sides) even though the
        // derived shape adds a margin.
        super::validate_privileged_helper_timeout_pair(2_000, 2_000)
            .expect("an equal pair satisfies client >= server");

        // Zero on either side is rejected before the ordering check.
        super::validate_privileged_helper_timeout_pair(0, 2_000)
            .expect_err("a zero server timeout must be rejected");
        super::validate_privileged_helper_timeout_pair(2_000, 0)
            .expect_err("a zero client timeout must be rejected");
    }

    #[test]
    fn macos_shutdown_budget_rejects_a_client_timeout_above_the_kill_ceiling() {
        // The historically useful 10000 ms helper timeout stays legal on Linux
        // (no ceiling there, so no equivalent check runs) but cannot be
        // deployed on macOS, where launchd kills the daemon at 5 s.
        let client_ms = super::privileged_helper_client_timeout_ms(10_000);
        let err = super::validate_macos_privileged_helper_shutdown_budget(client_ms)
            .expect_err("a client timeout above the launchd ceiling must be rejected");
        assert!(
            err.contains("exit timeout"),
            "the rejection must name the launchd ceiling: {err}"
        );

        // The boundary itself is allowed; only exceeding it is not.
        super::validate_macos_privileged_helper_shutdown_budget(
            super::MACOS_LAUNCHD_EXIT_TIMEOUT_MS,
        )
        .expect("a client timeout exactly at the ceiling is allowed");
    }

    // MacosPathConstantAudit_2026-08-28 follow-up #1: the helper socket default
    // must resolve to the launchd plist's `PRIVILEGED_HELPER_SOCKET` value on
    // macOS (`Install-RustyNetMacosService.sh:35`) and keep the historical
    // Linux value on Linux.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_default_helper_socket_matches_installer_value() {
        assert_eq!(
            super::DEFAULT_PRIVILEGED_HELPER_SOCKET_PATH,
            "/private/var/run/rustynet/rustynetd-privileged.sock"
        );
        assert_ne!(
            super::DEFAULT_PRIVILEGED_HELPER_SOCKET_PATH,
            "/run/rustynet/rustynetd-privileged.sock",
            "macOS must not inherit the Linux helper socket path"
        );
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    #[test]
    fn linux_default_helper_socket_is_unchanged() {
        assert_eq!(
            super::DEFAULT_PRIVILEGED_HELPER_SOCKET_PATH,
            "/run/rustynet/rustynetd-privileged.sock"
        );
    }

    // ── AQ-256: the LAB-ONLY substrate transit arm ─────────────────────────

    const SUBSTRATE_TRANSIT_ARGV: &[&str] = &[
        "add",
        "rule",
        "inet",
        "rustynet_g1",
        "killswitch",
        "oifname",
        "eth0",
        "ip",
        "daddr",
        "192.168.122.31",
        "udp",
        "sport",
        "4789",
        "udp",
        "dport",
        "4789",
        "counter",
        "accept",
        "comment",
        "rustynet_substrate_transit",
    ];

    #[cfg(all(target_os = "linux", feature = "lab-substrate"))]
    fn substrate_transit_variant(edit: impl Fn(&mut Vec<&'static str>)) -> Vec<&'static str> {
        let mut argv = SUBSTRATE_TRANSIT_ARGV.to_vec();
        edit(&mut argv);
        argv
    }

    /// A DEFAULT build refuses the transit shape like any other unknown rule:
    /// the arm exists only with `lab-substrate` compiled in.
    #[cfg(not(all(target_os = "linux", feature = "lab-substrate")))]
    #[test]
    fn nft_allowlist_refuses_substrate_transit_shape_without_the_feature() {
        let err = validate_request(PrivilegedCommandProgram::Nft, SUBSTRATE_TRANSIT_ARGV)
            .expect_err("a default helper must refuse the lab transit rule");
        assert!(
            err.contains("unsupported nft add rule argument schema"),
            "{err}"
        );
    }

    #[cfg(all(target_os = "linux", feature = "lab-substrate"))]
    #[test]
    fn nft_allowlist_admits_exact_substrate_transit_shape() {
        validate_request(PrivilegedCommandProgram::Nft, SUBSTRATE_TRANSIT_ARGV)
            .expect("the exact transit shape must be admitted");
        // `counter` is optional (pure observability).
        let without_counter = substrate_transit_variant(|argv| {
            argv.retain(|token| *token != "counter");
        });
        validate_request(PrivilegedCommandProgram::Nft, &without_counter)
            .expect("the counter-less transit shape must be admitted");
        // CGNAT and 10/8 peers are attestable.
        for peer in ["100.64.0.9", "10.1.2.3", "172.16.0.1"] {
            let argv = substrate_transit_variant(|argv| argv[9] = peer);
            validate_request(PrivilegedCommandProgram::Nft, &argv)
                .unwrap_or_else(|err| panic!("{peer} must be admitted: {err}"));
        }
        // The arm's fixed literals are the module's constants.
        assert_eq!(
            SUBSTRATE_TRANSIT_ARGV[12],
            crate::lab_substrate_transit::VXLAN_UDP_PORT.to_string()
        );
        assert_eq!(
            SUBSTRATE_TRANSIT_ARGV[19],
            crate::lab_substrate_transit::SUBSTRATE_TRANSIT_COMMENT
        );
    }

    #[cfg(all(target_os = "linux", feature = "lab-substrate"))]
    #[test]
    fn nft_allowlist_refuses_every_loosened_substrate_transit_shape() {
        let refusals: Vec<(&str, Vec<&'static str>)> = vec![
            (
                "dport-only",
                substrate_transit_variant(|argv| {
                    argv.drain(10..13);
                }),
            ),
            (
                "sport-only",
                substrate_transit_variant(|argv| {
                    argv.drain(13..16);
                }),
            ),
            (
                "other sport",
                substrate_transit_variant(|argv| argv[12] = "4790"),
            ),
            (
                "other dport",
                substrate_transit_variant(|argv| argv[15] = "51820"),
            ),
            (
                "both ports other",
                substrate_transit_variant(|argv| {
                    argv[12] = "53";
                    argv[15] = "53";
                }),
            ),
            (
                "cidr daddr",
                substrate_transit_variant(|argv| argv[9] = "192.168.122.0/24"),
            ),
            (
                "host-prefix daddr",
                substrate_transit_variant(|argv| argv[9] = "192.168.122.31/32"),
            ),
            (
                "public daddr",
                substrate_transit_variant(|argv| argv[9] = "8.8.8.8"),
            ),
            (
                "non-canonical daddr",
                substrate_transit_variant(|argv| argv[9] = "192.168.122.031"),
            ),
            (
                "loopback daddr",
                substrate_transit_variant(|argv| argv[9] = "127.0.0.1"),
            ),
            (
                "ip6",
                substrate_transit_variant(|argv| {
                    argv[7] = "ip6";
                    argv[9] = "fd00::31";
                }),
            ),
            (
                "ip6 family, v4 address",
                substrate_transit_variant(|argv| argv[7] = "ip6"),
            ),
            (
                "other comment",
                substrate_transit_variant(|argv| argv[19] = "rustynet_traversal_bootstrap"),
            ),
            (
                "no comment",
                substrate_transit_variant(|argv| {
                    argv.truncate(18);
                }),
            ),
            (
                "drop verdict",
                substrate_transit_variant(|argv| argv[17] = "drop"),
            ),
            (
                "rustynet underlay",
                substrate_transit_variant(|argv| argv[6] = "rustynet-vx0"),
            ),
            (
                "tunnel underlay",
                substrate_transit_variant(|argv| argv[6] = "rustynet0"),
            ),
            (
                "bad interface",
                substrate_transit_variant(|argv| argv[6] = "eth0;"),
            ),
            (
                "not owned table",
                substrate_transit_variant(|argv| argv[3] = "filter"),
            ),
            (
                "forward chain",
                substrate_transit_variant(|argv| argv[4] = "forward"),
            ),
            (
                "tcp",
                substrate_transit_variant(|argv| {
                    argv[10] = "tcp";
                    argv[13] = "tcp";
                }),
            ),
            (
                "trailing token",
                substrate_transit_variant(|argv| argv.push("accept")),
            ),
        ];
        for (label, argv) in refusals {
            let err = validate_request(PrivilegedCommandProgram::Nft, &argv)
                .expect_err(&format!("{label} must be refused: {argv:?}"));
            assert!(
                err.contains("unsupported nft add rule argument schema"),
                "{label}: {err}"
            );
        }
    }

    // MED-12: the helper's configured request timeout reaches every in-helper
    // builtin that runs an external tool, instead of each builtin falling back
    // to the 2 s default. The stand-in tool sleeps far longer than any budget
    // used here, so a call that does not honour the budget is visible as a
    // wrong "timed out after N ms" text or as a slow test.
    mod builtin_time_budget {
        use super::super::{
            HelperRequest, handle_request_with_timeout, run_busctl, run_linux_conntrack_flush,
            run_macos_pfctl, run_macos_pfctl_check_then_load,
        };
        use std::os::unix::fs::PermissionsExt;
        use std::path::{Path, PathBuf};
        use std::time::{Duration, Instant};

        /// A tool that exits at once for `--probe`, runs 1 s for `-n` (the pf
        /// parse-check) and otherwise sleeps for 4 s (`exec`, so killing it
        /// leaves no orphan holding the pipes).
        fn stand_in_tool(tag: &str) -> PathBuf {
            let dir = std::env::temp_dir().join(format!("rn-a7-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("scratch dir");
            let path = dir.join("tool");
            std::fs::write(
                &path,
                "#!/bin/sh\n[ \"$1\" = --probe ] && exit 0\n[ \"$1\" = -n ] && exec sleep 1\nexec sleep 4\n",
            )
            .expect("write stand-in tool");
            std::fs::set_permissions(&path, PermissionsExt::from_mode(0o755))
                .expect("chmod stand-in tool");
            // A fork in another test thread can briefly hold a copy of the
            // write fd, which makes the first exec fail with ETXTBSY: probe
            // until the tool runs.
            for _ in 0..200 {
                if std::process::Command::new(&path)
                    .arg("--probe")
                    .status()
                    .is_ok()
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            path
        }

        fn remove_stand_in(tool: &Path) {
            if let Some(dir) = tool.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }

        /// The text of one function: from its signature to the closing brace at
        /// column 0 (or the file's end).
        fn fn_text<'a>(source: &'a str, signature: &str) -> &'a str {
            let start = source
                .find(signature)
                .unwrap_or_else(|| panic!("{signature} must exist"));
            let rest = &source[start..];
            &rest[..rest.find("\n}\n").unwrap_or(rest.len())]
        }

        #[test]
        fn floor_builtin_runs_inside_the_request_timeout() {
            // A spent budget refuses the first nft call before anything is
            // resolved or executed, so this needs no nft on the host. The floor
            // used to take the 2 s default whatever the request carried.
            let response = handle_request_with_timeout(
                HelperRequest {
                    program: crate::linux_protected_dns_floor::PROTECTED_DNS_FLOOR_PROGRAM
                        .to_owned(),
                    args: vec!["verify".to_owned()],
                },
                Duration::ZERO,
            );
            assert!(!response.ok, "a spent budget must fail the request");
            let err = response.error.unwrap_or_default();
            assert!(
                err.contains("time budget (0 ms) is spent"),
                "the floor must run inside the request's timeout: {err}"
            );
        }

        #[test]
        fn conntrack_flush_is_bounded_by_the_request_timeout() {
            let tool = stand_in_tool("conntrack");
            let started = Instant::now();
            let err = run_linux_conntrack_flush(
                &["family=ipv4", "orig-src=100.64.0.0/10"],
                || Some(tool.clone()),
                Duration::from_millis(150),
            )
            .expect_err("a hung conntrack must time out");
            remove_stand_in(&tool);
            assert!(
                err.contains("timed out after 150 ms"),
                "the flush must use the request's timeout: {err}"
            );
            assert!(started.elapsed() < Duration::from_secs(3));
        }

        #[test]
        fn pfctl_run_is_bounded_by_the_request_timeout() {
            let tool = stand_in_tool("pfctl");
            let started = Instant::now();
            let err = run_macos_pfctl(&tool, &["-n"], Duration::from_millis(150))
                .expect_err("a hung pfctl must time out");
            remove_stand_in(&tool);
            assert!(
                err.contains("timed out after 150 ms"),
                "pfctl must use the request's timeout: {err}"
            );
            assert!(started.elapsed() < Duration::from_secs(3));
        }

        #[test]
        fn pf_parse_check_and_load_share_one_budget() {
            // The parse-check runs 1 s of a 2.4 s budget, so the load may only
            // have what is left (about 1.4 s). With a full budget for each run
            // the load would time out at 2400 ms instead; if the parse-check
            // were given no time it would fail first, at 0 ms.
            let tool = stand_in_tool("pfpair");
            let err = run_macos_pfctl_check_then_load(
                &tool,
                "anchor",
                "/nonexistent/rules",
                Duration::from_millis(2400),
            )
            .expect_err("the load run hangs, so the pair must time out");
            remove_stand_in(&tool);
            let waited_ms: u64 = err
                .strip_prefix("timed out after ")
                .and_then(|rest| rest.strip_suffix(" ms"))
                .and_then(|ms| ms.parse().ok())
                .unwrap_or_else(|| panic!("unexpected error shape: {err}"));
            assert!(
                (600..2000).contains(&waited_ms),
                "the load run must get what the parse-check left, about 1400 ms: {err}"
            );
        }

        #[test]
        fn busctl_call_is_bounded_by_the_deadline_it_is_given() {
            // busctl used to run with no time limit at all.
            let tool = stand_in_tool("busctl");
            let started = Instant::now();
            let err = run_busctl(
                &tool,
                &["call"],
                Instant::now() + Duration::from_millis(150),
            )
            .expect_err("a hung busctl must time out");
            assert!(err.contains("timed out after"), "{err}");
            assert!(started.elapsed() < Duration::from_secs(3));

            // A deadline that has passed refuses the call without starting it.
            let started = Instant::now();
            let err = run_busctl(&tool, &["call"], Instant::now())
                .expect_err("a spent budget must refuse the call");
            remove_stand_in(&tool);
            assert!(err.contains("time budget"), "{err}");
            assert!(started.elapsed() < Duration::from_secs(1));
        }

        #[test]
        fn builtin_executors_take_their_budget_from_the_request_not_the_default() {
            // Tripwire for the sites no test can drive on every platform (the
            // dispatcher arms, the pf load, the firewalld sequence): none of
            // these functions may name the 2 s default again. The helper-less
            // direct path (`try_execute_builtin_program`) is the one place that
            // supplies the default, because it has no request to take one from.
            let source = include_str!("privileged_helper.rs");
            for signature in [
                "fn execute_builtin(",
                "fn execute_macos_pf_load(",
                "fn load_macos_pf_anchor_with_timeout(",
                "fn run_macos_pfctl_load(",
                "fn run_macos_pfctl_check_then_load(",
                "fn run_macos_pfctl(",
                "fn execute_linux_conntrack_flush(",
                "fn run_linux_conntrack_flush(",
                "fn execute_protected_dns_floor(",
                "fn execute_linux_firewalld_zone(",
                "fn run_busctl(",
            ] {
                assert!(
                    !fn_text(source, signature).contains("DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS"),
                    "{signature} must take its budget from the request, not the default"
                );
            }
            assert!(
                fn_text(source, "pub(crate) fn try_execute_builtin_program(")
                    .contains("DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS"),
                "the helper-less direct path has no request, so it supplies the default"
            );
            assert!(
                fn_text(source, "pub fn run_protected_dns_floor_as_root(")
                    .contains("DEFAULT_PRIVILEGED_HELPER_TIMEOUT_MS"),
                "the in-process root release path has no request, so it supplies the default"
            );
        }
    }

    // X53(a): the helper serves exactly the uid it was configured for. Root is
    // not special-cased on top of that (a configured uid of 0 still serves root).
    mod peer_authorization {
        use super::super::peer_is_authorized;

        #[test]
        fn helper_authorizes_only_the_configured_uid_not_root() {
            assert!(peer_is_authorized(Some(1000), 1000));
            assert!(
                !peer_is_authorized(Some(0), 1000),
                "root is not authorized just because it is root"
            );
            assert!(!peer_is_authorized(Some(1001), 1000));
            assert!(
                !peer_is_authorized(None, 1000),
                "an unreadable peer credential never authorizes"
            );
            // A helper configured for root serves root (the unit-file default).
            assert!(peer_is_authorized(Some(0), 0));
            assert!(!peer_is_authorized(Some(1000), 0));
            assert!(!peer_is_authorized(None, 0));
        }

        #[test]
        fn the_serve_loop_decides_through_peer_is_authorized() {
            // Tripwire: the accept loop must not grow its own uid expression
            // again. Needles are assembled so this test cannot count itself.
            let source = include_str!("privileged_helper.rs");
            let decision = [
                "peer_is_authorized(peer_uid(&stream), ",
                "config.allowed_uid)",
            ]
            .concat();
            assert_eq!(source.matches(decision.as_str()).count(), 1);
            let root_clause = ["config.allowed_uid", " || uid == 0"].concat();
            assert_eq!(source.matches(root_clause.as_str()).count(), 0);
        }
    }

    // Transient-accept-error handling for the serve loop
    // (`classify_accept_error` + cap + backoff): all pure, all table-tested.
    mod accept_error_handling {
        use super::super::{
            AcceptErrorAction, AcceptRetryState, MAX_CONSECUTIVE_ACCEPT_FAILURES,
            accept_failure_cap_reached, classify_accept_error, handle_accept_error,
            next_accept_failure_count, next_backoff,
        };
        use nix::errno::Errno;
        use std::io::{Error, ErrorKind};
        use std::time::Duration;

        fn raw(err: Errno) -> Error {
            Error::from_raw_os_error(err as i32)
        }

        #[test]
        fn accept_error_classifier_maps_kinds_and_raw_errnos_to_actions() {
            // Pure-kind errors (no raw OS errno behind them): loop again at once.
            for kind in [
                ErrorKind::Interrupted,
                ErrorKind::ConnectionAborted,
                ErrorKind::WouldBlock,
                ErrorKind::TimedOut,
            ] {
                assert_eq!(
                    classify_accept_error(&Error::from(kind)),
                    AcceptErrorAction::Retry,
                    "kind {kind:?} must be Retry"
                );
            }

            // Resource pressure and kernel-dropped pending connections: pause,
            // then loop again.
            for errno in [
                Errno::EMFILE,
                Errno::ENFILE,
                Errno::ENOBUFS,
                Errno::ENOMEM,
                Errno::ECONNRESET,
                Errno::EPROTO,
            ] {
                assert_eq!(
                    classify_accept_error(&raw(errno)),
                    AcceptErrorAction::Backoff,
                    "errno {errno:?} must be Backoff"
                );
            }

            // Everything else is fatal: the helper exits and systemd restarts it.
            for err in [
                Error::from(ErrorKind::PermissionDenied),
                raw(Errno::EACCES),
                raw(Errno::EINVAL),
                raw(Errno::EBADF),
                raw(Errno::ENOTSOCK),
                Error::other("synthetic non-os error"),
            ] {
                assert_eq!(
                    classify_accept_error(&err),
                    AcceptErrorAction::Fatal,
                    "error {err:?} must be Fatal"
                );
            }
        }

        #[test]
        fn accept_error_backoff_schedule_doubles_from_50ms_and_caps_at_1s() {
            assert_eq!(next_backoff(Duration::ZERO), Duration::from_millis(50));
            assert_eq!(
                next_backoff(Duration::from_millis(50)),
                Duration::from_millis(100)
            );
            assert_eq!(
                next_backoff(Duration::from_millis(100)),
                Duration::from_millis(200)
            );
            assert_eq!(
                next_backoff(Duration::from_millis(200)),
                Duration::from_millis(400)
            );
            assert_eq!(
                next_backoff(Duration::from_millis(400)),
                Duration::from_millis(800)
            );
            // 800 ms doubles past the cap and must clamp to 1 s, not 1.6 s.
            assert_eq!(
                next_backoff(Duration::from_millis(800)),
                Duration::from_secs(1)
            );
            assert_eq!(next_backoff(Duration::from_secs(1)), Duration::from_secs(1));
            // Doubling must saturate instead of overflowing on absurd input.
            assert_eq!(next_backoff(Duration::MAX), Duration::from_secs(1));
        }

        #[test]
        fn accept_error_failure_cap_trips_at_limit_and_resets_on_success() {
            let mut count = 0u32;
            for expected in 1..MAX_CONSECUTIVE_ACCEPT_FAILURES {
                count = next_accept_failure_count(count, false);
                assert_eq!(count, expected);
                assert!(
                    !accept_failure_cap_reached(count),
                    "cap must not trip at {count} consecutive failures"
                );
            }
            count = next_accept_failure_count(count, false);
            assert_eq!(count, MAX_CONSECUTIVE_ACCEPT_FAILURES);
            assert!(accept_failure_cap_reached(count));

            // A successful accept resets the counter (and only the counter being
            // zero keeps the helper serving after a storm).
            count = next_accept_failure_count(count, true);
            assert_eq!(count, 0);
            assert!(!accept_failure_cap_reached(count));

            // The bump saturates instead of overflowing.
            let saturated = next_accept_failure_count(u32::MAX, false);
            assert_eq!(saturated, u32::MAX);
            assert!(accept_failure_cap_reached(saturated));
        }

        #[test]
        fn accept_error_handler_retries_immediately_backs_off_and_keeps_fatal_message() {
            // Interrupted: retry immediately, no pause, counter bumped.
            let interrupted = Error::from(ErrorKind::Interrupted);
            let (state, pause) =
                handle_accept_error(AcceptRetryState::fresh(), &interrupted).expect("retry");
            assert_eq!(state.consecutive_failures, 1);
            assert_eq!(pause, Duration::ZERO);

            // EMFILE: backoff pauses start at 50 ms and double.
            let (state, pause) = handle_accept_error(state, &raw(Errno::EMFILE)).expect("retry");
            assert_eq!(pause, Duration::from_millis(50));
            let (state, pause) = handle_accept_error(state, &raw(Errno::EMFILE)).expect("retry");
            assert_eq!(pause, Duration::from_millis(100));
            assert_eq!(state.consecutive_failures, 3);

            // A successful accept clears the whole retry state.
            assert_eq!(state.note_success(), AcceptRetryState::fresh());

            // Fatal error: exactly the message the helper returned before this fix.
            let fatal = raw(Errno::EACCES);
            let err = handle_accept_error(AcceptRetryState::fresh(), &fatal).expect_err("fatal");
            assert_eq!(
                err,
                format!("accept privileged helper connection failed: {fatal}")
            );

            // The cap turns a persistent storm into a failure systemd can restart.
            let mut state = AcceptRetryState::fresh();
            for _ in 1..MAX_CONSECUTIVE_ACCEPT_FAILURES {
                let (next, _) = handle_accept_error(state, &interrupted).expect("retry");
                state = next;
            }
            assert_eq!(
                state.consecutive_failures,
                MAX_CONSECUTIVE_ACCEPT_FAILURES - 1
            );
            let err = handle_accept_error(state, &interrupted).expect_err("cap reached");
            assert!(
                err.starts_with("accept privileged helper connection failed: "),
                "cap error must keep the historic prefix: {err}"
            );
            assert!(
                err.contains("consecutive failed accepts"),
                "cap error must name the cap: {err}"
            );
        }
    }
}
