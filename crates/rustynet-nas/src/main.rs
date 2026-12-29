#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
//! `rustynet-nas` daemon binary — the tunnel-only, default-deny
//! storage endpoint for the `nas` preset (NAS design §3/§4).
//!
//! Startup is fail-closed end to end: a non-tunnel-shaped bind, a
//! missing/short/world-readable at-rest key, or an insecure data
//! root each refuse to start. At runtime every connection AND every
//! frame re-checks the daemon-materialised access state, so a
//! revoked peer's next frame is refused even mid-session
//! (SecurityMinimumBar §6.E controls E2/E3 at the service layer;
//! the daemon's exposure controller owns listener teardown).
//!
//! Identity: the connection's tunnel source address is resolved
//! against the daemon-written `peers.v1` map (overlay-ip → node-id,
//! derived from signed state). The wire protocol carries no
//! identity material; nothing client-supplied is trusted.
//!
//! Logs carry ids/counts only — never file contents or key bytes.
//!
//! Connection boundary (RSA-0048 port): the accept loop caps concurrent
//! serving connections and refuses above the cap (fail closed, never
//! queued); every served connection runs under per-call read/write
//! deadlines plus a whole-connection lifetime, so neither a flooding nor
//! a trickling peer can pin a thread and socket forever.

#![cfg(feature = "daemon")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustynet_nas::protocol::{self, MAX_FRAME_LEN, PROTOCOL_VERSION, Request, Response};
use rustynet_nas::store::NasStore;

const ACCESS_GRANTS_FILE: &str = "grants.v1";
const ACCESS_PEERS_FILE: &str = "peers.v1";

/// RSA-0048 port (NAS connection boundary). Per-call read/write deadlines
/// bound a single stalled frame; a legitimate inter-frame gap for an
/// enrolled mesh peer is normal, but a per-call horizon alone cannot
/// bound a trickling peer: one byte per call window keeps every
/// individual `read` inside it forever, so the whole-connection lifetime
/// below bounds total exposure, and the connection cap bounds how many
/// connections can consume that budget at once. All are applied at the
/// connection boundary (`serve_connection_with_timeouts`), before any
/// protocol or access-state work, and are unrelated to authentication:
/// identity still comes only from the tunnel source address, per frame.
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECTION_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Whole-connection wall-clock budget (RSA-0048). Per-call timeouts
/// cannot bound a peer that trickles bytes, so a connection is dropped
/// outright once this lifetime elapses; the bound is enforced inside the
/// frame read path ([`DeadlineReader`]), so it fires even mid-frame.
/// A held connection costs at most this budget, and the connection cap
/// bounds how many such budgets can be consumed at once.
const CONNECTION_MAX_LIFETIME: Duration = Duration::from_secs(900);

/// RSA-0048: cap on concurrently served connections (one thread each).
/// Above the cap a new connection is refused — not queued — so total
/// serving threads, memory and sockets stay bounded even under a peer's
/// connection flood: the refusal is the fail-closed direction.
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// Per-connection I/O deadlines (RSA-0048). `production()` is the
/// deployed triple; tests inject shorter deadlines so the drop behaviour
/// is observable in CI without waiting on production-scale timeouts.
#[derive(Clone, Copy)]
struct ConnectionTimeouts {
    read: Duration,
    write: Duration,
    lifetime: Duration,
}

impl ConnectionTimeouts {
    fn production() -> Self {
        Self {
            read: CONNECTION_READ_TIMEOUT,
            write: CONNECTION_WRITE_TIMEOUT,
            lifetime: CONNECTION_MAX_LIFETIME,
        }
    }
}

/// Count of connections currently being served (RSA-0048). `try_acquire`
/// takes a slot; `release` returns it when the serving thread finishes.
/// The compare-and-swap loop means the count can never exceed
/// [`MAX_CONCURRENT_CONNECTIONS`], even under concurrent accept races.
struct ConnectionGate {
    active: AtomicUsize,
}

impl ConnectionGate {
    fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
        }
    }

    /// Take a serving slot. `false` means the gate is at capacity: the
    /// caller must refuse the connection (fail closed), never queue it.
    fn try_acquire(&self) -> bool {
        let mut current = self.active.load(Ordering::SeqCst);
        loop {
            if current >= MAX_CONCURRENT_CONNECTIONS {
                return false;
            }
            match self.active.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    fn release(&self) {
        let before = self.active.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(before >= 1, "connection gate released below zero");
    }

    #[cfg(test)]
    fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
}

/// A gate slot owned by the serving thread and released on `Drop`
/// (RSA-0048), so every exit path returns it: normal end, error return,
/// and a panic unwinding through the thread. A plain `release()` call
/// after `serve_connection` would leak the slot on panic, and 64 panics
/// would brick the endpoint into refusing every peer forever. The slot
/// is created only after a successful `try_acquire`, so
/// release-without-acquire (counter underflow) is structurally
/// impossible.
struct ServingSlot {
    gate: Arc<ConnectionGate>,
}

impl ServingSlot {
    /// Take a serving slot, or `None` if the gate is at capacity (the
    /// caller must refuse the connection — fail closed, never queue).
    fn acquire(gate: &Arc<ConnectionGate>) -> Option<Self> {
        gate.try_acquire().then(|| Self {
            gate: Arc::clone(gate),
        })
    }
}

impl Drop for ServingSlot {
    fn drop(&mut self) {
        self.gate.release();
    }
}

/// Workspace CLI convention (FIS-0017 "relay pattern"): a usage constant,
/// `--help`/`-h`, and an argv-injectable parse seam with unit tests.
const USAGE: &str = "Usage: rustynet-nas [OPTIONS]\n\n\
Options:\n  \
  --bind <ADDR>                    Tunnel-address TCP bind (required; wildcard/loopback refused)\n  \
  --data-root <PATH>               Storage root directory (required)\n  \
  --access-dir <PATH>              Daemon-materialised access-state directory (required)\n  \
  --at-rest-key-credential <NAME>  systemd credential name holding the 32-byte at-rest key\n  \
  --at-rest-key-file <PATH>        File holding the 32-byte at-rest key (mode 0600)\n                                   \
  (one of --at-rest-key-credential / --at-rest-key-file is required)\n  \
  --help, -h                       Show this help";

fn main() {
    let exit_code = match run() {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("[rustynet-nas] fatal (fail-closed): {err}");
            1
        }
    };
    std::process::exit(exit_code);
}

struct Config {
    bind: SocketAddr,
    data_root: PathBuf,
    access_dir: PathBuf,
    key: [u8; 32],
}

/// Parse outcome: either a validated config or an explicit help request.
/// A separate variant (rather than `exit(0)` inside the parser) keeps the
/// parse seam pure and unit-testable.
enum ParseOutcome {
    Config(Config),
    Help,
}

// Manual impl, never derived: `Config` carries the 32-byte at-rest key,
// which must never appear in Debug output (SecurityMinimumBar secrets
// hygiene).
impl std::fmt::Debug for ParseOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseOutcome::Config(config) => f
                .debug_struct("Config")
                .field("bind", &config.bind)
                .field("data_root", &config.data_root)
                .field("access_dir", &config.access_dir)
                .field("key", &"[redacted]")
                .finish(),
            ParseOutcome::Help => f.write_str("Help"),
        }
    }
}

fn run() -> Result<(), String> {
    let config = match parse_and_validate_config_from(std::env::args().skip(1))? {
        ParseOutcome::Help => {
            eprintln!("{USAGE}");
            return Ok(());
        }
        ParseOutcome::Config(config) => config,
    };
    let store = NasStore::open(&config.data_root, config.key)
        .map_err(|err| format!("store open refused: {err}"))?;
    let store = Arc::new(store);
    let access_dir = Arc::new(config.access_dir);

    let listener = TcpListener::bind(config.bind)
        .map_err(|err| format!("bind {} failed: {err}", config.bind))?;
    eprintln!(
        "[rustynet-nas] serving on {} (default-deny; access state from {})",
        config.bind,
        access_dir.display()
    );

    let gate = Arc::new(ConnectionGate::new());
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => handle_accepted_connection(stream, &store, &access_dir, &gate),
            Err(err) => eprintln!("[rustynet-nas] accept failed: {err}"),
        }
    }
    Ok(())
}

/// Per-connection admission (RSA-0048 port): disable Nagle, take a slot
/// from the connection gate, and hand the stream to its own thread under
/// the production I/O deadlines. At capacity the connection is refused
/// (fail closed) with a protocol-level Error response and closed — never
/// queued. Authentication and identity resolution are unchanged: they
/// happen per-frame inside `serve_connection`, from the tunnel source
/// address only.
fn handle_accepted_connection(
    stream: TcpStream,
    store: &Arc<NasStore>,
    access_dir: &Arc<PathBuf>,
    gate: &Arc<ConnectionGate>,
) {
    // Disable Nagle: small control-plane frames must not stall on
    // delayed ACKs. A failed setsockopt is logged but must not kill the
    // session.
    if let Err(err) = stream.set_nodelay(true) {
        eprintln!("[rustynet-nas] set_nodelay failed (continuing): {err}");
    }
    let Some(slot) = ServingSlot::acquire(gate) else {
        eprintln!(
            "[rustynet-nas] connection cap {MAX_CONCURRENT_CONNECTIONS} reached; \
             refusing connection (fail closed)"
        );
        refuse_connection_at_cap(stream);
        return;
    };
    let store = Arc::clone(store);
    let access_dir = Arc::clone(access_dir);
    // `Builder::spawn` (unlike `std::thread::spawn`) reports thread-
    // creation failure instead of panicking: on failure the connection is
    // dropped and the slot returns via `ServingSlot::drop`, so neither the
    // accept loop nor the cap is corrupted by a failed spawn.
    let spawn_result = std::thread::Builder::new()
        .name("nas-conn".to_owned())
        .spawn(move || {
            let _slot = slot;
            let result = serve_connection(stream, &store, &access_dir);
            if let Err(err) = result {
                eprintln!("[rustynet-nas] session ended: {err}");
            }
        });
    if let Err(err) = spawn_result {
        eprintln!(
            "[rustynet-nas] serve thread spawn failed; connection dropped (fail closed): {err}"
        );
    }
}

/// RSA-0048 refusal path: one bounded write of a protocol Error response
/// (so a peer can tell a cap refusal from a network fault), then the
/// stream is dropped. The write is bounded by the production write
/// timeout, so a refusing-but-unread peer cannot stall the accept loop.
fn refuse_connection_at_cap(mut stream: TcpStream) {
    let _ = stream.set_write_timeout(Some(CONNECTION_WRITE_TIMEOUT));
    let _ = write_frame(
        &mut stream,
        &protocol::encode_response(&Response::Error {
            message: format!(
                "nas connection cap {MAX_CONCURRENT_CONNECTIONS} reached; \
                 connection refused, retry later"
            ),
        }),
    );
}

fn parse_and_validate_config_from(
    args: impl IntoIterator<Item = String>,
) -> Result<ParseOutcome, String> {
    let mut bind: Option<SocketAddr> = None;
    let mut data_root: Option<PathBuf> = None;
    let mut access_dir: Option<PathBuf> = None;
    let mut key_credential: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;

    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match flag.as_str() {
            "--bind" => {
                bind = Some(
                    value("--bind")?
                        .parse()
                        .map_err(|err| format!("--bind: {err}"))?,
                )
            }
            "--data-root" => data_root = Some(PathBuf::from(value("--data-root")?)),
            "--access-dir" => access_dir = Some(PathBuf::from(value("--access-dir")?)),
            "--at-rest-key-credential" => key_credential = Some(value("--at-rest-key-credential")?),
            "--at-rest-key-file" => key_file = Some(PathBuf::from(value("--at-rest-key-file")?)),
            "--help" | "-h" => return Ok(ParseOutcome::Help),
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let bind = bind.ok_or("--bind is required")?;
    validate_tunnel_shaped_bind(bind.ip())?;
    let data_root = data_root.ok_or("--data-root is required")?;
    let access_dir = access_dir.ok_or("--access-dir is required")?;
    let key = load_at_rest_key(key_credential.as_deref(), key_file.as_deref())?;

    Ok(ParseOutcome::Config(Config {
        bind,
        data_root,
        access_dir,
        key,
    }))
}

/// E1 (bin-side layer): refuse bind shapes that can never be the
/// tunnel address. The authoritative tunnel-address check lives in
/// the daemon (`rustynetd::service_exposure::validate_tunnel_only_bind`
/// against signed state) and the nftables scope table; this startup
/// check fails closed on the unambiguous misconfigurations.
fn validate_tunnel_shaped_bind(ip: IpAddr) -> Result<(), String> {
    if ip.is_unspecified() {
        return Err("refusing wildcard bind (0.0.0.0/::): the NAS endpoint is tunnel-only".into());
    }
    if ip.is_loopback() {
        return Err("refusing loopback bind: mesh peers cannot reach loopback".into());
    }
    if ip.is_multicast() {
        return Err("refusing multicast bind".into());
    }
    Ok(())
}

fn load_at_rest_key(credential: Option<&str>, key_file: Option<&Path>) -> Result<[u8; 32], String> {
    let path = match (credential, key_file) {
        (Some(name), _) => {
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err("invalid credential name".into());
            }
            let dir = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(
                "CREDENTIALS_DIRECTORY not set (systemd LoadCredentialEncrypted required)",
            )?;
            PathBuf::from(dir).join(name)
        }
        (None, Some(path)) => path.to_path_buf(),
        (None, None) => {
            return Err("one of --at-rest-key-credential / --at-rest-key-file is required".into());
        }
    };

    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|err| format!("at-rest key unavailable at {}: {err}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "at-rest key at {} must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "at-rest key mode {mode:o} grants group/world access; chmod 600 required"
            ));
        }
    }
    let bytes = std::fs::read(&path)
        .map_err(|err| format!("read at-rest key {} failed: {err}", path.display()))?;
    if bytes.len() != 32 {
        return Err(format!(
            "at-rest key must be exactly 32 bytes (got {})",
            bytes.len()
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    // Content degeneracy gate (fail closed BEFORE any store init). A
    // zero-filled or constant-byte 32-byte file passes every structural
    // check above yet seals all NAS data under a publicly-known key —
    // the typical result of a truncate-grown or placeholder key file.
    // The upstream AEAD layer rejects the all-zero case too (defense in
    // depth); this is the proper enforcement point because it names the
    // misprovisioned FILE to the operator instead of surfacing as an
    // opaque crypto error mid-seal.
    if key.iter().all(|byte| *byte == 0) {
        return Err(
            "at-rest key content is entirely zero bytes (degenerate); refusing to encrypt \
             under a publicly-known key — provision 32 random bytes"
                .into(),
        );
    }
    if key.iter().all(|byte| *byte == key[0]) {
        return Err(
            "at-rest key content is a single repeated byte (degenerate); refusing to encrypt \
             under a guessable key — provision 32 random bytes"
                .into(),
        );
    }
    Ok(key)
}

/// Read the daemon-materialised access state. Missing/unreadable
/// files ⇒ deny-all (fail-closed): a NAS with no signed grants
/// serves nobody.
fn load_access_state(access_dir: &Path) -> (Vec<String>, BTreeMap<IpAddr, String>) {
    let grants = std::fs::read_to_string(access_dir.join(ACCESS_GRANTS_FILE))
        .map(|body| {
            body.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut peers = BTreeMap::new();
    if let Ok(body) = std::fs::read_to_string(access_dir.join(ACCESS_PEERS_FILE)) {
        for line in body.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((ip_raw, node_id)) = line.split_once(' ')
                && let Ok(ip) = ip_raw.parse::<IpAddr>()
            {
                peers.insert(ip, node_id.trim().to_owned());
            }
        }
    }
    (grants, peers)
}

/// Per-frame admission: resolve identity from the tunnel source and
/// require a current grant. Re-reading per frame keeps revocation
/// immediate at this layer.
fn admitted_peer(access_dir: &Path, source: IpAddr) -> Result<String, String> {
    let (grants, peers) = load_access_state(access_dir);
    let node_id = peers
        .get(&source)
        .ok_or_else(|| format!("tunnel source {source} has no signed identity; refused"))?;
    if grants.iter().any(|grant| grant == node_id) {
        Ok(node_id.clone())
    } else {
        Err(format!("peer {node_id} is not authorised (default-deny)"))
    }
}

fn serve_connection(stream: TcpStream, store: &NasStore, access_dir: &Path) -> Result<(), String> {
    serve_connection_with_timeouts(stream, store, access_dir, ConnectionTimeouts::production())
}

/// RSA-0048: the I/O deadlines are applied at the very top of the
/// connection, before any protocol or access-state work, and a failure to
/// arm them drops the connection (fail closed) rather than serving it
/// unbounded. The frame read path additionally runs under the
/// whole-connection lifetime ([`DeadlineReader`]), so a peer that
/// trickles bytes — keeping every individual `read` inside its per-call
/// horizon — is still dropped when the connection's wall-clock budget is
/// spent.
fn serve_connection_with_timeouts(
    mut stream: TcpStream,
    store: &NasStore,
    access_dir: &Path,
    timeouts: ConnectionTimeouts,
) -> Result<(), String> {
    stream
        .set_read_timeout(Some(timeouts.read))
        .map_err(|err| format!("connection read timeout unavailable: {err}"))?;
    stream
        .set_write_timeout(Some(timeouts.write))
        .map_err(|err| format!("connection write timeout unavailable: {err}"))?;

    let source = stream
        .peer_addr()
        .map_err(|err| format!("peer addr unavailable: {err}"))?
        .ip();

    let frame_deadline = Instant::now() + timeouts.lifetime;
    loop {
        let mut reader = DeadlineReader {
            stream: &mut stream,
            deadline: frame_deadline,
            per_call: timeouts.read,
        };
        let body = match read_frame(&mut reader) {
            Ok(Some(body)) => body,
            Ok(None) => return Ok(()),
            Err(err) => return Err(err),
        };

        // Identity + authorisation re-checked on EVERY frame.
        let peer_node_id = match admitted_peer(access_dir, source) {
            Ok(id) => id,
            Err(reason) => {
                let _ = write_frame(
                    &mut stream,
                    &protocol::encode_response(&Response::Error { message: reason }),
                );
                return Ok(());
            }
        };

        let request = match protocol::decode_request(&body) {
            Ok(request) => request,
            Err(err) => {
                let _ = write_frame(
                    &mut stream,
                    &protocol::encode_response(&Response::Error {
                        message: format!("malformed request: {err}"),
                    }),
                );
                return Ok(());
            }
        };

        let response = handle_request(store, &peer_node_id, request);
        write_frame(&mut stream, &protocol::encode_response(&response))?;
    }
}

fn handle_request(store: &NasStore, peer_node_id: &str, request: Request) -> Response {
    let deny = |err: &dyn std::fmt::Display| Response::Error {
        message: err.to_string(),
    };
    match request {
        Request::Hello { .. } => match store.usage(peer_node_id) {
            Ok(quota) => Response::HelloOk {
                version: PROTOCOL_VERSION,
                quota_limit_bytes: quota.limit_bytes,
                quota_used_bytes: quota.used_bytes,
            },
            Err(err) => deny(&err),
        },
        Request::PutChunk { content_hash, data } => {
            match store.put_chunk(peer_node_id, &content_hash, &data) {
                Ok(()) => Response::Ok,
                Err(err) => deny(&err),
            }
        }
        Request::GetChunk { content_hash } => match store.get_chunk(peer_node_id, &content_hash) {
            Ok(data) => Response::Chunk { data },
            Err(err) => deny(&err),
        },
        Request::CommitSnapshot {
            snapshot_id,
            manifest,
        } => match store.commit_snapshot(peer_node_id, &snapshot_id, &manifest) {
            Ok(()) => Response::Ok,
            Err(err) => deny(&err),
        },
        Request::ListSnapshots => match store.list_snapshots(peer_node_id) {
            Ok(entries) => Response::Snapshots {
                snapshot_ids: entries
                    .into_iter()
                    .filter(|entry| !entry.soft_deleted)
                    .map(|entry| entry.snapshot_id)
                    .collect(),
            },
            Err(err) => deny(&err),
        },
        Request::GetSnapshot { snapshot_id } => {
            match store.get_snapshot(peer_node_id, &snapshot_id) {
                Ok(manifest) => Response::Snapshot { manifest },
                Err(err) => deny(&err),
            }
        }
        Request::DeleteSnapshot { snapshot_id } => {
            match store.delete_snapshot(peer_node_id, &snapshot_id) {
                Ok(()) => Response::Ok,
                Err(err) => deny(&err),
            }
        }
        Request::Usage => match store.usage(peer_node_id) {
            Ok(quota) => Response::Usage {
                quota_limit_bytes: quota.limit_bytes,
                quota_used_bytes: quota.used_bytes,
            },
            Err(err) => deny(&err),
        },
    }
}

/// Per-`read` deadline enforcement (RSA-0048 port). A per-call timeout
/// alone cannot bound a trickling peer: one byte per call window keeps
/// every individual `read` inside its call horizon forever. Each `read`
/// is therefore bounded by the smaller of the per-call timeout and the
/// lifetime remaining, and an expired lifetime is surfaced as
/// `ErrorKind::TimedOut` — never `UnexpectedEof`, which `read_frame`
/// would otherwise mistake for a clean client close.
struct DeadlineReader<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
    per_call: Duration,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "connection lifetime exceeded")
            })?;
        self.stream
            .set_read_timeout(Some(remaining.min(self.per_call)))
            .map_err(std::io::Error::other)?;
        self.stream.read(buf)
    }
}

/// Length-prefixed frame read with the cap enforced BEFORE
/// allocation. `Ok(None)` = orderly EOF between frames.
fn read_frame(stream: &mut impl Read) -> Result<Option<Vec<u8>>, String> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(format!("frame length read failed: {err}")),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(format!("frame of {len} bytes exceeds cap {MAX_FRAME_LEN}"));
    }
    let mut body = vec![0u8; len];
    stream
        .read_exact(&mut body)
        .map_err(|err| format!("frame body read failed: {err}"))?;
    Ok(Some(body))
}

/// Frames with bodies at or below this size are coalesced with their 4-byte
/// length prefix into a single `write_all`, so with `TCP_NODELAY` enabled the
/// prefix never departs as its own segment. This covers every control-plane
/// frame; bulk data chunks (up to `MAX_CHUNK_LEN`, 4 MiB) keep the
/// header-then-body write pair, where copying megabytes to save one 4-byte
/// segment would be a net loss.
const FRAME_COALESCE_MAX: usize = 8 * 1024;

fn write_frame(stream: &mut impl Write, body: &[u8]) -> Result<(), String> {
    let header = (body.len() as u32).to_be_bytes();
    if body.len() <= FRAME_COALESCE_MAX {
        let mut frame = Vec::with_capacity(header.len() + body.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(body);
        stream
            .write_all(&frame)
            .map_err(|err| format!("frame write failed: {err}"))
    } else {
        stream
            .write_all(&header)
            .and_then(|_| stream.write_all(body))
            .map_err(|err| format!("frame write failed: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::{ParseOutcome, USAGE, parse_and_validate_config_from};
    use std::path::PathBuf;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn validate_tunnel_shaped_bind_rejects_public_and_unreachable() {
        use super::validate_tunnel_shaped_bind;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        // A mesh (private) address is accepted.
        assert!(validate_tunnel_shaped_bind(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2))).is_ok());
        assert!(
            validate_tunnel_shaped_bind(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)))
                .is_ok()
        );
        // Wildcard bind (0.0.0.0 / ::) is refused: it would expose the endpoint
        // beyond the tunnel.
        assert!(validate_tunnel_shaped_bind(IpAddr::V4(Ipv4Addr::UNSPECIFIED)).is_err());
        assert!(validate_tunnel_shaped_bind(IpAddr::V6(Ipv6Addr::UNSPECIFIED)).is_err());
        // Loopback is refused (unreachable by mesh peers).
        assert!(validate_tunnel_shaped_bind(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_err());
        assert!(validate_tunnel_shaped_bind(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_err());
        // Multicast is refused.
        assert!(validate_tunnel_shaped_bind(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))).is_err());
    }

    /// Deterministic non-degenerate 32-byte key (varied bytes; must pass
    /// the constant-byte degeneracy gate).
    fn valid_test_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        for (index, byte) in key.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(37).wrapping_add(0x11);
        }
        key
    }

    /// 32-byte 0600 key file at a unique temp path with arbitrary
    /// contents (std-only; the crate has no tempfile dev-dependency).
    fn write_key_file_with(tag: &str, contents: [u8; 32]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "rustynet-nas-test-key-{}-{tag}",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("write key file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod key file");
        }
        path
    }

    /// 32-byte 0600 key file holding a valid (non-degenerate) key.
    fn write_key_file(tag: &str) -> PathBuf {
        write_key_file_with(tag, valid_test_key())
    }

    #[test]
    fn nas_args_parse_full_valid_argv() {
        let key = write_key_file("full");
        let key_arg = key.to_str().expect("utf8 temp path");
        let parsed = parse_and_validate_config_from(args(&[
            "--bind",
            "100.64.0.7:7423",
            "--data-root",
            "/var/lib/rustynet-nas/data",
            "--access-dir",
            "/var/lib/rustynet-nas/access",
            "--at-rest-key-file",
            key_arg,
        ]))
        .expect("valid argv parses");
        let ParseOutcome::Config(config) = parsed else {
            panic!("expected config outcome");
        };
        assert_eq!(config.bind.to_string(), "100.64.0.7:7423");
        assert_eq!(
            config.data_root,
            PathBuf::from("/var/lib/rustynet-nas/data")
        );
        assert_eq!(
            config.access_dir,
            PathBuf::from("/var/lib/rustynet-nas/access")
        );
        assert_eq!(config.key, valid_test_key());
        let _ = std::fs::remove_file(&key);
    }

    #[test]
    fn nas_args_each_required_flag_missing_errors_verbatim() {
        let key = write_key_file("required");
        let key_arg = key.to_str().expect("utf8 temp path");

        let err = parse_and_validate_config_from(args(&[
            "--data-root",
            "d",
            "--access-dir",
            "a",
            "--at-rest-key-file",
            key_arg,
        ]))
        .expect_err("missing --bind must refuse");
        assert_eq!(err, "--bind is required");

        let err = parse_and_validate_config_from(args(&[
            "--bind",
            "100.64.0.7:7423",
            "--access-dir",
            "a",
            "--at-rest-key-file",
            key_arg,
        ]))
        .expect_err("missing --data-root must refuse");
        assert_eq!(err, "--data-root is required");

        let err = parse_and_validate_config_from(args(&[
            "--bind",
            "100.64.0.7:7423",
            "--data-root",
            "d",
            "--at-rest-key-file",
            key_arg,
        ]))
        .expect_err("missing --access-dir must refuse");
        assert_eq!(err, "--access-dir is required");

        let _ = std::fs::remove_file(&key);
    }

    #[test]
    fn nas_args_key_source_exactly_one_required() {
        let err = parse_and_validate_config_from(args(&[
            "--bind",
            "100.64.0.7:7423",
            "--data-root",
            "d",
            "--access-dir",
            "a",
        ]))
        .expect_err("missing key source must refuse");
        assert_eq!(
            err,
            "one of --at-rest-key-credential / --at-rest-key-file is required"
        );
    }

    #[test]
    fn nas_args_unknown_argument_rejected() {
        let err = parse_and_validate_config_from(args(&["--bogus"]))
            .expect_err("unknown flag must refuse");
        assert_eq!(err, "unknown argument: --bogus");
    }

    // Adversarial content tests for `load_at_rest_key`: a structurally
    // perfect (32 bytes, mode 0600) but degenerate key file must fail
    // closed BEFORE any store init.
    mod at_rest_key_content {
        use super::super::load_at_rest_key;
        use super::{valid_test_key, write_key_file_with};
        use std::path::Path;

        fn cleanup(path: &Path) {
            let _ = std::fs::remove_file(path);
        }

        #[test]
        fn rejects_zero_filled_key_file_fail_closed() {
            let path = write_key_file_with("all-zero", [0u8; 32]);
            let err =
                load_at_rest_key(None, Some(&path)).expect_err("all-zero key must be refused");
            assert!(
                err.contains("zero bytes"),
                "refusal must name the degenerate content, got: {err}"
            );
            // Error text carries no key material (static diagnostic only).
            assert!(
                !err.contains("0x00") && !err.contains(&format!("{:?}", [0u8; 32])),
                "error must not echo key bytes: {err}"
            );
            cleanup(&path);
        }

        #[test]
        fn rejects_constant_byte_key_file_fail_closed() {
            let path = write_key_file_with("constant", [0x5Au8; 32]);
            let err =
                load_at_rest_key(None, Some(&path)).expect_err("constant-byte key must be refused");
            assert!(
                err.contains("repeated byte"),
                "refusal must name the degenerate pattern, got: {err}"
            );
            cleanup(&path);
        }

        #[test]
        fn accepts_near_zero_key_with_single_nonzero_byte() {
            // One non-zero byte is not a constant-byte pattern; the
            // gate rejects fully-degenerate keys only, mirroring the
            // upstream AEAD WeakMaterial rule (all-zero only).
            let mut near_zero = [0u8; 32];
            near_zero[17] = 0x01;
            let path = write_key_file_with("near-zero", near_zero);
            let loaded =
                load_at_rest_key(None, Some(&path)).expect("near-zero key must be accepted");
            assert_eq!(loaded, near_zero);
            cleanup(&path);
        }

        #[test]
        fn accepts_varied_non_degenerate_key() {
            let expected = valid_test_key();
            let path = write_key_file_with("varied", expected);
            let loaded = load_at_rest_key(None, Some(&path)).expect("valid key accepted");
            assert_eq!(loaded, expected);
            cleanup(&path);
        }

        #[test]
        fn rejects_wrong_length_key_file_still_enforced() {
            let path = std::env::temp_dir().join(format!(
                "rustynet-nas-test-key-{}-short",
                std::process::id()
            ));
            std::fs::write(&path, vec![0x11u8; 31]).expect("write short key file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .expect("chmod key file");
            }
            let err = load_at_rest_key(None, Some(&path))
                .expect_err("wrong-length key file must stay refused");
            assert!(err.contains("exactly 32 bytes"), "got: {err}");
            cleanup(&path);
        }
    }

    #[test]
    fn nas_args_missing_value_rejected() {
        let err = parse_and_validate_config_from(args(&["--bind"]))
            .expect_err("flag without value must refuse");
        assert_eq!(err, "missing value for --bind");
    }

    #[test]
    fn nas_args_help_flag_short_and_long() {
        assert!(matches!(
            parse_and_validate_config_from(args(&["--help"])).expect("help parses"),
            ParseOutcome::Help
        ));
        assert!(matches!(
            parse_and_validate_config_from(args(&["-h"])).expect("help parses"),
            ParseOutcome::Help
        ));
        // Help wins even alongside other (possibly incomplete) flags.
        assert!(matches!(
            parse_and_validate_config_from(args(&["--bind", "100.64.0.7:7423", "--help"]))
                .expect("help parses"),
            ParseOutcome::Help
        ));
    }

    #[test]
    fn nas_args_systemd_execstart_shape_parses() {
        // The exact argv shape from scripts/systemd/rustynet-nas.service
        // ExecStart (placeholder values). The credential path needs
        // CREDENTIALS_DIRECTORY at runtime, deliberately absent here —
        // reaching the key-loading error proves every ExecStart flag parsed.
        let err = parse_and_validate_config_from(args(&[
            "--bind",
            "100.64.0.7:7423",
            "--data-root",
            "/var/lib/rustynet-nas/data",
            "--access-dir",
            "/var/lib/rustynet-nas/access",
            "--at-rest-key-credential",
            "nas_at_rest_key",
        ]))
        .expect_err("credential load must fail outside systemd");
        assert!(
            err.contains("CREDENTIALS_DIRECTORY") || err.contains("at-rest key unavailable"),
            "expected key-loading error (all flags parsed), got: {err}"
        );
    }

    #[test]
    fn nas_args_help_text_snapshot() {
        for token in [
            "--bind",
            "--data-root",
            "--access-dir",
            "--at-rest-key-credential",
            "--at-rest-key-file",
            "--help",
        ] {
            assert!(USAGE.contains(token), "usage text missing {token}");
        }
        assert!(USAGE.contains("one of --at-rest-key-credential / --at-rest-key-file"));
    }

    /// Records every `write` call so tests can assert both the exact wire
    /// bytes and how many writes produced them.
    #[derive(Default)]
    struct CountingSink {
        writes: usize,
        bytes: Vec<u8>,
    }

    impl std::io::Write for CountingSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes += 1;
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_frame_bytes_identical_across_coalesce_boundary() {
        use super::{FRAME_COALESCE_MAX, write_frame};
        for len in [0, 1, FRAME_COALESCE_MAX, FRAME_COALESCE_MAX + 1] {
            let body = vec![0xA5u8; len];
            let mut sink = CountingSink::default();
            write_frame(&mut sink, &body).expect("write_frame");
            let mut expected = (len as u32).to_be_bytes().to_vec();
            expected.extend_from_slice(&body);
            assert_eq!(
                sink.bytes, expected,
                "wire bytes must not depend on the coalescing path (len {len})"
            );
            if len <= FRAME_COALESCE_MAX {
                assert_eq!(
                    sink.writes, 1,
                    "coalesced path must issue exactly one write (len {len})"
                );
            } else {
                assert_eq!(
                    sink.writes, 2,
                    "large-frame path keeps the header-then-body pair (len {len})"
                );
            }
        }
    }

    #[test]
    fn write_frame_round_trips_through_read_frame_across_boundary() {
        use super::{FRAME_COALESCE_MAX, read_frame, write_frame};
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let mut client = TcpStream::connect(addr).expect("connect");
        let (mut server, _) = listener.accept().expect("accept");
        for len in [0, FRAME_COALESCE_MAX, FRAME_COALESCE_MAX + 1] {
            let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            write_frame(&mut client, &body).expect("write_frame");
            let read = read_frame(&mut server)
                .expect("read_frame")
                .expect("frame present");
            assert_eq!(
                read, body,
                "round-trip must be lossless across the coalesce boundary (len {len})"
            );
        }
    }

    // RSA-0048 port witnesses (NAS connection boundary): the cap, the
    // per-call deadlines and the whole-connection lifetime.

    #[test]
    fn connection_gate_holds_the_cap_and_restores_released_slots() {
        use super::{ConnectionGate, MAX_CONCURRENT_CONNECTIONS};
        let gate = ConnectionGate::new();
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            assert!(gate.try_acquire(), "slots below the cap must be admitted");
        }
        assert_eq!(gate.active(), MAX_CONCURRENT_CONNECTIONS);
        assert!(
            !gate.try_acquire(),
            "a full gate must refuse additional connections"
        );
        gate.release();
        assert_eq!(gate.active(), MAX_CONCURRENT_CONNECTIONS - 1);
        assert!(
            gate.try_acquire(),
            "a released slot must be admissible again"
        );
        assert!(!gate.try_acquire(), "the cap must hold after restoration");
    }

    #[test]
    fn stalled_client_is_dropped_not_held_forever() {
        // RSA-0048 port: a connected client that sends no bytes must be
        // dropped once the per-connection read deadline elapses, not held
        // (thread + socket) indefinitely.
        use super::{ConnectionTimeouts, NasStore, serve_connection_with_timeouts};
        use std::net::{TcpListener, TcpStream};
        use std::path::Path;
        use std::time::Duration;
        let data_root =
            std::env::temp_dir().join(format!("rustynet-nas-stall-{}", std::process::id()));
        std::fs::create_dir_all(&data_root).expect("create data root");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&data_root, std::fs::Permissions::from_mode(0o700))
                .expect("chmod data root");
        }
        let store = NasStore::open(&data_root, valid_test_key()).expect("store open");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept client");
            let result = serve_connection_with_timeouts(
                stream,
                &store,
                Path::new("/nonexistent"),
                ConnectionTimeouts {
                    read: Duration::from_millis(200),
                    write: Duration::from_millis(200),
                    lifetime: Duration::from_secs(5),
                },
            );
            tx.send(result).expect("report serve result");
        });
        let _client = TcpStream::connect(addr).expect("connect to nas");
        let started = std::time::Instant::now();
        let result = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("serve must end after the read deadline, not hold the client");
        let elapsed = started.elapsed();
        assert!(
            result.is_err(),
            "a stalled client must be dropped as an error, not served: {result:?}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "drop must happen near the 200ms deadline, took {elapsed:?}"
        );
        handle.join().expect("serve thread finishes");
    }

    #[test]
    fn trickling_client_is_dropped_by_the_connection_lifetime() {
        // A client trickling one body byte every 100ms inside a
        // never-completing frame keeps every individual `read` inside its
        // per-call window, so no per-call timeout ever fires. The
        // whole-connection lifetime must still drop it (and with it the
        // gate slot and the socket).
        use super::{ConnectionTimeouts, NasStore, serve_connection_with_timeouts};
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};
        use std::path::Path;
        use std::time::Duration;
        let data_root =
            std::env::temp_dir().join(format!("rustynet-nas-trickle-{}", std::process::id()));
        std::fs::create_dir_all(&data_root).expect("create data root");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&data_root, std::fs::Permissions::from_mode(0o700))
                .expect("chmod data root");
        }
        let store = NasStore::open(&data_root, valid_test_key()).expect("store open");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept client");
            let result = serve_connection_with_timeouts(
                stream,
                &store,
                Path::new("/nonexistent"),
                ConnectionTimeouts {
                    read: Duration::from_millis(200),
                    write: Duration::from_millis(200),
                    lifetime: Duration::from_millis(700),
                },
            );
            let _ = tx.send(result);
        });
        let trickler = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).expect("connect to nas");
            client
                .set_write_timeout(Some(Duration::from_secs(2)))
                .expect("client write timeout");
            // Frame header declaring a 1,000,000-byte body (<=
            // MAX_FRAME_LEN), then one body byte every 100ms: always
            // inside the per-call read window, never completing the frame.
            let _ = client.write_all(&1_000_000u32.to_be_bytes());
            for _ in 0..600 {
                if client.write_all(b"A").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let started = std::time::Instant::now();
        let outcome = rx.recv_timeout(Duration::from_secs(5));
        assert!(
            matches!(outcome, Ok(Err(_))),
            "a trickling client must be dropped by the connection lifetime; \
             serve still held the connection after {:?} (outcome {outcome:?})",
            started.elapsed()
        );
        handle.join().expect("serve thread finishes");
        let _ = trickler.join();
    }

    #[test]
    fn connection_cap_refuses_above_capacity_end_to_end() {
        // RSA-0048 port end to end: a connection arriving while the gate
        // is full gets the protocol-level Error response and is closed;
        // it never takes a serving slot and never reaches authentication
        // work.
        use super::{
            ConnectionGate, MAX_CONCURRENT_CONNECTIONS, NasStore, Response,
            handle_accepted_connection, read_frame,
        };
        use rustynet_nas::protocol;
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::time::Duration;
        let gate = Arc::new(ConnectionGate::new());
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            assert!(gate.try_acquire());
        }
        let data_root =
            std::env::temp_dir().join(format!("rustynet-nas-cap-{}", std::process::id()));
        std::fs::create_dir_all(&data_root).expect("create data root");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&data_root, std::fs::Permissions::from_mode(0o700))
                .expect("chmod data root");
        }
        let store = Arc::new(NasStore::open(&data_root, valid_test_key()).expect("store open"));
        let access_dir = Arc::new(PathBuf::from("/nonexistent"));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener addr");
        let accept_gate = Arc::clone(&gate);
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept client");
            handle_accepted_connection(stream, &store, &access_dir, &accept_gate);
        });
        let mut client = TcpStream::connect(addr).expect("connect to nas");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("client read timeout");
        handle.join().expect("accept thread finishes");

        let body = read_frame(&mut client)
            .expect("refused connection must still deliver one frame")
            .expect("refusal frame before close");
        match protocol::decode_response(&body).expect("decode refusal response") {
            Response::Error { message } => assert!(
                message.contains("connection cap"),
                "refusal must name the connection cap, got: {message}"
            ),
            other => panic!("expected Error response, got {other:?}"),
        }
        assert_eq!(
            read_frame(&mut client).expect("read after refusal"),
            None,
            "a refused connection must be closed"
        );
        assert_eq!(
            gate.active(),
            MAX_CONCURRENT_CONNECTIONS,
            "a refusal must not consume a serving slot"
        );
    }
}
