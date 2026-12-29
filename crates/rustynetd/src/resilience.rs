#![forbid(unsafe_code)]

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

#[cfg(unix)]
use nix::fcntl::{Flock, FlockArg};

use sha2::{Digest, Sha256};

use crate::key_material::hex_lower;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub initial_backoff_ms: u64,
    pub multiplier: u32,
    pub max_backoff_ms: u64,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_backoff_ms: 250,
            multiplier: 2,
            max_backoff_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStateSnapshot {
    pub timestamp_unix: u64,
    pub peer_ids: Vec<String>,
    pub selected_exit_node: Option<String>,
    pub lan_access_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResilienceError {
    Io,
    IntegrityMismatch,
    InvalidFormat,
}

impl fmt::Display for ResilienceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResilienceError::Io => f.write_str("i/o error"),
            ResilienceError::IntegrityMismatch => f.write_str("integrity mismatch"),
            ResilienceError::InvalidFormat => f.write_str("invalid format"),
        }
    }
}

impl std::error::Error for ResilienceError {}

/// On-disk bound for the crash-resume session snapshot. Checked BEFORE the
/// file is read so hostile/oversized disk state cannot drive allocation.
const MAX_SESSION_SNAPSHOT_BYTES: u64 = 128 * 1024;

pub fn next_reconnect_delay_ms(policy: ReconnectPolicy, attempt: u32) -> u64 {
    let factor = policy.multiplier.saturating_pow(attempt);
    let backoff = policy.initial_backoff_ms.saturating_mul(u64::from(factor));
    backoff.min(policy.max_backoff_ms)
}

/// AWS Full Jitter (Brooker 2015): `uniform_random(0, min(cap, base ·
/// multiplier^attempt))`, with [`next_reconnect_delay_ms`] as the
/// deterministic ceiling (FIS-0016).
///
/// `entropy` is caller-supplied — a CSPRNG draw in production, fixed values
/// in tests — so the function stays pure. On entropy-source failure pass
/// `u64::MAX`, which maps to exactly the deterministic ceiling (the old
/// unjittered behavior): fail-soft never shortens nor exceeds the envelope.
/// Range reduction is the unbiased 128-bit multiply-shift (Lemire 2019), not
/// modulo.
///
/// Adoption rule: any NEW reconnect loop with inter-attempt delays MUST use
/// this function. Existing receive-timeout ladders (NAT-PMP/PCP RFC timing),
/// local condition-polls, and single-host race retries were censused in
/// FIS-0016 and deliberately left independent — see the per-site
/// classification in
/// `documents/operations/active/FableIntelligentSystemsProposals_2026-07-01.md`.
pub fn next_reconnect_delay_jittered_ms(
    policy: ReconnectPolicy,
    attempt: u32,
    entropy: u64,
) -> u64 {
    let ceiling = next_reconnect_delay_ms(policy, attempt);
    ((u128::from(entropy) * (u128::from(ceiling) + 1)) >> 64) as u64
}

pub fn persist_session_snapshot(
    snapshot: &SessionStateSnapshot,
    path: impl AsRef<Path>,
) -> Result<(), ResilienceError> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| ResilienceError::Io)?;
    }

    let peers_csv = snapshot.peer_ids.join(",");
    let mut body = String::new();
    body.push_str(&format!("timestamp_unix={}\n", snapshot.timestamp_unix));
    body.push_str(&format!("peer_ids={peers_csv}\n"));
    body.push_str(&format!(
        "selected_exit_node={}\n",
        snapshot
            .selected_exit_node
            .clone()
            .unwrap_or_else(|| "none".to_owned())
    ));
    body.push_str(&format!(
        "lan_access_enabled={}\n",
        if snapshot.lan_access_enabled {
            "true"
        } else {
            "false"
        }
    ));
    let digest = hex_lower(&Sha256::digest(body.as_bytes()));
    body.push_str(&format!("digest={digest}\n"));

    write_atomic_locked(path, body.as_bytes())?;
    Ok(())
}

pub fn load_session_snapshot(
    path: impl AsRef<Path>,
) -> Result<SessionStateSnapshot, ResilienceError> {
    let path = path.as_ref();
    // Bound the file BEFORE it is read into memory. The post-read length
    // check below stays as defense-in-depth, but checking first matches
    // every other state loader in this crate family (enrollment ledger,
    // sealed NAS files, role-audit log): disk state must never be able to
    // drive an unbounded allocation before a bound is applied.
    let on_disk_len = fs::metadata(path).map_err(|_| ResilienceError::Io)?.len();
    if on_disk_len > MAX_SESSION_SNAPSHOT_BYTES {
        return Err(ResilienceError::InvalidFormat);
    }
    let content = fs::read_to_string(path).map_err(|_| ResilienceError::Io)?;
    if content.len() > MAX_SESSION_SNAPSHOT_BYTES as usize {
        return Err(ResilienceError::InvalidFormat);
    }
    let mut timestamp: Option<u64> = None;
    let mut peer_ids: Option<Vec<String>> = None;
    let mut selected_exit_node: Option<Option<String>> = None;
    let mut lan_access_enabled: Option<bool> = None;
    let mut digest: Option<String> = None;
    let mut body_without_digest = String::new();

    for line in content.lines() {
        if let Some(value) = line.strip_prefix("timestamp_unix=") {
            timestamp = value.parse::<u64>().ok();
            body_without_digest.push_str(line);
            body_without_digest.push('\n');
            continue;
        }
        if let Some(value) = line.strip_prefix("peer_ids=") {
            let peers = if value.is_empty() {
                Vec::new()
            } else {
                value
                    .split(',')
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            };
            peer_ids = Some(peers);
            body_without_digest.push_str(line);
            body_without_digest.push('\n');
            continue;
        }
        if let Some(value) = line.strip_prefix("selected_exit_node=") {
            selected_exit_node = Some(if value == "none" {
                None
            } else {
                Some(value.to_owned())
            });
            body_without_digest.push_str(line);
            body_without_digest.push('\n');
            continue;
        }
        if let Some(value) = line.strip_prefix("lan_access_enabled=") {
            lan_access_enabled = Some(match value {
                "true" => true,
                "false" => false,
                _ => return Err(ResilienceError::InvalidFormat),
            });
            body_without_digest.push_str(line);
            body_without_digest.push('\n');
            continue;
        }
        if let Some(value) = line.strip_prefix("digest=") {
            digest = Some(value.to_owned());
            continue;
        }
        return Err(ResilienceError::InvalidFormat);
    }

    let expected = digest.ok_or(ResilienceError::InvalidFormat)?;
    let actual = hex_lower(&Sha256::digest(body_without_digest.as_bytes()));
    if expected != actual {
        return Err(ResilienceError::IntegrityMismatch);
    }

    Ok(SessionStateSnapshot {
        timestamp_unix: timestamp.ok_or(ResilienceError::InvalidFormat)?,
        peer_ids: peer_ids.ok_or(ResilienceError::InvalidFormat)?,
        selected_exit_node: selected_exit_node.ok_or(ResilienceError::InvalidFormat)?,
        lan_access_enabled: lan_access_enabled.ok_or(ResilienceError::InvalidFormat)?,
    })
}

fn write_atomic_locked(path: &Path, bytes: &[u8]) -> Result<(), ResilienceError> {
    let lock_path = lock_path_for(path);
    let _lock_guard = acquire_lock(&lock_path)?;
    write_atomic(path, bytes)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ResilienceError> {
    let parent = path.parent().ok_or(ResilienceError::Io)?;
    fs::create_dir_all(parent).map_err(|_| ResilienceError::Io)?;

    let temp_path = temp_path_for(path);
    let mut temp_file = create_restricted_file(&temp_path)?;
    if temp_file.write_all(bytes).is_err() {
        let _ = fs::remove_file(&temp_path);
        return Err(ResilienceError::Io);
    }
    if temp_file.sync_all().is_err() {
        let _ = fs::remove_file(&temp_path);
        return Err(ResilienceError::Io);
    }
    if fs::rename(&temp_path, path).is_err() {
        let _ = fs::remove_file(&temp_path);
        return Err(ResilienceError::Io);
    }

    #[cfg(unix)]
    {
        let parent_dir = File::open(parent).map_err(|_| ResilienceError::Io)?;
        parent_dir.sync_all().map_err(|_| ResilienceError::Io)?
    };
    Ok(())
}

fn create_restricted_file(path: &Path) -> Result<File, ResilienceError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).map_err(|_| ResilienceError::Io)
}

/// Acquire the state-file write lock (unix: hardened with advisory `flock`).
///
/// Mutual exclusion is an exclusive `flock(LOCK_EX)`, which the kernel releases
/// automatically when the holding file descriptor closes — including on process
/// death (crash, OOM-kill, `SIGKILL` on a shutdown timeout, or a restart
/// mid-persist). So a lock file stranded by an ungraceful exit NEVER wedges a
/// future writer: the next acquirer opens the leftover file and its `flock`
/// succeeds because the dead holder's lock is already gone.
///
/// Two robustness properties beyond bare `flock`:
///   - The lock file is removed on clean release (see `StateLockGuard::drop`),
///     so a lock created by one UID does not persist to block another. This
///     matters because admin/enforce operations run as root (via sudo) while
///     the daemon runs as a non-root service user; a persistent root-owned lock
///     file would be unopenable by the daemon (EACCES).
///   - If the lock file IS present and owned by a UID we cannot open (a
///     root-owned lock left by an ungraceful root exit), we unlink and recreate
///     it: the daemon owns the parent state directory, so it may remove any file
///     within. Without this the non-root daemon's `persist_state` would fail
///     EACCES -> spurious I/O error -> `restrict_permanent` permanent
///     fail-closed brick.
///
/// This replaces an earlier `O_EXCL` lockfile-as-mutex that had no stale-lock
/// recovery: a single ungraceful daemon exit left the lock file behind and
/// every subsequent `persist_state` failed with a spurious I/O error.
///
/// # Single-writer precondition
///
/// The `PermissionDenied` recovery below assumes AT MOST ONE foreign-UID
/// writer per lock file at a time. Today that holds by construction: the only
/// production caller is `persist_session_snapshot` (daemon state file), while
/// root-run membership operations persist a DIFFERENT file through
/// `persist_membership_snapshot`, so root and the daemon never contend on the
/// same path. The precondition is documented rather than enforced because
/// enforcing it (e.g. a registry of live UIDs) would add state without adding
/// safety beyond what the heartbeat sidecar already provides.
///
/// # Liveness-aware recovery
///
/// `flock` is per-inode: unlinking a lock file whose holder is still ALIVE
/// splits the lock into two inodes — the orphaned holder keeps its flock and
/// the new acquirer takes a fresh one, so two writers can interleave into the
/// snapshot. Every successful acquisition therefore writes a heartbeat
/// sidecar (`<lock>.hb`, pid + unix timestamp) and removes it on clean
/// release. On `PermissionDenied` the sidecar decides:
/// - holder pid alive (`kill(pid, 0)` succeeds) -> WAIT, do not steal; the
///   holder's `Drop` unlinks the lock file and the next open succeeds;
/// - holder pid dead, or sidecar missing/unreadable/corrupt -> fail open with
///   unlink + recreate, exactly the pre-sidecar behavior (a zombie holder
///   counts as alive until reaped, bounded by the wait deadline).
#[cfg(unix)]
fn acquire_lock(path: &Path) -> Result<StateLockGuard, ResilienceError> {
    const MAX_WAIT: Duration = Duration::from_secs(3);
    const WAIT_MS: u64 = 10;
    let deadline = Instant::now() + MAX_WAIT;

    loop {
        // create(true) (NOT create_new): a lock file may legitimately survive a
        // crash. Mutual exclusion comes from the advisory flock below.
        let mut options = OpenOptions::new();
        options.write(true).create(true).mode(0o600);
        match options.open(path) {
            Ok(file) => match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(flock) => {
                    write_heartbeat_sidecar(path);
                    return Ok(StateLockGuard {
                        path: path.to_path_buf(),
                        _flock: flock,
                    });
                }
                Err((_returned, _errno)) => {
                    // Held by another live descriptor (EWOULDBLOCK). A dead
                    // holder's flock is already released, so this only loops for
                    // genuine live contention.
                    if Instant::now() >= deadline {
                        return Err(ResilienceError::Io);
                    }
                    sleep(Duration::from_millis(WAIT_MS));
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                // Wrong-owned lock file (e.g. left by a root-run op). We own
                // the state dir, so we may unlink and recreate it — but only
                // when the holder is not still alive (see the liveness-aware
                // recovery note above).
                if sidecar_holder_alive(path) {
                    if Instant::now() >= deadline {
                        return Err(ResilienceError::Io);
                    }
                    sleep(Duration::from_millis(WAIT_MS));
                    continue;
                }
                // Dead (or unknown) holder: drop both the lock and its
                // sidecar, then recreate under our own UID. The sidecar must
                // go too — a foreign-owned one would survive the lock's
                // recreation and keep answering "alive" with the dead holder's
                // pid until the next clean release.
                let _ = fs::remove_file(sidecar_path_for(path));
                if fs::remove_file(path).is_err() || Instant::now() >= deadline {
                    return Err(ResilienceError::Io);
                }
                sleep(Duration::from_millis(WAIT_MS));
            }
            Err(_) => return Err(ResilienceError::Io),
        }
    }
}

#[cfg(unix)]
fn sidecar_path_for(lock_path: &Path) -> PathBuf {
    let mut out = lock_path.as_os_str().to_os_string();
    out.push(".hb");
    PathBuf::from(out)
}

/// Best-effort heartbeat write on successful acquisition. A failed write only
/// degrades the next `PermissionDenied` recovery to the fail-open path.
#[cfg(unix)]
fn write_heartbeat_sidecar(lock_path: &Path) {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o644);
    if let Ok(mut file) = options.open(sidecar_path_for(lock_path)) {
        let stamp = format!(
            "pid={} ts={}\n",
            std::process::id(),
            crate::traversal::now_unix_secs()
        );
        let _ = file.write_all(stamp.as_bytes());
        let _ = file.sync_all();
    }
}

/// True when the sidecar names a pid that still exists. Missing, unreadable,
/// or unparseable sidecars count as "no known holder" (fail open).
#[cfg(unix)]
fn sidecar_holder_alive(lock_path: &Path) -> bool {
    let Ok(content) = fs::read_to_string(sidecar_path_for(lock_path)) else {
        return false;
    };
    let Some(pid) = content
        .lines()
        .next()
        .and_then(|line| {
            line.split_whitespace()
                .find(|token| token.starts_with("pid="))
                .and_then(|token| token["pid=".len()..].parse::<i32>().ok())
        })
    else {
        return false;
    };
    match nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None) {
        Ok(()) => true,
        Err(nix::errno::Errno::ESRCH) => false,
        // EPERM and friends: the process exists but is not ours to signal.
        Err(_) => true,
    }
}

/// Non-unix fallback: `O_EXCL` lock file as a mutex (legacy behavior). Windows
/// advisory-lock hardening (auto-release on process death) is tracked
/// separately; this path retains the prior semantics unchanged.
#[cfg(not(unix))]
fn acquire_lock(path: &Path) -> Result<StateLockGuard, ResilienceError> {
    const MAX_WAIT: Duration = Duration::from_secs(3);
    const WAIT_MS: u64 = 10;
    let deadline = Instant::now() + MAX_WAIT;

    loop {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        match options.open(path) {
            Ok(mut handle) => {
                let stamp = format!(
                    "pid={} ts={}\n",
                    std::process::id(),
                    crate::traversal::now_unix_secs()
                );
                let _ = handle.write_all(stamp.as_bytes());
                let _ = handle.sync_all();
                return Ok(StateLockGuard {
                    path: path.to_path_buf(),
                    _handle: handle,
                });
            }
            // `PermissionDenied` is retried alongside `AlreadyExists`: the
            // releasing guard unlinks the lock file while its own handle is
            // still open, and on Windows that leaves the name in a
            // delete-pending state until the handle closes. A concurrent
            // `create_new` on a delete-pending name fails with
            // ERROR_ACCESS_DENIED rather than ERROR_FILE_EXISTS, so treating
            // it as fatal turned an ordinary contention window into a spurious
            // I/O error. The same bounded deadline still applies, so a genuine
            // permission problem surfaces as `Io` once it expires.
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(ResilienceError::Io);
                }
                sleep(Duration::from_millis(WAIT_MS));
            }
            Err(_) => return Err(ResilienceError::Io),
        }
    }
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut out = path.as_os_str().to_os_string();
    out.push(".lock");
    PathBuf::from(out)
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut out = path.as_os_str().to_os_string();
    out.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    PathBuf::from(out)
}

struct StateLockGuard {
    path: PathBuf,
    // Unix: the advisory flock is released when this descriptor closes (on drop
    // AND on process death). Held only for the duration of one write.
    #[cfg(unix)]
    _flock: Flock<File>,
    #[cfg(not(unix))]
    _handle: File,
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        // Remove the lock file on clean release. On unix the advisory flock is
        // also released when `_flock` closes; removing the file additionally
        // stops a wrong-owned lock from persisting across a root/daemon UID
        // handoff (the EACCES brick). The guard lives only for one write, so the
        // post-write unlink never races a concurrent writer into split inodes: a
        // contender either shares this inode (flock-excluded until release) or
        // creates a fresh one, which can only happen after this write completed.
        let _ = fs::remove_file(&self.path);
        // The heartbeat sidecar describes THIS holder only; removing it keeps a
        // stale pid from masquerading as a live holder on the next acquisition.
        #[cfg(unix)]
        let _ = fs::remove_file(sidecar_path_for(&self.path));
    }
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::{Duration, Instant};

    use std::sync::Arc;

    use super::{
        MAX_SESSION_SNAPSHOT_BYTES, ReconnectPolicy, ResilienceError, SessionStateSnapshot,
        acquire_lock, load_session_snapshot, lock_path_for, next_reconnect_delay_jittered_ms,
        next_reconnect_delay_ms, persist_session_snapshot, sidecar_path_for,
    };
    use sha2::{Digest, Sha256};

    #[test]
    fn reconnect_policy_exponential_backoff_is_capped() {
        let policy = ReconnectPolicy {
            initial_backoff_ms: 200,
            multiplier: 2,
            max_backoff_ms: 1_000,
        };
        assert_eq!(next_reconnect_delay_ms(policy, 0), 200);
        assert_eq!(next_reconnect_delay_ms(policy, 1), 400);
        assert_eq!(next_reconnect_delay_ms(policy, 2), 800);
        assert_eq!(next_reconnect_delay_ms(policy, 3), 1_000);
    }

    #[test]
    fn jittered_delay_never_exceeds_deterministic_ceiling() {
        let policy = ReconnectPolicy::default();
        for entropy in [0u64, 1, 1 << 32, 1 << 63, u64::MAX] {
            for attempt in 0..8u32 {
                let jittered = next_reconnect_delay_jittered_ms(policy, attempt, entropy);
                assert!(
                    jittered <= next_reconnect_delay_ms(policy, attempt),
                    "entropy={entropy} attempt={attempt} jittered={jittered}"
                );
            }
        }
    }

    #[test]
    fn jittered_delay_entropy_extremes_map_to_zero_and_ceiling() {
        let policy = ReconnectPolicy::default();
        for attempt in 0..8u32 {
            assert_eq!(next_reconnect_delay_jittered_ms(policy, attempt, 0), 0);
            // u64::MAX is the fail-soft entropy value: it must reproduce the
            // deterministic (unjittered) ceiling exactly.
            assert_eq!(
                next_reconnect_delay_jittered_ms(policy, attempt, u64::MAX),
                next_reconnect_delay_ms(policy, attempt)
            );
        }
    }

    #[test]
    fn jittered_delay_cap_holds_at_saturating_attempts() {
        let policy = ReconnectPolicy::default();
        for entropy in [0u64, 1 << 63, u64::MAX] {
            let jittered = next_reconnect_delay_jittered_ms(policy, u32::MAX, entropy);
            assert!(jittered <= policy.max_backoff_ms);
        }
        assert_eq!(
            next_reconnect_delay_jittered_ms(policy, u32::MAX, u64::MAX),
            policy.max_backoff_ms
        );
    }

    #[test]
    fn jittered_delay_spans_distinct_values_deterministically() {
        // Deterministic by injected entropy — no statistical flake. For a
        // ceiling ≥ 4 the four spread-out entropy points must land on at
        // least 3 distinct delays, or the jitter is not actually spreading.
        let policy = ReconnectPolicy::default();
        let attempt = 2; // ceiling = 1000ms with the default policy
        assert!(next_reconnect_delay_ms(policy, attempt) >= 4);
        let mut values: Vec<u64> = [0u64, 1 << 62, 1 << 63, u64::MAX]
            .into_iter()
            .map(|entropy| next_reconnect_delay_jittered_ms(policy, attempt, entropy))
            .collect();
        values.sort_unstable();
        values.dedup();
        assert!(values.len() >= 3, "values: {values:?}");
    }

    #[test]
    fn session_snapshot_persist_restore_detects_tampering() {
        let snapshot = SessionStateSnapshot {
            timestamp_unix: 200,
            peer_ids: vec!["node-a".to_owned(), "node-b".to_owned()],
            selected_exit_node: Some("node-exit".to_owned()),
            lan_access_enabled: true,
        };
        let unique = format!(
            "rustynet-session-snapshot-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);

        persist_session_snapshot(&snapshot, &path).expect("snapshot write should succeed");
        let restored = load_session_snapshot(&path).expect("snapshot read should succeed");
        assert_eq!(restored, snapshot);

        let mut tampered = std::fs::read_to_string(&path).expect("file should be readable");
        tampered = tampered.replace("lan_access_enabled=true", "lan_access_enabled=false");
        std::fs::write(&path, tampered).expect("tampered write should succeed");
        let err = load_session_snapshot(&path);
        assert_eq!(err.err(), Some(ResilienceError::IntegrityMismatch));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn oversize_snapshot_is_refused_before_full_read() {
        let unique = format!(
            "rustynet-session-oversize-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::write(&path, vec![b'x'; MAX_SESSION_SNAPSHOT_BYTES as usize + 1])
            .expect("oversize seed should write");

        // The pre-read bound must refuse the file without reading it all; the
        // observable contract is a typed InvalidFormat rejection, never an
        // allocation proportional to hostile disk state.
        let err = load_session_snapshot(&path);
        assert_eq!(err.err(), Some(ResilienceError::InvalidFormat));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn concurrent_persist_keeps_snapshot_integrity() {
        let unique = format!(
            "rustynet-session-concurrency-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = Arc::new(std::env::temp_dir().join(unique));
        let mut joins = Vec::new();

        for index in 0..8 {
            let path = path.clone();
            joins.push(std::thread::spawn(move || {
                let snapshot = SessionStateSnapshot {
                    timestamp_unix: 1_000 + index,
                    peer_ids: vec![format!("node-{index}")],
                    selected_exit_node: Some(format!("exit-{index}")),
                    lan_access_enabled: index % 2 == 0,
                };
                persist_session_snapshot(&snapshot, &*path)
            }));
        }

        for join in joins {
            join.join()
                .expect("thread should not panic")
                .expect("write should succeed");
        }

        let restored = load_session_snapshot(&*path).expect("snapshot must remain readable");
        assert!(restored.timestamp_unix >= 1_000);
        assert!(!restored.peer_ids.is_empty());

        let _ = std::fs::remove_file(&*path);
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _ = std::fs::remove_file(lock_path);
    }

    // ----- fail-closed schema-drift coverage -----
    //
    // The session-snapshot parser is the trust-adjacent path the Linux
    // mesh-status verifier and Windows verifier both read through. Its
    // fail-closed contract is:
    //   - unknown line             -> ResilienceError::InvalidFormat
    //   - malformed numeric field  -> ResilienceError::InvalidFormat
    //   - missing required field   -> ResilienceError::InvalidFormat
    //   - missing digest line      -> ResilienceError::InvalidFormat
    //   - digest mismatch          -> ResilienceError::IntegrityMismatch
    //   - oversize input (>128KiB) -> ResilienceError::InvalidFormat
    //
    // The tests below pin every leg of that contract so a future refactor
    // cannot silently relax fail-closed behaviour.

    fn snapshot_test_path(suffix: &str) -> std::path::PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock should be valid")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "rustynet-session-snapshot-{}-{}-{}.state",
            std::process::id(),
            unique,
            suffix
        ))
    }

    #[test]
    fn load_rejects_unknown_top_level_line() {
        let path = snapshot_test_path("unknown-line");
        std::fs::write(
            &path,
            "timestamp_unix=1\npeer_ids=\nselected_exit_node=none\nlan_access_enabled=true\nfuture_field=value\ndigest=ignored\n",
        )
        .unwrap();
        let err = load_session_snapshot(&path).expect_err("unknown line must fail closed");
        assert_eq!(err, ResilienceError::InvalidFormat);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_missing_digest_line() {
        let path = snapshot_test_path("missing-digest");
        std::fs::write(
            &path,
            "timestamp_unix=1\npeer_ids=\nselected_exit_node=none\nlan_access_enabled=true\n",
        )
        .unwrap();
        let err = load_session_snapshot(&path).expect_err("missing digest must fail closed");
        assert_eq!(err, ResilienceError::InvalidFormat);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_missing_required_field() {
        // Missing timestamp_unix line. Digest will be present so we
        // exercise the InvalidFormat path on field-completeness, not on
        // digest absence.
        let path = snapshot_test_path("missing-timestamp");
        let body = "peer_ids=\nselected_exit_node=none\nlan_access_enabled=true\n";
        let digest = crate::key_material::hex_lower(&Sha256::digest(body.as_bytes()));
        std::fs::write(&path, format!("{body}digest={digest}\n")).unwrap();
        let err =
            load_session_snapshot(&path).expect_err("missing timestamp_unix must fail closed");
        assert_eq!(err, ResilienceError::InvalidFormat);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_malformed_timestamp_unix() {
        let path = snapshot_test_path("bad-timestamp");
        let body = "timestamp_unix=not_a_number\npeer_ids=\nselected_exit_node=none\nlan_access_enabled=true\n";
        let digest = crate::key_material::hex_lower(&Sha256::digest(body.as_bytes()));
        std::fs::write(&path, format!("{body}digest={digest}\n")).unwrap();
        // Parse error sets timestamp = None, then ok_or yields InvalidFormat.
        let err = load_session_snapshot(&path).expect_err("non-numeric timestamp must fail closed");
        assert_eq!(err, ResilienceError::InvalidFormat);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_malformed_lan_access_enabled() {
        let path = snapshot_test_path("bad-lan-access");
        std::fs::write(
            &path,
            "timestamp_unix=1\npeer_ids=\nselected_exit_node=none\nlan_access_enabled=maybe\ndigest=ignored\n",
        )
        .unwrap();
        let err =
            load_session_snapshot(&path).expect_err("non-bool lan_access_enabled must fail closed");
        assert_eq!(err, ResilienceError::InvalidFormat);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_oversize_payload() {
        let path = snapshot_test_path("oversize");
        // 129 KiB of dummy content; the parser short-circuits before
        // looking at the shape.
        let body = "x".repeat(129 * 1024);
        std::fs::write(&path, body).unwrap();
        let err = load_session_snapshot(&path).expect_err("oversize must fail closed");
        assert_eq!(err, ResilienceError::InvalidFormat);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_accepts_empty_peer_ids_list() {
        // Empty peer_ids is a legitimate state (e.g. a node that hasn't
        // received its first traversal bundle yet) and must NOT fail.
        let snapshot = SessionStateSnapshot {
            timestamp_unix: 100,
            peer_ids: Vec::new(),
            selected_exit_node: None,
            lan_access_enabled: false,
        };
        let path = snapshot_test_path("empty-peers");
        persist_session_snapshot(&snapshot, &path).expect("persist must succeed");
        let restored = load_session_snapshot(&path).expect("load must succeed");
        assert_eq!(restored.peer_ids, Vec::<String>::new());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_accepts_none_selected_exit_node() {
        // selected_exit_node=none must round-trip to Option::None, not to
        // Some("none"). This protects against the regression where the
        // sentinel string is accidentally treated as a literal node id.
        let snapshot = SessionStateSnapshot {
            timestamp_unix: 100,
            peer_ids: vec!["peer-a".to_owned()],
            selected_exit_node: None,
            lan_access_enabled: true,
        };
        let path = snapshot_test_path("none-exit");
        persist_session_snapshot(&snapshot, &path).expect("persist must succeed");
        let restored = load_session_snapshot(&path).expect("load must succeed");
        assert!(restored.selected_exit_node.is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_rejects_missing_state_file_with_io_error() {
        let path = snapshot_test_path("missing-file");
        // Make sure the path is genuinely absent.
        let _ = std::fs::remove_file(&path);
        let err = load_session_snapshot(&path).expect_err("missing file must fail closed");
        assert_eq!(err, ResilienceError::Io);
    }

    #[test]
    fn load_rejects_empty_state_file() {
        let path = snapshot_test_path("empty-file");
        std::fs::write(&path, b"").unwrap();
        let err = load_session_snapshot(&path).expect_err("empty state file must fail closed");
        // Empty content has no required fields and no digest line, so the
        // parser short-circuits at the digest absence check.
        assert_eq!(err, ResilienceError::InvalidFormat);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn persist_waits_for_brief_lock_contention() {
        let unique = format!(
            "rustynet-session-lock-contention-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = Arc::new(std::env::temp_dir().join(unique));
        let lock_path = lock_path_for(&path);

        let held_lock = acquire_lock(&lock_path).expect("initial lock acquisition should succeed");
        let writer_path = path.clone();
        let writer = thread::spawn(move || {
            let snapshot = SessionStateSnapshot {
                timestamp_unix: 2_000,
                peer_ids: vec!["node-lock".to_owned()],
                selected_exit_node: Some("exit-lock".to_owned()),
                lan_access_enabled: true,
            };
            persist_session_snapshot(&snapshot, &*writer_path)
        });

        thread::sleep(Duration::from_millis(750));
        drop(held_lock);

        writer
            .join()
            .expect("writer thread should not panic")
            .expect("write should succeed after lock is released");

        let restored = load_session_snapshot(&*path).expect("snapshot should remain readable");
        assert_eq!(restored.timestamp_unix, 2_000);

        let _ = std::fs::remove_file(&*path);
        let _ = std::fs::remove_file(lock_path);
    }

    #[test]
    #[cfg(unix)]
    fn acquire_lock_succeeds_over_stale_lock_file_without_live_holder() {
        // Regression for the state-persist brick: a daemon that died holding the
        // lock leaves the lock FILE on disk. With advisory (flock) locking the
        // kernel has already released the lock, so a fresh acquisition must
        // succeed immediately and never wedge persistence. Pre-fix, the O_EXCL
        // lockfile-as-mutex saw the leftover file as AlreadyExists, returned Io
        // forever, and drove the daemon into a permanent fail-closed state.
        let unique = format!(
            "rustynet-stale-state-lock-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let lock_path = lock_path_for(&path);
        // Simulate the lock file stranded by a crashed/killed holder.
        std::fs::write(&lock_path, "pid=999999 ts=1\n").expect("seed stale lock file");

        let guard =
            acquire_lock(&lock_path).expect("stale lock file must not block a live acquirer");
        drop(guard);

        let _ = std::fs::remove_file(&lock_path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn acquire_lock_removes_lock_file_on_clean_release() {
        // Regression for the cross-UID EACCES brick: the lock file MUST be
        // removed on clean release so a lock created by one UID (e.g. a root-run
        // enforce op) cannot persist and wedge a different-UID writer (the
        // non-root daemon) that can read+write the dir but not the file.
        let unique = format!(
            "rustynet-lock-cleanup-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let lock_path = lock_path_for(&path);

        {
            let _guard = acquire_lock(&lock_path).expect("acquire should succeed");
            assert!(
                lock_path.exists(),
                "lock file must exist while the guard is held"
            );
        }
        assert!(
            !lock_path.exists(),
            "lock file must be removed on clean release"
        );

        let _ = std::fs::remove_file(&lock_path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn acquire_lock_steals_wrong_owned_lock_when_sidecar_pid_is_dead() {
        // RSA-0078 regression: a lock file we cannot open for write (wrong UID,
        // e.g. left by a root-run op) whose sidecar holder is DEAD must be
        // unlinked and recreated — the pre-sidecar fail-open behaviour — and
        // the sidecar must be rewritten under the new holder's pid.
        use std::os::unix::fs::PermissionsExt;

        let unique = format!(
            "rustynet-lock-dead-sidecar-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let lock_path = lock_path_for(&path);
        let sidecar = sidecar_path_for(&lock_path);

        // A reliably dead pid: spawn a child, let it exit, reap it.
        let dead_pid = {
            let mut child = std::process::Command::new("sleep")
                .arg("0.05")
                .spawn()
                .expect("spawn should succeed");
            thread::sleep(Duration::from_millis(200));
            let _ = child.wait();
            child.id()
        };

        std::fs::write(&lock_path, b"stale").expect("seed lock file");
        std::fs::write(&sidecar, format!("pid={dead_pid} ts=1\n"))
            .expect("seed sidecar");
        let mut permissions = std::fs::metadata(&lock_path)
            .expect("stat lock")
            .permissions();
        permissions.set_mode(0o400);
        std::fs::set_permissions(&lock_path, permissions).expect("chmod lock");

        let started = Instant::now();
        let guard = acquire_lock(&lock_path)
            .expect("dead sidecar holder must be stolen from, not waited on");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "steal of a dead holder must be immediate"
        );

        let sidecar_content =
            std::fs::read_to_string(&sidecar).expect("sidecar must be rewritten");
        assert!(
            sidecar_content.contains(&format!("pid={}", std::process::id())),
            "sidecar must name the new holder: {sidecar_content}"
        );
        drop(guard);
        assert!(
            !sidecar.exists(),
            "sidecar must be removed on clean release"
        );

        let _ = std::fs::remove_file(&lock_path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn acquire_lock_waits_for_live_sidecar_holder_before_stealing() {
        // RSA-0078 regression: flock is per-inode, so unlinking a lock whose
        // holder is ALIVE splits it into two inodes and two writers can
        // interleave. With a live sidecar holder the acquirer must WAIT (not
        // steal) until the holder is gone, then take over.
        use std::os::unix::fs::PermissionsExt;

        let unique = format!(
            "rustynet-lock-live-sidecar-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let lock_path = lock_path_for(&path);
        let sidecar = sidecar_path_for(&lock_path);

        // A holder that exits after ~0.3 s; a reaper thread turns the exit
        // into ESRCH for kill(pid, 0) (an unreaped zombie still signals Ok).
        let mut child = std::process::Command::new("sleep")
            .arg("0.3")
            .spawn()
            .expect("spawn should succeed");
        let live_pid = child.id();
        let reaper = thread::spawn(move || {
            let _ = child.wait();
        });

        std::fs::write(&lock_path, b"held").expect("seed lock file");
        std::fs::write(&sidecar, format!("pid={live_pid} ts=1\n"))
            .expect("seed sidecar");
        let mut permissions = std::fs::metadata(&lock_path)
            .expect("stat lock")
            .permissions();
        permissions.set_mode(0o400);
        std::fs::set_permissions(&lock_path, permissions).expect("chmod lock");

        let started = Instant::now();
        let guard =
            acquire_lock(&lock_path).expect("live holder must release, then steal must succeed");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(150),
            "must have waited for the live holder instead of stealing immediately (elapsed {elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "must have stolen shortly after the holder died, not hit the wait deadline"
        );
        drop(guard);
        let _ = reaper.join();

        let _ = std::fs::remove_file(&lock_path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn heartbeat_sidecar_written_and_removed_with_lock() {
        let unique = format!(
            "rustynet-lock-sidecar-lifecycle-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let lock_path = lock_path_for(&path);
        let sidecar = sidecar_path_for(&lock_path);

        assert!(!sidecar.exists());
        {
            let _guard = acquire_lock(&lock_path).expect("acquire should succeed");
            assert!(
                sidecar.exists(),
                "sidecar must be written on successful acquisition"
            );
        }
        assert!(
            !sidecar.exists(),
            "sidecar must be removed on clean release"
        );

        let _ = std::fs::remove_file(&lock_path);
        let _ = std::fs::remove_file(&path);
    }
}
