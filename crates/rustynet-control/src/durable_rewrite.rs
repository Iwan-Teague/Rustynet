#![forbid(unsafe_code)]

//! A durable rewrite may be skipped only when THIS process already made
//! exactly those bytes durable at exactly that path, and nothing has failed
//! for that path since.
//!
//! Bytes on disk that equal the wanted bytes say nothing about whether the
//! rename that put them there is durable: after a parent-directory fsync
//! error, or a crash between the rename and that fsync, they are equal too.
//! A skip never fsyncs, so a rule that skips on equal bytes alone leaves such
//! a rename undurable for as long as the process lives, and after a power
//! loss the directory entry names the OLD complete file. The registry below
//! remembers what this process fsynced; [`Attempt`] keeps that memory true.
//!
//! * A path is registered only by [`Attempt::durable`], called by a writer
//!   after its temp-file fsync, rename and parent-directory fsync all
//!   returned `Ok`.
//! * [`Attempt::unchanged`] is true only when the registry holds the digest of
//!   `body` for the path AND the file on disk still proves it: a regular file
//!   opened without following a symlink, mode `0o600`, owned by the effective
//!   user, the same length, the same bytes, read no further than one byte
//!   past that length.
//! * Any other end of an attempt (a failed write, fsync or rename, a refused
//!   parent directory, an early `?`) forgets the path, so the next call is a
//!   full write that fsyncs again.
//! * The registry is memory only: the first call after a process start is
//!   always a full write, even when the bytes on disk are already equal.
//! * On a non-unix target nothing is ever skipped: those writers do not
//!   fsync a parent directory, so there is no durable write to remember. The
//!   registry, the on-disk proof and the test seam are compiled for unix only.

#[cfg(unix)]
use std::collections::HashMap;
use std::fs;
use std::io;
#[cfg(unix)]
use std::io::Read;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::{Mutex, OnceLock};

#[cfg(unix)]
use sha2::{Digest as _, Sha256};

#[cfg(unix)]
const PRIVATE_FILE_MODE: u32 = 0o600;

/// Which of a writer's two fsync calls is being made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncOf {
    /// The fsync of the temporary file, before the rename.
    TempFile,
    /// The fsync of the parent directory, after the rename: the one that
    /// makes the rename durable.
    ParentDir,
}

/// The one fsync of the durable writers: `file.sync_all()` for `of`. In a
/// production build this is exactly that call.
pub fn sync(file: &fs::File, of: SyncOf) -> io::Result<()> {
    observe(of)?;
    file.sync_all()
}

/// No seam in a production build, nor in the test build of a non-unix target:
/// nothing is skipped there, so no test has to fail an fsync.
#[cfg(any(not(test), not(unix)))]
fn observe(_of: SyncOf) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
fn observe(of: SyncOf) -> io::Result<()> {
    test_seam::before_sync(of)
}

#[cfg(unix)]
type Digest = [u8; 32];

#[cfg(unix)]
type Registry = Mutex<HashMap<PathBuf, Digest>>;

#[cfg(unix)]
static REGISTRY: OnceLock<Registry> = OnceLock::new();

#[cfg(unix)]
fn registry() -> &'static Registry {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(unix)]
fn digest_of(body: &[u8]) -> Digest {
    Sha256::digest(body).into()
}

/// False when the lock is poisoned: a registry this process cannot read must
/// not let a write be skipped.
#[cfg(unix)]
fn registered_in(registry: &Registry, path: &Path, digest: Digest) -> bool {
    match registry.lock() {
        Ok(entries) => entries.get(path) == Some(&digest),
        Err(_) => false,
    }
}

#[cfg(unix)]
fn record_in(registry: &Registry, path: &Path, digest: Digest) {
    if let Ok(mut entries) = registry.lock() {
        entries.insert(path.to_path_buf(), digest);
    }
}

/// Removes the entry even when the lock is poisoned: a stale entry must not
/// outlive the failure that poisoned the lock.
#[cfg(unix)]
fn forget_in(registry: &Registry, path: &Path) {
    let mut entries = match registry.lock() {
        Ok(entries) => entries,
        Err(poisoned) => poisoned.into_inner(),
    };
    entries.remove(path);
}

/// One writer call for one destination path.
///
/// Create it with [`Attempt::begin`] as the writer's first statement, so that
/// every early return (any `?`) drops it unsettled and forgets the path.
pub struct Attempt<'a> {
    path: &'a Path,
    settled: bool,
}

impl<'a> Attempt<'a> {
    pub fn begin(path: &'a Path) -> Self {
        Self {
            path,
            settled: false,
        }
    }

    /// True only when this process already made exactly `body` durable at the
    /// path, nothing failed for the path since, and the file on disk still
    /// proves it. The caller may then skip its durable rewrite.
    pub fn unchanged(&mut self, body: &[u8]) -> bool {
        let held = self.prove_unchanged(body);
        self.settled |= held;
        held
    }

    /// Call after the temp-file fsync, the rename and the parent-directory
    /// fsync all returned `Ok`: the path is remembered as durably holding
    /// `body`.
    pub fn durable(&mut self, body: &[u8]) {
        remember(self.path, body);
        self.settled = true;
    }

    #[cfg(unix)]
    fn prove_unchanged(&self, body: &[u8]) -> bool {
        registered_in(registry(), self.path, digest_of(body))
            && holds_on_disk(
                self.path,
                body,
                nix::unistd::Uid::effective().as_raw(),
                PRIVATE_FILE_MODE,
            )
    }

    #[cfg(not(unix))]
    fn prove_unchanged(&self, _body: &[u8]) -> bool {
        false
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if !self.settled {
            forget(self.path);
        }
    }
}

/// A bare file name has no parent directory a writer could have fsynced, so
/// it is never remembered as durable.
#[cfg(unix)]
fn remember(path: &Path, body: &[u8]) {
    if path
        .parent()
        .is_some_and(|parent| !parent.as_os_str().is_empty())
    {
        record_in(registry(), path, digest_of(body));
    } else {
        forget_in(registry(), path);
    }
}

#[cfg(not(unix))]
fn remember(_path: &Path, _body: &[u8]) {}

#[cfg(unix)]
fn forget(path: &Path) {
    forget_in(registry(), path);
}

#[cfg(not(unix))]
fn forget(_path: &Path) {}

#[cfg(unix)]
fn holds_on_disk(path: &Path, body: &[u8], owner_uid: u32, mode: u32) -> bool {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    let Ok(file) = options.open(path) else {
        return false;
    };
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    if !metadata.is_file()
        || (metadata.mode() & 0o7777) != mode
        || metadata.uid() != owner_uid
        || metadata.len() != body.len() as u64
    {
        return false;
    }
    content_equals(&file, body)
}

/// True when `reader` holds exactly `body`. At most `body.len() + 1` bytes
/// are read: one byte past the length is enough to tell a longer file apart,
/// so a file of any other size is never read to its end.
#[cfg(unix)]
fn content_equals(reader: impl Read, body: &[u8]) -> bool {
    let mut existing = Vec::with_capacity(body.len() + 1);
    if reader
        .take(body.len() as u64 + 1)
        .read_to_end(&mut existing)
        .is_err()
    {
        return false;
    }
    existing == body
}

/// Test-only: counts and fails the fsync calls made through [`sync`] on the
/// calling thread. Nothing here exists in a production build.
#[cfg(all(test, unix))]
pub(crate) mod test_seam {
    use super::{Attempt, SyncOf};
    use std::cell::RefCell;
    use std::fs;
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    pub(crate) const TEMP_FAILURE: &str = "injected temp-file fsync failure (test seam)";
    pub(crate) const DIR_FAILURE: &str = "injected parent-dir fsync failure (test seam)";

    #[derive(Default)]
    struct Switch {
        temp: u32,
        dir: u32,
        fail_temp: Option<u32>,
        fail_dir: Option<u32>,
    }

    thread_local! {
        static SWITCH: RefCell<Switch> = RefCell::new(Switch::default());
    }

    /// Resets the switch when dropped.
    #[must_use]
    pub(crate) struct Armed;

    impl Drop for Armed {
        fn drop(&mut self) {
            SWITCH.with(|switch| *switch.borrow_mut() = Switch::default());
        }
    }

    /// Arms the seam on the calling thread: from now on its n-th temp-file
    /// fsync and its n-th parent-directory fsync return an error (`None`
    /// never fails, so does `Some(0)`).
    pub(crate) fn arm(fail_temp: Option<u32>, fail_dir: Option<u32>) -> Armed {
        let armed = |fail: Option<u32>| fail.filter(|count| *count != 0);
        SWITCH.with(|switch| {
            *switch.borrow_mut() = Switch {
                temp: 0,
                dir: 0,
                fail_temp: armed(fail_temp),
                fail_dir: armed(fail_dir),
            }
        });
        Armed
    }

    /// (temp-file fsyncs, parent-directory fsyncs) seen on the calling thread
    /// since the seam was armed.
    pub(crate) fn counts() -> (u32, u32) {
        SWITCH.with(|switch| {
            let switch = switch.borrow();
            (switch.temp, switch.dir)
        })
    }

    /// Zeroes both counts. An armed failure stays armed and counts from the
    /// next fsync of its kind.
    pub(crate) fn reset_counts() {
        SWITCH.with(|switch| {
            let switch = &mut *switch.borrow_mut();
            switch.temp = 0;
            switch.dir = 0;
        });
    }

    pub(super) fn before_sync(of: SyncOf) -> io::Result<()> {
        let failure = match of {
            SyncOf::TempFile => TEMP_FAILURE,
            SyncOf::ParentDir => DIR_FAILURE,
        };
        SWITCH.with(|switch| {
            let switch = &mut *switch.borrow_mut();
            let (count, fail_at) = match of {
                SyncOf::TempFile => (&mut switch.temp, switch.fail_temp),
                SyncOf::ParentDir => (&mut switch.dir, switch.fail_dir),
            };
            *count += 1;
            match fail_at {
                Some(at) if at == *count => Err(io::Error::other(failure)),
                _ => Ok(()),
            }
        })
    }

    /// Runs the skip rule against one writer, on the calling thread.
    ///
    /// * `files` are the destination paths one `write` call rewrites, in the
    ///   order the writer visits them;
    /// * `write(true)` writes bytes A to each of them, `write(false)` bytes
    ///   B;
    /// * a parent-directory fsync failure is injected while the
    ///   `dir_sync_fail_at`-th of them (counted from 1) is written.
    pub(crate) fn assert_skip_protocol(
        files: &[PathBuf],
        dir_sync_fail_at: u32,
        write: &dyn Fn(bool) -> Result<(), String>,
    ) {
        let n = u32::try_from(files.len()).expect("file count");
        let failed_at = dir_sync_fail_at;
        assert!(
            (1..=n).contains(&failed_at),
            "the failure must hit one of the files"
        );
        let failed = &files[usize::try_from(failed_at - 1).expect("index")];
        let identity = |path: &std::path::Path| {
            let metadata = fs::symlink_metadata(path).expect("stat destination");
            (metadata.dev(), metadata.ino())
        };
        // A process start: the registry is memory only, so it is empty.
        let restart = || {
            for path in files {
                drop(Attempt::begin(path));
            }
        };
        let ok = |step: &str, bytes_a: bool, expected: (u32, u32), what: &str| {
            reset_counts();
            write(bytes_a).unwrap_or_else(|err| panic!("{step}: write failed: {err}"));
            assert_eq!(counts(), expected, "{step}: {what}");
        };
        let fails_with = |step: &str, bytes_a: bool, message: &str, expected: (u32, u32)| {
            reset_counts();
            let err = match write(bytes_a) {
                Err(err) => err,
                Ok(()) => panic!("{step}: the write had to fail"),
            };
            assert!(err.contains(message), "{step}: {err}");
            assert_eq!(counts(), expected, "{step}");
        };

        let guard = arm(None, None);
        ok(
            "first write",
            true,
            (n, n),
            "a changed write is one temp-file fsync and one parent-directory fsync per file",
        );
        let first = identity(&files[0]);
        ok(
            "second write, same bytes",
            true,
            (0, 0),
            "bytes this process wrote durably are neither rewritten nor fsynced",
        );
        assert_eq!(identity(&files[0]), first, "a skipped write keeps the file");
        ok(
            "third write, same bytes",
            true,
            (0, 0),
            "a skip stays a skip",
        );

        restart();
        ok(
            "first write after a process start",
            true,
            (n, n),
            "the first call after a process start is a full write though the bytes are equal",
        );
        assert_ne!(
            identity(&files[0]),
            first,
            "the first call after a process start rewrites through a new file"
        );

        ok(
            "changed write",
            false,
            (n, n),
            "one temp-file fsync and one parent-directory fsync per file",
        );
        drop(guard);
        let guard = arm(None, Some(failed_at));
        fails_with(
            "write whose parent-directory fsync fails",
            true,
            DIR_FAILURE,
            (failed_at, failed_at),
        );
        // Taken while that file is still linked: a rewrite has to replace it.
        let not_durable = identity(failed);

        drop(guard);
        let guard = arm(None, None);
        ok(
            "same bytes again",
            true,
            (n - failed_at + 1, n - failed_at + 1),
            "after a failed parent-directory fsync the next identical call must not skip: it fsyncs again",
        );
        assert_ne!(
            identity(failed),
            not_durable,
            "the file whose rename was not made durable is rewritten"
        );
        ok("after that", true, (0, 0), "the third call skips");

        drop(guard);
        let guard = arm(Some(1), None);
        fails_with(
            "write whose first temp-file fsync fails",
            false,
            TEMP_FAILURE,
            (1, 0),
        );

        drop(guard);
        let guard = arm(None, None);
        ok(
            "bytes equal to the last durable ones",
            true,
            (1, 1),
            "after any failed attempt the path is forgotten: the next call is a full write though the bytes on disk equal the last durable ones",
        );
        ok("after that", true, (0, 0), "then it skips again");

        drop(guard);
        let guard = arm(Some(n), None);
        fails_with(
            "write whose last temp-file fsync fails",
            false,
            TEMP_FAILURE,
            (n, n - 1),
        );

        drop(guard);
        let guard = arm(None, None);
        ok(
            "same bytes again",
            false,
            (1, 1),
            "only the forgotten file is rewritten",
        );
        ok("after that", false, (0, 0), "then it skips again");
        drop(guard);
    }
}

#[cfg(all(test, unix))]
pub(crate) fn is_registered(path: &Path, body: &[u8]) -> bool {
    registered_in(registry(), path, digest_of(body))
}

#[cfg(all(test, unix))]
mod tests {
    use super::PRIVATE_FILE_MODE;
    use super::test_seam::{DIR_FAILURE, TEMP_FAILURE, arm, counts, reset_counts};
    use super::{
        Attempt, Registry, SyncOf, content_equals, forget_in, holds_on_disk, record_in,
        registered_in, sync,
    };
    use nix::sys::stat::Mode;
    use nix::unistd::{Uid, mkfifo};
    use std::collections::HashMap;
    use std::fs;
    use std::io::{self, Read};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    const BODY: &[u8] = b"version=1\nepoch=7\nstate_root=abc\n";

    fn write_private(path: &Path, body: &[u8]) {
        fs::write(path, body).expect("write file");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }

    fn holds(path: &Path, body: &[u8]) -> bool {
        holds_on_disk(path, body, Uid::effective().as_raw(), PRIVATE_FILE_MODE)
    }

    #[test]
    fn identical_private_file_is_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        write_private(&path, BODY);
        assert!(holds(&path, BODY));
    }

    #[test]
    fn missing_file_is_not_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!holds(&dir.path().join("watermark"), BODY));
    }

    #[test]
    fn same_length_different_bytes_is_not_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        write_private(&path, b"version=1\nepoch=8\nstate_root=abc\n");
        assert!(!holds(&path, BODY));
    }

    #[test]
    fn longer_file_is_not_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        write_private(&path, &[BODY, b"extra"].concat());
        assert!(!holds(&path, BODY));
    }

    #[test]
    fn shorter_file_is_not_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        write_private(&path, &BODY[..BODY.len() - 1]);
        assert!(!holds(&path, BODY));
    }

    /// `rchar` of the calling thread with the length of the text it took to
    /// read it; `None` where the kernel shows no such counter.
    fn thread_rchar() -> Option<(u64, usize)> {
        let text = fs::read_to_string("/proc/thread-self/io").ok()?;
        let line = text.lines().find(|line| line.starts_with("rchar:"))?;
        let value = line.trim_start_matches("rchar:").trim().parse().ok()?;
        Some((value, text.len()))
    }

    /// Bytes the calling thread read while `probe` ran. `None` when this
    /// kernel does not account the thread's reads (checked, not assumed).
    fn bytes_read_while(probe: impl FnOnce(), mut control: &fs::File) -> Option<u64> {
        let first = thread_rchar()?;
        let second = thread_rchar()?;
        // Reading the counter may itself be counted: calibrate.
        let cost = |snapshot: (u64, usize)| {
            if second.0 - first.0 == first.1 as u64 {
                snapshot.1 as u64
            } else {
                0
            }
        };
        let mut one_mib = vec![0u8; 1024 * 1024];
        let accounted = {
            let before = thread_rchar()?;
            control.read_exact(&mut one_mib).expect("control read");
            let after = thread_rchar()?;
            after.0 - before.0 - cost(before) == one_mib.len() as u64
        };
        if !accounted {
            return None;
        }
        let before = thread_rchar()?;
        probe();
        let after = thread_rchar()?;
        Some(after.0 - before.0 - cost(before))
    }

    #[test]
    fn longer_file_is_rejected_before_it_is_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        write_private(&path, BODY);
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open for set_len");
        file.set_len(64 * 1024 * 1024)
            .expect("make the file 64 MiB long");
        drop(file);
        assert!(
            !holds(&path, BODY),
            "a file of a different length must be rejected"
        );
        let control = fs::File::open(&path).expect("open for the control read");
        let read = bytes_read_while(
            || {
                assert!(!holds(&path, BODY));
            },
            &control,
        );
        let Some(read) = read else {
            eprintln!(
                "rustynet-control: this kernel does not account this thread's reads (/proc/thread-self/io); the no-read bound is not observable here"
            );
            return;
        };
        assert_eq!(
            read, 0,
            "a file of a different length must be rejected before it is read"
        );
    }

    #[test]
    fn symlink_to_identical_file_is_not_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target");
        write_private(&target, BODY);
        let link = dir.path().join("watermark");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(!holds(&link, BODY));
    }

    #[test]
    fn loose_mode_is_not_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        write_private(&path, BODY);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(!holds(&path, BODY));
        assert!(
            fs::symlink_metadata(&path)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777
                == 0o644
        );
    }

    #[test]
    fn foreign_owner_is_not_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        write_private(&path, BODY);
        let other_uid = Uid::effective().as_raw() ^ 1;
        assert!(!holds_on_disk(&path, BODY, other_uid, PRIVATE_FILE_MODE));
        assert!(holds_on_disk(
            &path,
            BODY,
            Uid::effective().as_raw(),
            PRIVATE_FILE_MODE
        ));
    }

    #[test]
    fn different_expected_mode_is_not_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        write_private(&path, BODY);
        assert!(!holds_on_disk(
            &path,
            BODY,
            Uid::effective().as_raw(),
            0o640
        ));
    }

    #[test]
    fn unreadable_parent_is_not_held() {
        if Uid::effective().is_root() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        write_private(&path, BODY);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let held = holds(&path, BODY);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        assert!(!held);
    }

    #[test]
    fn fifo_at_destination_is_refused_without_blocking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        mkfifo(&path, Mode::from_bits_truncate(0o600)).expect("mkfifo");
        let (tx, rx) = mpsc::channel();
        let probe = path.clone();
        let handle = thread::spawn(move || tx.send(holds(&probe, &[])));
        let answer = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("holds blocked on a FIFO at the destination");
        let _ = handle.join().expect("probe thread");
        assert!(!answer);
    }

    #[test]
    fn copy_with_an_extra_permission_bit_is_not_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watermark");
        write_private(&path, BODY);
        let sticky = fs::Permissions::from_mode(0o1600);
        if fs::set_permissions(&path, sticky).is_err() {
            return;
        }
        assert!(!holds(&path, BODY));
    }

    #[test]
    fn content_equals_reads_exactly_the_body() {
        assert!(content_equals(io::Cursor::new(BODY), BODY));
        assert!(!content_equals(
            io::Cursor::new(&BODY[..BODY.len() - 1]),
            BODY
        ));
        assert!(!content_equals(
            io::Cursor::new(b"version=1\nepoch=8\nstate_root=abc\n"),
            BODY
        ));
        assert!(!content_equals(io::Cursor::new(&[]), BODY));
        assert!(content_equals(io::Cursor::new(&[]), &[]));
        assert!(!content_equals(io::Cursor::new(b"x"), &[]));
    }

    #[test]
    fn content_equals_tells_a_longer_input_apart() {
        let mut longer = [BODY, b"x"].concat();
        assert!(!content_equals(io::Cursor::new(&mut longer), BODY));
        longer.extend_from_slice(b"y");
        assert!(!content_equals(io::Cursor::new(&mut longer), BODY));
    }

    struct Failing;

    impl Read for Failing {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("read failed"))
        }
    }

    #[test]
    fn content_equals_is_false_on_a_read_error() {
        assert!(!content_equals(Failing, BODY));
    }

    /// Hands out exactly `BODY`, then fails instead of reporting the end of
    /// the file: the bytes match, but the read did not finish cleanly.
    struct BodyThenError {
        sent: bool,
    }

    impl Read for BodyThenError {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.sent {
                return Err(io::Error::other("read failed after the last byte"));
            }
            self.sent = true;
            buf[..BODY.len()].copy_from_slice(BODY);
            Ok(BODY.len())
        }
    }

    #[test]
    fn content_equals_is_false_when_the_read_fails_after_the_last_byte() {
        assert!(!content_equals(BodyThenError { sent: false }, BODY));
    }

    /// A reader that never ends: it hands out zeros (never `BODY`) and trips
    /// once asked for more than `limit` bytes.
    struct Endless {
        handed_out: u64,
        limit: u64,
        tripped: bool,
    }

    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.handed_out += buf.len() as u64;
            if self.handed_out > self.limit {
                self.tripped = true;
                return Err(io::Error::other("the reader asked for more than the limit"));
            }
            buf.fill(0);
            Ok(buf.len())
        }
    }

    #[test]
    fn content_equals_reads_one_byte_past_the_length() {
        let mut endless = Endless {
            handed_out: 0,
            limit: 64 * 1024 * 1024,
            tripped: false,
        };
        assert!(!content_equals(&mut endless, BODY));
        assert!(
            !endless.tripped,
            "a different file must be told apart after a bounded read"
        );
        assert_eq!(endless.handed_out, BODY.len() as u64 + 1);
    }

    fn private_file(label: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(label);
        write_private(&path, BODY);
        drop(Attempt::begin(&path));
        (dir, path)
    }

    #[test]
    fn equal_bytes_on_disk_are_not_enough_to_skip() {
        let (_dir, path) = private_file("watermark");
        let mut attempt = Attempt::begin(&path);
        assert!(
            !attempt.unchanged(BODY),
            "a file this process did not write durably is rewritten"
        );
        drop(attempt);
    }

    #[test]
    fn a_durable_write_is_skipped_while_the_file_proves_it() {
        let (_dir, path) = private_file("watermark");
        let mut attempt = Attempt::begin(&path);
        assert!(!attempt.unchanged(BODY));
        attempt.durable(BODY);
        drop(attempt);
        assert!(super::is_registered(&path, BODY));
        let mut attempt = Attempt::begin(&path);
        assert!(attempt.unchanged(BODY));
        drop(attempt);
        let mut attempt = Attempt::begin(&path);
        assert!(attempt.unchanged(BODY), "a skip keeps the path registered");
        drop(attempt);
        let mut attempt = Attempt::begin(&path);
        assert!(!attempt.unchanged(&BODY[..BODY.len() - 1]));
        drop(attempt);
    }

    #[test]
    fn other_bytes_are_not_skipped_however_they_got_there() {
        let (_dir, path) = private_file("watermark");
        let mut attempt = Attempt::begin(&path);
        attempt.durable(BODY);
        drop(attempt);
        // Another process rewrites the same file in place.
        fs::write(&path, b"version=1\nepoch=8\nstate_root=abc\n").expect("rewrite in place");
        let mut attempt = Attempt::begin(&path);
        assert!(
            !attempt.unchanged(b"version=1\nepoch=8\nstate_root=abc\n"),
            "bytes this process did not write durably are rewritten"
        );
        drop(attempt);
        let mut attempt = Attempt::begin(&path);
        assert!(!attempt.unchanged(BODY));
        drop(attempt);
    }

    #[test]
    fn a_replaced_file_is_not_skipped() {
        let (dir, path) = private_file("watermark");
        let mut attempt = Attempt::begin(&path);
        attempt.durable(BODY);
        drop(attempt);
        let elsewhere = dir.path().join("moved.watermark");
        fs::rename(&path, &elsewhere).expect("move the watermark aside");
        std::os::unix::fs::symlink(&elsewhere, &path).expect("symlink");
        let mut attempt = Attempt::begin(&path);
        assert!(!attempt.unchanged(BODY));
        drop(attempt);
        fs::remove_file(&path).expect("remove the symlink");
        let mut attempt = Attempt::begin(&path);
        assert!(!attempt.unchanged(BODY));
        drop(attempt);
    }

    #[test]
    fn an_attempt_that_did_not_end_well_forgets_the_path() {
        let (_dir, path) = private_file("watermark");
        let mut attempt = Attempt::begin(&path);
        attempt.durable(BODY);
        drop(attempt);
        assert!(super::is_registered(&path, BODY));
        drop(Attempt::begin(&path));
        assert!(
            !super::is_registered(&path, BODY),
            "any attempt that neither skipped nor completed clears the path"
        );
    }

    #[test]
    fn a_bare_file_name_is_never_registered() {
        let bare = Path::new("durable_rewrite-bare-name");
        drop(Attempt::begin(bare));
        let mut attempt = Attempt::begin(bare);
        attempt.durable(BODY);
        drop(attempt);
        assert!(!super::is_registered(bare, BODY));
    }

    #[test]
    fn a_poisoned_registry_never_skips() {
        let registry: Registry = Mutex::new(HashMap::new());
        let shared = Arc::new(registry);
        let poisoner = Arc::clone(&shared);
        let path = Path::new("durable_rewrite-poisoned-registry");
        let digest = [0x5au8; 32];
        thread::spawn(move || {
            let _guard = poisoner.lock().expect("lock");
            panic!("poison the registry");
        })
        .join()
        .expect_err("the poisoner has to panic");
        record_in(&shared, path, digest);
        assert!(!registered_in(&shared, path, digest));
        forget_in(&shared, path);
        shared.clear_poison();
        let entries = shared.lock().expect("lock after clear_poison");
        assert!(
            entries.get(path).is_none(),
            "a stale entry must not outlive the failure"
        );
        drop(entries);
    }

    fn poison(registry: Registry) -> Arc<Registry> {
        let shared = Arc::new(registry);
        let poisoner = Arc::clone(&shared);
        thread::spawn(move || {
            let _guard = poisoner.lock().expect("lock");
            panic!("poison the registry");
        })
        .join()
        .expect_err("the poisoner has to panic");
        shared
    }

    #[test]
    fn a_forget_reaches_into_a_poisoned_registry() {
        let path = Path::new("durable_rewrite-forget-while-poisoned");
        let digest = [0x6bu8; 32];
        let registry: Registry = Mutex::new(HashMap::new());
        record_in(&registry, path, digest);
        assert!(registered_in(&registry, path, digest));
        let shared = poison(registry);
        forget_in(&shared, path);
        shared.clear_poison();
        assert!(
            !registered_in(&shared, path, digest),
            "the forget must not depend on a healthy lock"
        );
    }

    #[test]
    fn a_poisoned_registry_records_nothing() {
        let shared = poison(Mutex::new(HashMap::new()));
        let path = Path::new("durable_rewrite-record-while-poisoned");
        let digest = [0x7cu8; 32];
        record_in(&shared, path, digest);
        shared.clear_poison();
        assert!(
            !registered_in(&shared, path, digest),
            "a write that ended while the registry was poisoned is not remembered"
        );
    }

    #[test]
    fn seam_counts_each_kind_and_fails_only_the_armed_call() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = fs::File::open(dir.path()).expect("open a directory to fsync");
        let guard = arm(Some(2), None);
        sync(&file, SyncOf::TempFile).expect("first temp fsync");
        let err = sync(&file, SyncOf::TempFile).expect_err("second temp fsync is armed");
        assert!(err.to_string().contains(TEMP_FAILURE), "{err}");
        sync(&file, SyncOf::TempFile).expect("third temp fsync");
        sync(&file, SyncOf::ParentDir).expect("the parent-dir fsync is not armed");
        assert_eq!(counts(), (3, 1));
        drop(guard);
        assert_eq!(counts(), (0, 0), "the seam resets with its guard");

        let guard = arm(None, Some(1));
        let err = sync(&file, SyncOf::ParentDir).expect_err("first parent-dir fsync is armed");
        assert!(err.to_string().contains(DIR_FAILURE), "{err}");
        assert_eq!(counts(), (0, 1));
        drop(guard);

        let guard = arm(Some(0), Some(0));
        sync(&file, SyncOf::TempFile).expect("zero arms nothing");
        sync(&file, SyncOf::ParentDir).expect("zero arms nothing");
        assert_eq!(counts(), (1, 1));
        drop(guard);

        let guard = arm(Some(2), Some(1));
        sync(&file, SyncOf::TempFile).expect("first temp fsync");
        sync(&file, SyncOf::TempFile).expect_err("second temp fsync is armed");
        sync(&file, SyncOf::ParentDir).expect_err("first parent-dir fsync is armed");
        assert_eq!(counts(), (2, 1));
        reset_counts();
        assert_eq!(counts(), (0, 0), "the counts are zeroed");
        sync(&file, SyncOf::TempFile).expect("the count starts over");
        let err = sync(&file, SyncOf::TempFile).expect_err("the armed failure stays armed");
        assert!(err.to_string().contains(TEMP_FAILURE), "{err}");
        let err = sync(&file, SyncOf::ParentDir).expect_err("here too");
        assert!(err.to_string().contains(DIR_FAILURE), "{err}");
        assert_eq!(counts(), (2, 1));
        drop(guard);
    }

    /// Pins the production shape the tests above cannot tell from some of its
    /// mutants, because they run in the test build (the seam in place) on a
    /// unix target: the real fsync, the no-op production seam, the non-unix
    /// answer.
    ///
    /// Every needle is looked for in the production code only, comment lines
    /// dropped, and has to be found exactly once. The production code is what
    /// precedes the test-only seam; this module (and so every string literal
    /// a test holds) comes after it. A needle that a test's own literal could
    /// match pins nothing: each needle below is failed by a hand mutant that
    /// removes the production line it names.
    #[test]
    fn source_pins_the_skip_rule() {
        let source = include_str!("durable_rewrite.rs");
        let (production, after) = source
            .split_once("/// Test-only: counts and fails")
            .expect("the seam is marked test-only");
        assert!(
            after.contains("\nmod tests {"),
            "the tests are one module, kept after the marker"
        );
        let code = production
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for needle in [
            "pub fn sync(file: &fs::File, of: SyncOf) -> io::Result<()> {\n    observe(of)?;\n    file.sync_all()\n}",
            "#[cfg(any(not(test), not(unix)))]\nfn observe(_of: SyncOf) -> io::Result<()> {\n    Ok(())\n}",
            "#[cfg(all(test, unix))]\nfn observe(of: SyncOf) -> io::Result<()> {\n    test_seam::before_sync(of)\n}",
            "    #[cfg(unix)]\n    fn prove_unchanged(&self, body: &[u8]) -> bool {\n        registered_in(registry(), self.path, digest_of(body))\n            && holds_on_disk(\n                self.path,\n                body,\n                nix::unistd::Uid::effective().as_raw(),\n                PRIVATE_FILE_MODE,\n            )",
            "    #[cfg(not(unix))]\n    fn prove_unchanged(&self, _body: &[u8]) -> bool {\n        false\n    }",
            "    pub fn begin(path: &'a Path) -> Self {\n        Self {\n            path,\n            settled: false,\n        }\n    }",
            "        let held = self.prove_unchanged(body);\n        self.settled |= held;\n        held",
            "        remember(self.path, body);\n        self.settled = true;",
            "        if !self.settled {\n            forget(self.path);\n        }",
            "        .read(true)\n        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);",
            "    if !metadata.is_file()\n        || (metadata.mode() & 0o7777) != mode\n        || metadata.uid() != owner_uid\n        || metadata.len() != body.len() as u64\n    {",
            "        .take(body.len() as u64 + 1)\n        .read_to_end(&mut existing)",
            "        Ok(entries) => entries.get(path) == Some(&digest),\n        Err(_) => false,",
        ] {
            assert_eq!(
                code.matches(needle).count(),
                1,
                "exactly one place in the production code holds this:\n{needle}"
            );
        }
        assert!(
            !production.contains("already_holds"),
            "no way to ask for a skip without the registry"
        );
        let real_fsyncs = code.matches("sync_all()").count();
        assert_eq!(real_fsyncs, 1, "exactly one real fsync, behind the seam");
        // The seam is gated by the attribute on the line right above it, and
        // so exists only in the test build of a unix target.
        let lines: Vec<&str> = source.lines().collect();
        let seam = lines
            .iter()
            .position(|line| line.trim_start() == "pub(crate) mod test_seam {")
            .expect("the seam is one module");
        assert_eq!(
            lines[seam - 1],
            "#[cfg(all(test, unix))]",
            "the seam exists only in the test build of a unix target"
        );
    }

    /// The one fsync is real: the kernel's own answer to it comes back
    /// through [`sync`]. fsync(2) refuses a FIFO, so a `sync` that answered
    /// `Ok` without asking the kernel fails here.
    #[test]
    fn sync_answers_what_the_kernel_answered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("fifo");
        mkfifo(&path, Mode::from_bits_truncate(0o600)).expect("mkfifo");
        // Opened for reading and writing at once: the open waits for no peer,
        // and the descriptor is one fsync(2) refuses.
        let fifo = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open the fifo");
        let Err(refused) = fifo.sync_all() else {
            eprintln!(
                "fsync(2) accepts a FIFO on this platform: its refusal cannot be observed here"
            );
            return;
        };
        eprintln!("fsync(2) on a FIFO is refused with {refused}");
        for of in [SyncOf::TempFile, SyncOf::ParentDir] {
            let err =
                sync(&fifo, of).expect_err("the kernel's refusal must come back through sync");
            assert_eq!(err.raw_os_error(), refused.raw_os_error(), "{err}");
        }
    }

    /// [`BODY`] made durable under one spelling of a path, next to a second
    /// spelling of the same file: the directory, and a symlink to it.
    fn stale_entry_under_another_spelling() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let (dir, path) = private_file("watermark");
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(dir.path(), &alias).expect("a second spelling of the directory");
        let other_spelling = alias.join("watermark");
        assert_ne!(path, other_spelling, "two spellings of the path");
        assert_eq!(
            fs::canonicalize(&path).expect("resolve the first spelling"),
            fs::canonicalize(&other_spelling).expect("resolve the second spelling"),
            "that name one file"
        );
        let mut attempt = Attempt::begin(&path);
        attempt.durable(BODY);
        drop(attempt);
        assert!(super::is_registered(&path, BODY));
        (dir, path, other_spelling)
    }

    /// The registry is keyed by the path as a writer spells it, not by the
    /// file: a second spelling is a second key. Known residual, documented
    /// here and left as it is: a writer using the other spelling has no entry
    /// to skip on, and its rewrite leaves the first spelling's entry stale.
    /// The stale entry skips nothing on its own: the skip asks the file, the
    /// file holds other bytes, and the attempt that found that clears it.
    #[test]
    fn a_stale_entry_under_another_spelling_never_skips_other_bytes() {
        let (_dir, path, other_spelling) = stale_entry_under_another_spelling();
        let other = b"version=1\nepoch=8\nstate_root=abc\n";
        let mut attempt = Attempt::begin(&other_spelling);
        assert!(
            !attempt.unchanged(other),
            "the other spelling has no entry of its own"
        );
        write_private(&other_spelling, other);
        attempt.durable(other);
        drop(attempt);
        assert!(super::is_registered(&other_spelling, other));
        assert!(
            super::is_registered(&path, BODY),
            "the residual: the first spelling's entry is still there, and stale"
        );
        let mut attempt = Attempt::begin(&path);
        assert!(
            !attempt.unchanged(BODY),
            "a stale entry never skips a rewrite"
        );
        drop(attempt);
        assert!(
            !super::is_registered(&path, BODY),
            "the attempt that found the difference clears the stale entry"
        );
    }

    /// A stale entry under one spelling is guarded by the same on-disk proof
    /// as a fresh one: the file is asked every time, whatever it was made
    /// through the other spelling.
    #[test]
    fn a_stale_entry_under_another_spelling_is_guarded_by_the_file() {
        type Damage = fn(&Path);
        let damages: [(&str, Damage); 3] = [
            ("a longer file", |path| {
                fs::write(path, [BODY, b"extra"].concat()).expect("a longer file");
            }),
            ("a loose mode", |path| {
                fs::set_permissions(path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
            }),
            ("a symlink in its place", |path| {
                let aside = path.with_extension("moved");
                fs::rename(path, &aside).expect("move the file aside");
                std::os::unix::fs::symlink(&aside, path).expect("symlink to it");
            }),
        ];
        for (made, damage) in damages {
            let (_dir, path, other_spelling) = stale_entry_under_another_spelling();
            damage(&other_spelling);
            let mut attempt = Attempt::begin(&path);
            assert!(
                !attempt.unchanged(BODY),
                "{made}, through the other spelling: the file no longer proves it"
            );
            drop(attempt);
            assert!(
                !super::is_registered(&path, BODY),
                "{made}: the stale entry is cleared"
            );
        }
        let (_dir, _path, other_spelling) = stale_entry_under_another_spelling();
        assert!(
            !holds_on_disk(
                &other_spelling,
                BODY,
                Uid::effective().as_raw() ^ 1,
                PRIVATE_FILE_MODE
            ),
            "the owner check is asked too"
        );
    }
}
