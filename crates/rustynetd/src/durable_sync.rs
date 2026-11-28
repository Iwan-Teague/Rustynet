//! The rustynetd side of the durable-rewrite fsync seam.
//!
//! The rustynetd writers that use the skip rule (`persist_trust_watermark`,
//! `persist_auto_tunnel_watermark`, `persist_dns_zone_watermark`,
//! `persist_traversal_watermark` and the service access-state writer) make
//! their temp-file fsync and their parent-directory fsync through [`sync`]
//! only. It first offers the call to this crate's own test seam — a
//! dependency is never compiled with this crate's `cfg(test)`, so the seam
//! inside `rustynet_control` cannot see these calls — and then performs the
//! very same `sync_all`. In a production build the seam does not exist:
//! [`sync`] is exactly `file.sync_all()`. Neither does it exist in the test
//! build of a non-unix target, where nothing is ever skipped.
#![forbid(unsafe_code)]

use std::fs;
use std::io;

pub(crate) use rustynet_control::durable_rewrite::SyncOf;

/// fsync `file`, counted on the test seam as `of`.
pub(crate) fn sync(file: &fs::File, of: SyncOf) -> io::Result<()> {
    observe(of)?;
    rustynet_control::durable_rewrite::sync(file, of)
}

/// No seam in a production build, nor in the test build of a non-unix target:
/// nothing is skipped there, so no test has to fail an fsync.
#[cfg(any(not(test), not(unix)))]
fn observe(_of: SyncOf) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
fn observe(of: SyncOf) -> io::Result<()> {
    seam::before_sync(of)
}

/// Test-only: counts and fails the fsync calls made through [`sync`] on the
/// calling thread. Nothing here exists in a production build.
#[cfg(all(test, unix))]
pub(crate) mod seam {
    use rustynet_control::durable_rewrite::Attempt;
    use rustynet_control::durable_rewrite::SyncOf;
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
mod source_audit {
    const SOURCE: &str = include_str!("durable_sync.rs");

    #[test]
    fn wrapper_counts_first_and_then_syncs_for_real() {
        // Only the wrapper is audited: not this module's own literals.
        let wrapper = SOURCE
            .split("#[cfg(all(test, unix))]\nmod source_audit {")
            .next()
            .expect("this audit module");
        let code = |needle: &str| {
            wrapper
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .filter(|line| line.contains(needle))
                .collect::<Vec<_>>()
        };
        let sync_body = "pub(crate) fn sync(file: &fs::File, of: SyncOf) -> io::Result<()> {\n    observe(of)?;\n    rustynet_control::durable_rewrite::sync(file, of)\n}\n";
        assert!(
            wrapper.contains(sync_body),
            "the wrapper must observe the call first and then sync for real"
        );
        let production_observe = "#[cfg(any(not(test), not(unix)))]\nfn observe(_of: SyncOf) -> io::Result<()> {\n    Ok(())\n}\n";
        assert!(
            wrapper.contains(production_observe),
            "a production build must observe nothing"
        );
        let test_observe = "#[cfg(all(test, unix))]\nfn observe(of: SyncOf) -> io::Result<()> {\n    seam::before_sync(of)\n}\n";
        assert!(
            wrapper.contains(test_observe),
            "a test build must offer every call to the seam"
        );
        assert_eq!(
            code("seam::"),
            ["    seam::before_sync(of)"],
            "only the cfg(test) observe may reach into the seam"
        );
        assert!(
            code("sync_all").is_empty(),
            "the real fsync is performed by rustynet_control::durable_rewrite::sync alone"
        );
    }

    #[test]
    fn seam_counts_each_kind_and_reset_zeroes_only_the_counts() {
        use super::seam::{DIR_FAILURE, TEMP_FAILURE, arm, counts, reset_counts};
        use super::{SyncOf, sync};
        let dir = tempfile::tempdir().expect("tempdir");
        let file = std::fs::File::open(dir.path()).expect("open a directory to fsync");
        let guard = arm(Some(2), Some(1));
        sync(&file, SyncOf::TempFile).expect("first temp fsync");
        let err = sync(&file, SyncOf::TempFile).expect_err("second temp fsync is armed");
        assert!(err.to_string().contains(TEMP_FAILURE), "{err}");
        let err = sync(&file, SyncOf::ParentDir).expect_err("first parent-dir fsync is armed");
        assert!(err.to_string().contains(DIR_FAILURE), "{err}");
        assert_eq!(counts(), (2, 1));
        reset_counts();
        assert_eq!(counts(), (0, 0), "the counts are zeroed");
        sync(&file, SyncOf::TempFile).expect("the count starts over");
        assert_eq!(counts(), (1, 0));
        drop(guard);
        assert_eq!(counts(), (0, 0), "the seam resets with its guard");
    }

    #[test]
    fn wrapper_answers_what_the_kernel_answered() {
        use super::{SyncOf, sync};
        use nix::sys::stat::Mode;
        use nix::unistd::mkfifo;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("fifo");
        mkfifo(&path, Mode::from_bits_truncate(0o600)).expect("mkfifo");
        // Opened for reading and writing at once: the open waits for no peer,
        // and the descriptor is one fsync(2) refuses.
        let fifo = std::fs::OpenOptions::new()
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
        // The seam is not armed here: both calls must reach the real fsync
        // and bring its refusal back through the wrapper.
        for of in [SyncOf::TempFile, SyncOf::ParentDir] {
            let err = sync(&fifo, of)
                .expect_err("the kernel's refusal must come back through the wrapper");
            assert_eq!(err.raw_os_error(), refused.raw_os_error(), "{err}");
        }
    }
}
