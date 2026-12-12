//! One rule for the parent directory of a state artifact (a watermark, the
//! trust state, a membership file).
//!
//! Before this module four writers judged the same kind of directory by four
//! different rules: one chmodded every parent to 0700 on every write, one
//! refused any group or other permission bit, one tightened a group-writable
//! parent to 0700 and tolerated the rest, and one (the trust watermark)
//! verified and never changed an existing parent. The same directory was
//! accepted by one writer and refused or rewritten by another depending on
//! which one wrote first. The `root:<daemon group> 0750` state directory that
//! root tooling leaves by design is the case that showed it: a writer that
//! chmods it to 0700 takes the group's search bit away and the running daemon
//! loses every path under it.
//!
//! The rule, applied by [`prepare_state_parent_dir`]:
//!
//! * an existing parent must be a directory (a symlink is judged by what it
//!   points at, like `create_dir_all` and `set_permissions` always did);
//! * it must not be writable by group or other (`mode & 0o022 != 0` is
//!   refused with an error that names the directory): anyone in that set can
//!   replace or rename the artifact inside it. Group or other READ and search
//!   bits are accepted (the documented `root:<group> 0750` deployment);
//! * an existing parent is NEVER chmodded, so nothing is widened and no
//!   deliberate share is narrowed behind the operator's back;
//! * a missing parent is created with mode 0700 from its first instant, so
//!   there is no window in which it is more open;
//! * the owner is checked per [`ParentOwner`].

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

#[cfg(unix)]
use nix::unistd::Uid;

/// Who may own an EXISTING parent directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentOwner {
    /// The directory must be owned by this process's effective user. The
    /// daemon's watermark writers and the control-plane trust state use this:
    /// a directory owned by someone else lets that owner swap the artifact
    /// after the atomic rename.
    EffectiveUser,
    /// Any owner is accepted. For the membership writers only: root-run
    /// tooling (`rustynetd membership init`, `enrollment admit --apply`)
    /// legitimately writes into a state directory owned by the unprivileged
    /// daemon user (on macOS `init-membership` leaves the directory's owner
    /// as it is, and the bootstrap creates it `rustynetd:rustynetd`), and
    /// membership files are signed and verified on load. This keeps exactly
    /// the behaviour those writers had; the write-bit rule above still
    /// applies to them.
    Any,
}

/// Why a parent directory was refused, or could not be prepared.
#[derive(Debug)]
pub enum StateParentDirError {
    /// The path exists but is not a directory.
    NotADirectory { dir: PathBuf },
    /// Group or other can write to the directory.
    WritableByGroupOrOther { dir: PathBuf, mode: u32 },
    /// The directory is owned by someone other than this process's user.
    OwnerMismatch {
        dir: PathBuf,
        expected_uid: u32,
        found_uid: u32,
    },
    /// A filesystem call failed.
    Io {
        dir: PathBuf,
        action: &'static str,
        source: io::Error,
    },
}

impl StateParentDirError {
    /// True for the three policy refusals, false for a failed filesystem call.
    #[must_use]
    pub fn is_refusal(&self) -> bool {
        !matches!(self, StateParentDirError::Io { .. })
    }
}

impl fmt::Display for StateParentDirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateParentDirError::NotADirectory { dir } => {
                write!(
                    f,
                    "state parent directory is not a directory: {}",
                    dir.display()
                )
            }
            StateParentDirError::WritableByGroupOrOther { dir, mode } => write!(
                f,
                "state parent directory {} is writable by group or other: mode {:o}",
                dir.display(),
                mode & 0o777
            ),
            StateParentDirError::OwnerMismatch {
                dir,
                expected_uid,
                found_uid,
            } => write!(
                f,
                "state parent directory {} owner uid mismatch: expected {expected_uid}, got {found_uid}",
                dir.display()
            ),
            StateParentDirError::Io {
                dir,
                action,
                source,
            } => {
                write!(f, "{action}({}): {source}", dir.display())
            }
        }
    }
}

impl std::error::Error for StateParentDirError {}

impl From<StateParentDirError> for io::Error {
    fn from(err: StateParentDirError) -> Self {
        let kind = match &err {
            StateParentDirError::Io { source, .. } => source.kind(),
            _ => io::ErrorKind::PermissionDenied,
        };
        io::Error::new(kind, err.to_string())
    }
}

/// Verify an existing parent directory or create a missing one, per the rule
/// in the module docs. See [`ParentOwner`] for the owner check.
///
/// # Errors
///
/// [`StateParentDirError`] naming the directory when the parent exists but is
/// not an acceptable directory, or when a filesystem call fails.
pub fn prepare_state_parent_dir(
    parent: &Path,
    owner: ParentOwner,
) -> Result<(), StateParentDirError> {
    // A bare file name has the empty path as its parent: that is the current
    // directory.
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    #[cfg(unix)]
    {
        match fs::metadata(parent) {
            Ok(metadata) => return judge_existing_parent(parent, &metadata, owner),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(io_error(parent, "stat", err)),
        }
        create_private_parent(parent, owner)
    }
    #[cfg(not(unix))]
    {
        let _ = owner;
        fs::create_dir_all(parent).map_err(|err| io_error(parent, "create_dir_all", err))
    }
}

fn io_error(dir: &Path, action: &'static str, source: io::Error) -> StateParentDirError {
    StateParentDirError::Io {
        dir: dir.to_path_buf(),
        action,
        source,
    }
}

#[cfg(unix)]
fn judge_existing_parent(
    dir: &Path,
    metadata: &fs::Metadata,
    owner: ParentOwner,
) -> Result<(), StateParentDirError> {
    judge_parent_facts(
        dir,
        metadata.is_dir(),
        metadata.permissions().mode(),
        metadata.uid(),
        Uid::effective().as_raw(),
        owner,
    )
}

/// The decision itself, on plain values so every branch can be tested without
/// needing a directory owned by another user.
#[cfg(unix)]
fn judge_parent_facts(
    dir: &Path,
    is_dir: bool,
    mode: u32,
    owner_uid: u32,
    effective_uid: u32,
    owner: ParentOwner,
) -> Result<(), StateParentDirError> {
    if !is_dir {
        return Err(StateParentDirError::NotADirectory {
            dir: dir.to_path_buf(),
        });
    }
    if mode & 0o022 != 0 {
        return Err(StateParentDirError::WritableByGroupOrOther {
            dir: dir.to_path_buf(),
            mode,
        });
    }
    if owner == ParentOwner::EffectiveUser && owner_uid != effective_uid {
        return Err(StateParentDirError::OwnerMismatch {
            dir: dir.to_path_buf(),
            expected_uid: effective_uid,
            found_uid: owner_uid,
        });
    }
    Ok(())
}

/// Create the missing parent 0700 from its first instant. Missing ancestors
/// are created the ordinary way (they are not this artifact's directory, and
/// the installers own their modes); only the artifact's own directory gets
/// the private mode.
#[cfg(unix)]
fn create_private_parent(parent: &Path, owner: ParentOwner) -> Result<(), StateParentDirError> {
    if let Some(ancestors) = parent.parent() {
        fs::create_dir_all(ancestors).map_err(|err| io_error(parent, "create_dir_all", err))?;
    }
    match fs::DirBuilder::new().mode(0o700).create(parent) {
        Ok(()) => Ok(()),
        // Created by someone else between the stat and the mkdir: whatever is
        // there now is judged like any existing parent.
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let metadata = fs::metadata(parent).map_err(|err| io_error(parent, "stat", err))?;
            judge_existing_parent(parent, &metadata, owner)
        }
        Err(err) => Err(io_error(parent, "create_dir", err)),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn mode_of(dir: &Path) -> u32 {
        fs::metadata(dir).expect("stat").permissions().mode() & 0o777
    }

    fn test_dir(label: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock should be valid")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rustynet-state-parent-dir-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("test dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        dir
    }

    /// The write-bit rule over every group/other write combination: refused
    /// when either bit is set, accepted otherwise (read and search bits are
    /// irrelevant). MUTANT: test `mode & 0o002` only, or `mode & 0o077`, and
    /// a case below flips.
    #[test]
    fn judgement_refuses_exactly_the_group_or_other_writable_modes() {
        let dir = Path::new("/state");
        for mode in 0..=0o777u32 {
            let verdict = judge_parent_facts(dir, true, mode, 7, 7, ParentOwner::EffectiveUser);
            let writable = mode & 0o020 != 0 || mode & 0o002 != 0;
            match verdict {
                Ok(()) => assert!(!writable, "mode {mode:o} is writable but was accepted"),
                Err(StateParentDirError::WritableByGroupOrOther { mode: got, .. }) => {
                    assert!(writable, "mode {mode:o} is not writable but was refused");
                    assert_eq!(got & 0o777, mode);
                }
                Err(other) => panic!("mode {mode:o}: unexpected refusal {other}"),
            }
        }
    }

    #[test]
    fn judgement_refuses_a_non_directory_and_names_it() {
        let err = judge_parent_facts(
            Path::new("/state/file"),
            false,
            0o700,
            7,
            7,
            ParentOwner::EffectiveUser,
        )
        .expect_err("a non-directory is refused");
        assert!(matches!(err, StateParentDirError::NotADirectory { .. }));
        assert!(err.to_string().contains("/state/file"), "{err}");
    }

    /// The owner dimension: `EffectiveUser` refuses a directory owned by
    /// anyone else (including root when the caller is not root), `Any` accepts
    /// it, and neither lets the write-bit rule slip. MUTANT: drop the owner
    /// comparison and the first assertion fails.
    #[test]
    fn judgement_checks_the_owner_only_when_asked() {
        let dir = Path::new("/state");
        let err = judge_parent_facts(dir, true, 0o750, 0, 1000, ParentOwner::EffectiveUser)
            .expect_err("a root-owned parent is not the daemon user's");
        match &err {
            StateParentDirError::OwnerMismatch {
                expected_uid,
                found_uid,
                ..
            } => assert_eq!((*expected_uid, *found_uid), (1000, 0)),
            other => panic!("unexpected refusal {other}"),
        }
        assert!(err.to_string().contains("/state"), "{err}");
        judge_parent_facts(dir, true, 0o750, 1000, 1000, ParentOwner::EffectiveUser)
            .expect("an own directory is accepted");
        judge_parent_facts(dir, true, 0o750, 1000, 0, ParentOwner::Any)
            .expect("a daemon-owned directory is accepted for root tooling");
        judge_parent_facts(dir, true, 0o770, 1000, 0, ParentOwner::Any)
            .expect_err("`Any` still refuses a writable parent");
    }

    /// A missing parent (and a missing ancestor) is created, the parent 0700.
    /// An existing parent keeps whatever mode it had. A file in the way is
    /// refused and left alone.
    #[test]
    fn prepare_creates_private_keeps_existing_and_refuses_a_file() {
        let root = test_dir("prepare");

        let fresh = root.join("a").join("b");
        prepare_state_parent_dir(&fresh, ParentOwner::EffectiveUser).expect("create");
        assert_eq!(mode_of(&fresh), 0o700);

        for mode in [0o750, 0o755, 0o700] {
            let existing = root.join(format!("existing-{mode:o}"));
            fs::create_dir_all(&existing).expect("mkdir");
            fs::set_permissions(&existing, fs::Permissions::from_mode(mode)).expect("chmod");
            prepare_state_parent_dir(&existing, ParentOwner::EffectiveUser)
                .unwrap_or_else(|err| panic!("{mode:o} must be accepted: {err}"));
            assert_eq!(
                mode_of(&existing),
                mode,
                "an existing parent is never chmodded"
            );
        }

        let shared = root.join("shared");
        fs::create_dir_all(&shared).expect("mkdir");
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o770)).expect("chmod");
        let err = prepare_state_parent_dir(&shared, ParentOwner::EffectiveUser)
            .expect_err("a group-writable parent is refused");
        assert!(err.is_refusal());
        assert!(
            err.to_string().contains(&shared.display().to_string()),
            "{err}"
        );
        assert_eq!(mode_of(&shared), 0o770, "a refused parent is left as it is");

        let file = root.join("a-file");
        fs::write(&file, b"x").expect("file");
        let err = prepare_state_parent_dir(&file, ParentOwner::EffectiveUser)
            .expect_err("a file is not a directory");
        assert!(
            matches!(err, StateParentDirError::NotADirectory { .. }),
            "{err}"
        );

        // A symlink is judged by the directory it points at.
        let real = root.join("real");
        fs::create_dir_all(&real).expect("mkdir");
        fs::set_permissions(&real, fs::Permissions::from_mode(0o750)).expect("chmod");
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        prepare_state_parent_dir(&link, ParentOwner::EffectiveUser).expect("symlinked parent");
        assert_eq!(mode_of(&real), 0o750);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_filesystem_failure_is_not_reported_as_a_refusal() {
        let root = test_dir("io");
        let file = root.join("a-file");
        fs::write(&file, b"x").expect("file");
        // The ancestor of the wanted directory is a regular file.
        let err = prepare_state_parent_dir(&file.join("child"), ParentOwner::EffectiveUser)
            .expect_err("cannot create under a file");
        assert!(!err.is_refusal(), "{err}");
        let io_err = io::Error::from(err);
        assert_ne!(io_err.kind(), io::ErrorKind::PermissionDenied);
        let _ = fs::remove_dir_all(&root);
    }
}
