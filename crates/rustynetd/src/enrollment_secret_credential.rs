//! The anchor enrollment secret as a systemd credential (Linux).
//!
//! The stock unit used to name a plaintext file for the secret, which the
//! custody rules ([`crate::enrollment_secret_custody`]) then refuse: a fresh
//! install could not redeem a token until the operator ran a migration by
//! hand. With `LoadCredentialEncrypted=anchor_enrollment_secret:...` in the
//! unit, systemd decrypts the secret at start into the service's own
//! credential directory (`$CREDENTIALS_DIRECTORY`, a memory-backed directory
//! under `/run/credentials/` that only the service can read and that is gone
//! when the service stops). At rest there is only the encrypted blob.
//!
//! This module is the read side, and it only reads:
//!
//! * The credential has a fixed NAME, [`ENROLLMENT_SECRET_CREDENTIAL_NAME`],
//!   and so a fixed custody id, [`ENROLLMENT_SECRET_CREDENTIAL_KEY_ID`]. No
//!   path takes part in either (the OS-keystore id is derived from the
//!   plaintext path, which a credential does not have).
//! * A directory counts as a credential directory only if it is an absolute
//!   path strictly below the systemd credentials root, with no `.` or `..`
//!   component. Any other directory is IGNORED for this secret: a file in it
//!   is an ordinary plaintext file and never gets a credential's trust. A
//!   path with `.` or `..` is an error.
//! * A credential that exists but is not exactly a private 32-byte regular
//!   file is an error. There is no fallback from a broken credential to the
//!   keystore or to a plaintext file.
//! * When the credential is present it is the secret. The OS keystore is not
//!   consulted. If a plaintext file is configured too and still exists, it
//!   must hold the same value (then it is shredded, the same self-healing the
//!   keystore path does) or the secret is refused.
//! * With no credential, the existing rules apply unchanged, on the
//!   configured path. With no credential and no path, there is no secret.

#![forbid(unsafe_code)]

use std::path::{Component, Path, PathBuf};

use rustynet_crypto::{OsSecureStore, PlatformOsSecureStore};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::enrollment_secret_custody::resolve_enrollment_secret;
use crate::enrollment_token::{ENROLLMENT_SECRET_LEN, load_secret};
use crate::key_material::remove_file_if_present;

/// The credential's name in the unit (`LoadCredentialEncrypted=<name>:...`)
/// and its file name inside the credential directory.
pub const ENROLLMENT_SECRET_CREDENTIAL_NAME: &str = "anchor_enrollment_secret";

/// The custody id of the secret when it is held as a credential. Fixed: it
/// names the credential, not a place on disk.
pub const ENROLLMENT_SECRET_CREDENTIAL_KEY_ID: &str = "systemd-credential:anchor_enrollment_secret";

/// Where systemd puts the credential directories of system services.
pub const SYSTEMD_CREDENTIALS_ROOT: &str = "/run/credentials";

const CREDENTIALS_DIRECTORY_ENV: &str = "CREDENTIALS_DIRECTORY";

/// The credential file inside `credentials_dir`, or `None` when that
/// directory is not a credential directory below `required_root`.
pub fn enrollment_secret_credential_path(
    credentials_dir: &Path,
    required_root: &Path,
) -> Result<Option<PathBuf>, String> {
    if credentials_dir
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(format!(
            "credential directory must not contain '.' or '..' path components: {}",
            credentials_dir.display()
        ));
    }
    if !credentials_dir.is_absolute()
        || credentials_dir == required_root
        || !credentials_dir.starts_with(required_root)
    {
        return Ok(None);
    }
    Ok(Some(
        credentials_dir.join(ENROLLMENT_SECRET_CREDENTIAL_NAME),
    ))
}

/// Read the credential. `Ok(None)`: no credential of that name (or the
/// directory is not a credential directory). An existing but unusable
/// credential is an error.
pub fn load_enrollment_secret_credential(
    credentials_dir: &Path,
    required_root: &Path,
) -> Result<Option<Zeroizing<[u8; ENROLLMENT_SECRET_LEN]>>, String> {
    let Some(path) = enrollment_secret_credential_path(credentials_dir, required_root)? else {
        return Ok(None);
    };
    match std::fs::symlink_metadata(&path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "enrollment secret credential ({ENROLLMENT_SECRET_CREDENTIAL_KEY_ID}) is not readable: {err}"
        )),
        Ok(_) => load_secret(&path).map(Some).map_err(|err| {
            format!(
                "enrollment secret credential ({ENROLLMENT_SECRET_CREDENTIAL_KEY_ID}) is unusable: {err}"
            )
        }),
    }
}

/// Resolve the secret: the systemd credential first, then the existing
/// custody rules on `secret_path`. See the module documentation.
pub fn resolve_enrollment_secret_with_credential<S: OsSecureStore>(
    store: &S,
    credentials_dir: Option<&Path>,
    required_root: &Path,
    secret_path: Option<&Path>,
    allow_plaintext: bool,
) -> Result<Zeroizing<[u8; ENROLLMENT_SECRET_LEN]>, String> {
    let credential = match credentials_dir {
        Some(dir) => load_enrollment_secret_credential(dir, required_root)?,
        None => None,
    };
    if let Some(secret) = credential {
        if let Some(path) = secret_path
            && std::fs::symlink_metadata(path).is_ok()
        {
            let plaintext =
                load_secret(path).map_err(|err| format!("enrollment secret load failed: {err}"))?;
            if secret.as_slice().ct_eq(plaintext.as_slice()).unwrap_u8() != 1 {
                return Err(format!(
                    "enrollment secret plaintext file {} diverges from the systemd credential \
                     ({ENROLLMENT_SECRET_CREDENTIAL_KEY_ID}); refusing to guess: remove the file",
                    path.display()
                ));
            }
            // The credential is authoritative and identical: the plaintext
            // remnant is shredded.
            remove_file_if_present(path)
                .map_err(|err| format!("enrollment secret plaintext shred failed: {err}"))?;
        }
        return Ok(secret);
    }
    match secret_path {
        Some(path) => resolve_enrollment_secret(store, path, allow_plaintext),
        None => Err(format!(
            "enrollment secret not available: no systemd credential \
             ({ENROLLMENT_SECRET_CREDENTIAL_KEY_ID}) and no secret path is configured"
        )),
    }
}

/// What the daemon uses: the service's own `$CREDENTIALS_DIRECTORY`, the
/// systemd root, the platform keystore.
pub fn resolve_enrollment_secret_configured(
    secret_path: Option<&Path>,
    allow_plaintext: bool,
) -> Result<Zeroizing<[u8; ENROLLMENT_SECRET_LEN]>, String> {
    let credentials_dir = std::env::var_os(CREDENTIALS_DIRECTORY_ENV).map(PathBuf::from);
    resolve_enrollment_secret_with_credential(
        &PlatformOsSecureStore,
        credentials_dir.as_deref(),
        Path::new(SYSTEMD_CREDENTIALS_ROOT),
        secret_path,
        allow_plaintext,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use rustynet_crypto::NoOsSecureStore;

    use crate::enrollment_token::write_secret;

    const SECRET_A: [u8; 32] = [0xa5; 32];
    const SECRET_B: [u8; 32] = [0x5a; 32];

    /// `<tmp>/run-credentials` as the root, `<root>/rustynetd.service` as
    /// the service's directory, as systemd lays them out.
    struct Layout {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        dir: PathBuf,
        outside: PathBuf,
    }

    fn layout() -> Layout {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("run-credentials");
        let dir = root.join("rustynetd.service");
        let outside = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&dir).expect("credential dir");
        std::fs::create_dir_all(&outside).expect("other dir");
        Layout {
            _tmp: tmp,
            root,
            dir,
            outside,
        }
    }

    fn credential_in(dir: &Path, secret: &[u8; 32]) -> PathBuf {
        let path = dir.join(ENROLLMENT_SECRET_CREDENTIAL_NAME);
        write_secret(&path, secret).expect("write credential");
        path
    }

    fn resolve(
        layout: &Layout,
        credentials_dir: Option<&Path>,
        secret_path: Option<&Path>,
        allow_plaintext: bool,
    ) -> Result<[u8; 32], String> {
        resolve_enrollment_secret_with_credential(
            &NoOsSecureStore,
            credentials_dir,
            &layout.root,
            secret_path,
            allow_plaintext,
        )
        .map(|secret| *secret)
    }

    #[test]
    fn the_name_and_the_custody_id_are_fixed_and_hold_no_path() {
        assert_eq!(
            ENROLLMENT_SECRET_CREDENTIAL_NAME,
            "anchor_enrollment_secret"
        );
        assert_eq!(
            ENROLLMENT_SECRET_CREDENTIAL_KEY_ID,
            "systemd-credential:anchor_enrollment_secret"
        );
        assert!(!ENROLLMENT_SECRET_CREDENTIAL_KEY_ID.contains('/'));
        assert_eq!(SYSTEMD_CREDENTIALS_ROOT, "/run/credentials");
        let layout = layout();
        assert_eq!(
            enrollment_secret_credential_path(&layout.dir, &layout.root),
            Ok(Some(layout.dir.join("anchor_enrollment_secret")))
        );
    }

    #[test]
    fn the_credential_alone_is_the_secret_and_needs_no_path() {
        let layout = layout();
        credential_in(&layout.dir, &SECRET_A);
        assert_eq!(
            resolve(&layout, Some(&layout.dir), None, false),
            Ok(SECRET_A)
        );
    }

    #[test]
    fn without_a_credential_and_without_a_path_there_is_no_secret() {
        let layout = layout();
        for dir in [None, Some(layout.dir.as_path())] {
            let err = resolve(&layout, dir, None, true).expect_err("nothing provisioned");
            assert!(err.contains("no systemd credential"), "{err}");
            assert!(err.contains(ENROLLMENT_SECRET_CREDENTIAL_KEY_ID), "{err}");
        }
    }

    #[test]
    fn without_a_credential_the_plaintext_rules_are_unchanged() {
        let layout = layout();
        let plaintext = layout.outside.join("enrollment.secret");
        write_secret(&plaintext, &SECRET_B).expect("write plaintext");
        for dir in [None, Some(layout.dir.as_path())] {
            let err = resolve(&layout, dir, Some(&plaintext), false)
                .expect_err("a plaintext secret is refused without the escape");
            assert!(
                err.contains("refusing plaintext enrollment secret"),
                "{err}"
            );
            assert_eq!(resolve(&layout, dir, Some(&plaintext), true), Ok(SECRET_B));
        }
        assert!(plaintext.exists(), "nothing shreds a lone plaintext file");
    }

    /// A file with the credential's name gets a credential's trust only
    /// inside a directory strictly below the systemd root.
    #[test]
    fn a_directory_that_is_not_below_the_root_is_not_a_credential_directory() {
        let layout = layout();
        credential_in(&layout.outside, &SECRET_A);
        credential_in(&layout.root, &SECRET_A);
        let sibling = layout.root.with_file_name("run-credentials-evil");
        std::fs::create_dir_all(&sibling).expect("sibling");
        credential_in(&sibling, &SECRET_A);
        for dir in [
            layout.outside.as_path(),
            layout.root.as_path(),
            sibling.as_path(),
            Path::new("relative/dir"),
            Path::new(""),
        ] {
            assert_eq!(
                enrollment_secret_credential_path(dir, &layout.root),
                Ok(None),
                "{}",
                dir.display()
            );
            let err = resolve(&layout, Some(dir), None, true).expect_err("ignored directory");
            assert!(err.contains("no systemd credential"), "{err}");
        }
    }

    #[test]
    fn dot_components_in_the_directory_are_an_error_not_a_fallback() {
        let layout = layout();
        credential_in(&layout.outside, &SECRET_A);
        let plaintext = layout.outside.join("enrollment.secret");
        write_secret(&plaintext, &SECRET_B).expect("write plaintext");
        for dir in [
            layout.dir.join("..").join("..").join("elsewhere"),
            // `Path` drops an inner `.`; a leading one is kept.
            PathBuf::from(".").join("credentials"),
        ] {
            let err = resolve(&layout, Some(&dir), Some(&plaintext), true)
                .expect_err("escaping directory");
            assert!(err.contains("'.' or '..'"), "{err}");
        }
    }

    /// A credential that exists but is not a private 32-byte regular file
    /// is refused, and nothing else is tried in its place.
    #[test]
    fn a_broken_credential_is_refused_with_no_fallback() {
        use std::os::unix::fs::PermissionsExt;
        let plaintext_dir = tempfile::tempdir().expect("tempdir");
        let plaintext = plaintext_dir.path().join("enrollment.secret");
        write_secret(&plaintext, &SECRET_B).expect("write plaintext");
        let refused = |layout: &Layout| {
            let err = resolve(layout, Some(&layout.dir), Some(&plaintext), true)
                .expect_err("broken credential");
            assert!(err.contains("credential"), "{err}");
            assert!(err.contains(ENROLLMENT_SECRET_CREDENTIAL_KEY_ID), "{err}");
        };

        let short = layout();
        std::fs::write(
            short.dir.join(ENROLLMENT_SECRET_CREDENTIAL_NAME),
            [0xa5; 31],
        )
        .expect("short credential");
        std::fs::set_permissions(
            short.dir.join(ENROLLMENT_SECRET_CREDENTIAL_NAME),
            std::fs::Permissions::from_mode(0o400),
        )
        .expect("mode");
        refused(&short);

        let wide = layout();
        let path = credential_in(&wide.dir, &SECRET_A);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o440)).expect("mode");
        refused(&wide);

        let linked = layout();
        let target = credential_in(&linked.outside, &SECRET_A);
        std::os::unix::fs::symlink(&target, linked.dir.join(ENROLLMENT_SECRET_CREDENTIAL_NAME))
            .expect("symlink");
        refused(&linked);

        let directory = layout();
        std::fs::create_dir(directory.dir.join(ENROLLMENT_SECRET_CREDENTIAL_NAME))
            .expect("directory in place of the credential");
        refused(&directory);

        // The "directory" is a regular file: the credential cannot even be
        // looked at. That is an error, not "no credential".
        let not_a_dir = layout();
        let file = not_a_dir.root.join("a-file");
        std::fs::write(&file, b"x").expect("file");
        let err = resolve(&not_a_dir, Some(&file), Some(&plaintext), true)
            .expect_err("unreadable credential");
        assert!(err.contains("is not readable"), "{err}");

        assert!(plaintext.exists());
    }

    #[test]
    fn an_equal_plaintext_remnant_is_shredded_and_a_diverging_one_is_refused() {
        let layout = layout();
        credential_in(&layout.dir, &SECRET_A);
        let plaintext = layout.outside.join("enrollment.secret");

        write_secret(&plaintext, &SECRET_B).expect("write plaintext");
        for allow_plaintext in [false, true] {
            let err = resolve(
                &layout,
                Some(&layout.dir),
                Some(&plaintext),
                allow_plaintext,
            )
            .expect_err("two different secrets");
            assert!(
                err.contains("diverges from the systemd credential"),
                "{err}"
            );
        }
        assert!(
            plaintext.exists(),
            "a refused file is left for the operator"
        );

        std::fs::remove_file(&plaintext).expect("remove");
        write_secret(&plaintext, &SECRET_A).expect("write plaintext");
        assert_eq!(
            resolve(&layout, Some(&layout.dir), Some(&plaintext), false),
            Ok(SECRET_A)
        );
        assert!(!plaintext.exists(), "the identical remnant is shredded");
        // And with the remnant gone the credential still answers.
        assert_eq!(
            resolve(&layout, Some(&layout.dir), Some(&plaintext), false),
            Ok(SECRET_A)
        );
    }
}
