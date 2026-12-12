//! Shared validation for externally exec'd program binaries (RN-20).
//!
//! Every production `Command::new` in the daemon and the WireGuard backend
//! crates must spawn a hardcoded absolute path that passed
//! [`validate_privileged_program_binary`]: canonicalized, a regular file,
//! executable, not group/other writable, root-owned and (on Linux) sitting
//! under a root-owned ancestor chain. Spawning a bare `PATH`-resolved name
//! lets an unprivileged user shadow the binary and ride a privileged caller.
//!
//! This module lives in `rustynetd` but is included verbatim by
//! `rustynet-backend-wireguard` via `#[path]` (the same mechanism
//! `witness_listing.rs` uses) so every host crate enforces the identical
//! policy without a new dependency edge.
//!
//! `resolve_first_valid_candidate` is `pub`: the root-run installer in
//! `rustynet-cli` (`root_exec`, RN-20 owner decision D4) resolves its programs
//! through the same gauntlet. The validators themselves stay `pub(crate)`.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::{fs, io};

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
pub(crate) fn validate_binary_ancestor_directories(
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

/// Resolve one program name to a validated absolute binary path from a
/// hardcoded candidate list (RN-20).
///
/// `candidates` MUST be hardcoded absolute paths mirroring the
/// `PrivilegedCommandProgram` candidate tables — never `PATH` lookup, never
/// caller input. The first candidate that exists is run through the full
/// [`validate_privileged_program_binary`] gauntlet; candidates that do not
/// exist are skipped so usrmerge layouts (`/bin` -> `/usr/bin`) and
/// distribution differences stay supported without weakening any check.
/// Every candidate must itself be absolute: a relative candidate is a
/// configuration bug, not something to spawn.
#[cfg(unix)]
pub fn resolve_first_valid_candidate(label: &str, candidates: &[&str]) -> Result<PathBuf, String> {
    let mut attempted = String::new();
    for candidate in candidates {
        if !Path::new(candidate).is_absolute() {
            return Err(format!(
                "{label} binary candidates must be absolute, got: {candidate}"
            ));
        }
        match fs::metadata(candidate) {
            Ok(metadata) if metadata.file_type().is_file() => {
                return validate_privileged_program_binary(Path::new(candidate), label);
            }
            Ok(_) => {
                attempted.push_str(&format!(" {candidate} (not a regular file)"));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                attempted.push_str(&format!(" {candidate} (absent)"));
            }
            Err(err) => {
                attempted.push_str(&format!(" {candidate} (metadata failed: {err})"));
            }
        }
    }
    Err(format!(
        "{label} binary not found among candidates:{attempted}"
    ))
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::validate_privileged_program_binary;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rustynet-binary-validation-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&dir).expect("scratch dir should be creatable");
        dir
    }

    /// The write-bit rule as worded for the BINARY itself, `binary ` subject
    /// included. The ancestor walk has its own wording ("binary ancestor
    /// directory must not be group/other writable"), which a loose
    /// "group/other writable" needle accepts as well: on a root runner under
    /// a world-writable TMPDIR a narrowed mask lets a one-side-writable
    /// fixture past the binary rule, the ancestor rule then refuses it with
    /// that other wording, and the loose needle reads the surviving mutant as
    /// killed (review finding F1).
    const BINARY_WRITE_RULE: &str = "binary must not be group/other writable";

    /// The write-bit rule must be the ONLY reason a fixture is refused: its
    /// own wording, never the ancestor walk's.
    fn assert_refused_by_binary_write_rule(err: &str, what: &str) {
        assert!(
            err.contains(BINARY_WRITE_RULE),
            "the binary write-bit rule must be the reason for {what}, got: {err}"
        );
        assert!(
            !err.contains("ancestor"),
            "{what} must not be refused by the ancestor rule instead, got: {err}"
        );
    }

    #[test]
    fn resolver_rejects_relative_candidate_configuration() {
        let err = super::resolve_first_valid_candidate("tool", &["relative/tool"])
            .expect_err("a relative candidate is a configuration bug");
        assert!(
            err.contains("must be absolute"),
            "error must name the absolute-candidate rule, got: {err}"
        );
    }

    #[test]
    fn resolver_skips_absent_candidates_and_validates_the_first_present_one() {
        let ok_path = "/bin/sh";
        let canonical =
            std::fs::canonicalize(ok_path).expect("/bin/sh should canonicalize on unix CI");
        let resolved =
            super::resolve_first_valid_candidate("sh", &["/rustynet-must-not-exist/sh", ok_path])
                .expect("the first present candidate must resolve");
        assert_eq!(resolved, canonical);
    }

    #[test]
    fn resolver_fails_closed_with_every_candidate_when_none_exists() {
        let err = super::resolve_first_valid_candidate(
            "ghost",
            &["/rustynet-must-not-exist/a", "/rustynet-must-not-exist/b"],
        )
        .expect_err("no candidate existing must fail closed");
        assert!(
            err.contains("ghost binary not found among candidates"),
            "error must name the label, got: {err}"
        );
        assert!(
            err.contains("/rustynet-must-not-exist/a")
                && err.contains("/rustynet-must-not-exist/b"),
            "error must list every attempted candidate, got: {err}"
        );
    }

    #[test]
    fn resolver_refuses_a_directory_candidate() {
        let dir = scratch_dir("dir-candidate");
        let err = super::resolve_first_valid_candidate("dirprog", &[&dir.to_string_lossy()])
            .expect_err("a directory candidate must not resolve");
        assert!(
            err.contains("not a regular file") || err.contains("not found among candidates"),
            "directory candidate must be refused, got: {err}"
        );
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn resolver_refuses_a_group_writable_candidate() {
        let dir = scratch_dir("group-writable-candidate");
        let tool = dir.join("tool");
        fs::write(&tool, b"#!/bin/sh\n").expect("tool should be writable");
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o771))
            .expect("permissions should apply");
        let err = super::resolve_first_valid_candidate("tool", &[&tool.to_string_lossy()])
            .expect_err("a group-writable candidate must not resolve");
        assert_refused_by_binary_write_rule(&err, "a group-writable candidate");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validator_rejects_world_writable_binary_in_place() {
        let dir = scratch_dir("world-writable");
        let tool = dir.join("tool");
        fs::write(&tool, b"#!/bin/sh\n").expect("tool should be writable");
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o777))
            .expect("permissions should apply");
        let err = validate_privileged_program_binary(Path::new(&tool), "tool")
            .expect_err("a 0777 binary must be refused");
        assert_refused_by_binary_write_rule(&err, "a 0777 binary");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn validate_privileged_program_binary_calls_ancestor_walk_on_linux_with_root_uid() {
        // Source pin (relocated verbatim from privileged_helper when RN-20
        // extracted this module): the Linux call site is not reachable from
        // an unprivileged unit test, so pin its exact gated shape. Needles
        // are assembled from fragments so this test's own source never
        // contains them verbatim.
        let source = include_str!("binary_validation.rs");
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

    #[test]
    fn validator_rejects_non_root_owned_binary_with_clean_mode() {
        // RN-20 follow-up (qwen4 review MEDIUM-3): every prior scratch fixture
        // failed on the WRITE-BIT or ancestor rules, so no test isolated the
        // ROOT-OWNERSHIP rule and a mutant deleting it survived. This fixture
        // is deliberately clean in every other dimension — absolute,
        // canonicalizable, a regular executable file, mode 0755 (no group or
        // other write bit) — so the only rule that can reject it is uid != 0.
        let dir = scratch_dir("non-root-owned");
        let tool = dir.join("tool");
        fs::copy("/bin/sh", &tool).expect("a copy of /bin/sh should exist");
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755))
            .expect("permissions should apply");
        let owner_uid = fs::metadata(&tool)
            .expect("fixture metadata should read")
            .uid();
        if owner_uid == 0 {
            // This runner is root: every fixture it creates is root-owned,
            // so the behavioural half below cannot isolate the rule here.
            // The source pin test beneath carries the kill in that case.
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let err = validate_privileged_program_binary(Path::new(&tool), "tool")
            .expect_err("a non-root-owned binary must be refused");
        assert!(
            err.contains("must be root-owned"),
            "error must name the ownership rule, got: {err}"
        );
        assert!(
            !err.contains("group/other writable") && !err.contains("ancestor"),
            "ownership must be the ONLY failing rule for this fixture, got: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validator_source_pins_the_root_ownership_check() {
        // RN-20 follow-up (qwen4 review MEDIUM-3): the root-ownership rule
        // must stay a hard uid comparison on the binary itself. Needles are
        // assembled from fragments so this test's own source never contains
        // them verbatim. Both needles occur exactly once in the file (the
        // ancestor walk has its own distinct ownership wording), so a mutant
        // that deletes the binary-ownership check breaks either count.
        let source = include_str!("binary_validation.rs");
        let text_needle = ["binary must be root", "-owned"].concat();
        assert_eq!(
            source.matches(text_needle.as_str()).count(),
            1,
            "exactly one production error must enforce root ownership of the binary"
        );
        let shape_needle = ["if owner", "_uid != 0 {"].concat();
        assert_eq!(
            source.matches(shape_needle.as_str()).count(),
            1,
            "exactly one uid != 0 comparison must guard the binary itself"
        );
    }

    // ---- reviewer attack scenarios x_a1..x_a8 (sonnet-xrev-rn20-20261124),
    // adopted from the review clone. Each fixture decides its owner branch
    // from the REAL uid of the file it just created: a root runner owns what
    // it plants, so an ownership assertion would be vacuous there and is
    // replaced by an explicit, commented root branch. A metadata failure is a
    // test failure, never a fallback that reads as uid 0. ----

    /// Fragment of the ownership error, kept without its `binary ` prefix so
    /// the source pin above keeps counting exactly one production spelling.
    const OWNER_RULE_RESIDUE: &str = "must be root-owned";

    /// Copies `/bin/sh` to `dir/name` with exactly `mode` permission bits.
    fn plant(dir: &Path, name: &str, mode: u32) -> std::path::PathBuf {
        let planted = dir.join(name);
        fs::copy("/bin/sh", &planted).expect("a copy of /bin/sh should exist");
        fs::set_permissions(&planted, fs::Permissions::from_mode(mode))
            .expect("permissions should apply");
        planted
    }

    /// Owner uid of a fixture this process just created, read back from the
    /// file itself. No fallback: unreadable metadata fails the test instead
    /// of reading as uid 0 and silently skipping an ownership assertion.
    fn owner_uid_of(fixture: &Path) -> u32 {
        fs::metadata(fixture)
            .expect("fixture metadata should read")
            .uid()
    }

    #[test]
    fn x_a1_bare_relative_and_empty_paths_are_refused_by_the_absolute_rule() {
        // Every spelling a spawn site could be handed that is not a clean
        // absolute path. The REASON is asserted: a bare or relative name can
        // also fail by accident (nothing of that name in the cwd), which
        // would hide a mutant that drops the absolute-path rule.
        for path in ["nft", "./nft", "../nft", "", "usr/sbin/nft"] {
            let err = validate_privileged_program_binary(Path::new(path), "t")
                .expect_err("a non-absolute path must be refused");
            assert!(
                err.contains("must be absolute"),
                "the absolute-path rule must be the reason for {path:?}, got: {err}"
            );
        }
        // An embedded NUL and a trailing newline: refused outright (the NUL
        // already fails canonicalization; the newline names no real file).
        for path in ["/usr/sbin/nft\0x", "/usr/sbin/nft\n"] {
            assert!(
                validate_privileged_program_binary(Path::new(path), "t").is_err(),
                "must reject {path:?}"
            );
        }
    }

    #[test]
    fn x_a2_planted_executable_in_a_user_writable_dir_is_refused() {
        // A 0755 executable planted beside the caller is the shadowing attack
        // itself. An unprivileged runner owns what it plants, so the ownership
        // rule is the one that must fire.
        let dir = scratch_dir("a2");
        let planted = plant(&dir, "nft", 0o755);
        let result = validate_privileged_program_binary(&planted, "t");
        if owner_uid_of(&planted) == 0 {
            // ROOT runner: the planted file is legitimately root-owned, so the
            // ownership rule must stay silent here. Whether the file is then
            // accepted is decided by the platform rules alone (on Linux the
            // ancestor walk refuses it under a world-writable TMPDIR), so only
            // the "not refused for its owner" half is assertable; the source
            // pin above carries the ownership rule itself for this runner.
            if let Err(err) = &result {
                assert!(
                    !err.contains(OWNER_RULE_RESIDUE),
                    "a root-owned fixture must not be refused for its owner, got: {err}"
                );
            }
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let err = result.expect_err("a runner-owned planted binary must be refused");
        assert!(
            err.contains(OWNER_RULE_RESIDUE),
            "the ownership rule must be the reason, got: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn x_a3_symlink_is_judged_by_its_target_and_a_system_target_resolves_canonical() {
        let dir = scratch_dir("a3");
        let planted = plant(&dir, "evil", 0o755);
        let link = dir.join("nft");
        std::os::unix::fs::symlink(&planted, &link).expect("symlink should be creatable");
        let result = validate_privileged_program_binary(&link, "t");
        if owner_uid_of(&planted) == 0 {
            // ROOT runner: the link target is root-owned, so ownership cannot
            // be the reason for any refusal (see x_a2); only the "not refused
            // for its owner" half is assertable.
            if let Err(err) = &result {
                assert!(
                    !err.contains(OWNER_RULE_RESIDUE),
                    "a root-owned link target must not be refused for its owner, got: {err}"
                );
            }
        } else {
            // The validator follows the link and judges the TARGET (which the
            // runner owns), not the link inode.
            let err = result.expect_err("a symlink to a runner-owned binary must be refused");
            assert!(
                err.contains(OWNER_RULE_RESIDUE),
                "the ownership rule must be the reason, got: {err}"
            );
        }
        // A symlink to a real system binary passes, and what comes back is the
        // canonical TARGET — never the link, which an attacker still controls.
        let link = dir.join("sh2");
        std::os::unix::fs::symlink("/bin/sh", &link).expect("symlink should be creatable");
        let resolved = validate_privileged_program_binary(&link, "t")
            .expect("a symlink to /bin/sh should validate on unix CI");
        assert_eq!(
            resolved,
            fs::canonicalize("/bin/sh").expect("/bin/sh should canonicalize on unix CI")
        );
        assert!(
            !resolved.starts_with(&dir),
            "returned path is the link, not canonical"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn x_a4_other_writable_binary_is_refused_for_the_write_bit_reason() {
        // One fixture per half of the `0o022` mask, each writable on exactly
        // ONE side: 0757 = rwxr-xrwx (other-writable only) and 0775 =
        // rwxrwxr-x (group-writable only). The REASON is asserted for both:
        // the write-bit rule runs before the ownership rule, and a mutant that
        // narrows the mask to one half lets the other half's fixture slip past
        // it. That fixture is then refused only incidentally (owner as an
        // unprivileged runner, ancestor as root under a world-writable
        // TMPDIR, or accepted at all as root under a private TMPDIR) — the
        // different reason betrays the mutant on every runner, root included,
        // PROVIDED the needle is the binary rule's own wording: the ancestor
        // rule shares the loose "group/other writable" tail (F1).
        let dir = scratch_dir("a4");
        for (name, mode, side) in [("nft-other", 0o757, "other"), ("nft-group", 0o775, "group")] {
            let planted = plant(&dir, name, mode);
            let err = validate_privileged_program_binary(&planted, "t")
                .expect_err("a group/other-writable binary must be refused");
            assert_refused_by_binary_write_rule(&err, &format!("the {side}-writable fixture"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn x_a5_first_present_but_invalid_candidate_does_not_fall_through() {
        let dir = scratch_dir("a5");
        // First candidate present but not executable: invalid for EVERY uid,
        // so the no-fall-through property is pinned for root and unprivileged
        // runners alike.
        let not_executable = plant(&dir, "nft", 0o600);
        let err = super::resolve_first_valid_candidate(
            "t",
            &[&not_executable.to_string_lossy(), "/bin/sh"],
        )
        .expect_err("an invalid first candidate must fail closed, never fall through");
        assert!(
            err.contains("not executable"),
            "the first present candidate must be the one judged, got: {err}"
        );
        // Owner variant: a present-but-runner-owned first candidate. ROOT
        // runner: that candidate is legitimately root-owned, so "refused"
        // and "accepted as the first candidate" cannot be told apart by the
        // result and the mode fixture above carries the property instead.
        let runner_owned = plant(&dir, "owned", 0o755);
        if owner_uid_of(&runner_owned) == 0 {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let err = super::resolve_first_valid_candidate(
            "t",
            &[&runner_owned.to_string_lossy(), "/bin/sh"],
        )
        .expect_err("fell through to a later candidate");
        assert!(
            err.contains(OWNER_RULE_RESIDUE),
            "the first present candidate must be the one judged, got: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn x_a6_symlink_farm_in_a_user_writable_dir_resolves_to_the_canonical_system_binary() {
        // Dir-swap TOCTOU: an attacker controls the scratch dir and can keep
        // swapping what a link points at, but the validator returns the
        // canonical system TARGET, so the spawn site never execs through the
        // link. Covers a direct link, a link whose target is spelled
        // RELATIVELY (it depends on the link's own directory) and a link to a
        // link.
        let dir = scratch_dir("a6");
        let system_sh =
            fs::canonicalize("/bin/sh").expect("/bin/sh should canonicalize on unix CI");
        let direct = dir.join("sh");
        std::os::unix::fs::symlink("/bin/sh", &direct).expect("symlink should be creatable");
        // Enough `..` to climb out of the scratch dir from any TMPDIR depth
        // (extra `..` clamp at `/`).
        let ups = fs::canonicalize(&dir)
            .expect("scratch dir should canonicalize")
            .components()
            .count()
            + 1;
        let relative = dir.join("sh-relative");
        std::os::unix::fs::symlink(format!("{}bin/sh", "../".repeat(ups)), &relative)
            .expect("symlink should be creatable");
        let chained = dir.join("sh-chained");
        std::os::unix::fs::symlink(&relative, &chained).expect("symlink should be creatable");
        for link in [&direct, &relative, &chained] {
            let resolved = validate_privileged_program_binary(link, "t")
                .expect("a link to the system shell should validate on unix CI");
            assert_eq!(
                resolved,
                system_sh,
                "{} must resolve to the canonical system binary",
                link.display()
            );
            assert!(
                !resolved.starts_with(&dir),
                "returned path is a link, not canonical: {}",
                resolved.display()
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn x_a7_relative_spelling_of_a_real_system_binary_is_refused() {
        // Killing test for the "accept relative paths" mutant: a relative
        // fixture fails by accident whenever nothing of that name exists in
        // the cwd. This one spells a REAL root-owned system binary relatively;
        // without the absolute-path rule it would canonicalize and pass every
        // other check, so the asserted reason is what kills the mutant.
        let cwd = std::env::current_dir().expect("cwd should be readable");
        let depth = cwd.components().count() + 1;
        let relative = format!("{}bin/sh", "../".repeat(depth));
        let err = validate_privileged_program_binary(Path::new(&relative), "t")
            .expect_err("a relative path must be refused even when it names a system binary");
        assert!(
            err.contains("must be absolute"),
            "the absolute-path rule must be the reason, got: {err}"
        );
    }

    #[test]
    fn x_a8_non_executable_binary_is_refused_for_the_executable_bit_reason() {
        // Killing test for the "drop the executable-bit check" mutant. The
        // reason is asserted on purpose: without that check this fixture is
        // still refused (owner as an unprivileged runner, ancestor as root
        // under a world-writable TMPDIR) and only the wording changes.
        let dir = scratch_dir("a8");
        let planted = plant(&dir, "nft", 0o600);
        let err = validate_privileged_program_binary(&planted, "t")
            .expect_err("a non-executable file must fail");
        assert!(
            err.contains("not executable"),
            "the executable-bit rule must be the reason, got: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- xr-r20e adversarial fixtures (round 3 reviewer, clone only) ----

    fn my_uid() -> u32 {
        fs::metadata("/proc/self")
            .map(|m| m.uid())
            .unwrap_or(u32::MAX)
    }

    #[test]
    fn xr01_setuid_and_setgid_bits_do_not_hide_a_non_root_owner() {
        let dir = scratch_dir("xr01");
        let planted = plant(&dir, "suid", 0o4755);
        if owner_uid_of(&planted) == 0 {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let err = validate_privileged_program_binary(&planted, "t").expect_err("must refuse");
        assert!(err.contains(OWNER_RULE_RESIDUE), "got: {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xr02_every_write_bit_spelling_is_refused_by_the_binary_rule() {
        let dir = scratch_dir("xr02");
        for (i, mode) in [
            0o770u32, 0o707, 0o703, 0o720, 0o1777, 0o2775, 0o2770, 0o4775, 0o777,
        ]
        .into_iter()
        .enumerate()
        {
            let planted = plant(&dir, &format!("w{i}"), mode);
            let err = validate_privileged_program_binary(&planted, "t").expect_err("must refuse");
            assert_refused_by_binary_write_rule(&err, &format!("mode {mode:o}"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xr03_character_device_is_not_a_regular_file() {
        let err = validate_privileged_program_binary(Path::new("/dev/null"), "t")
            .expect_err("device must be refused");
        assert!(err.contains("must be a regular file"), "got: {err}");
    }

    #[test]
    fn xr04_directory_is_not_a_regular_file() {
        let err = validate_privileged_program_binary(Path::new("/usr/bin"), "t")
            .expect_err("directory must be refused");
        assert!(err.contains("must be a regular file"), "got: {err}");
    }

    #[test]
    fn xr05_trailing_slash_and_non_utf8_paths_are_refused() {
        assert!(validate_privileged_program_binary(Path::new("/bin/sh/"), "t").is_err());
        use std::os::unix::ffi::OsStrExt;
        let odd = std::ffi::OsStr::from_bytes(b"/usr/bin/\xff\xfe");
        assert!(validate_privileged_program_binary(Path::new(odd), "t").is_err());
    }

    #[test]
    fn xr06_sticky_world_writable_ancestor_is_refused_even_when_owned_by_the_trusted_uid() {
        let dir = scratch_dir("xr06");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o1777)).expect("chmod");
        let tool = dir.join("tool");
        fs::write(&tool, b"x").expect("write");
        let err = super::validate_binary_ancestor_directories(&tool, my_uid(), "t")
            .expect_err("sticky 1777 ancestor must be refused");
        assert!(err.contains("sticky bit is not an exception"), "got: {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xr07_group_writable_setgid_ancestor_refused_and_setgid_only_ancestor_is_not_the_reason() {
        let dir = scratch_dir("xr07");
        let tool = dir.join("tool");
        fs::write(&tool, b"x").expect("write");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o2775)).expect("chmod");
        let err = super::validate_binary_ancestor_directories(&tool, my_uid(), "t")
            .expect_err("2775 ancestor must be refused");
        assert!(err.contains("group/other writable"), "got: {err}");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o2755)).expect("chmod");
        let result = super::validate_binary_ancestor_directories(&tool, my_uid(), "t");
        if my_uid() != 0 {
            let err = result.expect_err("a higher ancestor must refuse");
            assert!(!err.contains(dir.to_string_lossy().as_ref()), "got: {err}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xr08_dot_and_dotdot_segments_and_relative_paths_are_refused_by_the_walk() {
        for p in [
            "/usr/./bin/sh",
            "/usr/bin/../bin/sh",
            "/usr/bin/.",
            "bin/sh",
            "",
        ] {
            let err = super::validate_binary_ancestor_directories(Path::new(p), 0, "t")
                .expect_err("non-canonical must be refused");
            assert!(err.contains("absolute canonical path"), "{p:?}: {err}");
        }
    }

    #[test]
    fn xr09_returned_path_has_no_symlink_component() {
        let resolved =
            validate_privileged_program_binary(Path::new("/bin/sh"), "t").expect("system sh");
        let mut acc = std::path::PathBuf::new();
        for c in resolved.components() {
            acc.push(c);
            let md = fs::symlink_metadata(&acc).expect("component");
            assert!(
                !md.file_type().is_symlink(),
                "symlink component {}",
                acc.display()
            );
        }
    }

    #[test]
    fn xr10_resolver_lists_dangling_symlink_and_directory_candidates_and_never_succeeds() {
        let dir = scratch_dir("xr10");
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).expect("symlink");
        let err = super::resolve_first_valid_candidate(
            "t",
            &[
                &dangling.to_string_lossy(),
                &dir.to_string_lossy(),
                "/rustynet-must-not-exist/x",
            ],
        )
        .expect_err("none usable");
        assert!(
            err.contains("(absent)") && err.contains("(not a regular file)"),
            "got: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xr11_relative_candidate_after_an_absent_one_is_still_a_configuration_error() {
        let err = super::resolve_first_valid_candidate("t", &["/rustynet-must-not-exist/x", "ip"])
            .expect_err("relative candidate");
        assert!(err.contains("must be absolute"), "got: {err}");
        let err = super::resolve_first_valid_candidate("t", &[""]).expect_err("empty candidate");
        assert!(err.contains("must be absolute"), "got: {err}");
        let err = super::resolve_first_valid_candidate("t", &[]).expect_err("empty list");
        assert!(err.contains("not found among candidates"), "got: {err}");
    }

    #[test]
    fn xr12_exec_only_mode_passes_the_mode_rules_and_dies_at_the_owner_rule() {
        let dir = scratch_dir("xr12");
        let planted = plant(&dir, "x", 0o100);
        if owner_uid_of(&planted) == 0 {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let err = validate_privileged_program_binary(&planted, "t").expect_err("owner");
        assert!(
            err.contains(OWNER_RULE_RESIDUE) && !err.contains("not executable"),
            "got: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xr14_ancestor_owner_rule_refuses_a_directory_owned_by_someone_else() {
        // Killer for "ancestor owner check disabled": /usr/bin is root-owned
        // and 0755 on every supported host, so only the owner rule can refuse
        // it for a trusted uid that is not 0.
        let err = super::validate_binary_ancestor_directories(
            Path::new("/usr/bin/env"),
            my_uid().wrapping_add(1).max(1),
            "t",
        )
        .expect_err("owner rule must refuse");
        assert!(err.contains("must be owned by uid"), "got: {err}");
    }

    #[test]
    fn xr15_privileged_program_resolver_returns_the_validators_verdict() {
        // Killer for R4 (resolve_binary computes the verdict, then returns the
        // raw candidate). The system candidates are all valid, so no behaviour
        // test can make the verdict differ; pin the return shape instead.
        let source: String = include_str!("privileged_helper.rs")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let needle = "returnvalidate_privileged_program_binary(candidate_path,self.as_str());";
        assert_eq!(source.matches(needle).count(), 1);
    }

    #[test]
    fn xr13_symlink_to_a_directory_candidate_is_not_a_regular_file() {
        let dir = scratch_dir("xr13");
        let link = dir.join("usrbin");
        std::os::unix::fs::symlink("/usr/bin", &link).expect("symlink");
        let err = validate_privileged_program_binary(&link, "t").expect_err("dir via link");
        assert!(err.contains("must be a regular file"), "got: {err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
