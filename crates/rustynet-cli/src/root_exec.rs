//! RN-20 / owner decision D4 (2026-11-25): root-context program resolution
//! for the installer.
//!
//! `sudo rustynet ops install-systemd` and `rustynet install` run as ROOT.
//! Spawning a bare program name resolves it through the inherited PATH, so a
//! directory an unprivileged user controls can shadow the program and run as
//! root. Every spawn in this module instead resolves a CLOSED table of
//! absolute candidates through the daemon's shared gauntlet
//! (`rustynetd::binary_validation::resolve_first_valid_candidate`: canonical,
//! regular file, executable, not group/other writable, root-owned, and on
//! Linux a root-owned ancestor chain) and pins the child's PATH to the four
//! system directories. The spawn-shape audit tables this file's single site.

use std::path::PathBuf;
use std::process::Command;

/// The trusted PATH pinned for every child this module builds: the four
/// system directories, never a user-writable entry. Single source of truth
/// for `install::common::TRUSTED_PATH` as well.
pub(crate) const TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// RN-20: the ONLY programs the root-run installer may spawn, each with
/// hardcoded absolute candidates. A bare name or a caller-supplied path
/// would let an unprivileged user shadow the binary; every candidate must
/// pass the shared root-owned/non-group-other-writable gauntlet (and on
/// Linux the root-owned ancestor chain) before anything spawns.
pub(crate) fn candidates(name: &str) -> Option<&'static [&'static str]> {
    match name {
        "systemctl" => Some(&["/usr/bin/systemctl", "/bin/systemctl"]),
        "resolvectl" => Some(&["/usr/bin/resolvectl", "/bin/resolvectl"]),
        "systemd-creds" => Some(&["/usr/bin/systemd-creds", "/bin/systemd-creds"]),
        "ip" => Some(&["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]),
        "useradd" => Some(&[
            "/usr/sbin/useradd",
            "/sbin/useradd",
            "/usr/bin/useradd",
            "/bin/useradd",
        ]),
        "groupadd" => Some(&[
            "/usr/sbin/groupadd",
            "/sbin/groupadd",
            "/usr/bin/groupadd",
            "/bin/groupadd",
        ]),
        "apparmor_parser" => Some(&["/usr/sbin/apparmor_parser", "/sbin/apparmor_parser"]),
        _ => None,
    }
}

/// Resolve `name` through the closed table, delegating the gauntlet to
/// `resolver`. An unknown name is refused WITHOUT calling the resolver; a
/// resolver error is returned unchanged (never turned into the bare name).
fn resolve_with<F>(name: &str, resolver: F) -> Result<PathBuf, String>
where
    F: Fn(&str, &[&str]) -> Result<PathBuf, String>,
{
    let Some(table) = candidates(name) else {
        return Err(format!(
            "root program {name:?} is not in the reviewed table"
        ));
    };
    resolver(name, table)
}

/// Resolve a reviewed root program to its validated CANONICAL absolute path.
/// A present but invalid first candidate fails closed (no fall-through).
pub(crate) fn resolve(name: &str) -> Result<PathBuf, String> {
    resolve_with(
        name,
        rustynetd::binary_validation::resolve_first_valid_candidate,
    )
}

/// The one spawn shape of this module: the validated absolute path, argv[0]
/// kept as the program name (the canonical path may carry another file name,
/// as multicall binaries need), and the child PATH pinned to the system
/// directories.
fn build(name: &str, resolved: PathBuf) -> Command {
    use std::os::unix::process::CommandExt;
    let mut command = Command::new(&resolved);
    command.arg0(name);
    command.env("PATH", TRUSTED_PATH);
    command
}

/// A [`Command`] for a reviewed root program, resolved and validated before
/// anything spawns. Unknown names and failed gauntlets are errors, never a
/// bare-name fallback.
pub(crate) fn command(name: &str) -> Result<Command, String> {
    Ok(build(name, resolve(name)?))
}

#[cfg(test)]
mod tests {
    use super::{TRUSTED_PATH, build, candidates, resolve, resolve_with};
    use std::path::PathBuf;

    #[test]
    fn candidate_tables_are_reviewed() {
        // Mutation caught: a typo in a path, a relative or foreign entry, a
        // case-insensitive or prefix match, an eighth table arm.
        let names = [
            "systemctl",
            "resolvectl",
            "systemd-creds",
            "ip",
            "useradd",
            "groupadd",
            "apparmor_parser",
        ];
        for name in names {
            let table = candidates(name).expect("reviewed name must have a table");
            assert!(!table.is_empty(), "{name} table must not be empty");
            let mut seen = std::collections::BTreeSet::new();
            for candidate in table {
                assert!(candidate.starts_with('/'), "{candidate} must be absolute");
                assert!(
                    candidate.ends_with(&format!("/{name}")),
                    "{candidate} must end with /{name}"
                );
                assert!(seen.insert(*candidate), "duplicate candidate {candidate}");
            }
        }
        for foreign in [
            "",
            "bash",
            "sh",
            "/usr/bin/systemctl",
            "systemctl ",
            "SYSTEMCTL",
        ] {
            assert!(
                candidates(foreign).is_none(),
                "{foreign:?} must not resolve"
            );
        }
        let source = include_str!("root_exec.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        assert_eq!(
            production.matches("=> Some(&[").count(),
            7,
            "the closed table must hold exactly the seven reviewed names"
        );
    }

    #[test]
    fn unknown_program_never_reaches_the_resolver() {
        // Mutation caught: the resolver consulted for an unreviewed name.
        let err = resolve_with("rm", |_, _| panic!("the resolver must not be called"))
            .expect_err("an unreviewed name must be refused");
        assert!(err.contains("not in the reviewed table"), "{err}");
    }

    #[test]
    fn resolver_verdict_is_returned_unchanged() {
        // Mutation caught: fallback to the bare name on error, or passing a
        // table other than the reviewed one.
        let calls = std::cell::RefCell::new(Vec::new());
        let verdict = resolve_with("systemctl", |name, table| {
            calls.borrow_mut().push((
                name.to_owned(),
                table
                    .iter()
                    .map(|entry| (*entry).to_owned())
                    .collect::<Vec<_>>(),
            ));
            Ok(PathBuf::from("/validated/systemctl"))
        });
        assert_eq!(verdict, Ok(PathBuf::from("/validated/systemctl")));
        let calls = calls.into_inner();
        assert_eq!(calls.len(), 1, "the resolver must be called exactly once");
        assert_eq!(calls[0].0, "systemctl");
        let expected: Vec<String> = candidates("systemctl")
            .expect("systemctl is reviewed")
            .iter()
            .map(|entry| (*entry).to_owned())
            .collect();
        assert_eq!(calls[0].1, expected, "the reviewed table must be passed");
        let err = resolve_with("systemctl", |_, _| Err("boom".to_owned()))
            .expect_err("a resolver Err must never become the bare name");
        assert_eq!(err, "boom");
    }

    #[test]
    fn built_command_pins_path_and_argv0() {
        // Mutation caught: PATH inherited, relative or missing PATH, argv[0]
        // left as the canonical path.
        let command = build("systemctl", PathBuf::from("/bin/sh"));
        assert_eq!(command.get_program(), std::ffi::OsStr::new("/bin/sh"));
        let path = command
            .get_envs()
            .find(|(key, _)| *key == std::ffi::OsStr::new("PATH"))
            .and_then(|(_, value)| value);
        assert_eq!(path, Some(std::ffi::OsStr::new(TRUSTED_PATH)));
        #[cfg(unix)]
        {
            if !std::path::Path::new("/bin/sh").is_file() {
                eprintln!("skipping: /bin/sh is absent on this host");
                return;
            }
            let output = build("systemctl", PathBuf::from("/bin/sh"))
                .arg("-c")
                .arg("echo $0")
                .output()
                .expect("/bin/sh should spawn");
            assert!(output.status.success());
            assert_eq!(
                String::from_utf8_lossy(&output.stdout).trim(),
                "systemctl",
                "argv[0] must stay the program name"
            );
        }
    }

    #[test]
    fn trusted_path_is_the_four_system_dirs() {
        // Mutation caught: a user dir or `.` appended to the pinned PATH.
        assert_eq!(TRUSTED_PATH, "/usr/bin:/bin:/usr/sbin:/sbin");
        for component in TRUSTED_PATH.split(':') {
            assert!(component.starts_with('/'), "{component} must be absolute");
            assert!(
                !component
                    .split('/')
                    .skip(1)
                    .any(|part| part == "." || part == ".." || part.is_empty()),
                "{component} must have no empty or dot component"
            );
        }
    }

    #[test]
    fn production_text_has_one_spawn_and_no_literal() {
        // Mutation caught: a second spawn, a bare literal, an inherited PATH.
        let source = include_str!("root_exec.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        assert_eq!(
            production.matches("Command::new(").count(),
            1,
            "root_exec must hold exactly one spawn site"
        );
        assert!(production.contains("Command::new(&resolved)"));
        assert!(!production.contains("Command::new(\""));
        assert!(!production.contains("env::var(\"PATH\")"));
        assert!(!production.contains("env::var_os(\"PATH\")"));
    }

    #[test]
    fn real_resolver_accepts_systemctl_when_present() {
        // Mutation caught: the resolver wired to the wrong table or label, or
        // an ancestor/owner rule that wrongly refuses a clean system binary:
        // with a root-clean systemctl present this test FAILS instead of
        // printing "skipping".
        let precondition = root_clean_first_candidate("systemctl");
        let resolved = resolve("systemctl");
        if let Ok(clean) = &precondition {
            let path = resolved.as_ref().unwrap_or_else(|err| {
                panic!(
                    "resolve(systemctl) refused the root-clean {}: {err}",
                    clean.display()
                )
            });
            assert_eq!(path, clean, "must resolve to the canonical root-clean path");
            assert!(path.is_absolute(), "{}", path.display());
            assert_eq!(
                path.file_name(),
                Some(std::ffi::OsStr::new("systemctl")),
                "usrmerge keeps the file name"
            );
        }
        match resolved {
            Ok(path) => {
                assert!(path.is_absolute(), "{}", path.display());
                assert_eq!(
                    path.file_name(),
                    Some(std::ffi::OsStr::new("systemctl")),
                    "usrmerge keeps the file name"
                );
                let child = super::command("systemctl").unwrap_or_else(|err| {
                    panic!("command(systemctl) failed after resolve() succeeded: {err}")
                });
                assert_eq!(
                    child.get_program(),
                    path.as_os_str(),
                    "command() must spawn the resolved path, never the bare name"
                );
            }
            Err(err) => {
                let why = precondition.err().unwrap_or_else(|| {
                    "resolve failed without a recorded precondition failure".to_owned()
                });
                eprintln!("skipping: {why}; resolver said: {err}");
            }
        }
    }

    fn root_clean_first_candidate(name: &str) -> Result<PathBuf, String> {
        use std::os::unix::fs::MetadataExt;
        let mut first: Option<&str> = None;
        for entry in candidates(name).unwrap_or_default() {
            if std::fs::metadata(entry).is_ok_and(|meta| meta.is_file()) {
                first = Some(entry);
                break;
            }
        }
        let first =
            first.ok_or_else(|| format!("no existing regular-file candidate for {name}"))?;
        let canonical =
            std::fs::canonicalize(first).map_err(|err| format!("canonicalize {first}: {err}"))?;
        let meta = std::fs::metadata(&canonical)
            .map_err(|err| format!("metadata for {}: {err}", canonical.display()))?;
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", canonical.display()));
        }
        if meta.uid() != 0 {
            return Err(format!("{} is not root-owned", canonical.display()));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(format!("{} is group/other writable", canonical.display()));
        }
        if meta.mode() & 0o111 == 0 {
            return Err(format!("{} is not executable", canonical.display()));
        }
        for ancestor in canonical.ancestors().skip(1) {
            let dir = std::fs::metadata(ancestor)
                .map_err(|err| format!("metadata for {}: {err}", ancestor.display()))?;
            if dir.uid() != 0 || dir.mode() & 0o022 != 0 {
                return Err(format!(
                    "ancestor {} is not root-owned or is group/other writable",
                    ancestor.display()
                ));
            }
        }
        Ok(canonical)
    }

    #[test]
    fn unreviewed_names_are_refused_by_resolve_and_command() {
        // Mutation caught: command() falling back to the bare name when
        // resolve fails, or the resolver consulted for an unreviewed name.
        for name in ["rm", "", "bash", "/usr/bin/systemctl", "systemctl "] {
            let err = resolve(name).expect_err("an unreviewed name must not resolve");
            assert!(err.contains("not in the reviewed table"), "{name:?}: {err}");
            let err =
                super::command(name).expect_err("an unreviewed name must not build a command");
            assert!(err.contains("not in the reviewed table"), "{name:?}: {err}");
        }
    }

    #[test]
    fn production_command_and_resolve_have_no_fallback() {
        // Mutation caught: resolve(name)? replaced by an unwrap_or_else /
        // PathBuf::from(name) fallback, or a swapped resolver closure.
        let source = include_str!("root_exec.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        let squash =
            |text: &str| -> String { text.chars().filter(|c| !c.is_whitespace()).collect() };
        let flat = squash(production);
        let fn_text = |start: &str| -> String {
            let at = production
                .find(start)
                .unwrap_or_else(|| panic!("production must define {start}"));
            let rest = &production[at..];
            let end = rest
                .find("\n}\n")
                .unwrap_or_else(|| panic!("{start} must close at column 0"));
            squash(&rest[..end + 3])
        };
        assert_eq!(
            fn_text("pub(crate) fn command("),
            "pub(crate)fncommand(name:&str)->Result<Command,String>{Ok(build(name,resolve(name)?))}",
            "command() must be exactly Ok(build(name, resolve(name)?))"
        );
        assert!(
            fn_text("pub(crate) fn resolve(").contains(
                "resolve_with(name,rustynetd::binary_validation::resolve_first_valid_candidate"
            ),
            "resolve() must delegate to the shared gauntlet resolver"
        );
        for forbidden in [
            "unwrap_or",
            "PathBuf::from(",
            ".ok()",
            "unwrap()",
            "expect(",
            "map_err",
        ] {
            assert!(
                !flat.contains(forbidden),
                "production must not contain {forbidden}"
            );
        }
    }

    #[test]
    fn candidate_tables_match_the_reviewed_literals() {
        // Mutation caught: an extra, reordered or changed candidate (e.g.
        // /tmp/x/systemctl appended, /usr/local/bin/ip or /opt/tools/systemctl
        // ahead of the system paths), a directory outside the four system ones.
        let expected: &[(&str, &[&str])] = &[
            ("systemctl", &["/usr/bin/systemctl", "/bin/systemctl"]),
            ("resolvectl", &["/usr/bin/resolvectl", "/bin/resolvectl"]),
            (
                "systemd-creds",
                &["/usr/bin/systemd-creds", "/bin/systemd-creds"],
            ),
            (
                "ip",
                &["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"],
            ),
            (
                "useradd",
                &[
                    "/usr/sbin/useradd",
                    "/sbin/useradd",
                    "/usr/bin/useradd",
                    "/bin/useradd",
                ],
            ),
            (
                "groupadd",
                &[
                    "/usr/sbin/groupadd",
                    "/sbin/groupadd",
                    "/usr/bin/groupadd",
                    "/bin/groupadd",
                ],
            ),
            (
                "apparmor_parser",
                &["/usr/sbin/apparmor_parser", "/sbin/apparmor_parser"],
            ),
        ];
        for (name, table) in expected {
            assert_eq!(
                candidates(name),
                Some(*table),
                "{name} candidates must equal the reviewed literal table"
            );
            for candidate in *table {
                assert!(
                    candidate.starts_with("/usr/bin/")
                        || candidate.starts_with("/bin/")
                        || candidate.starts_with("/usr/sbin/")
                        || candidate.starts_with("/sbin/"),
                    "{candidate} must live in one of the four system directories"
                );
            }
        }
    }
}
