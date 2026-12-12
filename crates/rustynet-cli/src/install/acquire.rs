//! Binary acquisition: get the shipping binaries into a fresh, verified staging
//! directory. The first live install step and the one most tied to Phase 1 —
//! `FromDir` reuses the signed release manifest (`crate::release_manifest`) for
//! integrity. Nothing here mutates system state beyond a staging dir, so it needs
//! no elevation; the OS mutation happens in later steps that consume the result.
//! `--build-from-source` runs `cargo` as the INVOKING user (SUDO_UID/SUDO_GID),
//! never as root (RN-20 owner decision D4d).
//! The drop protects the BUILD only: root afterwards reads `target/release/<bin>`
//! by relative path from the user-owned tree and installs those bytes (symlinks
//! followed, no owner or type check). That install-side limit is documented, not
//! enforced here; hardening it is an open owner question (no behaviour change).

use super::AcquisitionMode;
use crate::release_manifest::ReleaseManifest;
use std::path::{Path, PathBuf};

/// Logical shipping-binary names. The CLI (`rustynet-cli`) ships as `rustynet`.
pub(super) const SHIPPING: &[&str] = &["rustynetd", "rustynet", "rustynet-relay"];

/// The result of acquisition: a staging dir holding each shipping binary under
/// its plain install name (`rustynetd`, `rustynet`, `rustynet-relay`, `.exe` on
/// Windows), plus human-readable notes for the install report.
#[derive(Debug)]
pub(super) struct Acquired {
    pub staging_dir: PathBuf,
    pub notes: Vec<String>,
}

/// Acquire + verify the shipping binaries for `triple` (file `ext` = "" or
/// ".exe") into `staging`. Fail-closed on any missing or mismatched binary.
pub(super) fn acquire(
    mode: &AcquisitionMode,
    triple: &str,
    ext: &str,
    staging: &Path,
) -> Result<Acquired, String> {
    std::fs::create_dir_all(staging)
        .map_err(|err| format!("cannot create staging dir {}: {err}", staging.display()))?;
    match mode {
        AcquisitionMode::FromDir(dir) => from_dir(dir, triple, ext, staging),
        AcquisitionMode::BuildFromSource => build_from_source(ext, staging),
        AcquisitionMode::VerifiedDownload => Err(
            "verified-download acquisition is not available until a signed release + a pinned \
             verifier key exist; use --from-dir <dir> (optionally with a release-manifest.json) \
             or --build-from-source"
                .to_owned(),
        ),
    }
}

/// Copy the shipping binaries out of a local directory (prebuilt release assets
/// or a `target/release` build) into staging. If a `release-manifest.json` is
/// co-located, every binary's sha256+size is verified against it.
///
/// NOTE: a co-located manifest gives INTEGRITY (the bytes match a manifest that
/// self-verifies), not AUTHENTICITY (the manifest key is not pinned). True
/// pinned-key authenticity is the `VerifiedDownload` path, which lands once a
/// signed release + pinned key exist.
fn from_dir(dir: &Path, triple: &str, ext: &str, staging: &Path) -> Result<Acquired, String> {
    let manifest = load_and_self_verify_manifest(dir)?;
    for name in SHIPPING {
        let src = locate_binary(dir, name, triple, ext).ok_or_else(|| {
            format!(
                "binary '{name}' not found in {} (looked for {name}-{triple}{ext} and {name}{ext})",
                dir.display()
            )
        })?;
        let bytes =
            std::fs::read(&src).map_err(|err| format!("cannot read {}: {err}", src.display()))?;
        if let Some(m) = &manifest {
            m.verify_artifact(name, triple, &bytes)
                .map_err(|err| format!("integrity check failed for {name} ({triple}): {err}"))?;
        }
        stage_binary(name, ext, &bytes, staging)?;
    }
    let note = match &manifest {
        Some(_) => {
            "verified each binary's sha256 against the co-located release-manifest.json (integrity; \
             not a pinned-key authenticity check)"
                .to_owned()
        }
        None => {
            "no release-manifest.json in the source dir — staged without integrity verification \
             (dev convenience)"
                .to_owned()
        }
    };
    Ok(Acquired {
        staging_dir: staging.to_path_buf(),
        notes: vec![note],
    })
}

/// Build the shipping binaries from the current source checkout (dev/fallback).
/// Requires the toolchain + being run from a rustynet checkout.
fn build_from_source(ext: &str, staging: &Path) -> Result<Acquired, String> {
    let builds: &[(&str, &[&str])] = &[
        (
            "rustynetd",
            &["build", "--release", "--locked", "-p", "rustynetd"],
        ),
        (
            "rustynet",
            &[
                "build",
                "--release",
                "--locked",
                "-p",
                "rustynet-cli",
                "--bin",
                "rustynet-cli",
            ],
        ),
        (
            "rustynet-relay",
            &[
                "build",
                "--release",
                "--locked",
                "-p",
                "rustynet-relay",
                "--features",
                "daemon",
            ],
        ),
    ];
    for (_, args) in builds {
        let status = cargo_command()?
            .args(*args)
            .status()
            .map_err(|err| format!("failed to run cargo build: {err}"))?;
        if !status.success() {
            return Err(format!(
                "cargo {} failed (build-from-source requires a rustynet source checkout + toolchain)",
                args.join(" ")
            ));
        }
    }
    // Built binaries land in target/release under their crate binary names.
    let release = Path::new("target").join("release");
    let sources = [
        ("rustynetd", "rustynetd"),
        ("rustynet", "rustynet-cli"),
        ("rustynet-relay", "rustynet-relay"),
    ];
    for (name, built_name) in sources {
        let src = release.join(format!("{built_name}{ext}"));
        let bytes = std::fs::read(&src)
            .map_err(|err| format!("built binary missing {}: {err}", src.display()))?;
        stage_binary(name, ext, &bytes, staging)?;
    }
    Ok(Acquired {
        staging_dir: staging.to_path_buf(),
        notes: vec!["built from source (dev/fallback; no manifest verification)".to_owned()],
    })
}

/// The non-root account `sudo` was invoked from (SUDO_UID/SUDO_GID).
#[derive(Debug, PartialEq, Eq)]
struct InvokingUser {
    uid: u32,
    gid: u32,
}

/// Pure decision table for who runs cargo (RN-20 D4d). Not root: cargo runs
/// as the caller, as today (`None`). Root: both ids must be present, ASCII
/// digits only (no sign, no blanks, not empty), parseable as u32 and non-zero;
/// anything else fails closed, because a root cargo would run build scripts
/// and proc macros as root.
fn invoking_user_from(
    is_root: bool,
    sudo_uid: Option<&str>,
    sudo_gid: Option<&str>,
) -> Result<Option<InvokingUser>, String> {
    if !is_root {
        return Ok(None);
    }
    let refusal = Err("--build-from-source must not run cargo as root: run `sudo rustynet install ...` from your own account (SUDO_UID/SUDO_GID must name a non-root user), or build as a normal user and pass --from-dir <dir>".to_owned());
    let (Some(uid_text), Some(gid_text)) = (sudo_uid, sudo_gid) else {
        return refusal;
    };
    fn parse_nonroot_id(text: &str) -> Option<u32> {
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    }
    let (Some(uid), Some(gid)) = (parse_nonroot_id(uid_text), parse_nonroot_id(gid_text)) else {
        return refusal;
    };
    if uid == 0 || gid == 0 {
        return refusal;
    }
    Ok(Some(InvokingUser { uid, gid }))
}

/// The pure data of the cargo child: the uid/gid to drop to and the four env
/// pins, in application order. Extracted from `cargo_command` so a unit test
/// can pin it without spawning anything (RN-20 D4d round 3).
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
struct ChildSpec {
    uid: u32,
    gid: u32,
    env: Vec<(&'static str, String)>,
}

#[cfg(unix)]
fn child_spec(user: &InvokingUser, name: &str, home: &Path) -> ChildSpec {
    ChildSpec {
        uid: user.uid,
        gid: user.gid,
        env: vec![
            ("HOME", home.display().to_string()),
            ("USER", name.to_owned()),
            ("LOGNAME", name.to_owned()),
            (
                "PATH",
                format!("{}/.cargo/bin:/usr/local/bin:/usr/bin:/bin", home.display()),
            ),
        ],
    }
}

/// The cargo invocation for `--build-from-source` (RN-20 D4d): as the
/// INVOKING user when run under sudo, never as root. The child is not root,
/// so resolving `cargo` through the user's pinned PATH is not a privilege
/// boundary; `<home>/.cargo/bin/cargo` is preferred when it is a file. The
/// privilege part is unix-only; elsewhere this builds the plain command.
fn cargo_command() -> Result<std::process::Command, String> {
    let mut cargo_program = PathBuf::from("cargo");
    #[cfg(not(unix))]
    let _ = &mut cargo_program;
    #[cfg(unix)]
    let invoking = {
        let is_root = nix::unistd::Uid::effective().is_root();
        let sudo_uid = std::env::var("SUDO_UID").ok();
        let sudo_gid = std::env::var("SUDO_GID").ok();
        invoking_user_from(is_root, sudo_uid.as_deref(), sudo_gid.as_deref())?
    };
    #[cfg(unix)]
    let mut spec: Option<ChildSpec> = None;
    #[cfg(unix)]
    if let Some(user) = &invoking {
        let account = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(user.uid))
            .map_err(|err| format!("cannot look up invoking uid {}: {err}", user.uid))?
            .ok_or_else(|| format!("no account exists for invoking uid {}", user.uid))?;
        let home = account.dir;
        let user_cargo = home.join(".cargo/bin/cargo");
        if user_cargo.is_file() {
            cargo_program = user_cargo;
        }
        spec = Some(child_spec(user, &account.name, &home));
    }
    let mut command = std::process::Command::new(&cargo_program);
    #[cfg(not(unix))]
    let _ = &mut command;
    #[cfg(unix)]
    if let Some(spec) = spec {
        use std::os::unix::process::CommandExt;
        // std drops the supplementary groups itself when a root process sets
        // a uid, so no explicit setgroups call is needed here.
        command.uid(spec.uid).gid(spec.gid);
        for (key, value) in spec.env {
            command.env(key, value);
        }
    }
    Ok(command)
}

/// Look for `<name>-<triple><ext>` (release asset naming) first, then `<name><ext>`
/// (a plain build dir).
fn locate_binary(dir: &Path, name: &str, triple: &str, ext: &str) -> Option<PathBuf> {
    let release_named = dir.join(format!("{name}-{triple}{ext}"));
    if release_named.is_file() {
        return Some(release_named);
    }
    let plain = dir.join(format!("{name}{ext}"));
    if plain.is_file() {
        return Some(plain);
    }
    None
}

fn stage_binary(name: &str, ext: &str, bytes: &[u8], staging: &Path) -> Result<(), String> {
    let dst = staging.join(format!("{name}{ext}"));
    std::fs::write(&dst, bytes).map_err(|err| format!("cannot stage {}: {err}", dst.display()))?;
    set_executable(&dst);
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o755);
        let _ = std::fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) {}

/// Load a co-located `release-manifest.json` if present, and self-verify it (the
/// signature must validate against its own embedded key, and the schema must be
/// understood). A present-but-invalid manifest is a hard error (fail-closed): we
/// do not silently ignore a corrupt manifest.
fn load_and_self_verify_manifest(dir: &Path) -> Result<Option<ReleaseManifest>, String> {
    let path = dir.join("release-manifest.json");
    if !path.is_file() {
        return Ok(None);
    }
    let json = std::fs::read_to_string(&path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let manifest: ReleaseManifest = serde_json::from_str(&json)
        .map_err(|err| format!("cannot parse release-manifest.json: {err}"))?;
    // Self-verify against the manifest's own key: proves internal consistency
    // (integrity). Authenticity would require a PINNED key (VerifiedDownload).
    manifest
        .verify_signed_with_pinned_key(&manifest.verifier_key_hex)
        .map_err(|err| {
            format!("co-located release-manifest.json failed self-verification: {err}")
        })?;
    Ok(Some(manifest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release_manifest::{ManifestArtifact, build_signed_manifest, sha256_hex};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "rn-acquire-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    const TRIPLE: &str = "x86_64-unknown-linux-gnu";

    fn write_fake_binaries(dir: &Path) -> std::collections::BTreeMap<&'static str, Vec<u8>> {
        std::fs::create_dir_all(dir).unwrap();
        let mut map = std::collections::BTreeMap::new();
        for name in SHIPPING {
            let bytes = format!("fake-{name}-bytes").into_bytes();
            std::fs::write(dir.join(format!("{name}-{TRIPLE}")), &bytes).unwrap();
            map.insert(*name, bytes);
        }
        map
    }

    fn signed_manifest_for(bytes: &std::collections::BTreeMap<&'static str, Vec<u8>>) -> String {
        let seed = [7u8; 32];
        let artifacts = bytes
            .iter()
            .map(|(name, b)| ManifestArtifact {
                name: (*name).to_owned(),
                target: TRIPLE.to_owned(),
                filename: format!("{name}-{TRIPLE}"),
                sha256: sha256_hex(b),
                size_bytes: b.len() as u64,
            })
            .collect();
        let m = build_signed_manifest("beta", 1_700_000_000, "ed25519:test", seed, artifacts)
            .expect("test signing seed is valid");
        serde_json::to_string(&m).unwrap()
    }

    #[test]
    fn from_dir_stages_all_binaries_without_manifest() {
        let src = tmp("nomani-src");
        write_fake_binaries(&src);
        let staging = tmp("nomani-stg");
        let out = acquire(&AcquisitionMode::FromDir(src.clone()), TRIPLE, "", &staging).unwrap();
        for name in SHIPPING {
            assert!(out.staging_dir.join(name).is_file(), "{name} staged");
        }
        assert!(out.notes[0].contains("without integrity verification"));
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&staging);
    }

    #[test]
    fn from_dir_verifies_against_co_located_manifest() {
        let src = tmp("mani-src");
        let bytes = write_fake_binaries(&src);
        std::fs::write(
            src.join("release-manifest.json"),
            signed_manifest_for(&bytes),
        )
        .unwrap();
        let staging = tmp("mani-stg");
        let out = acquire(&AcquisitionMode::FromDir(src.clone()), TRIPLE, "", &staging).unwrap();
        assert!(out.notes[0].contains("integrity"));
        for name in SHIPPING {
            assert!(out.staging_dir.join(name).is_file());
        }
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&staging);
    }

    #[test]
    fn from_dir_fails_closed_on_tampered_binary_vs_manifest() {
        let src = tmp("tamper-src");
        let bytes = write_fake_binaries(&src);
        std::fs::write(
            src.join("release-manifest.json"),
            signed_manifest_for(&bytes),
        )
        .unwrap();
        // Tamper one binary AFTER the manifest was computed.
        std::fs::write(
            src.join(format!("rustynetd-{TRIPLE}")),
            b"TAMPERED-different",
        )
        .unwrap();
        let staging = tmp("tamper-stg");
        let err = acquire(&AcquisitionMode::FromDir(src.clone()), TRIPLE, "", &staging)
            .expect_err("tampered binary must fail closed");
        assert!(err.contains("integrity check failed"), "{err}");
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&staging);
    }

    #[test]
    fn from_dir_fails_closed_on_missing_binary() {
        let src = tmp("missing-src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join(format!("rustynetd-{TRIPLE}")), b"only-one").unwrap();
        let staging = tmp("missing-stg");
        let err = acquire(&AcquisitionMode::FromDir(src.clone()), TRIPLE, "", &staging)
            .expect_err("missing binary must fail closed");
        assert!(err.contains("not found"), "{err}");
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&staging);
    }

    #[test]
    fn corrupt_co_located_manifest_is_a_hard_error() {
        let src = tmp("badmani-src");
        write_fake_binaries(&src);
        std::fs::write(src.join("release-manifest.json"), b"{not valid json").unwrap();
        let staging = tmp("badmani-stg");
        let err = acquire(&AcquisitionMode::FromDir(src.clone()), TRIPLE, "", &staging)
            .expect_err("corrupt manifest must fail closed");
        assert!(err.contains("release-manifest.json"), "{err}");
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&staging);
    }

    #[test]
    fn well_formed_but_unverifiable_manifest_is_also_a_hard_error() {
        // Parseable JSON whose signature does not verify against its own
        // embedded key must take the same fail-closed path as corrupt JSON:
        // a downgrade to skip-with-note would silently accept attacker bytes.
        let src = tmp("badselfv-src");
        let bytes = write_fake_binaries(&src);
        let mut manifest: serde_json::Value =
            serde_json::from_str(&signed_manifest_for(&bytes)).unwrap();
        manifest["verifier_key_hex"] =
            serde_json::json!("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        std::fs::write(
            src.join("release-manifest.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
        let staging = tmp("badselfv-stg");
        let err = acquire(&AcquisitionMode::FromDir(src.clone()), TRIPLE, "", &staging)
            .expect_err("unverifiable manifest must fail closed");
        assert!(err.contains("failed self-verification"), "{err}");
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&staging);
    }

    #[test]
    fn verified_download_is_deferred_fail_closed() {
        let staging = tmp("vd-stg");
        let err = acquire(&AcquisitionMode::VerifiedDownload, TRIPLE, "", &staging)
            .expect_err("verified-download not yet available");
        assert!(err.contains("verified-download"), "{err}");
        let _ = std::fs::remove_dir_all(&staging);
    }

    #[test]
    fn invoking_user_table() {
        // Mutation caught: `<=` instead of `!= 0`, accepting a sign or blank,
        // forgetting the gid check, falling back to root when the ids are
        // missing.
        assert_eq!(invoking_user_from(false, None, None), Ok(None));
        assert_eq!(
            invoking_user_from(false, Some("garbage"), Some("")),
            Ok(None)
        );
        for (uid, gid) in [
            (None, None),
            (Some("1000"), None),
            (None, Some("1000")),
            (Some("0"), Some("1000")),
            (Some("1000"), Some("0")),
            (Some(""), Some("1000")),
            (Some(" 1000"), Some("1000")),
            (Some("1000 "), Some("1000")),
            (Some("+1000"), Some("1000")),
            (Some("-1"), Some("1000")),
            (Some("abc"), Some("1000")),
            (Some("1e3"), Some("1000")),
            (Some("4294967296"), Some("1000")),
        ] {
            let err = invoking_user_from(true, uid, gid)
                .expect_err("root without clean non-root SUDO_UID/SUDO_GID must refuse");
            assert!(err.contains("must not run cargo as root"), "{err}");
        }
        assert_eq!(
            invoking_user_from(true, Some("1000"), Some("1000")),
            Ok(Some(InvokingUser {
                uid: 1000,
                gid: 1000
            }))
        );
        assert_eq!(
            invoking_user_from(true, Some("4294967295"), Some("1000")),
            Ok(Some(InvokingUser {
                uid: 4294967295,
                gid: 1000
            }))
        );
    }

    #[test]
    fn cargo_runs_as_the_invoking_user_source_pin() {
        // Mutation caught: the bare cargo literal restored, or the uid/gid
        // drop removed.
        let source = include_str!("acquire.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        assert!(production.contains("cargo_command()?"));
        assert!(production.contains(".uid("));
        assert!(production.contains(".gid("));
        assert_eq!(production.matches("Command::new(").count(), 1);
        assert!(production.contains("Command::new(&cargo_program)"));
        assert!(!production.contains("Command::new(\"cargo\")"));
    }

    #[test]
    fn cargo_privilege_drop_source_pin() {
        // Mutation caught: uid(0)/gid(0), a uid/gid swap, is_root forced to
        // false, the env-pin loop deleted, or the HOME pin removed.
        let source = include_str!("acquire.rs");
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        let flat: String = production.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(
            production
                .matches("command.uid(spec.uid).gid(spec.gid)")
                .count(),
            1,
            "the child must run as the invoking user's uid AND gid"
        );
        for forbidden in [".uid(0", ".gid(0", ".uid(user.gid", ".gid(user.uid"] {
            assert!(
                !flat.contains(forbidden),
                "production must not contain {forbidden}"
            );
        }
        assert_eq!(
            flat.matches("nix::unistd::Uid::effective().is_root()")
                .count(),
            1,
            "the root decision must come from the real effective uid"
        );
        assert!(
            flat.contains("invoking_user_from(is_root,sudo_uid.as_deref(),sudo_gid.as_deref())"),
            "the decision table must receive the real root flag and sudo ids"
        );
        let at = production
            .find("fn invoking_user_from(")
            .expect("invoking_user_from must exist");
        let rest = &production[at..];
        let end = rest
            .find("\n}\n")
            .expect("invoking_user_from must close at column 0");
        let decision: String = rest[..end + 3]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        assert!(
            decision.contains("if!is_root{returnOk(None);}"),
            "the non-root gate must stay in invoking_user_from"
        );
        assert!(
            decision.contains("ifuid==0||gid==0{returnrefusal;}"),
            "the numeric zero-id refusal must stay in invoking_user_from"
        );
        assert_eq!(
            flat.matches("for(key,value)inspec.env{").count(),
            1,
            "the env pins must be applied to the child"
        );
        assert!(
            flat.contains("command.env(key,value);"),
            "the env pin application must stay"
        );
        for pin in ["(\"HOME\"", "(\"USER\"", "(\"LOGNAME\"", "(\"PATH\""] {
            assert!(flat.contains(pin), "env pin {pin} missing");
        }
    }

    #[test]
    fn invoking_user_never_yields_uid_or_gid_zero() {
        // Mutation caught: a textual `== "0"` check instead of numeric (so
        // "00" or "0000000000" slip through as uid/gid 0), or a lost gid check.
        let ids = [
            "0",
            "00",
            "000",
            "0000000000",
            "+0",
            "0x0",
            " 0",
            "0 ",
            "",
            "1000",
        ];
        for uid in ids {
            for gid in ids {
                let verdict = invoking_user_from(true, Some(uid), Some(gid));
                if let Ok(Some(user)) = &verdict {
                    assert_ne!(user.uid, 0, "SUDO_UID={uid:?} must never yield uid 0");
                    assert_ne!(user.gid, 0, "SUDO_GID={gid:?} must never yield gid 0");
                }
                if uid == "1000" && gid == "1000" {
                    assert_eq!(
                        verdict,
                        Ok(Some(InvokingUser {
                            uid: 1000,
                            gid: 1000
                        }))
                    );
                } else {
                    assert!(
                        verdict.is_err(),
                        "SUDO_UID={uid:?} SUDO_GID={gid:?} must be refused, got {verdict:?}"
                    );
                }
            }
        }
        assert_eq!(invoking_user_from(false, Some("0"), Some("0")), Ok(None));
    }

    #[cfg(unix)]
    #[test]
    fn child_spec_pins_uid_gid_and_env() {
        // Mutation caught: uid/gid swapped or zeroed, HOME/USER/LOGNAME
        // dropped or wrong, PATH changed, or the four pins reordered.
        let spec = child_spec(
            &InvokingUser {
                uid: 1000,
                gid: 1001,
            },
            "dev",
            Path::new("/home/dev"),
        );
        let path = "/home/dev/.cargo/bin:/usr/local/bin:/usr/bin:/bin";
        assert_eq!(
            spec,
            ChildSpec {
                uid: 1000,
                gid: 1001,
                env: vec![
                    ("HOME", "/home/dev".to_owned()),
                    ("USER", "dev".to_owned()),
                    ("LOGNAME", "dev".to_owned()),
                    ("PATH", path.to_owned()),
                ],
            }
        );
    }
}
