//! Witness tests for the enrollment token revocation set (S2).

use super::*;
use std::fs;

use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn write_raw_0600(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, text).expect("raw write");
    fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

fn revocation_path(dir: &TempDir) -> PathBuf {
    crate::enrollment_token_journal::revocation_path_for_ledger(
        &dir.path().join("enrollment.ledger"),
    )
}

fn token_id(byte: u8) -> [u8; TOKEN_ID_LEN] {
    [byte; TOKEN_ID_LEN]
}

fn counter_id(value: u32) -> [u8; TOKEN_ID_LEN] {
    let mut id = [0u8; TOKEN_ID_LEN];
    let mut rest = value;
    for slot in id.iter_mut().take(4) {
        *slot = (rest & 0xff) as u8;
        rest >>= 8;
    }
    id
}

#[test]
fn absent_file_loads_an_empty_set() {
    let dir = TempDir::new().expect("tempdir");
    let set = load_revocation_set(&revocation_path(&dir)).expect("absent must load empty");
    assert!(set.is_empty());
    assert_eq!(set.len(), 0);
}

#[test]
fn write_then_read_round_trips_entries() {
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    let mut set = EnrollmentTokenRevocationSet::new();
    set.add_revocation(&token_id(0xaa), 1_700_000_000, Some(1_700_000_600));
    set.add_revocation(&token_id(0xbb), 1_700_100_000, None);
    write_revocation_set(&path, &set).expect("write");
    let reloaded = load_revocation_set(&path).expect("reload");
    assert_eq!(reloaded.len(), 2);
    assert!(reloaded.is_revoked(&token_id(0xaa), 1_700_000_100));
    assert!(reloaded.is_revoked(&token_id(0xbb), 1_700_100_100));
    assert!(!reloaded.is_revoked(&token_id(0xcc), 1_700_100_100));
    // Wire shape: sorted ids, hex:revoked:retain.
    let text = fs::read_to_string(&path).expect("read");
    assert!(text.starts_with("version=1\nrevoked="), "wire: {text}");
    assert!(
        text.contains("aaaa"),
        "full id hex must be present in the wire: {text}"
    );
}

#[test]
fn unknown_keys_and_versions_are_refused_on_load() {
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    write_raw_0600(&path, "version=1\nbogus=1\n");
    let err = load_revocation_set(&path).expect_err("unknown key must refuse");
    assert!(format!("{err}").contains("unknown key"), "{err}");
    write_raw_0600(&path, "version=2\nrevoked=\n");
    let err = load_revocation_set(&path).expect_err("unknown version must refuse");
    assert!(format!("{err}").contains("version"), "{err}");
}

#[test]
fn corrupt_entries_are_refused_on_load() {
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    // short id
    write_raw_0600(&path, "version=1\nrevoked=aaaa:1:2\n");
    let err = load_revocation_set(&path).expect_err("short id must refuse");
    assert!(format!("{err}").contains("32 lowercase hex"), "{err}");
    // non-numeric clock
    write_raw_0600(
        &path,
        "version=1\nrevoked=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:+1:2\n",
    );
    let err = load_revocation_set(&path).expect_err("signed number must refuse");
    assert!(format!("{err}").contains("plain non-negative"), "{err}");
    // extra field
    write_raw_0600(
        &path,
        "version=1\nrevoked=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1:2:3\n",
    );
    let err = load_revocation_set(&path).expect_err("extra field must refuse");
    assert!(format!("{err}").contains("extra fields"), "{err}");
    // uppercase hex refused
    write_raw_0600(
        &path,
        "version=1\nrevoked=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1:2\n",
    );
    let err = load_revocation_set(&path).expect_err("uppercase hex must refuse");
    assert!(format!("{err}").contains("malformed"), "{err}");
}

#[cfg(unix)]
#[test]
fn group_readable_set_is_refused_on_load() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    let mut set = EnrollmentTokenRevocationSet::new();
    set.add_revocation(&token_id(0xaa), 1, Some(2));
    write_revocation_set(&path, &set).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
    let err = load_revocation_set(&path).expect_err("group/world-readable must refuse");
    assert!(format!("{err}").contains("permission bits"), "{err}");
}

#[cfg(unix)]
#[test]
fn symlinked_set_is_refused_on_load() {
    let dir = TempDir::new().expect("tempdir");
    let real = dir.path().join("real-revocation-file");
    fs::write(&real, "version=1\n").expect("write target");
    let link = revocation_path(&dir);
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let err = load_revocation_set(&link).expect_err("symlink must refuse");
    assert!(format!("{err}").contains("symlink"), "{err}");
}

#[cfg(unix)]
#[test]
fn dangling_symlink_set_is_refused_on_load() {
    // A dangling symlink makes Path::exists() false, which used to
    // load the revocation set as EMPTY (revoked tokens admitted).
    let dir = TempDir::new().expect("tempdir");
    let link = revocation_path(&dir);
    std::os::unix::fs::symlink(dir.path().join("never-written-target"), &link).expect("symlink");
    let err = load_revocation_set(&link).expect_err("dangling symlink must refuse");
    assert!(format!("{err}").contains("symlink"), "{err}");
}

#[test]
fn set_load_refuses_when_the_parent_is_a_regular_file() {
    // ENOTDIR: the store path's parent is a regular file, so
    // Path::exists() is false and the set used to silently read as
    // empty instead of refusing.
    let dir = TempDir::new().expect("tempdir");
    let parent = dir.path().join("not-a-directory");
    fs::write(&parent, "regular file").expect("write parent file");
    let path = parent.join("enrollment-token-revoked");
    let err =
        load_revocation_set(&path).expect_err("store under a regular-file parent must refuse");
    assert!(format!("{err}").contains("cannot be inspected"), "{err}");
}

#[cfg(unix)]
#[test]
fn set_load_refuses_when_the_parent_is_unreadable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().expect("tempdir");
    let parent = dir.path().join("sealed");
    std::fs::create_dir(&parent).expect("mkdir");
    let path = parent.join("enrollment-token-revoked");
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o000)).expect("chmod parent");
    // An unprivileged process cannot stat the store (EACCES) and the
    // load must refuse rather than read it as empty. As root the mode
    // is bypassed: probe first and skip explicitly in that case.
    let probe = parent.join("probe");
    if fs::write(&probe, b"probe").is_ok() {
        let _ = fs::remove_file(&probe);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("restore parent");
        eprintln!("skipping: process privileges bypass mode 0o000 (running as root)");
        return;
    }
    let err = load_revocation_set(&path).expect_err("store under an unreadable parent must refuse");
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("restore parent");
    assert!(format!("{err}").contains("cannot be inspected"), "{err}");
}

#[test]
fn absent_set_still_loads_empty_and_writes_nothing() {
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    let set = load_revocation_set(&path).expect("absent must load empty");
    assert!(set.is_empty());
    assert!(!path.exists(), "an absent-path load must write nothing");
}

#[test]
fn oversized_set_is_refused_on_read() {
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    let mut blob = String::from("version=1\n");
    blob.push_str(&"x".repeat(MAX_REVOCATION_FILE_BYTES as usize));
    fs::write(&path, &blob).expect("write oversized");
    let err = load_revocation_set(&path).expect_err("oversized must refuse");
    assert!(format!("{err}").contains("size cap"), "{err}");
}

#[test]
fn over_cap_payload_refuses_before_touching_the_file() {
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    let mut set = EnrollmentTokenRevocationSet::new();
    // ~63 bytes per entry; 20k entries exceed the 1 MiB write cap.
    for index in 0..20_000u32 {
        set.add_revocation(&counter_id(index), 1_700_000_000, Some(1_700_000_600));
    }
    let err = write_revocation_set(&path, &set).expect_err("over-cap write must refuse");
    assert!(format!("{err}").contains("full"), "{err}");
    assert!(!path.exists(), "refused write must not create the file");
}

#[test]
fn enrollment_token_revocation_set_debug_output_redacts_ids() {
    let mut set = EnrollmentTokenRevocationSet::new();
    set.add_revocation(&token_id(0xaa), 1, Some(2));
    let rendered = format!("{set:?}");
    assert!(
        rendered.contains("EnrollmentTokenRevocationSet"),
        "{rendered}"
    );
    assert!(rendered.contains("revoked_count"));
    assert!(
        !rendered.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        "full token id leaked: {rendered}"
    );
    assert!(!rendered.contains("aaaa"), "id bytes leaked: {rendered}");
}

#[test]
fn retention_is_max_of_expiry_and_revocation_plus_seven_days() {
    let mut set = EnrollmentTokenRevocationSet::new();
    // Known expiry: retain until expiry + 7d.
    set.add_revocation(&token_id(0xaa), 1_700_000_000, Some(1_700_000_600));
    // Revocation later than expiry: revoked + 7d wins.
    set.add_revocation(&token_id(0xbb), 1_700_200_000, Some(1_700_000_600));
    // Unknown expiry: conservative forever retention.
    set.add_revocation(&token_id(0xcc), 1_700_000_000, None);
    let mut entries = set.sorted_entries();
    entries.sort_by_key(|(id, _)| *id);
    let aa = entries
        .iter()
        .find(|(id, _)| *id == token_id(0xaa))
        .expect("aa");
    assert_eq!(
        aa.1.retain_until_unix,
        1_700_000_600 + REVOCATION_RETENTION_SECS
    );
    let bb = entries
        .iter()
        .find(|(id, _)| *id == token_id(0xbb))
        .expect("bb");
    assert_eq!(
        bb.1.retain_until_unix,
        1_700_200_000 + REVOCATION_RETENTION_SECS
    );
    let cc = entries
        .iter()
        .find(|(id, _)| *id == token_id(0xcc))
        .expect("cc");
    assert_eq!(cc.1.retain_until_unix, u64::MAX);
}

#[test]
fn revoked_id_survives_past_its_expires_at() {
    let mut set = EnrollmentTokenRevocationSet::new();
    // Token already expired when revoked; retention runs from the
    // revocation instant, so the id still refuses long after expiry.
    let revoked_at: u64 = 1_700_000_000;
    let already_past_expiry = Some(revoked_at.saturating_sub(600));
    set.add_revocation(&token_id(0xaa), revoked_at, already_past_expiry);
    assert!(set.is_revoked(&token_id(0xaa), revoked_at + 1));
    assert!(set.is_revoked(&token_id(0xaa), revoked_at + 24 * 3600));
    // ...but not past its retention horizon.
    assert!(!set.is_revoked(&token_id(0xaa), revoked_at + REVOCATION_RETENTION_SECS + 1));
}

#[test]
fn writes_are_deterministic_and_sorted() {
    let mut set = EnrollmentTokenRevocationSet::new();
    set.add_revocation(&token_id(0xbb), 2, Some(3));
    set.add_revocation(&token_id(0xaa), 1, Some(2));
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    write_revocation_set(&path, &set).expect("write");
    let first = fs::read(&path).expect("read");
    write_revocation_set(&path, &set).expect("write again");
    let second = fs::read(&path).expect("read");
    assert_eq!(first, second, "serialization must be deterministic");
    let text = fs::read_to_string(&path).expect("read text");
    let aa_pos = text
        .find(&encode_token_id_hex(&token_id(0xaa)))
        .expect("aa");
    let bb_pos = text
        .find(&encode_token_id_hex(&token_id(0xbb)))
        .expect("bb");
    assert!(aa_pos < bb_pos, "entries must be sorted by id: {text}");
}

#[test]
fn carriage_return_refuses_the_set() {
    // Review fix F5: `str::lines()` silently strips a trailing '\r';
    // CRLF-mangled files must refuse, fail closed.
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    let mut set = EnrollmentTokenRevocationSet::new();
    set.add_revocation(&token_id(0xaa), 1, Some(2));
    write_revocation_set(&path, &set).expect("seed write");
    let clean = fs::read_to_string(&path).expect("read clean set");
    assert!(!clean.contains('\r'), "clean set must have no CR");
    let crlf = clean.replace('\n', "\r\n");
    write_raw_0600(&path, &crlf);
    let err = load_revocation_set(&path).expect_err("CRLF set must refuse");
    assert!(
        format!("{err}").contains("carriage return"),
        "wrong refusal: {err}"
    );
}

#[test]
fn duplicate_token_ids_in_the_file_are_refused() {
    // Review fix F6: the write path (from a HashMap) can never emit a
    // duplicate id, so one in the file is tampering; first-wins
    // silence would hide it. Refuse instead.
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    let id_hex = encode_token_id_hex(&token_id(0xaa));
    write_raw_0600(
        &path,
        &format!("version=1\nrevoked={id_hex}:100:200,{id_hex}:300:400\n"),
    );
    let err = load_revocation_set(&path).expect_err("duplicate id must refuse");
    assert!(
        format!("{err}").contains("duplicate token id"),
        "wrong refusal: {err}"
    );
}

#[test]
fn revocation_write_refuses_a_symlink_destination_and_keeps_the_target() {
    // Review fix F3 (write side): refuse the rename when the
    // destination is a symlink; the target stays untouched.
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"keep me").expect("seed victim");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&victim, &path).expect("seed symlink");
    }
    #[cfg(not(unix))]
    {
        fs::write(&path, b"plain").expect("non-unix stand-in");
    }
    let mut set = EnrollmentTokenRevocationSet::new();
    set.add_revocation(&token_id(0xaa), 1, Some(2));
    let err = write_revocation_set(&path, &set).expect_err("symlink destination must refuse");
    assert!(
        format!("{err}").contains("destination must be a regular file"),
        "wrong refusal: {err}"
    );
    #[cfg(unix)]
    assert_eq!(
        fs::read(&victim).expect("victim survives"),
        b"keep me",
        "symlink target must stay untouched"
    );
    assert_no_temp_leftovers(&dir);
}

#[test]
fn revocation_write_refuses_a_directory_destination() {
    // Review fix F3 (write side): a directory at the destination must
    // refuse with a typed error instead of a raw rename failure.
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    fs::create_dir(&path).expect("seed destination directory");
    let mut set = EnrollmentTokenRevocationSet::new();
    set.add_revocation(&token_id(0xaa), 1, Some(2));
    let err = write_revocation_set(&path, &set).expect_err("directory destination must refuse");
    assert!(
        format!("{err}").contains("destination must be a regular file"),
        "wrong refusal: {err}"
    );
    assert!(path.is_dir(), "destination must stay a directory");
    assert_no_temp_leftovers(&dir);
}

fn assert_no_temp_leftovers(dir: &TempDir) {
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .expect("list dir")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp."))
        .collect();
    assert!(
        leftovers.is_empty(),
        "failed writes must remove their temp file, found {leftovers:?}"
    );
}

#[test]
fn revocation_write_lands_exactly_on_the_cap_then_refuses() {
    // Review fix F8: pin the S2 write-boundary. A payload of EXACTLY
    // 1 MiB must write (a `>=` mutant refuses here and is killed),
    // and one more entry must refuse, leaving the file untouched at
    // the cap. Construction: expires=None retains u64::MAX (20
    // digits) and ids are 32-hex, so an entry is 32+1+d+1+20 bytes
    // (d = revoked_at digits); 18710 entries with d=1 plus 14 with
    // d=2 give 19 + 1029834 + 18723 = 1_048_576 bytes exactly.
    let dir = TempDir::new().expect("tempdir");
    let path = revocation_path(&dir);
    let no_expiry_digits = CONSUMED_LEDGER_NO_EXPIRY_RECORDED.to_string().len();
    let entry_len = |revoked_digits: usize| 32 + 1 + revoked_digits + 1 + no_expiry_digits;
    // HEADER(10) + "revoked="(8) + final newline(1) + entry bytes
    // + (n-1) commas, where each entry is id:revoked:retain.
    let computed =
        HEADER.len() + "revoked=".len() + 1 + 18710 * (entry_len(1) + 1) + 14 * (entry_len(2) + 1)
            - 1;
    assert_eq!(
        computed as u64, MAX_REVOCATION_FILE_BYTES,
        "sanity: construction must land exactly on the cap"
    );
    let mut set = EnrollmentTokenRevocationSet::new();
    for value in 0..18710u32 {
        set.add_revocation(&counter_id(value), 0, None);
    }
    for offset in 0..14u32 {
        set.add_revocation(&counter_id(u32::MAX - offset), 10, None);
    }
    write_revocation_set(&path, &set).expect("an exactly-cap payload must write");
    assert_eq!(
        fs::metadata(&path).expect("stat").len(),
        MAX_REVOCATION_FILE_BYTES,
        "file must be exactly 1 MiB"
    );
    let mut bigger = set.clone();
    bigger.add_revocation(&token_id(0xee), 0, None);
    let err = write_revocation_set(&path, &bigger).expect_err("over-cap write must refuse");
    assert!(format!("{err}").contains("full"), "wrong refusal: {err}");
    assert_eq!(
        fs::metadata(&path).expect("stat").len(),
        MAX_REVOCATION_FILE_BYTES,
        "refused write must leave the file untouched"
    );
}
