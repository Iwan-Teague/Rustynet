//! Witness tests for the enrollment token lifecycle journal.
//!
//! Each behaviour here is expected to FAIL against a one-line mutant
//! of the production code in this module (mutation-tested in this
//! lane; see the lane report for the killed/survived ledger).

use super::*;
use std::fs;

use tempfile::TempDir;

const SECRET: [u8; crate::enrollment_token::ENROLLMENT_SECRET_LEN] =
    [7; crate::enrollment_token::ENROLLMENT_SECRET_LEN];

fn token_id(byte: u8) -> [u8; 16] {
    [byte; 16]
}

fn journal_path(dir: &TempDir) -> PathBuf {
    journal_path_for_ledger(&dir.path().join("enrollment.ledger"))
}

fn mint(id_byte: u8, issued: u64, expires: u64, creator: &str) -> EnrollmentMintRecord {
    EnrollmentMintRecord::new(
        &token_id(id_byte),
        creator,
        issued,
        expires,
        EnrollmentMintOrigin::CliLocal,
    )
}

fn append_mint_at(
    dir: &TempDir,
    journal: &mut EnrollmentTokenJournal,
    record: &EnrollmentMintRecord,
) {
    journal
        .append_mint_record(&journal_path(dir), record)
        .expect("mint append must succeed");
}

#[test]
fn round_trip_preserves_records_and_chains_from_the_genesis_digest() {
    let dir = TempDir::new().expect("tempdir");
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(
        &dir,
        &mut journal,
        &mint(0xaa, 1_700_000_000, 1_700_000_600, "alice"),
    );
    let used = EnrollmentTransitionRecord::used(&token_id(0xaa), 1_700_000_300);
    journal
        .append_transition(&journal_path(&dir), &used)
        .expect("used append must succeed");

    let reloaded = EnrollmentTokenJournal::load(&journal_path(&dir)).expect("round-trip load");
    assert_eq!(reloaded.entry_count(), 2);
    assert_eq!(reloaded.records().len(), 2);
    match reloaded.records().first() {
        Some(EnrollmentJournalRecord::Mint(mint)) => {
            assert_eq!(mint.token_id_prefix_hex, "aaaaaaaa");
            assert_eq!(mint.creator, "alice");
            assert_eq!(mint.scope, ENROLLMENT_JOURNAL_SCOPE);
            assert_eq!(mint.issued_at_unix, 1_700_000_000);
            assert_eq!(mint.expires_at_unix, 1_700_000_600);
            assert_eq!(mint.max_uses, 1);
            assert_eq!(mint.mint_origin, EnrollmentMintOrigin::CliLocal);
        }
        other => panic!("first record must be the mint, got {other:?}"),
    }
    match reloaded.records().last() {
        Some(EnrollmentJournalRecord::Transition(transition)) => {
            assert_eq!(transition.from_state, EnrollmentTokenState::Created);
            assert_eq!(transition.to_state, EnrollmentTokenState::Used);
            assert_eq!(
                transition.outcome_class,
                Some(EnrollmentOutcomeClass::Accepted)
            );
        }
        other => panic!("second record must be the used transition, got {other:?}"),
    }
    // The first entry chains from the pinned genesis digest.
    let text = fs::read_to_string(journal_path(&dir)).expect("journal read");
    let first_entry = text.lines().nth(1).expect("at least one entry line");
    let prev = first_entry.split('|').nth(1).expect("prev digest field");
    assert_eq!(prev, genesis_digest_hex());
}

#[test]
fn unknown_key_lines_are_refused_on_load() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    let mut text = fs::read_to_string(&path).expect("read");
    text.push_str("bogus=1\n");
    fs::write(&path, &text).expect("write mutated journal");
    let err = EnrollmentTokenJournal::load(&path).expect_err("unknown key must refuse");
    assert!(
        format!("{err}").contains("unknown key"),
        "wrong refusal: {err}"
    );
}

#[test]
fn entry_sequence_gaps_are_refused_on_load() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    let used = EnrollmentTransitionRecord::used(&token_id(0xaa), 3);
    journal.append_transition(&path, &used).expect("append");
    let text = fs::read_to_string(&path).expect("read");
    let bumped = text.replace("entry=2|", "entry=3|");
    fs::write(&path, bumped).expect("write mutated journal");
    let err = EnrollmentTokenJournal::load(&path).expect_err("sequence gap must refuse");
    assert!(
        format!("{err}").contains("out of order"),
        "wrong refusal: {err}"
    );
}

#[test]
fn digest_chain_breaks_are_refused_on_load() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    let used = EnrollmentTransitionRecord::used(&token_id(0xaa), 3);
    journal.append_transition(&path, &used).expect("append");
    let text = fs::read_to_string(&path).expect("read");
    let tampered = text.replace("|created|used|3|", "|created|used|4|");
    assert_ne!(tampered, text, "tamper must change the payload");
    fs::write(&path, tampered).expect("write mutated journal");
    let err = EnrollmentTokenJournal::load(&path).expect_err("chain break must refuse");
    assert!(
        format!("{err}").contains("chain is broken"),
        "wrong refusal: {err}"
    );
}

#[cfg(unix)]
#[test]
fn group_readable_journal_is_refused_on_load() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("chmod");
    let err = EnrollmentTokenJournal::load(&path).expect_err("group-readable must refuse");
    assert!(
        format!("{err}").contains("permission bits"),
        "wrong refusal: {err}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_journal_is_refused_on_load() {
    let dir = TempDir::new().expect("tempdir");
    let real = dir.path().join("real-journal-file");
    fs::write(&real, "version=1\n").expect("write target");
    let link = journal_path(&dir);
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let err = EnrollmentTokenJournal::load(&link).expect_err("symlink must refuse");
    assert!(format!("{err}").contains("symlink"), "wrong refusal: {err}");
}

#[cfg(unix)]
#[test]
fn dangling_symlink_journal_is_refused_on_load() {
    // A dangling symlink makes Path::exists() false, which used to
    // load the journal as EMPTY (used/revoked history forgotten).
    let dir = TempDir::new().expect("tempdir");
    let link = journal_path(&dir);
    std::os::unix::fs::symlink(dir.path().join("never-written-target"), &link).expect("symlink");
    let err = EnrollmentTokenJournal::load(&link).expect_err("dangling symlink must refuse");
    assert!(format!("{err}").contains("symlink"), "wrong refusal: {err}");
}

#[test]
fn journal_load_refuses_when_the_parent_is_a_regular_file() {
    // ENOTDIR: the store path's parent is a regular file, so
    // Path::exists() is false and the journal used to silently read
    // as empty instead of refusing.
    let dir = TempDir::new().expect("tempdir");
    let parent = dir.path().join("not-a-directory");
    fs::write(&parent, "regular file").expect("write parent file");
    let path = parent.join("enrollment-token-journal");
    let err = EnrollmentTokenJournal::load(&path)
        .expect_err("store under a regular-file parent must refuse");
    assert!(
        format!("{err}").contains("cannot be inspected"),
        "wrong refusal: {err}"
    );
}

#[cfg(unix)]
#[test]
fn journal_load_refuses_when_the_parent_is_unreadable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().expect("tempdir");
    let parent = dir.path().join("sealed");
    std::fs::create_dir(&parent).expect("mkdir");
    let path = parent.join("enrollment-token-journal");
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
    let err = EnrollmentTokenJournal::load(&path)
        .expect_err("store under an unreadable parent must refuse");
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("restore parent");
    assert!(
        format!("{err}").contains("cannot be inspected"),
        "wrong refusal: {err}"
    );
}

#[test]
fn absent_journal_still_loads_empty_and_writes_nothing() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let journal = EnrollmentTokenJournal::load(&path).expect("absent must load empty");
    assert_eq!(journal.entry_count(), 0);
    assert!(!path.exists(), "an absent-path load must write nothing");
}

#[test]
fn oversized_journal_is_refused_on_read() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut blob = String::from("version=1\n");
    blob.push_str(&"x".repeat(MAX_JOURNAL_FILE_BYTES as usize));
    fs::write(&path, &blob).expect("write oversized journal");
    let err = EnrollmentTokenJournal::load(&path).expect_err("oversized must refuse");
    assert!(
        format!("{err}").contains("size cap"),
        "wrong refusal: {err}"
    );
}

#[test]
fn append_beyond_the_write_cap_refuses_and_mutates_nothing() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    let before = fs::read(&path).expect("read journal bytes");
    let entries_before = journal.entry_count();
    let digests_before = journal.entry_digests.len();
    // Stuff the in-memory view with a giant (synthetic) entry so the
    // next append would exceed the 1 MiB write cap.
    let padding = "x".repeat(MAX_JOURNAL_FILE_BYTES as usize);
    journal.total_entry_bytes += padding.len() + 1;
    journal.entry_lines.push(format!("entry=999|{padding}"));
    let rejected = EnrollmentTransitionRecord::rejected(
        &token_id(0xbb),
        5,
        EnrollmentOutcomeClass::TokenRejected,
    );
    let err = journal
        .append_transition(&path, &rejected)
        .expect_err("over-cap append must refuse");
    assert!(format!("{err}").contains("full"), "wrong refusal: {err}");
    assert_eq!(journal.entry_count(), entries_before + 1);
    assert_eq!(journal.entry_digests.len(), digests_before);
    let after = fs::read(&path).expect("read journal bytes");
    assert_eq!(before, after, "on-disk journal must be byte-identical");
}

#[test]
fn enrollment_token_journal_debug_output_redacts_records() {
    let dir = TempDir::new().expect("tempdir");
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    let rendered = format!("{journal:?}");
    assert!(
        rendered.contains("EnrollmentTokenJournal"),
        "debug must name the type: {rendered}"
    );
    assert!(!rendered.contains("alice"), "creator leaked: {rendered}");
    assert!(
        !rendered.contains("aaaaaaaa"),
        "token id prefix leaked: {rendered}"
    );
    assert!(
        !rendered.contains("used"),
        "record states leaked: {rendered}"
    );
}

#[test]
fn creator_labels_are_pinned_to_the_allowed_charset() {
    for good in ["alice", "A.b_9-x", "0123456789abcdef0123456789abcdef"] {
        validate_creator_label(good).expect("label must be accepted");
    }
    let too_long = "a".repeat(33);
    for bad in [
        "",
        "has space",
        "a/b",
        "a:b",
        "a:b@c",
        &too_long,
        "unicode-\u{e9}",
    ] {
        validate_creator_label(bad).expect_err("label must be refused");
    }
    // Append-side enforcement: a bad creator must refuse and leave
    // the file untouched.
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    let mut bad_mint = mint(0xaa, 1, 2, "alice");
    bad_mint.creator = "bad creator".to_string();
    let err = journal
        .append_mint_record(&path, &bad_mint)
        .expect_err("bad creator must refuse");
    assert!(
        format!("{err}").contains("creator label"),
        "wrong refusal: {err}"
    );
    assert!(!path.exists(), "refused append must not create the file");
    assert_eq!(journal.entry_count(), 0);
}

#[test]
fn truncation_to_a_valid_prefix_still_loads_the_documented_residual() {
    // AMENDMENTS item 4 / design F1: an attacker with write access can
    // truncate the journal to an earlier valid prefix; the shortened
    // chain verifies. This test PINS that documented behaviour so a
    // future "fix" cannot silently change the contract.
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    let used = EnrollmentTransitionRecord::used(&token_id(0xaa), 3);
    journal.append_transition(&path, &used).expect("append");
    let text = fs::read_to_string(&path).expect("read");
    let mut lines: Vec<&str> = text.lines().collect();
    let dropped = lines.pop().expect("last entry line");
    assert!(dropped.starts_with("entry="), "must drop an entry line");
    fs::write(&path, lines.join("\n") + "\n").expect("write truncated journal");
    let reloaded =
        EnrollmentTokenJournal::load(&path).expect("valid-prefix journal must still load");
    assert_eq!(reloaded.entry_count(), 1);
}

#[test]
fn sweep_appends_expired_transitions_once_and_only_once() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(
        &dir,
        &mut journal,
        &mint(0xaa, 1_700_000_000, 1_000, "alice"),
    );
    append_mint_at(
        &dir,
        &mut journal,
        &mint(0xbb, 1_700_000_000, 2_000, "alice"),
    );

    let swept = journal
        .sweep_expired(&path, 1_500)
        .expect("sweep must succeed");
    assert_eq!(swept, vec!["aaaaaaaa".to_string()]);
    assert_eq!(
        journal.witness_for_token(&token_id(0xaa)),
        EnrollmentJournalWitness::Expired
    );
    assert_eq!(
        journal.witness_for_token(&token_id(0xbb)),
        EnrollmentJournalWitness::Unused
    );

    let swept_again = journal
        .sweep_expired(&path, 1_600)
        .expect("second sweep must succeed");
    assert!(
        swept_again.is_empty(),
        "expired is terminal: {swept_again:?}"
    );
    assert_eq!(journal.entry_count(), 3);

    // A token already used is never swept.
    let used = EnrollmentTransitionRecord::used(&token_id(0xbb), 1_400);
    journal
        .append_transition(&path, &used)
        .expect("append used");
    let swept_used = journal
        .sweep_expired(&path, 3_000)
        .expect("third sweep must succeed");
    assert!(swept_used.is_empty(), "used tokens are not swept");
}

#[test]
fn witness_precedence_is_revoked_over_used_over_expired() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    assert_eq!(
        journal.witness_for_token(&token_id(0xaa)),
        EnrollmentJournalWitness::Unused
    );
    journal
        .append_transition(
            &path,
            &EnrollmentTransitionRecord::expired(&token_id(0xaa), 1, 0),
        )
        .expect("append expired");
    assert_eq!(
        journal.witness_for_token(&token_id(0xaa)),
        EnrollmentJournalWitness::Expired
    );
    journal
        .append_transition(&path, &EnrollmentTransitionRecord::used(&token_id(0xaa), 2))
        .expect("append used");
    assert_eq!(
        journal.witness_for_token(&token_id(0xaa)),
        EnrollmentJournalWitness::Used
    );
    journal
        .append_transition(
            &path,
            &EnrollmentTransitionRecord::revoked(&token_id(0xaa), 3),
        )
        .expect("append revoked");
    assert_eq!(
        journal.witness_for_token(&token_id(0xaa)),
        EnrollmentJournalWitness::Revoked
    );
    // A different id is unaffected.
    assert_eq!(
        journal.witness_for_token(&token_id(0xcc)),
        EnrollmentJournalWitness::Unused
    );
    // Precedence must hold regardless of append order: a USED record
    // appended AFTER a REVOKED record must NOT demote the witness.
    journal
        .append_transition(
            &path,
            &EnrollmentTransitionRecord::revoked(&token_id(0xbb), 1),
        )
        .expect("append revoked");
    journal
        .append_transition(&path, &EnrollmentTransitionRecord::used(&token_id(0xbb), 2))
        .expect("append used");
    assert_eq!(
        journal.witness_for_token(&token_id(0xbb)),
        EnrollmentJournalWitness::Revoked,
        "revoked outranks used even when used comes last"
    );
}

#[test]
fn has_rejected_event_keys_on_prefix_and_outcome_class() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    assert!(!journal.has_rejected_event("aaaaaaaa", EnrollmentOutcomeClass::Revoked));
    journal
        .append_transition(
            &path,
            &EnrollmentTransitionRecord::rejected(
                &token_id(0xaa),
                1,
                EnrollmentOutcomeClass::Revoked,
            ),
        )
        .expect("append rejected marker");
    assert!(journal.has_rejected_event("aaaaaaaa", EnrollmentOutcomeClass::Revoked));
    assert!(!journal.has_rejected_event("aaaaaaaa", EnrollmentOutcomeClass::TokenRejected));
    assert!(!journal.has_rejected_event("bbbbbbbb", EnrollmentOutcomeClass::Revoked));
}

#[test]
fn serialized_journal_never_carries_token_or_secret_bytes() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let (token, encoded) =
        crate::enrollment_token::mint_token_with_clock(&SECRET, 600, 1_700_000_000)
            .expect("mint fixture");
    let mut journal = EnrollmentTokenJournal::new();
    let record = EnrollmentMintRecord::new(
        &token.token_id,
        "alice",
        token.issued_at_unix,
        token.expires_at_unix,
        EnrollmentMintOrigin::DaemonIpc,
    );
    journal
        .append_mint_record(&path, &record)
        .expect("append mint");
    let used = EnrollmentTransitionRecord::used(&token.token_id, 1_700_000_300);
    journal
        .append_transition(&path, &used)
        .expect("append used");
    let text = fs::read_to_string(&path).expect("read journal text");
    assert!(
        !text.contains(&encoded),
        "encoded token leaked into the journal"
    );
    let full_hex: String = token
        .token_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert!(
        !text.contains(&full_hex),
        "full token id leaked into the journal"
    );
    assert!(
        !text.contains("topsecret"),
        "secret bytes leaked into the journal"
    );
    // The tag bytes (last 32 bytes of the token) must not appear as hex.
    let tag_hex: String = token_tag_hex(&token);
    assert!(!text.contains(&tag_hex), "tag hex leaked into the journal");
    // Only the 8-hex prefix of the id may appear.
    assert!(text.contains(&token_id_prefix_hex(&token.token_id)));
}

fn token_tag_hex(token: &crate::enrollment_token::EnrollmentToken) -> String {
    let mut out = String::new();
    for byte in token.tag.iter() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[test]
fn unknown_scopes_origins_and_record_kinds_are_refused_on_load() {
    let bad_scope =
        parse_payload("mint|aaaaaaaa|0123456789abcdef0123456789abcdef|alice|wrong|1|2|1|cli-local")
            .expect_err("unknown scope must refuse");
    assert!(format!("{bad_scope}").contains("scope"));
    let bad_origin = parse_payload(
        "mint|aaaaaaaa|0123456789abcdef0123456789abcdef|alice|enroll|1|2|1|carrier-pigeon",
    )
    .expect_err("unknown origin must refuse");
    assert!(format!("{bad_origin}").contains("origin"));
    let bad_kind = parse_payload("pigeon|aaaaaaaa").expect_err("unknown kind must refuse");
    assert!(format!("{bad_kind}").contains("kind"));
    let extra_field = parse_payload(
        "mint|aaaaaaaa|0123456789abcdef0123456789abcdef|alice|enroll|1|2|1|cli-local|extra",
    )
    .expect_err("extra field must refuse");
    assert!(format!("{extra_field}").contains("extra"));
}

#[test]
fn transition_shape_is_enforced_on_load() {
    let digest = "0123456789abcdef0123456789abcdef";
    // used must carry outcome accepted
    let used_without_outcome = parse_payload(&format!("t|aaaaaaaa|{digest}|created|used|1|-|-"))
        .expect_err("used without outcome");
    assert!(format!("{used_without_outcome}").contains("used transition"));
    // rejected marker must carry an outcome class
    let rejected_without_class =
        parse_payload(&format!("t|aaaaaaaa|{digest}|created|created|1|-|-"))
            .expect_err("rejected without class");
    assert!(format!("{rejected_without_class}").contains("outcome class"));
    // transitions must start from created
    let wrong_origin_state = parse_payload(&format!("t|aaaaaaaa|{digest}|used|created|1|-|-"))
        .expect_err("non-created from-state");
    assert!(format!("{wrong_origin_state}").contains("created state"));
    // expired must carry its deterministic time
    let expired_without_time = parse_payload(&format!("t|aaaaaaaa|{digest}|created|expired|1|-|-"))
        .expect_err("expired without time");
    assert!(format!("{expired_without_time}").contains("deterministic expiry"));
    // revoked must carry nothing extra
    let revoked_with_outcome =
        parse_payload(&format!("t|aaaaaaaa|{digest}|created|revoked|1|-|revoked"))
            .expect_err("revoked with outcome");
    assert!(format!("{revoked_with_outcome}").contains("revoked transition"));
    // a malformed id digest is refused before shape validation
    let bad_digest = parse_payload("t|aaaaaaaa|not-hex|created|used|1|-|accepted")
        .expect_err("malformed id digest must refuse");
    assert!(format!("{bad_digest}").contains("token id digest"));
}

#[cfg(unix)]
#[test]
fn failed_append_leaves_file_and_memory_untouched() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    let before = fs::read(&path).expect("read journal bytes");
    let entries_before = journal.entry_count();
    let records_before = journal.records().len();
    // Point the append at a DIRECTORY: the atomic rename must fail,
    // leaving the in-memory chain and the real file untouched.
    let blocked = dir.path().join("blocked-append-target");
    fs::create_dir(&blocked).expect("create blocking dir");
    let used = EnrollmentTransitionRecord::used(&token_id(0xaa), 3);
    let result = journal.append_transition(&blocked, &used);
    assert!(result.is_err(), "append onto a directory must fail");
    assert_eq!(journal.entry_count(), entries_before);
    assert_eq!(journal.records().len(), records_before);
    let after = fs::read(&path).expect("read journal bytes");
    assert_eq!(before, after, "on-disk journal must be byte-identical");
}

#[test]
fn sibling_store_paths_follow_the_configured_ledger_name() {
    let ledger = Path::new("/var/lib/rustynet/enrollment.ledger");
    assert_eq!(
        journal_path_for_ledger(ledger),
        PathBuf::from("/var/lib/rustynet/enrollment-journal.ledger")
    );
    assert_eq!(
        revocation_path_for_ledger(ledger),
        PathBuf::from("/var/lib/rustynet/enrollment-revoked.ledger")
    );
    let no_ext = Path::new("/var/lib/rustynet/enrollment");
    assert_eq!(
        journal_path_for_ledger(no_ext),
        PathBuf::from("/var/lib/rustynet/enrollment-journal")
    );
}

// ---- review fix F2: keyed id-digest matching ----

fn sibling_id(byte: u8) -> [u8; 16] {
    // Shares the first four bytes (the 8-hex display prefix) with
    // token_id(0xaa) but diverges in the second half of the id.
    let mut id = token_id(0xaa);
    id[4] = byte;
    id
}

#[test]
fn token_id_digest_hex_is_pinned_and_separates_sibling_prefixes() {
    // Value pin: kills any change to the domain string, hash input
    // order or truncation length.
    assert_eq!(
        token_id_digest_hex(&token_id(0xaa)),
        "495122bd087b951fd586bd215160973e"
    );
    // Sibling ids sharing the 8-hex prefix MUST hash apart.
    assert_eq!(
        token_id_prefix_hex(&token_id(0xaa)),
        token_id_prefix_hex(&sibling_id(0x11))
    );
    assert_ne!(
        token_id_digest_hex(&token_id(0xaa)),
        token_id_digest_hex(&sibling_id(0x11))
    );
    assert_ne!(
        token_id_digest_hex(&sibling_id(0x11)),
        token_id_digest_hex(&sibling_id(0x33))
    );
    assert_eq!(token_id_digest_hex(&token_id(0xaa)).len(), 32);
}

#[test]
fn mint_records_carry_the_keyed_id_digest_through_a_round_trip() {
    let dir = TempDir::new().expect("tempdir");
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    match journal.records().first() {
        Some(EnrollmentJournalRecord::Mint(mint)) => {
            assert_eq!(mint.id_digest, token_id_digest_hex(&token_id(0xaa)));
        }
        other => panic!("expected the mint, got {other:?}"),
    }
    let reloaded = EnrollmentTokenJournal::load(&journal_path(&dir)).expect("reload");
    match reloaded.records().first() {
        Some(EnrollmentJournalRecord::Mint(mint)) => {
            assert_eq!(mint.id_digest, token_id_digest_hex(&token_id(0xaa)));
        }
        other => panic!("expected the mint, got {other:?}"),
    }
}

#[test]
fn sibling_prefix_ids_never_share_a_witness_or_rejection_gate() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    journal
        .append_transition(&path, &EnrollmentTransitionRecord::used(&token_id(0xaa), 1))
        .expect("append used");
    assert_eq!(
        journal.witness_for_token(&token_id(0xaa)),
        EnrollmentJournalWitness::Used
    );
    assert_eq!(
        journal.witness_for_token(&sibling_id(0x11)),
        EnrollmentJournalWitness::Unused,
        "sibling prefix must NOT inherit the used witness"
    );
    journal
        .append_transition(
            &path,
            &EnrollmentTransitionRecord::rejected(
                &token_id(0xaa),
                2,
                EnrollmentOutcomeClass::TokenRejected,
            ),
        )
        .expect("append rejected");
    assert!(
        journal
            .has_rejected_event_for_token(&token_id(0xaa), EnrollmentOutcomeClass::TokenRejected)
    );
    assert!(
        !journal
            .has_rejected_event_for_token(&sibling_id(0x11), EnrollmentOutcomeClass::TokenRejected)
    );
    // The compat prefix-keyed gate still sees the marker (display
    // purpose only).
    assert!(journal.has_rejected_event("aaaaaaaa", EnrollmentOutcomeClass::TokenRejected));
}

#[test]
fn sweep_keys_expiry_on_the_id_digest_not_the_prefix() {
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 100, "alice"));
    append_mint_at(
        &dir,
        &mut journal,
        &EnrollmentMintRecord::new(
            &sibling_id(0x11),
            "alice",
            1,
            100,
            EnrollmentMintOrigin::CliLocal,
        ),
    );
    // A was consumed BEFORE its expiry; sibling B (same 8-hex prefix)
    // was never touched.
    journal
        .append_transition(
            &path,
            &EnrollmentTransitionRecord::used(&token_id(0xaa), 50),
        )
        .expect("append used");
    let swept = journal.sweep_expired(&path, 200).expect("sweep");
    assert_eq!(swept, vec!["aaaaaaaa".to_string()]);
    assert_eq!(
        journal.witness_for_token(&token_id(0xaa)),
        EnrollmentJournalWitness::Used
    );
    assert_eq!(
        journal.witness_for_token(&sibling_id(0x11)),
        EnrollmentJournalWitness::Expired,
        "sibling must be swept on its own digest, not A's used prefix"
    );
}

#[test]
fn legacy_payloads_without_the_id_digest_are_refused_as_malformed() {
    // Review fix F2 wire note: the wire version stays 1 but every
    // record payload now carries the id_digest key; a journal file
    // written by an earlier part-A build (payloads without it) must
    // REFUSE on load — fail closed.
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let payload = "mint|aaaaaaaa|alice|enroll|1|2|1|cli-local";
    let mut hasher = Sha256::new();
    hasher.update(genesis_digest());
    hasher.update(payload.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let text = format!(
        "version=1\nentry=1|{}|{}|{}\n",
        encode_hex(&genesis_digest()),
        encode_hex(&digest),
        payload,
    );
    fs::write(&path, &text).expect("write legacy journal");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod legacy");
    }
    let err = EnrollmentTokenJournal::load(&path).expect_err("legacy payload must refuse");
    // The shifted field layout trips the first validation that sees a
    // bad value (numeric here); the PIN is the fail-closed refusal of
    // any pre-F2 payload, whatever validation fires first.
    assert!(
        format!("{err}").contains("enrollment journal"),
        "wrong refusal: {err}"
    );
}

#[test]
fn carriage_return_in_any_line_refuses_the_journal() {
    // Review fix F5: `str::lines()` silently strips a trailing '\r',
    // which would let CRLF-mangled files parse as if clean. The parse
    // must refuse any carriage return, fail closed.
    let dir = TempDir::new().expect("tempdir");
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(
        &dir,
        &mut journal,
        &mint(0xaa, 1_700_000_000, 1_700_000_600, "alice"),
    );
    let path = journal_path(&dir);
    let clean = fs::read_to_string(&path).expect("read clean journal");
    assert!(!clean.contains('\r'), "clean journal must have no CR");
    let crlf = clean.replace('\n', "\r\n");
    fs::write(&path, &crlf).expect("write CRLF journal");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let err = EnrollmentTokenJournal::load(&path).expect_err("CRLF journal must refuse");
    assert!(
        format!("{err}").contains("carriage return"),
        "wrong refusal: {err}"
    );
}

#[test]
fn journal_write_refuses_a_symlink_destination_and_keeps_the_target() {
    // Review fix F3 (write side): the destination must not be replaced
    // through a symlink; the rewrite must refuse before the rename and
    // leave the link target untouched.
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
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
    let mut journal = EnrollmentTokenJournal::new();
    let err = journal
        .append_mint_record(&path, &mint(0xaa, 1_700_000_000, 1_700_000_600, "alice"))
        .expect_err("symlink destination must refuse");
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
fn journal_write_refuses_a_directory_destination() {
    // Review fix F3 (write side): a directory at the destination must
    // refuse instead of failing with an untyped rename error.
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    fs::create_dir(&path).expect("seed destination directory");
    let mut journal = EnrollmentTokenJournal::new();
    let err = journal
        .append_mint_record(&path, &mint(0xaa, 1_700_000_000, 1_700_000_600, "alice"))
        .expect_err("directory destination must refuse");
    assert!(
        format!("{err}").contains("destination must be a regular file"),
        "wrong refusal: {err}"
    );
    assert!(path.is_dir(), "destination directory must stay a directory");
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
fn journal_write_lands_exactly_on_the_cap_then_refuses() {
    // Review fix F8: pin the write-boundary. The next append must
    // SUCCEED when it lands EXACTLY on the 1 MiB cap (a `>=` mutant
    // refuses here and is killed by this test) and any further
    // append must refuse, leaving the file byte-for-byte at the cap.
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    let mut journal = EnrollmentTokenJournal::new();
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    // Measure BEFORE the probe: the probe append rewrites the file.
    let current_file = fs::metadata(&path).expect("stat").len() as usize;
    // Probe on a throwaway clone to measure the real on-disk cost of
    // the next append (entry line + its newline) without format
    // duplication.
    let next = EnrollmentTransitionRecord::rejected(
        &token_id(0xbb),
        5,
        EnrollmentOutcomeClass::TokenRejected,
    );
    let mut probe = journal.clone();
    probe
        .append_transition(&path, &next)
        .expect("probe append must succeed");
    let delta = probe.total_entry_bytes - journal.total_entry_bytes;
    // Inject ONE synthetic padding line so the REAL on-disk file
    // lands exactly on the cap after the next append (same stuffing
    // philosophy as the over-cap test, but sized for an exact
    // landing; the padding is never parsed back).
    let synth_len = MAX_JOURNAL_FILE_BYTES as usize - current_file - delta - 1;
    journal.entry_lines.push("x".repeat(synth_len));
    journal.total_entry_bytes += synth_len + 1;
    journal
        .append_transition(&path, &next)
        .expect("an append landing exactly on the cap must succeed");
    assert_eq!(
        fs::metadata(&path).expect("stat").len(),
        MAX_JOURNAL_FILE_BYTES,
        "file must land exactly on the 1 MiB cap"
    );
    // Anything further is one byte past the boundary: refuse.
    let after = EnrollmentTransitionRecord::rejected(
        &token_id(0xcc),
        6,
        EnrollmentOutcomeClass::TokenRejected,
    );
    let err = journal
        .append_transition(&path, &after)
        .expect_err("over-cap append must refuse");
    assert!(format!("{err}").contains("full"), "wrong refusal: {err}");
    assert_eq!(
        fs::metadata(&path).expect("stat").len(),
        MAX_JOURNAL_FILE_BYTES,
        "refused append must leave the file at the cap"
    );
}

#[test]
fn capacity_percent_is_reported_and_saturates_at_one_hundred() {
    // Review fix F1 (i): the pure capacity reporter. 0 when empty,
    // proportional in between, and saturating at 100 (never a
    // nonsense value above the cap).
    let dir = TempDir::new().expect("tempdir");
    let mut journal = EnrollmentTokenJournal::new();
    assert_eq!(journal_capacity_used_percent(&journal), 0);
    append_mint_at(&dir, &mut journal, &mint(0xaa, 1, 2, "alice"));
    journal.total_entry_bytes = MAX_JOURNAL_FILE_BYTES as usize / 2;
    assert_eq!(journal_capacity_used_percent(&journal), 50);
    journal.total_entry_bytes = MAX_JOURNAL_FILE_BYTES as usize;
    assert_eq!(journal_capacity_used_percent(&journal), 100);
    journal.total_entry_bytes = MAX_JOURNAL_FILE_BYTES as usize * 3;
    assert_eq!(journal_capacity_used_percent(&journal), 100);
}

#[test]
fn a_wholly_forged_but_self_consistent_chain_loads_as_documented() {
    // Review fix F1 residual pin: the journal is tamper-EVIDENT, not
    // tamper-PROOF. An attacker with file custody can rebuild a
    // consistent chain over INVENTED events and the load accepts it —
    // this test pins that documented behaviour instead of letting a
    // future "hardening" silently change the trust model. The S2
    // revocation set remains the authoritative used/revoked
    // authority; the journal is a second witness, never the only
    // one.
    let dir = TempDir::new().expect("tempdir");
    let path = journal_path(&dir);
    // A used transition for a token that was NEVER minted, chained
    // by hand from genesis with correct digest math.
    let payload = format!(
        "t|bbbbbbbb|{}|created|used|3|-|accepted",
        "0123456789abcdef0123456789abcdef"
    );
    let mut hasher = Sha256::new();
    hasher.update(genesis_digest());
    hasher.update(payload.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let text = format!(
        "version=1\nentry=1|{}|{}|{}\n",
        encode_hex(&genesis_digest()),
        encode_hex(&digest),
        payload,
    );
    fs::write(&path, &text).expect("write forged journal");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let journal = EnrollmentTokenJournal::load(&path)
        .expect("a self-consistent forged chain loads, by design");
    assert_eq!(journal.entry_count(), 1);
    assert_eq!(
        journal.witness_for_digest("0123456789abcdef0123456789abcdef"),
        EnrollmentJournalWitness::Used,
        "the invented event is trusted: the chain is consistent"
    );
}
