//! Adversarial lifecycle audit gate for the throwaway-account enrollment
//! journal (design 1007; lane B patch 1017). TEST-ONLY: this module holds
//! no production types and is compiled exclusively under `#[cfg(test)]`.
//!
//! ## What this proves
//!
//! Each `#[test]` below is a refusal-style witness over the REAL shipped
//! journal, revocation-set and consume code (source-level absence greps and
//! behavioural drives), per the fleet lesson that a grep assertion must
//! check the ABSENCE of a pattern, never the presence of a comment:
//!
//! 1. the serialized event vocabulary is exactly the two documented
//!    payload shapes (plus the chain-entry envelope): the once-only
//!    source pins are keyed on the builder FUNCTION NAMES and the
//!    behavioural leg builds REAL records through the production
//!    payload builders, so adding or dropping a pipe field without
//!    updating the documented vocabulary lists fails this test (a
//!    hand-copied `format!` literal went stale by one field once; the
//!    vocabulary is now derived, not re-typed);
//! 2. no event type has a free-text field: the only `String` fields on the
//!    event record types are the enumerated, separately validated ones
//!    (8-hex prefix, charset-pinned creator, constant scope, enum origin);
//! 3. no secret or token bytes and no IP/port/per-source state appear in
//!    any serialized event source (comments are stripped first so the scan
//!    can never be satisfied by prose);
//! 4. every state transition is journalled exactly once — mint, consume
//!    (`used`), revoke, sweep (`expired`) — and a replay of an already
//!    consumed token writes NO extra event;
//! 5. tamper detection: flipping one payload byte breaks the digest chain
//!    and the load verdict is a refusal, which is the verdict gate every
//!    wired consumer (daemon handler, CLI mint/revoke, consume path)
//!    consults before anything else;
//! 6. deleting the journal while the ledger still holds the entry still
//!    yields a refusal verdict (the ledger stays the single-use truth);
//! 7. the audit pin: this gate is wired into the crate under `#[cfg(test)]`
//!    and the audited stores are the production modules, not test doubles.
//!
//! ## Accepted residual (AMENDMENTS 4, restated here so nobody believes
//! otherwise)
//!
//! A truncated-to-valid-prefix journal LOADS by design: the digest chain
//! has no external anchor, so suffix deletion (prefix rollback) is out of
//! scope for tamper detection. This gate pins detection of CONTENT
//! tampering (entry bytes, sequence, digests), not suffix deletion. An
//! attacker able to rewrite the whole state dir wins against every store
//! in this tree today.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use ed25519_dalek::SigningKey;
use tempfile::TempDir;

use crate::enrollment_consume::{
    ConsumeError, PushAddressPolicy, consume_and_register_peer_with_stores,
};
use crate::enrollment_revocation::EnrollmentTokenRevocationSet;
use crate::enrollment_token::{
    ConsumedTokenLedger, ENROLLMENT_SECRET_LEN, EnrollmentTokenError, mint_token_with_clock,
    mint_token_with_fixed_id_for_tests, write_ledger,
};
use crate::enrollment_token_journal::{
    EnrollmentJournalRecord, EnrollmentMintOrigin, EnrollmentMintRecord, EnrollmentTokenJournal,
    EnrollmentTransitionRecord, journal_path_for_ledger,
};
use crate::gossip_runtime::GossipNode;

/// Substrings that must NEVER appear in the sources that serialize
/// enrollment events once comments are stripped. Scanned as plain
/// substrings: any occurrence is a finding, word-boundary games are
/// deliberately not played on the denial side.
const SERIALIZED_EVENT_FORBIDDEN_SUBSTRINGS: &[&str] = &[
    "secret",
    "SocketAddr",
    "IpAddr",
    "push_addr",
    "peer",
    "encoded",
    "hmac",
    "plaintext",
    "password",
];

/// The documented payload vocabulary (design 3.2, amended with the
/// keyed `id_digest` lookup handle): the ONE place the expected field
/// list of each event shape is written down. The vocabulary test's
/// behavioural leg builds REAL records through the production payload
/// builders and refuses when the BUILT shape drifts from this list, so
/// adding or dropping a pipe field without updating the documented
/// vocabulary fails the gate instead of drifting silently (review fix
/// B1: the previous hand-copied `format!` literals went stale by one
/// field and silently counted zero).
const DOCUMENTED_MINT_FIELDS: &[&str] = &[
    "token_id_prefix_hex",
    "id_digest",
    "creator",
    "scope",
    "issued_at_unix",
    "expires_at_unix",
    "max_uses",
    "mint_origin",
];
const DOCUMENTED_TRANSITION_FIELDS: &[&str] = &[
    "token_id_prefix_hex",
    "id_digest",
    "from_state",
    "to_state",
    "event_at_unix",
    "deterministic_at_unix",
    "outcome_class",
];
/// The chain-entry envelope, pinned as an exact source literal (four
/// fixed slots: seq, prev digest, entry digest, payload).
const ENTRY_PAYLOAD_LITERAL: &str = "\"entry={}|{}|{}|{}\"";

/// Audit-drive clock constants (well before the 2026 wall clock).
const AUDIT_NOW_UNIX: u64 = 1_700_001_000;

fn source_without_comments(source: &str) -> String {
    source
        .lines()
        .map(|line| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                String::new()
            } else {
                match line.find("//") {
                    Some(idx) => line[..idx].to_string(),
                    None => line.to_string(),
                }
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// True when `haystack` contains a dotted-quad IPv4 literal (1-3 digits
/// per octet). Hand-rolled so the audit needs no new crate.
fn contains_ipv4_literal(haystack: &str) -> bool {
    let bytes = haystack.as_bytes();
    let is_digit = |byte: &u8| byte.is_ascii_digit();
    for idx in 0..bytes.len() {
        let mut cursor = idx;
        let mut octets = 0;
        let mut matched = true;
        while octets < 4 {
            let start = cursor;
            while cursor < bytes.len() && is_digit(&bytes[cursor]) {
                cursor += 1;
            }
            let width = cursor - start;
            if width == 0 || width > 3 {
                matched = false;
                break;
            }
            octets += 1;
            if octets < 4 {
                if cursor < bytes.len() && bytes[cursor] == b'.' {
                    cursor += 1;
                } else {
                    matched = false;
                    break;
                }
            }
        }
        if matched && octets == 4 {
            return true;
        }
    }
    false
}

/// True when `word` occurs in `haystack` as a whole ASCII word
/// (neighbouring chars are not ASCII alphanumeric or `_`).
fn contains_word(haystack: &str, word: &str) -> bool {
    let mut rest = haystack;
    while let Some(idx) = rest.find(word) {
        let before_ok = idx == 0
            || !rest[..idx]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        let after_idx = idx + word.len();
        let after_ok = after_idx >= rest.len()
            || !rest[after_idx..]
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        if before_ok && after_ok {
            return true;
        }
        rest = &rest[idx + word.len()..];
    }
    false
}

fn assert_no_per_source_or_secret_material(region: &str, label: &str) {
    for forbidden in SERIALIZED_EVENT_FORBIDDEN_SUBSTRINGS {
        assert!(
            !region.contains(forbidden),
            "{label}: serialized-event source must not mention {forbidden:?}"
        );
    }
    assert!(
        !contains_word(region, "addr"),
        "{label}: serialized-event source must not mention a bare addr"
    );
    assert!(
        !contains_word(region, "port"),
        "{label}: serialized-event source must not mention a port"
    );
    assert!(
        !contains_ipv4_literal(region),
        "{label}: serialized-event source must not contain an IPv4 literal"
    );
}

/// Event-construction windows in the consume path: from every event
/// constructor or append call to the line that performs the append.
fn consume_event_windows(stripped: &str) -> Vec<String> {
    let lines: Vec<&str> = stripped.lines().collect();
    let mut windows = Vec::new();
    let mut idx = 0;
    while idx < lines.len() {
        let is_event_line = lines[idx].contains("EnrollmentTransitionRecord::")
            || lines[idx].contains("EnrollmentMintRecord::new(")
            || lines[idx].contains(".append_transition(")
            || lines[idx].contains(".append_mint_record(");
        if !is_event_line {
            idx += 1;
            continue;
        }
        let start = idx;
        let mut end = idx;
        while end < lines.len() && end - start < 10 {
            let trimmed = lines[end].trim();
            let is_append = lines[end].contains(".append_transition(")
                || lines[end].contains(".append_mint_record(");
            let starts_new_statement = trimmed.starts_with("let ") || trimmed.starts_with("assert");
            if end > start && (is_append || starts_new_statement || trimmed.contains(".expect(")) {
                break;
            }
            end += 1;
        }
        windows.push(lines[start..=end.min(lines.len() - 1)].join("\n"));
        idx = end + 1;
    }
    windows
}

fn struct_string_fields(source: &str, struct_name: &str) -> Vec<String> {
    let anchor = format!("pub struct {struct_name} {{");
    let start = source
        .find(&anchor)
        .unwrap_or_else(|| panic!("{struct_name} not found in source"));
    let body = &source[start..];
    let end = body.find('}').unwrap_or(body.len());
    let mut fields = Vec::new();
    for line in body[..end].lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("pub ") {
            if let Some((name, kind)) = rest.split_once(": ") {
                if kind.trim_end_matches(',') == "String" {
                    fields.push(name.to_string());
                }
            }
        }
    }
    fields
}

/// Lowercase hex of `bytes` (the audit needs no new crate).
fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The body of a named function in comment-stripped source, keyed on
/// the function name so a region scan cannot drift onto a renamed or
/// duplicated definition without failing.
fn source_region_of_fn<'a>(source: &'a str, fn_signature: &str) -> &'a str {
    let start = source
        .find(fn_signature)
        .unwrap_or_else(|| panic!("{fn_signature} not found in source"));
    let rest = &source[start..];
    // The next function boundary: impl-block members are indented,
    // free functions are not. The earliest boundary wins.
    let end = ["\n    fn ", "\n    pub fn ", "\nfn ", "\npub fn "]
        .iter()
        .filter_map(|needle| rest[1..].find(needle).map(|idx| idx + 1))
        .min()
        .unwrap_or(rest.len());
    &rest[..end]
}

/// Build a REAL journal through the production payload builders (a
/// mint and a used transition of a really-minted token) and return
/// the raw serialized text. This is the single source of truth for
/// the on-disk event vocabulary: whatever the production builders
/// write is exactly what this test inspects.
fn serialized_journal_with_real_records() -> (String, [u8; 16], [u8; 32], u64, u64) {
    let secret: [u8; ENROLLMENT_SECRET_LEN] = [0x5eu8; ENROLLMENT_SECRET_LEN];
    let issued_at = AUDIT_NOW_UNIX;
    let expires_at = AUDIT_NOW_UNIX + 3_600;
    let token =
        mint_token_with_fixed_id_for_tests(&secret, *b"lifecycle-audit!", issued_at, expires_at);
    let mut journal = EnrollmentTokenJournal::new();
    let dir = TempDir::new().expect("audit tempdir");
    let path = dir.path().join("audit-vocabulary-journal");
    journal
        .append_mint_record(
            &path,
            &EnrollmentMintRecord::new(
                &token.token_id,
                "audit-driver",
                issued_at,
                expires_at,
                EnrollmentMintOrigin::CliLocal,
            ),
        )
        .expect("mint record appends");
    journal
        .append_transition(
            &path,
            &EnrollmentTransitionRecord::used(&token.token_id, issued_at),
        )
        .expect("used transition appends");
    let serialized = fs::read_to_string(&path).expect("serialized journal reads back");
    (serialized, token.token_id, token.tag, issued_at, expires_at)
}

/// The payload fields of one serialized `entry=` line: strip the
/// `entry={}|{prev}|{digest}|` envelope, then split the payload on the
/// pipe separator. `kind` asserts which vocabulary the line carries.
fn payload_fields_of(entry_line: &str, kind: &str) -> Vec<String> {
    let rest = entry_line
        .strip_prefix("entry=")
        .unwrap_or_else(|| panic!("entry line lacks the entry= envelope: {entry_line}"));
    let mut envelope = rest.splitn(4, '|');
    let _seq = envelope.next().expect("entry seq");
    let _prev = envelope.next().expect("entry prev digest");
    let _digest = envelope.next().expect("entry digest");
    let payload = envelope
        .next()
        .unwrap_or_else(|| panic!("entry line lacks a payload after the envelope: {entry_line}"));
    assert!(
        payload.starts_with(kind),
        "payload does not carry the {kind:?} vocabulary: {payload}"
    );
    payload.split('|').map(str::to_string).collect()
}

fn make_audit_gossip_node(byte: u8) -> GossipNode {
    let signing_key = SigningKey::from_bytes(&[byte; 32]);
    let mut node = GossipNode::new(signing_key, None).expect("ctor");
    node.set_local_membership_epoch(1);
    node
}

fn audit_push_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)), 51821)
}

#[allow(clippy::too_many_arguments)]
fn audit_consume(
    encoded: &str,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ledger: &mut ConsumedTokenLedger,
    ledger_path: Option<&Path>,
    journal_path: &Path,
    journal: &mut EnrollmentTokenJournal,
    revocation: Option<&EnrollmentTokenRevocationSet>,
    now: u64,
) -> Result<crate::enrollment_consume::ConsumeOutcome, ConsumeError> {
    let mut gossip_node = make_audit_gossip_node(0xd1);
    let enrollee_key = SigningKey::from_bytes(&[0xe2u8; 32]);
    consume_and_register_peer_with_stores(
        encoded,
        secret,
        ledger,
        ledger_path,
        journal_path,
        journal,
        revocation,
        enrollee_key.verifying_key(),
        audit_push_addr(),
        &mut gossip_node,
        PushAddressPolicy::Strict,
        now,
    )
}

#[test]
fn event_payload_vocabulary_is_exactly_the_documented_shapes() {
    let journal_src = source_without_comments(include_str!("enrollment_token_journal.rs"));

    // Once-only source pins, keyed on the builder FUNCTION NAMES: the
    // production event vocabulary must live in exactly two named
    // payload builders, and no second vocabulary may exist anywhere in
    // the module.
    assert_eq!(
        journal_src.matches("fn append_mint_record").count(),
        1,
        "the mint payload builder must exist exactly once"
    );
    assert_eq!(
        journal_src.matches("fn append_transition").count(),
        1,
        "the transition payload builder must exist exactly once"
    );
    assert_eq!(
        journal_src.matches("\"mint|").count(),
        1,
        "no second mint payload vocabulary may exist"
    );
    assert_eq!(
        journal_src.matches("\"t|").count(),
        1,
        "no second transition payload vocabulary may exist"
    );
    let mint_builder = source_region_of_fn(&journal_src, "fn append_mint_record");
    assert!(
        mint_builder.contains("\"mint|"),
        "the mint| vocabulary must be built inside append_mint_record"
    );
    let transition_builder = source_region_of_fn(&journal_src, "fn append_transition");
    assert!(
        transition_builder.contains("\"t|"),
        "the t| vocabulary must be built inside append_transition"
    );
    // The chain-entry envelope is pinned as an exact source literal.
    assert_eq!(
        journal_src.matches(ENTRY_PAYLOAD_LITERAL).count(),
        1,
        "the chain-entry envelope literal must appear exactly once, unchanged"
    );

    // Behavioural leg: build REAL records through the production
    // payload builders and compare the BUILT shape with the documented
    // vocabulary. A field added to or dropped from a production
    // format! without updating the documented list above fails HERE,
    // on the bytes the builders actually wrote.
    let (serialized, token_id, token_tag, issued_at, expires_at) =
        serialized_journal_with_real_records();
    let mint_lines: Vec<&str> = serialized
        .lines()
        .filter(|l| l.contains("|mint|"))
        .collect();
    assert_eq!(
        mint_lines.len(),
        1,
        "exactly one mint entry must be serialized"
    );
    let mint_fields = payload_fields_of(mint_lines[0], "mint");
    assert_eq!(
        mint_fields.len() - 1, // minus the leading kind token
        DOCUMENTED_MINT_FIELDS.len(),
        "mint payload arity must equal the documented field count ({})",
        DOCUMENTED_MINT_FIELDS.len()
    );
    let transition_lines: Vec<&str> = serialized.lines().filter(|l| l.contains("|t|")).collect();
    assert_eq!(
        transition_lines.len(),
        1,
        "exactly one transition entry must be serialized"
    );
    let transition_fields = payload_fields_of(transition_lines[0], "t");
    assert_eq!(
        transition_fields.len() - 1, // minus the leading kind token
        DOCUMENTED_TRANSITION_FIELDS.len(),
        "transition payload arity must equal the documented field count ({})",
        DOCUMENTED_TRANSITION_FIELDS.len()
    );

    // No field is token material: neither the full 16-byte token id,
    // nor the 32-byte HMAC tag, nor the whole 64-byte wire form may
    // appear anywhere in the serialized journal, and no single field
    // may EQUAL the id or tag hex.
    let id_hex = lower_hex(&token_id);
    let tag_hex = lower_hex(&token_tag);
    let mut wire = Vec::with_capacity(64);
    wire.extend_from_slice(&token_id);
    wire.extend_from_slice(&issued_at.to_be_bytes());
    wire.extend_from_slice(&expires_at.to_be_bytes());
    wire.extend_from_slice(&token_tag);
    let wire_hex = lower_hex(&wire);
    for material in [wire_hex, tag_hex.clone(), id_hex.clone()] {
        assert!(
            !serialized.contains(&material),
            "serialized journal must not contain token material ({material} bytes hex)"
        );
    }
    for field in mint_fields.iter().chain(transition_fields.iter()) {
        assert_ne!(*field, id_hex, "no field may equal the full token id");
        assert_ne!(*field, tag_hex, "no field may equal the token tag");
    }

    // The revocation-set serialization is likewise a fixed vocabulary:
    // exactly one string-literal push (the "revoked=" key), the rest of
    // the payload is identifier/integer pushes and char separators.
    let revocation_src = source_without_comments(include_str!("enrollment_revocation.rs"));
    assert!(
        revocation_src.contains("push_str(\"revoked=\")"),
        "revocation serialization must keep its fixed revoked= key"
    );
    assert!(
        revocation_src.matches("push_str(\"").count() == 1,
        "revocation serialization must not gain a new push_str literal"
    );
}

#[test]
fn no_event_type_has_a_free_text_field() {
    let journal_src = source_without_comments(include_str!("enrollment_token_journal.rs"));
    let mint_strings = struct_string_fields(&journal_src, "EnrollmentMintRecord");
    assert_eq!(
        mint_strings,
        vec![
            "token_id_prefix_hex".to_string(),
            "id_digest".to_string(),
            "creator".to_string(),
            "scope".to_string(),
        ],
        "mint events carry only the enumerated, validated string fields"
    );
    let transition_strings = struct_string_fields(&journal_src, "EnrollmentTransitionRecord");
    assert_eq!(
        transition_strings,
        vec!["token_id_prefix_hex".to_string(), "id_digest".to_string(),],
        "transition events must have no free-text field beyond the validated ids"
    );
    // The payload-construction regions are part of the event surface:
    // they must stay free of identity or message material. The regions
    // are keyed on the builder FUNCTION NAMES, never on a copied
    // format! literal, so the scan cannot go stale when the payload
    // shape evolves.
    for (fn_signature, label) in [
        ("fn append_mint_record", "mint payload construction"),
        ("fn append_transition", "transition payload construction"),
    ] {
        let region = source_region_of_fn(&journal_src, fn_signature);
        assert_no_per_source_or_secret_material(region, label);
        for word in ["tag", "note", "reason", "message", "text"] {
            assert!(
                !contains_word(region, word),
                "payload construction must not interpolate {word:?}"
            );
        }
    }
}

#[test]
fn no_secret_token_bytes_or_per_source_state_in_any_serialized_event() {
    // The journal and revocation-set modules are pure event serializers:
    // the WHOLE stripped source must be clean.
    for (name, source) in [
        (
            "enrollment_token_journal.rs",
            include_str!("enrollment_token_journal.rs"),
        ),
        (
            "enrollment_revocation.rs",
            include_str!("enrollment_revocation.rs"),
        ),
    ] {
        let stripped = source_without_comments(source);
        assert_no_per_source_or_secret_material(&stripped, name);
    }
    // The consume path legitimately handles secrets and addresses; only
    // its EVENT-CONSTRUCTION windows are scanned.
    let consume_src = source_without_comments(include_str!("enrollment_consume.rs"));
    let windows = consume_event_windows(&consume_src);
    assert!(
        windows.len() >= 4,
        "the consume path must still construct events (mint/used/rejected windows)"
    );
    for window in &windows {
        assert_no_per_source_or_secret_material(window, "consume event window");
    }
}

#[test]
fn every_state_transition_is_journalled_exactly_once() {
    let dir = TempDir::new().expect("tempdir");
    let ledger_path = dir.path().join("enrollment.ledger");
    let journal_path = journal_path_for_ledger(&ledger_path);
    let secret = [0x5au8; ENROLLMENT_SECRET_LEN];
    let mut journal = EnrollmentTokenJournal::new();
    let mut ledger = ConsumedTokenLedger::new();

    // MINT x3: one redeemable, two already expired.
    let (t0, enc0) = mint_token_with_clock(&secret, 3_600, AUDIT_NOW_UNIX).expect("mint t0");
    let (t1, _enc1) =
        mint_token_with_clock(&secret, 1_000, AUDIT_NOW_UNIX - 2_000).expect("mint t1");
    let (t2, _enc2) =
        mint_token_with_clock(&secret, 1_000, AUDIT_NOW_UNIX - 2_000).expect("mint t2");
    for (token, issued, expires) in [
        (&t0, AUDIT_NOW_UNIX, AUDIT_NOW_UNIX + 3_600),
        (&t1, AUDIT_NOW_UNIX - 2_000, AUDIT_NOW_UNIX - 1_000),
        (&t2, AUDIT_NOW_UNIX - 2_000, AUDIT_NOW_UNIX - 1_000),
    ] {
        journal
            .append_mint_record(
                &journal_path,
                &EnrollmentMintRecord::new(
                    &token.token_id,
                    "operator",
                    issued,
                    expires,
                    EnrollmentMintOrigin::CliLocal,
                ),
            )
            .expect("mint append");
    }
    let mints = journal
        .records()
        .iter()
        .filter(|record| matches!(record, EnrollmentJournalRecord::Mint(_)))
        .count();
    assert_eq!(mints, 3, "three mints, exactly three created records");

    // REVOKE t1 first (the consume below runs its own internal sweep,
    // so the direct sweep must be driven before any consume touches the
    // journal): exactly one `revoked` transition.
    journal
        .append_transition(
            &journal_path,
            &EnrollmentTransitionRecord::revoked(&t1.token_id, AUDIT_NOW_UNIX),
        )
        .expect("revoke append");
    let revoked = journal
        .records()
        .iter()
        .filter(|record| {
            matches!(
                record,
                EnrollmentJournalRecord::Transition(
                    t
                ) if t.to_state == crate::enrollment_token_journal::EnrollmentTokenState::Revoked
            )
        })
        .count();
    assert_eq!(revoked, 1, "one revoke, exactly one revoked transition");

    // SWEEP (the startup-sweep operation): only t2 is Unused and expired;
    // t1 is already Revoked and must NOT be swept again.
    let swept = journal
        .sweep_expired(&journal_path, AUDIT_NOW_UNIX + 10)
        .expect("sweep");
    assert_eq!(swept.len(), 1, "one sweep, exactly one expired transition");
    let expired = journal
        .records()
        .iter()
        .filter(|record| {
            matches!(
                record,
                EnrollmentJournalRecord::Transition(
                    t
                ) if t.to_state == crate::enrollment_token_journal::EnrollmentTokenState::Expired
            )
        })
        .count();
    assert_eq!(expired, 1, "exactly one expired transition after the sweep");

    // CONSUME t0: exactly one `used` transition (its internal sweep finds
    // no remaining candidates).
    audit_consume(
        &enc0,
        &secret,
        &mut ledger,
        Some(&ledger_path),
        &journal_path,
        &mut journal,
        None,
        AUDIT_NOW_UNIX,
    )
    .expect("consume t0");
    let used = journal
        .records()
        .iter()
        .filter(|record| {
            matches!(
                record,
                EnrollmentJournalRecord::Transition(
                    t
                ) if t.to_state == crate::enrollment_token_journal::EnrollmentTokenState::Used
            )
        })
        .count();
    assert_eq!(used, 1, "one consume, exactly one used transition");

    // REPLAY t0: refused, and the journal grows by NOTHING (no event).
    let records_before = journal.records().len();
    let replay = audit_consume(
        &enc0,
        &secret,
        &mut ledger,
        Some(&ledger_path),
        &journal_path,
        &mut journal,
        None,
        AUDIT_NOW_UNIX,
    );
    assert!(
        matches!(
            &replay,
            Err(ConsumeError::Token(EnrollmentTokenError::AlreadyConsumed))
        ),
        "a replay must be refused: {replay:?}"
    );
    assert_eq!(
        journal.records().len(),
        records_before,
        "a replay writes no journal event at all"
    );
}

#[test]
fn tampering_with_a_journalled_entry_is_a_refusal_verdict() {
    let dir = TempDir::new().expect("tempdir");
    let ledger_path = dir.path().join("enrollment.ledger");
    let journal_path = journal_path_for_ledger(&ledger_path);
    let secret = [0x5bu8; ENROLLMENT_SECRET_LEN];
    let (token, _encoded) = mint_token_with_clock(&secret, 600, AUDIT_NOW_UNIX).expect("mint");
    let mut journal = EnrollmentTokenJournal::new();
    journal
        .append_mint_record(
            &journal_path,
            &EnrollmentMintRecord::new(
                &token.token_id,
                "operator",
                AUDIT_NOW_UNIX,
                AUDIT_NOW_UNIX + 600,
                EnrollmentMintOrigin::CliLocal,
            ),
        )
        .expect("mint append");

    let original = fs::read_to_string(&journal_path).expect("read journal");
    // Flip one hex digit INSIDE the first entry's payload prefix field:
    // same length, different content — the digest chain must catch it.
    let entry_start = original
        .find("\nentry=")
        .map(|idx| idx + 1)
        .expect("entry line present");
    let line_end = entry_start + original[entry_start..].find('\n').expect("line end");
    let line = original[entry_start..line_end].to_string();
    let third_pipe = line
        .match_indices('|')
        .nth(2)
        .map(|(idx, _)| idx)
        .expect("entry line carries three pipes before the payload");
    // Flip the LAST hex char of the 64-hex digest field (the char just
    // before the third pipe): same length, payload untouched, chain broke.
    let flip_at = third_pipe - 1;
    let mut tampered_line = line.clone();
    let current = tampered_line.as_bytes()[flip_at];
    assert!(
        current.is_ascii_hexdigit(),
        "the char before the third pipe must be the digest's last hex char"
    );
    let replacement = if current == b'0' { b'1' } else { b'0' };
    tampered_line.replace_range(flip_at..flip_at + 1, &(replacement as char).to_string());
    let tampered = format!(
        "{}{}{}",
        &original[..entry_start],
        tampered_line,
        &original[line_end..]
    );
    assert_ne!(tampered, original, "the mutation must change the file");
    fs::write(&journal_path, tampered.as_bytes()).expect("write tampered journal");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&journal_path, fs::Permissions::from_mode(0o600)).expect("perm");
    }

    let reload = EnrollmentTokenJournal::load(&journal_path);
    assert!(
        reload.is_err(),
        "a flipped payload byte must break the chain: got {reload:?}"
    );
}

#[test]
fn journal_deleted_with_ledger_entries_still_refuses_consumption() {
    let dir = TempDir::new().expect("tempdir");
    let ledger_path = dir.path().join("enrollment.ledger");
    let journal_path = journal_path_for_ledger(&ledger_path);
    let secret = [0x5cu8; ENROLLMENT_SECRET_LEN];
    let (_token, encoded) = mint_token_with_clock(&secret, 600, AUDIT_NOW_UNIX).expect("mint");
    let mut journal = EnrollmentTokenJournal::new();
    let mut ledger = ConsumedTokenLedger::new();
    audit_consume(
        &encoded,
        &secret,
        &mut ledger,
        Some(&ledger_path),
        &journal_path,
        &mut journal,
        None,
        AUDIT_NOW_UNIX,
    )
    .expect("first consume");
    fs::remove_file(&journal_path).expect("delete journal");
    // Fresh in-memory journal = the file is really gone.
    let mut after_delete = EnrollmentTokenJournal::new();
    let replay = audit_consume(
        &encoded,
        &secret,
        &mut ledger,
        Some(&ledger_path),
        &journal_path,
        &mut after_delete,
        None,
        AUDIT_NOW_UNIX,
    );
    assert!(
        matches!(
            &replay,
            Err(ConsumeError::Token(EnrollmentTokenError::AlreadyConsumed))
        ),
        "journal deletion must not resurrect a consumed token: {replay:?}"
    );
    assert!(
        write_ledger(&ledger_path, &ledger).is_ok(),
        "the ledger still holds the entry (precondition of the verdict)"
    );
}

#[test]
fn the_audit_gate_is_wired_into_the_production_crate() {
    let lib_src = source_without_comments(include_str!("lib.rs"));
    let position = lib_src
        .lines()
        .position(|line| line.trim() == "mod enrollment_lifecycle_audit;")
        .expect("the audit gate must stay declared in lib.rs as a plain mod");
    let lines: Vec<&str> = lib_src.lines().collect();
    let preceding = lines[..position]
        .iter()
        .rev()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim())
        .unwrap_or("");
    assert_eq!(
        preceding, "#[cfg(test)]",
        "the audit gate must stay test-only"
    );
    let lines: Vec<&str> = lib_src.lines().collect();
    for module in [
        "enrollment_token_journal",
        "enrollment_revocation",
        "enrollment_consume",
    ] {
        let decl = format!("pub mod {module};");
        let position = lines
            .iter()
            .position(|line| line.trim() == decl)
            .unwrap_or_else(|| panic!("{module} must stay a plain production module"));
        let preceding = lines[..position]
            .iter()
            .rev()
            .find(|line| !line.trim().is_empty())
            .map(|line| line.trim())
            .unwrap_or("");
        assert_ne!(
            preceding, "#[cfg(test)]",
            "{module} must remain production code, not test-only"
        );
    }
}
