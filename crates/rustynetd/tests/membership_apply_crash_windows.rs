// AQ-08 step 3 finish: test-only code is exempt from the crate-wide
// panic-family deny table (crates/rustynetd/Cargo.toml [lints.clippy]),
// the steps 1-2 pattern.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![forbid(unsafe_code)]
#![cfg(unix)]
//! N23 A5: deterministic crash windows of the daemon's membership-apply
//! persist order, over the PUBLIC API of rustynet-control. Replays the
//! sequence log-append -> snapshot -> watermark (F5) step by step and
//! checks what a restart's bootstrap replay derives. M6 pins the order in
//! the daemon source so a reorder fails here.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use rustynet_control::membership::{
    MEMBERSHIP_SCHEMA_VERSION, MembershipApprover, MembershipApproverRole,
    MembershipApproverStatus, MembershipError, MembershipNode, MembershipNodeStatus,
    MembershipOperation, MembershipReplayCache, MembershipState, MembershipUpdateRecord,
    MembershipWatermark, SignedMembershipUpdate, append_membership_log_entry, apply_signed_update,
    load_membership_log, load_membership_snapshot, load_membership_watermark,
    membership_watermark_is_replay, persist_membership_snapshot,
    persist_membership_snapshot_with_attestation, persist_membership_watermark, preview_next_state,
    replay_membership_snapshot_and_log, sign_update_record,
};
use rustynet_control::roles::RoleCapability;

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn approver(id: &str, key_byte: u8, role: MembershipApproverRole) -> MembershipApprover {
    let signing = SigningKey::from_bytes(&[key_byte; 32]);
    MembershipApprover {
        approver_id: id.to_owned(),
        approver_pubkey_hex: hex_encode(signing.verifying_key().as_bytes()),
        role,
        status: MembershipApproverStatus::Active,
        created_at_unix: 100,
    }
}

fn active_node(node_id: &str, pubkey_byte: u8) -> MembershipNode {
    MembershipNode {
        node_id: node_id.to_owned(),
        node_pubkey_hex: hex_encode(&[pubkey_byte; 32]),
        owner: "owner".to_owned(),
        status: MembershipNodeStatus::Active,
        roles: vec!["tag:servers".to_owned()],
        capabilities: vec![RoleCapability::Anchor],
        joined_at_unix: 100,
        updated_at_unix: 100,
    }
}

/// Fresh membership state at epoch 1 (helpers copied from the public-API
/// reference test signed_state_rollback_apply_layer.rs).
fn base_state() -> MembershipState {
    MembershipState {
        schema_version: MEMBERSHIP_SCHEMA_VERSION,
        network_id: "net-1".to_owned(),
        epoch: 1,
        nodes: vec![active_node("node-a", 9)],
        approver_set: vec![
            approver("owner-1", 1, MembershipApproverRole::Owner),
            approver("guardian-1", 2, MembershipApproverRole::Guardian),
            approver("guardian-2", 3, MembershipApproverRole::Guardian),
        ],
        quorum_threshold: 2,
        metadata_hash: None,
        tombstones: Vec::new(),
    }
}

/// Honest producer: preview, build the chained record, quorum-sign with
/// owner-1 + guardian-1 (copied from the reference test).
fn mint_update(
    state: &MembershipState,
    operation: MembershipOperation,
    target: &str,
    update_id: &str,
    created_at_unix: u64,
) -> SignedMembershipUpdate {
    let candidate =
        preview_next_state(state, &operation, created_at_unix).expect("honest mint previews");
    let record = MembershipUpdateRecord {
        network_id: state.network_id.clone(),
        update_id: update_id.to_owned(),
        operation,
        target: target.to_owned(),
        prev_state_root: state.state_root_hex().expect("state root computes"),
        new_state_root: candidate.state_root_hex().expect("candidate root computes"),
        epoch_prev: state.epoch,
        epoch_new: state.epoch + 1,
        created_at_unix,
        expires_at_unix: created_at_unix + 300,
        reason_code: "rollback-offline-test".to_owned(),
        policy_context: None,
    };
    let owner_key = SigningKey::from_bytes(&[1; 32]);
    let guardian_key = SigningKey::from_bytes(&[2; 32]);
    SignedMembershipUpdate {
        record: record.clone(),
        approver_signatures: vec![
            sign_update_record(&record, "owner-1", &owner_key).expect("owner signs"),
            sign_update_record(&record, "guardian-1", &guardian_key).expect("guardian signs"),
        ],
    }
}

/// Unique 0700 temp dir per test, removed on drop; snapshot/log/watermark
/// paths inside it.
struct Fixture {
    dir: PathBuf,
    snap: PathBuf,
    log: PathBuf,
    wm: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rn-mem-crash-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create fixture dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod dir");
        Self {
            snap: dir.join("membership.snapshot"),
            log: dir.join("membership.log"),
            wm: dir.join("membership.watermark"),
            dir,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write_file_0600(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write fixture file");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod file");
}

/// Persist the epoch-1 snapshot + watermark (no log: a fresh node has only
/// the snapshot, which bootstrap treats as an empty log).
fn seed_epoch1(fx: &Fixture) -> MembershipState {
    let state = base_state();
    persist_membership_snapshot(&fx.snap, &state).expect("persist epoch1 snapshot");
    let root = state.state_root_hex().expect("root");
    persist_membership_watermark(
        &fx.wm,
        &MembershipWatermark {
            epoch: 1,
            state_root: root,
        },
    )
    .expect("persist epoch1 watermark");
    state
}

/// The bootstrap derivation (load snapshot + log, replay, derive watermark)
/// from load_verified_membership, minus the refusal/persist side effects.
fn bootstrap_derive(fx: &Fixture, now: u64) -> (MembershipState, MembershipWatermark) {
    let snapshot = load_membership_snapshot(&fx.snap).expect("load snapshot");
    let entries = if fx.log.exists() {
        load_membership_log(&fx.log).expect("load log")
    } else {
        Vec::new()
    };
    let replayed = replay_membership_snapshot_and_log(&snapshot, &entries, now).expect("replay");
    let state_root = replayed.state_root_hex().expect("root");
    let watermark = MembershipWatermark {
        epoch: replayed.epoch,
        state_root,
    };
    (replayed, watermark)
}

fn add_node_b(state: &MembershipState) -> SignedMembershipUpdate {
    mint_update(
        state,
        MembershipOperation::AddNode(active_node("node-b", 12)),
        "node-b",
        "crash-apply-2",
        200,
    )
}

/// M0: full apply then restart derives the new state; not a replay.
// Mutation caught: a persist order that loses the update on restart.
#[test]
fn positive_control_full_apply_then_restart() {
    let fx = Fixture::new("m0");
    let state = seed_epoch1(&fx);
    let signed = add_node_b(&state);
    let mut cache = MembershipReplayCache::default();
    let next = apply_signed_update(&state, &signed, 200, &mut cache).expect("apply");
    append_membership_log_entry(&fx.log, &signed).expect("log append");
    persist_membership_snapshot_with_attestation(&fx.snap, &next, None).expect("snapshot persist");
    let root = next.state_root_hex().expect("root");
    let persisted = MembershipWatermark {
        epoch: next.epoch,
        state_root: root.clone(),
    };
    persist_membership_watermark(&fx.wm, &persisted).expect("watermark persist");
    let (replayed, derived) = bootstrap_derive(&fx, 250);
    assert_eq!(replayed.epoch, 2);
    assert_eq!(derived.state_root, signed.record.new_state_root);
    assert_eq!(derived.state_root, root);
    assert!(!membership_watermark_is_replay(&derived, &persisted));
}

/// M1: crash after log append, before snapshot. Replay reconstructs the new
/// state; the append left the snapshot bytes untouched.
// Mutation caught: append mutates the snapshot / replay ignores the log.
#[test]
fn crash_after_log_append_before_snapshot() {
    let fx = Fixture::new("m1");
    let state = seed_epoch1(&fx);
    let before = std::fs::read(&fx.snap).expect("snapshot bytes");
    let signed = add_node_b(&state);
    append_membership_log_entry(&fx.log, &signed).expect("log append");
    let after = std::fs::read(&fx.snap).expect("snapshot bytes");
    assert_eq!(before, after, "log append must not touch the snapshot");
    let (replayed, derived) = bootstrap_derive(&fx, 250);
    assert_eq!(replayed.epoch, 2);
    assert_eq!(derived.state_root, signed.record.new_state_root);
    let previous = load_membership_watermark(&fx.wm)
        .expect("load")
        .expect("exists");
    assert_eq!(previous.epoch, 1);
    assert!(!membership_watermark_is_replay(&derived, &previous));
}

/// M2: crash after snapshot, before watermark. The log entry is skipped
/// (epoch_prev < snapshot.epoch) so there is no double apply.
// Mutation caught: double-applying the log entry on the new snapshot.
#[test]
fn crash_after_snapshot_before_watermark() {
    let fx = Fixture::new("m2");
    let state = seed_epoch1(&fx);
    let signed = add_node_b(&state);
    let mut cache = MembershipReplayCache::default();
    let next = apply_signed_update(&state, &signed, 200, &mut cache).expect("apply");
    append_membership_log_entry(&fx.log, &signed).expect("log append");
    persist_membership_snapshot_with_attestation(&fx.snap, &next, None).expect("snapshot persist");
    let (replayed, derived) = bootstrap_derive(&fx, 250);
    assert_eq!(replayed.epoch, 2);
    assert_eq!(derived.state_root, signed.record.new_state_root);
    let previous = load_membership_watermark(&fx.wm)
        .expect("load")
        .expect("exists");
    assert_eq!(previous.epoch, 1);
    assert!(!membership_watermark_is_replay(&derived, &previous));
}

/// M3: the WRONG order (watermark first, then crash) bricks the node:
/// bootstrap derives epoch 1 against a persisted epoch 2 -> replay refusal.
// Mutation caught: pins WHY the order log -> snapshot -> watermark exists.
#[test]
fn reversed_order_would_brick_the_node() {
    let fx = Fixture::new("m3");
    let state = seed_epoch1(&fx);
    let signed = add_node_b(&state);
    let mut cache = MembershipReplayCache::default();
    let next = apply_signed_update(&state, &signed, 200, &mut cache).expect("apply");
    let root = next.state_root_hex().expect("root");
    persist_membership_watermark(
        &fx.wm,
        &MembershipWatermark {
            epoch: 2,
            state_root: root,
        },
    )
    .expect("watermark persist");
    let (replayed, derived) = bootstrap_derive(&fx, 250);
    assert_eq!(replayed.epoch, 1);
    let previous = load_membership_watermark(&fx.wm)
        .expect("load")
        .expect("exists");
    assert!(membership_watermark_is_replay(&derived, &previous));
}

/// M4: after a full apply, rolling snapshot+log back to epoch 1 is a replay
/// (epoch decreased); a different update at the same epoch is a fork replay.
// Mutation caught: accepting a rolled-back or forked state after commit.
#[test]
fn rollback_after_full_apply_is_refused() {
    let fx = Fixture::new("m4");
    let state = seed_epoch1(&fx);
    let snap1 = std::fs::read(&fx.snap).expect("epoch1 snapshot bytes");
    let signed = add_node_b(&state);
    let mut cache = MembershipReplayCache::default();
    let next = apply_signed_update(&state, &signed, 200, &mut cache).expect("apply");
    append_membership_log_entry(&fx.log, &signed).expect("log append");
    persist_membership_snapshot_with_attestation(&fx.snap, &next, None).expect("snapshot persist");
    let root2 = next.state_root_hex().expect("root");
    let persisted = MembershipWatermark {
        epoch: 2,
        state_root: root2.clone(),
    };
    persist_membership_watermark(&fx.wm, &persisted).expect("watermark persist");
    // Rollback: epoch-1 snapshot bytes, and the epoch-1 log (which was absent).
    write_file_0600(&fx.snap, &snap1);
    let _ = std::fs::remove_file(&fx.log);
    let (replayed, derived) = bootstrap_derive(&fx, 250);
    assert_eq!(replayed.epoch, 1);
    assert!(membership_watermark_is_replay(&derived, &persisted));
    // Fork: a different update at the same epoch -> same epoch, different root.
    let fork = mint_update(
        &state,
        MembershipOperation::AddNode(active_node("node-c", 13)),
        "node-c",
        "crash-fork-2",
        210,
    );
    assert_ne!(fork.record.new_state_root, root2);
    let forked = MembershipWatermark {
        epoch: 2,
        state_root: fork.record.new_state_root,
    };
    assert!(membership_watermark_is_replay(&forked, &persisted));
}

/// M5: torn files fail closed for the RIGHT reason (format/digest, not
/// permission): a stray temp is inert; a truncated snapshot and a
/// truncated/tampered log are rejected while intact same-mode copies load.
// Mutation caught: a loader that accepts torn trust state, or fails on mode.
#[test]
fn torn_files_fail_closed_for_the_right_reason() {
    let fx = Fixture::new("m5");
    let state = seed_epoch1(&fx);
    let signed = add_node_b(&state);
    let mut cache = MembershipReplayCache::default();
    let next = apply_signed_update(&state, &signed, 200, &mut cache).expect("apply");
    append_membership_log_entry(&fx.log, &signed).expect("log append");
    persist_membership_snapshot_with_attestation(&fx.snap, &next, None).expect("snapshot persist");
    // (a) a stray atomic-write temp next to the snapshot is inert.
    let stray = fx
        .snap
        .with_extension(format!("tmp.{}.{}", std::process::id(), 12345));
    write_file_0600(&stray, b"garbage temp");
    assert_eq!(
        load_membership_snapshot(&fx.snap)
            .expect("stray temp inert")
            .epoch,
        2
    );
    persist_membership_snapshot(&fx.snap, &next).expect("persist still succeeds");
    // (b) truncated snapshot rejected at format/digest; intact copy loads.
    let intact = std::fs::read(&fx.snap).expect("snapshot bytes");
    let trunc = fx.dir.join("truncated.snapshot");
    write_file_0600(&trunc, &intact[..intact.len() / 2]);
    let err = load_membership_snapshot(&trunc).expect_err("truncated snapshot must reject");
    assert!(
        matches!(
            err,
            MembershipError::InvalidFormat(_) | MembershipError::IntegrityMismatch
        ),
        "truncation must fail at format/digest, got {err:?}"
    );
    let intact_copy = fx.dir.join("intact.snapshot");
    write_file_0600(&intact_copy, &intact);
    assert_eq!(
        load_membership_snapshot(&intact_copy)
            .expect("intact same-mode loads")
            .epoch,
        2
    );
    // (c) truncated log and a flipped hash char rejected; intact log loads.
    let log_bytes = std::fs::read(&fx.log).expect("log bytes");
    let entries = load_membership_log(&fx.log).expect("intact log loads");
    let trunc_log = fx.dir.join("truncated.log");
    write_file_0600(&trunc_log, &log_bytes[..log_bytes.len() / 2]);
    assert!(
        load_membership_log(&trunc_log).is_err(),
        "truncated log must reject"
    );
    let log_text = String::from_utf8(log_bytes).expect("log utf8");
    let hash = entries[0].entry_hash.clone();
    let mut flipped = hash.clone();
    let first = flipped.remove(0);
    flipped.insert(0, if first == '0' { '1' } else { '0' });
    let tampered = log_text.replacen(hash.as_str(), &flipped, 1);
    let tampered_log = fx.dir.join("tampered.log");
    write_file_0600(&tampered_log, tampered.as_bytes());
    let err = load_membership_log(&tampered_log).expect_err("flipped hash must reject");
    assert!(
        matches!(err, MembershipError::IntegrityMismatch),
        "expected IntegrityMismatch, got {err:?}"
    );
}

// ----- N23 round 3: source-pin helpers (H0-H4) -----
// The stripper family below is copied VERBATIM from
// crates/rustynet-cli/src/bin/check_vendored_unsafe_counts.rs because a
// test file is a separate crate and cannot import a bin.

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Return the code text with every comment (line, doc, nested block) and
/// every literal (string, byte-string, char, byte-char, raw string of any
/// hash count, including the `b`/`c` prefixed forms) replaced by spaces -
/// newlines preserved so error messages keep real line numbers. A token
/// spanning stripped regions is impossible: stripping only ever inserts
/// whitespace. Mirrors the AQ-248/D1 literal stripping in
/// `ops_phase1.rs::strip_string_and_char_literal_contents` and adds
/// comment removal.
fn strip_comments_and_literal_contents(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        if c == '/' && chars.get(index + 1) == Some(&'/') {
            while index < chars.len() && chars[index] != '\n' {
                out.push(' ');
                index += 1;
            }
            continue;
        }
        if c == '/' && chars.get(index + 1) == Some(&'*') {
            push_block_comment(&chars, &mut index, &mut out);
            continue;
        }
        if c == '"' {
            push_escaped_literal(&chars, &mut index, &mut out, '"');
            continue;
        }
        if c == '\'' && is_char_literal_open(&chars, index) {
            push_escaped_literal(&chars, &mut index, &mut out, '\'');
            continue;
        }
        if c == 'r' && is_raw_string_open(&chars, index) {
            push_raw_string(&chars, &mut index, &mut out);
            continue;
        }
        out.push(c);
        index += 1;
    }
    out
}

/// Consume a nested block comment (`/* .. /* .. */ .. */`), blanking all
/// of it. If the comment is never closed the rest of the input is blanked
/// (degrade to more stripping, never less).
fn push_block_comment(chars: &[char], index: &mut usize, out: &mut String) {
    out.push(' ');
    out.push(' ');
    *index += 2;
    let mut depth = 1usize;
    while *index < chars.len() && depth > 0 {
        if chars[*index] == '/' && chars.get(*index + 1) == Some(&'*') {
            depth += 1;
            out.push(' ');
            out.push(' ');
            *index += 2;
        } else if chars[*index] == '*' && chars.get(*index + 1) == Some(&'/') {
            depth -= 1;
            out.push(' ');
            out.push(' ');
            *index += 2;
        } else {
            out.push(if chars[*index] == '\n' { '\n' } else { ' ' });
            *index += 1;
        }
    }
}

/// Consume a `"`- or `'`-delimited literal honoring `\` escapes, blanking
/// the whole thing including delimiters. Unterminated input degrades to
/// blanking the rest of the line (literals cannot span lines unescaped).
fn push_escaped_literal(chars: &[char], index: &mut usize, out: &mut String, close: char) {
    out.push(' ');
    *index += 1;
    while *index < chars.len() {
        let c = chars[*index];
        if c == '\\' {
            out.push(' ');
            if let Some(next) = chars.get(*index + 1) {
                out.push(if *next == '\n' { '\n' } else { ' ' });
                *index += 2;
            } else {
                *index += 1;
            }
            continue;
        }
        out.push(if c == '\n' { '\n' } else { ' ' });
        *index += 1;
        if c == close {
            return;
        }
    }
}

/// Consume a raw string `r"..."` / `r#"..."#` (any hash count), blanking
/// all of it; raw strings honor no escapes and may span lines, so only
/// newlines survive. If never closed the rest of the input is blanked.
fn push_raw_string(chars: &[char], index: &mut usize, out: &mut String) {
    let mut hashes = 0usize;
    let mut probe = *index + 1;
    while chars.get(probe) == Some(&'#') {
        hashes += 1;
        probe += 1;
    }
    // Blank `r` + hashes + opening quote.
    for _ in 0..=1 + hashes {
        out.push(' ');
    }
    *index = probe + 1;
    while *index < chars.len() {
        if chars[*index] == '"' {
            let mut seen = 0usize;
            while seen < hashes && chars.get(*index + 1 + seen) == Some(&'#') {
                seen += 1;
            }
            if seen == hashes {
                for _ in 0..=hashes {
                    out.push(' ');
                }
                *index += 1 + hashes;
                return;
            }
        }
        out.push(if chars[*index] == '\n' { '\n' } else { ' ' });
        *index += 1;
    }
}

/// True when the `'` at `quote` opens a char literal: either the escape
/// form `'\n'`, `'\u{...}'` (a closing quote exists before end of line,
/// backslash pairs skipped) or the plain one-char form `'x'`. Lifetime
/// apostrophes (`'a`, `'static`) have no same-line closing quote after
/// one character and are not char literals. Mirrors
/// `ops_phase1.rs::is_char_literal_open`.
fn is_char_literal_open(chars: &[char], quote: usize) -> bool {
    match chars.get(quote + 1) {
        Some('\\') => {
            let mut probe = quote + 2;
            while probe < chars.len() {
                if chars[probe] == '\\' {
                    probe += 2;
                    continue;
                }
                if chars[probe] == '\'' {
                    return true;
                }
                probe += 1;
            }
            false
        }
        Some(_) => chars.get(quote + 2) == Some(&'\''),
        None => false,
    }
}

/// True when the `r` at `index` opens a raw string literal (`r"`, `r#"`,
/// `r##"`, ...). The `r` must start a token: not preceded by an
/// identifier character, except the byte/C-string prefixes `br` and `cr`
/// whose own preceding character must also be a token boundary. Mirrors
/// `ops_phase1.rs::is_raw_string_open`.
fn is_raw_string_open(chars: &[char], index: usize) -> bool {
    if index > 0 {
        let prev = chars[index - 1];
        let in_identifier = is_word_char(prev);
        let prefix = (prev == 'b' || prev == 'c') && (index < 2 || !is_word_char(chars[index - 2]));
        if in_identifier && !prefix {
            return false;
        }
    }
    match chars.get(index + 1) {
        Some('"') => true,
        Some('#') => {
            let mut probe = index + 1;
            while chars.get(probe) == Some(&'#') {
                probe += 1;
            }
            probe > index + 1 && chars.get(probe) == Some(&'"')
        }
        _ => false,
    }
}

fn code_only(text: &str) -> String {
    strip_comments_and_literal_contents(text)
}

/// H1: remove ALL whitespace, then collapse every `,)` to `)` so rustfmt
/// wrapping and trailing commas do not matter.
fn compact(text: &str) -> String {
    let no_ws: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    no_ws.replace(",)", ")")
}

/// H2: the text from `header` (which must occur EXACTLY once) up to the
/// next `end_marker` after it. Panics if the header is not unique or the
/// end marker is absent (no fallback to the file end).
fn fn_slice<'a>(source: &'a str, header: &str, end_marker: &str) -> &'a str {
    assert_eq!(
        source.matches(header).count(),
        1,
        "header {header:?} must occur exactly once in the source"
    );
    let start = source.find(header).expect("header present");
    let rest = &source[start..];
    let end = rest.find(end_marker).unwrap_or_else(|| {
        panic!("end marker {end_marker:?} must follow {header:?} (no file-end fallback)")
    });
    &rest[..end]
}

/// H3: over CODE-ONLY text, every ordered call occurs exactly once and in
/// strictly increasing byte order; each top-level-checked call sits at
/// brace depth 1 (a direct statement of the fn body) and its statement
/// neither swallows the result (`let _`) nor drops the error (must end `?`).
fn call_problems(code: &str, ordered_calls: &[&str], top_level_checked: &[&str]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut offsets: Vec<Option<usize>> = Vec::new();
    for call in ordered_calls {
        let count = code.matches(call).count();
        if count != 1 {
            problems.push(format!("{call} occurs {count} times, expected exactly 1"));
        }
        offsets.push(code.find(call));
    }
    for (i, pair) in ordered_calls.windows(2).enumerate() {
        if let (Some(pa), Some(pb)) = (offsets[i], offsets[i + 1]) {
            if pa >= pb {
                problems.push(format!("{} must come before {}", pair[0], pair[1]));
            }
        }
    }
    for call in top_level_checked {
        let Some(pos) = code.find(call) else {
            problems.push(format!("{call} not found for the top-level check"));
            continue;
        };
        let depth = code[..pos].matches('{').count() - code[..pos].matches('}').count();
        if depth != 1 {
            problems.push(format!(
                "{call} is not a top-level statement of the fn body (inside an if/match/closure?)"
            ));
        }
        let stmt_start = code[..pos].rfind([';', '{', '}']).map_or(0, |idx| idx + 1);
        let mut paren = 0i32;
        let mut bracket = 0i32;
        let mut brace = 0i32;
        let mut stmt_end = None;
        for (offset, ch) in code[pos..].char_indices() {
            match ch {
                '(' => paren += 1,
                ')' => paren -= 1,
                '[' => bracket += 1,
                ']' => bracket -= 1,
                '{' => brace += 1,
                '}' => brace -= 1,
                ';' if paren == 0 && bracket == 0 && brace == 0 => {
                    stmt_end = Some(pos + offset);
                    break;
                }
                _ => {}
            }
        }
        let stmt_end = stmt_end.unwrap_or(code.len());
        let statement = code[stmt_start..stmt_end].trim();
        if statement.starts_with("let _") {
            problems.push(format!("{call} result is swallowed (let _ = ...)"));
        }
        if !statement.ends_with('?') {
            problems.push(format!(
                "{call} error is not propagated (statement does not end with ?)"
            ));
        }
    }
    problems
}

/// H4: `compact(code)` must contain every required fragment and none of
/// the forbidden ones (both compared after `compact`).
fn fragment_problems(code: &str, required: &[&str], forbidden: &[&str]) -> Vec<String> {
    let mut problems = Vec::new();
    let compacted = compact(code);
    for fragment in required {
        if !compacted.contains(compact(fragment).as_str()) {
            problems.push(format!("required fragment missing: {fragment}"));
        }
    }
    for fragment in forbidden {
        if compacted.contains(compact(fragment).as_str()) {
            problems.push(format!("forbidden fragment present: {fragment}"));
        }
    }
    problems
}

/// M6: pin the daemon's persist order in source: load -> replay -> apply
/// gate -> log -> snapshot -> watermark, the last three top-level and
/// error-propagating. Unreadable/missing => FAIL.
// Mutation caught: someone reorders the persist calls, swallows a persist
// error (let _ =), or hides a persist inside an if/match/closure.
#[test]
fn daemon_persist_order_source_pin() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/daemon.rs");
    let source = std::fs::read_to_string(path).unwrap_or_else(|err| panic!("read {path}: {err}"));
    let body = fn_slice(&source, "fn handle_membership_apply(", "\n    fn ");
    let code = code_only(body);
    let problems = call_problems(
        &code,
        &[
            "load_membership_snapshot(",
            "load_membership_log(",
            "replay_membership_snapshot_and_log(",
            "apply_signed_update(",
            "append_membership_log_entry(",
            "persist_membership_snapshot_with_attestation(",
            "persist_membership_watermark(",
        ],
        &[
            "append_membership_log_entry(",
            "persist_membership_snapshot_with_attestation(",
            "persist_membership_watermark(",
        ],
    );
    assert!(
        problems.is_empty(),
        "{problems:#?} - if the code moved into a helper, extend the pin to the helper, never delete it"
    );
}

/// M6b: pin the daemon's persist INPUTS (epoch, clock, roots, exact call
/// shapes) so a wrong value cannot slip past the order pin.
// Mutation caught: the watermark persisted with state.epoch instead of
// next.epoch, the apply gate called with a wrong clock, or a wrong root.
#[test]
fn daemon_persist_inputs_source_pin() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/daemon.rs");
    let source = std::fs::read_to_string(path).unwrap_or_else(|err| panic!("read {path}: {err}"));
    let body = fn_slice(&source, "fn handle_membership_apply(", "\n    fn ");
    let code = code_only(body);
    let problems = fragment_problems(
        &code,
        &[
            "epoch: next.epoch",
            "state_root: new_state_root",
            "apply_signed_update(&state, &signed, now_unix, &mut replay_cache)",
            "let now_unix = unix_now();",
            "persist_membership_watermark(&self.membership_watermark_path, &watermark)",
            "replay_membership_snapshot_and_log(&snapshot, &entries, now_unix)",
        ],
        &["epoch: state.epoch"],
    );
    assert!(
        problems.is_empty(),
        "{problems:#?} - if the code moved into a helper, extend the pin to the helper, never delete it"
    );
}

/// M6c: pin the bootstrap refusal order in load_verified_membership:
/// load -> replay -> derive -> refuse on replay -> persist the watermark.
// Mutation caught: log replay skipped, the replay refusal dropped or moved
// after the persist, or the watermark derived from the wrong epoch.
#[test]
fn daemon_bootstrap_refusal_order_source_pin() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/daemon.rs");
    let source = std::fs::read_to_string(path).unwrap_or_else(|err| panic!("read {path}: {err}"));
    let body = fn_slice(&source, "fn load_verified_membership(", "\n    fn ");
    let code = code_only(body);
    let mut problems = call_problems(
        &code,
        &[
            "load_membership_snapshot(",
            "load_membership_log(",
            "replay_membership_snapshot_and_log(",
            "load_membership_watermark(",
            "membership_watermark_is_replay(",
            "MembershipBootstrapError::WatermarkReplay",
            "persist_membership_watermark(",
        ],
        &["persist_membership_watermark("],
    );
    problems.extend(fragment_problems(
        &code,
        &[
            "epoch: replayed.epoch",
            "membership_watermark_is_replay(&watermark, &previous)",
            "return Err(MembershipBootstrapError::WatermarkReplay)",
            "replay_membership_snapshot_and_log(&snapshot, &entries, unix_now())",
        ],
        &[],
    ));
    assert!(
        problems.is_empty(),
        "{problems:#?} - if the code moved into a helper, extend the pin to the helper, never delete it"
    );
}

/// The pins must prove they can fire: a clean synthetic fn yields no
/// problems (and a comment/string mentioning a call must NOT count), while
/// each planted defect yields at least one problem naming it.
// Mutation caught: pins that cannot fire, and a stripper that lets a
// comment or a string literal count as a call.
#[test]
fn source_pin_helpers_fire_on_planted_defects() {
    let ordered = ["first_call(", "second_call("];
    let clean = "fn f() {\n    // first_call( in a comment\n    let s = \"first_call( in a string\";\n    first_call(&a).map_err(|e| e)?;\n    second_call(&b)?;\n}\n";
    let problems = call_problems(
        &code_only(clean),
        &ordered,
        &["first_call(", "second_call("],
    );
    assert!(
        problems.is_empty(),
        "clean text must yield no problems: {problems:#?}"
    );

    let reordered = "fn f() {\n    second_call(&b)?;\n    first_call(&a).map_err(|e| e)?;\n}\n";
    let problems = call_problems(&code_only(reordered), &ordered, &[]);
    assert!(
        problems.iter().any(|p| p.contains("must come before")),
        "{problems:#?}"
    );

    let swallowed =
        "fn f() {\n    first_call(&a).map_err(|e| e)?;\n    let _ = second_call(&b);\n}\n";
    let problems = call_problems(&code_only(swallowed), &ordered, &["second_call("]);
    assert!(
        problems.iter().any(|p| p.contains("swallowed")),
        "{problems:#?}"
    );

    let hidden =
        "fn f() {\n    first_call(&a).map_err(|e| e)?;\n    if flag { second_call(&b)?; }\n}\n";
    let problems = call_problems(&code_only(hidden), &ordered, &["second_call("]);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("not a top-level statement")),
        "{problems:#?}"
    );

    let oked = "fn f() {\n    first_call(&a).map_err(|e| e)?;\n    second_call(&b).ok();\n}\n";
    let problems = call_problems(&code_only(oked), &ordered, &["second_call("]);
    assert!(
        problems.iter().any(|p| p.contains("not propagated")),
        "{problems:#?}"
    );

    let twice = "fn f() {\n    first_call(&a).map_err(|e| e)?;\n    second_call(&b)?;\n    second_call(&c)?;\n}\n";
    let problems = call_problems(&code_only(twice), &ordered, &[]);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("second_call(") && p.contains("2 times")),
        "{problems:#?}"
    );

    let problems = fragment_problems(&code_only(clean), &["third_call(&c)"], &[]);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("required fragment missing")),
        "{problems:#?}"
    );

    let problems = fragment_problems(&code_only(clean), &[], &["first_call(&a)"]);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("forbidden fragment present")),
        "{problems:#?}"
    );
}
