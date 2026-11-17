#![forbid(unsafe_code)]

//! D2.7 — Enrollment-token consume + gossip-peer registration.
//!
//! The CLI verb `rustynet enrollment consume` and the matching IPC
//! verb both land here. The orchestrator wraps three previously
//! separate primitives:
//!
//! 1. `enrollment_token::verify_and_consume_token` — validates the
//!    HMAC tag, expiry window, and single-use ledger entry.
//! 2. `enrollment_token::write_ledger` — atomically persists the
//!    updated ledger so the single-use semantic survives a daemon
//!    restart even if the next step fails.
//! 3. `gossip_runtime::GossipNode::register_peer` — adds the
//!    enrollee's verifying key + push address to the local gossip
//!    routing table so the next mint reaches them.
//!
//! Ordering matters. The ledger write happens BEFORE the peer
//! registration: if the ledger spool fails we never advance the
//! in-memory `seen` state, so a retry with the same token will
//! succeed at the token layer (idempotent) but a successful peer
//! registration without a durable ledger entry would let a
//! crash-restarted daemon redeem the same token twice. We fail
//! closed on watermark write failure.
//!
//! Security framing:
//!
//! * The HMAC tag is the bearer credential; verifying it is enough
//!   to authenticate the token bearer. We do NOT additionally trust
//!   the enrollee-supplied verifying key — that key is taken at face
//!   value and merely binds an identity to the consumed token. If
//!   the enrollee later misbehaves the operator must rotate them out
//!   via the membership-revoke path.
//! * The push-address is validated for scope (Global / Private) the
//!   same way the gossip layer validates inbound candidates, so an
//!   operator who pastes a loopback address in a hostile context
//!   cannot redirect gossip pushes at local services.
//! * No information about a rejected token (which check failed, how
//!   far past expiry, etc.) is returned to non-operator callers —
//!   the IPC handler maps every `EnrollmentTokenError` to a fixed
//!   vocabulary so a timing/oracle attacker cannot extract bits
//!   about the secret.

use std::net::SocketAddr;
use std::path::Path;

use ed25519_dalek::VerifyingKey;

use crate::dataplane_candidates::{AddressScope, classify_ip};
use crate::enrollment_revocation::EnrollmentTokenRevocationSet;
use crate::enrollment_token::{
    ConsumedTokenLedger, ENROLLMENT_SECRET_LEN, EnrollmentSpoolError, EnrollmentToken,
    EnrollmentTokenError, decode_token, inspect_token_with_now, verify_and_consume_token,
    verify_and_consume_token_with_now, verify_and_consume_token_with_now_and_revocation,
    write_ledger,
};
use crate::enrollment_token_journal::{
    EnrollmentJournalWitness, EnrollmentOutcomeClass, EnrollmentTokenJournal,
};
use crate::gossip_runtime::GossipNode;

/// One-shot result of a successful consume.
#[derive(Debug, Clone)]
pub struct ConsumeOutcome {
    pub token_id: [u8; 16],
    pub enrollee_node_id: [u8; 32],
    pub enrollee_push_addr: SocketAddr,
    /// Unix-seconds expiry of the token that was just consumed.
    /// Surfaced so the operator-facing CLI can report it.
    pub token_expires_at_unix: u64,
}

/// Errors surfaced by [`consume_and_register_peer`]. Distinct from
/// `EnrollmentTokenError` so the caller can distinguish a
/// post-consume registration failure (e.g. bad push address scope)
/// from a token-layer reject.
#[derive(Debug)]
pub enum ConsumeError {
    /// Token-layer reject: bad tag, expired, replay, etc.
    Token(EnrollmentTokenError),
    /// Ledger spool write failed. Fail-closed: we abort the consume
    /// and do NOT register the peer.
    LedgerWriteFailed(EnrollmentSpoolError),
    /// The enrollee-supplied push address is not in a scope we'd
    /// willingly send gossip pushes to. Rejected to stop a hostile
    /// or misconfigured operator from redirecting gossip pushes at
    /// local services or multicast groups.
    UnreachablePushAddress(String),
    /// Journal (S1) spool append failed. Fail-closed: the consume
    /// aborts before the ledger write so audit-first ordering holds.
    JournalWriteFailed(EnrollmentSpoolError),
}

impl std::fmt::Display for ConsumeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConsumeError::Token(err) => write!(f, "enrollment token rejected: {err}"),
            ConsumeError::LedgerWriteFailed(err) => {
                write!(f, "enrollment ledger persistence failed: {err}")
            }
            ConsumeError::UnreachablePushAddress(addr) => {
                write!(f, "enrollment push address has non-routable scope: {addr}")
            }
            ConsumeError::JournalWriteFailed(err) => {
                write!(f, "enrollment journal persistence failed: {err}")
            }
        }
    }
}

/// Fixed IPC error vocabulary for the daemon consume handler. The
/// output SET must never change: three strings, no new oracle.
pub fn enrollment_consume_error_message(err: &ConsumeError) -> &'static str {
    match err {
        ConsumeError::Token(_) => "enrollment token rejected",
        ConsumeError::LedgerWriteFailed(_) | ConsumeError::JournalWriteFailed(_) => {
            "enrollment ledger persistence failed"
        }
        ConsumeError::UnreachablePushAddress(_) => "enrollment push address scope rejected",
    }
}

impl std::error::Error for ConsumeError {}

/// Policy for the enrollee-supplied push address.
///
/// `Strict` (production default) refuses anything outside the
/// Global / Private scope set — exactly the same scope filter the
/// gossip layer applies to inbound candidates.
///
/// `AllowLoopback` is for tests that bind all peers to 127.0.0.1
/// loopback sockets. The production CLI never sets it; the IPC
/// handler never sets it; only `#[cfg(test)]` paths do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushAddressPolicy {
    Strict,
    #[cfg_attr(not(test), allow(dead_code))]
    AllowLoopback,
}

/// Consume a token presented by `enrollee_pubkey` and register
/// the enrollee in `gossip_node`. The ledger is persisted to disk
/// (if `ledger_path` is set) before the peer is registered, so a
/// crash between the two steps leaves the on-disk state durable.
///
/// Pre-condition under `PushAddressPolicy::Strict`: the supplied
/// `enrollee_push_addr` MUST be a gossip-worthy scope (Global or
/// Private). Loopback, link-local, multicast, broadcast, and
/// unspecified addresses are rejected.
///
/// Test paths can pass `ledger_path = None` to skip the spool I/O.
#[allow(clippy::too_many_arguments)]
pub fn consume_and_register_peer(
    encoded_token: &str,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ledger: &mut ConsumedTokenLedger,
    ledger_path: Option<&Path>,
    enrollee_pubkey: VerifyingKey,
    enrollee_push_addr: SocketAddr,
    gossip_node: &mut GossipNode,
    policy: PushAddressPolicy,
) -> Result<ConsumeOutcome, ConsumeError> {
    enforce_push_address_policy(enrollee_push_addr, policy)?;
    let token: EnrollmentToken =
        verify_and_consume_token(encoded_token, secret, ledger).map_err(ConsumeError::Token)?;
    finalise_consume(
        token,
        ledger,
        ledger_path,
        enrollee_pubkey,
        enrollee_push_addr,
        gossip_node,
    )
}

/// Test-friendly variant taking an explicit clock. Mirrors
/// [`crate::enrollment_token::verify_and_consume_token_with_now`].
#[allow(clippy::too_many_arguments)]
pub fn consume_and_register_peer_with_now(
    encoded_token: &str,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ledger: &mut ConsumedTokenLedger,
    ledger_path: Option<&Path>,
    enrollee_pubkey: VerifyingKey,
    enrollee_push_addr: SocketAddr,
    gossip_node: &mut GossipNode,
    policy: PushAddressPolicy,
    now_unix: u64,
) -> Result<ConsumeOutcome, ConsumeError> {
    enforce_push_address_policy(enrollee_push_addr, policy)?;
    let token: EnrollmentToken =
        verify_and_consume_token_with_now(encoded_token, secret, ledger, now_unix)
            .map_err(ConsumeError::Token)?;
    finalise_consume(
        token,
        ledger,
        ledger_path,
        enrollee_pubkey,
        enrollee_push_addr,
        gossip_node,
    )
}

/// Authenticated-token probe for the bounded-event rule. A token is
/// "authenticated" when its HMAC tag verifies under this daemon's
/// secret (decode + tag pass); expiry/future drift still counts,
/// because the bearer possesses a token this daemon really minted.
/// Garbage bytes and foreign-daemon tokens are NEVER authenticated and
/// never generate journal events.
fn token_is_authenticated(
    encoded_token: &str,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ledger_probe: &ConsumedTokenLedger,
    now_unix: u64,
) -> bool {
    match inspect_token_with_now(encoded_token, secret, ledger_probe, now_unix) {
        Ok(_) => true,
        Err(EnrollmentTokenError::Malformed(_) | EnrollmentTokenError::TagMismatch) => false,
        // tag verified; only clock-shaped refusals remain
        Err(EnrollmentTokenError::Expired { .. } | EnrollmentTokenError::IssuedInFuture { .. }) => {
            true
        }
        Err(
            EnrollmentTokenError::TtlOutOfRange { .. }
            | EnrollmentTokenError::TimestampUnavailable
            | EnrollmentTokenError::RngUnavailable
            | EnrollmentTokenError::AlreadyConsumed
            | EnrollmentTokenError::Revoked,
        ) => false,
    }
}

/// Append one bounded rejected-event marker unless this (token,
/// outcome class) pair already has one. Any append failure is
/// fail-closed (`JournalWriteFailed`).
fn record_bounded_rejection(
    journal: &mut EnrollmentTokenJournal,
    journal_path: &Path,
    token_id: &[u8; 16],
    now_unix: u64,
    class: EnrollmentOutcomeClass,
) -> Result<(), ConsumeError> {
    if journal.has_rejected_event_for_token(token_id, class) {
        return Ok(());
    }
    let marker = crate::enrollment_token_journal::EnrollmentTransitionRecord::rejected(
        token_id, now_unix, class,
    );
    journal
        .append_transition(journal_path, &marker)
        .map_err(ConsumeError::JournalWriteFailed)
}

/// Store-aware consume (AMENDMENTS 1/3/6): the caller (daemon handler)
/// holds the RSA-0023 ledger lock and has loaded S2 (revocation set),
/// S1 (journal) and the consumed ledger, any failure of which already
/// refused. Ordering inside this function:
///
/// 1. push-address policy (bounded `push_scope_rejected` event on
///    authenticated tokens only),
/// 2. expiry sweep of the journal (fail closed),
/// 3. journal second witness for used/revoked (AMENDMENTS 3), for
///    tag-verified tokens only (review fix F2a; keyed on the id
///    digest, never the display prefix),
/// 4. token verify with the revocation set (typed `Revoked`),
/// 5. AUDIT-FIRST: append the `used` transition BEFORE the ledger
///    write; an append failure persists nothing (fail closed),
/// 6. ledger write; a failure burns the token (the journal already
///    says `used`, so replays refuse) and records one bounded
///    `ledger_persistence_failed` event,
/// 7. gossip peer registration.
#[allow(clippy::too_many_arguments)]
pub fn consume_and_register_peer_with_stores(
    encoded_token: &str,
    secret: &[u8; ENROLLMENT_SECRET_LEN],
    ledger: &mut ConsumedTokenLedger,
    ledger_path: Option<&Path>,
    journal_path: &Path,
    journal: &mut EnrollmentTokenJournal,
    revocation: Option<&EnrollmentTokenRevocationSet>,
    enrollee_pubkey: VerifyingKey,
    enrollee_push_addr: SocketAddr,
    gossip_node: &mut GossipNode,
    policy: PushAddressPolicy,
    now_unix: u64,
) -> Result<ConsumeOutcome, ConsumeError> {
    let authenticated = token_is_authenticated(encoded_token, secret, ledger, now_unix);

    if let Err(policy_err) = enforce_push_address_policy(enrollee_push_addr, policy) {
        if authenticated {
            if let Ok(token) = decode_token(encoded_token) {
                record_bounded_rejection(
                    journal,
                    journal_path,
                    &token.token_id,
                    now_unix,
                    EnrollmentOutcomeClass::PushScopeRejected,
                )?;
            }
        }
        return Err(policy_err);
    }

    journal
        .sweep_expired(journal_path, now_unix)
        .map_err(ConsumeError::JournalWriteFailed)?;

    let token = decode_token(encoded_token).map_err(ConsumeError::Token)?;

    // Journal second witness (AMENDMENTS 3): a crash between the
    // journal append and the ledger write (or a revoke that reached
    // S1 but not S2) must still refuse here. Consulted ONLY for
    // tag-verified tokens (review fix F2a): a garbage or tag-mismatch
    // token must fail as a generic token rejection at verify below
    // and must never learn anything from — or be refused by — the
    // journal. Matching is keyed on the full id's `id_digest`.
    if authenticated {
        match journal.witness_for_token(&token.token_id) {
            EnrollmentJournalWitness::Used => {
                // Replay of an already-consumed token: counters only,
                // NEVER a second journal event.
                return Err(ConsumeError::Token(EnrollmentTokenError::AlreadyConsumed));
            }
            EnrollmentJournalWitness::Revoked => {
                record_bounded_rejection(
                    journal,
                    journal_path,
                    &token.token_id,
                    now_unix,
                    EnrollmentOutcomeClass::Revoked,
                )?;
                return Err(ConsumeError::Token(EnrollmentTokenError::Revoked));
            }
            EnrollmentJournalWitness::Unused | EnrollmentJournalWitness::Expired => {}
        }
    }

    if let Err(err) = verify_and_consume_token_with_now_and_revocation(
        encoded_token,
        secret,
        ledger,
        revocation,
        now_unix,
    ) {
        if matches!(err, EnrollmentTokenError::Revoked) && authenticated {
            record_bounded_rejection(
                journal,
                journal_path,
                &token.token_id,
                now_unix,
                EnrollmentOutcomeClass::Revoked,
            )?;
        }
        return Err(ConsumeError::Token(err));
    }

    // AUDIT-FIRST: the used transition is durable BEFORE the ledger
    // write. If this append fails the token is untouched (nothing
    // persisted) and the consume refuses.
    let used = crate::enrollment_token_journal::EnrollmentTransitionRecord::used(
        &token.token_id,
        now_unix,
    );
    journal
        .append_transition(journal_path, &used)
        .map_err(ConsumeError::JournalWriteFailed)?;

    // Ledger write (step 7). A failure AFTER the append burns the
    // token: the journal already proves `used`, so every replay is
    // refused by the witness.
    if let Some(path) = ledger_path {
        if let Err(err) = write_ledger(path, ledger) {
            if authenticated {
                // The rejection marker is best-effort inside a path
                // that already refuses, but the previous silent
                // `let _` hid whether the audit trail got it (review
                // fix L2): one fixed-string warning — no token data,
                // no path — and the SAME refusal is still returned.
                match record_bounded_rejection(
                    journal,
                    journal_path,
                    &token.token_id,
                    now_unix,
                    EnrollmentOutcomeClass::LedgerPersistenceFailed,
                ) {
                    Ok(()) => {}
                    Err(_) => log::warn!(
                        "enrollment consume: the bounded rejection event could not be recorded after a ledger write failure"
                    ),
                }
            }
            return Err(ConsumeError::LedgerWriteFailed(err));
        }
    }

    finalise_consume(
        token,
        ledger,
        None,
        enrollee_pubkey,
        enrollee_push_addr,
        gossip_node,
    )
}

fn enforce_push_address_policy(
    addr: SocketAddr,
    policy: PushAddressPolicy,
) -> Result<(), ConsumeError> {
    let scope = classify_ip(addr.ip());
    let gossip_worthy = matches!(scope, AddressScope::Global | AddressScope::Private);
    let allowed = match policy {
        PushAddressPolicy::Strict => gossip_worthy,
        PushAddressPolicy::AllowLoopback => {
            gossip_worthy || matches!(scope, AddressScope::Loopback)
        }
    };
    if !allowed {
        return Err(ConsumeError::UnreachablePushAddress(format!(
            "{addr} (scope: {scope:?})"
        )));
    }
    Ok(())
}

fn finalise_consume(
    token: EnrollmentToken,
    ledger: &mut ConsumedTokenLedger,
    ledger_path: Option<&Path>,
    enrollee_pubkey: VerifyingKey,
    enrollee_push_addr: SocketAddr,
    gossip_node: &mut GossipNode,
) -> Result<ConsumeOutcome, ConsumeError> {
    // Persist the ledger BEFORE registering the peer. If the spool
    // write fails we report the failure so the operator can fix
    // the spool and retry; a daemon restart at that point would
    // reload the on-disk ledger (which does NOT yet contain the
    // just-consumed id), allowing the same token to be re-redeemed
    // once durable storage is healthy. That is the desired fail-
    // closed-on-the-side-of-the-operator behaviour.
    if let Some(path) = ledger_path {
        write_ledger(path, ledger).map_err(ConsumeError::LedgerWriteFailed)?;
    }
    let enrollee_node_id = enrollee_pubkey.to_bytes();
    gossip_node.register_peer(enrollee_node_id, enrollee_pubkey, enrollee_push_addr);
    Ok(ConsumeOutcome {
        token_id: token.token_id,
        enrollee_node_id,
        enrollee_push_addr,
        token_expires_at_unix: token.expires_at_unix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment_token::{ENROLLMENT_SECRET_LEN, mint_token_with_clock};
    // Used only by the `#[cfg(unix)]` transport-backed test below (gossip
    // transport is unix-only — Track Beta); gate it or it is unused on Windows.
    #[cfg(unix)]
    use crate::gossip_transport::GossipTransport;
    use ed25519_dalek::SigningKey;
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;

    fn make_gossip_node(byte: u8) -> GossipNode {
        let signing_key = SigningKey::from_bytes(&[byte; 32]);
        let mut node = GossipNode::new(signing_key, None).expect("ctor");
        // I2: mint and inbound accept both require a verified
        // membership epoch (fail closed without one); any fixed value
        // shared by both ends keeps this test about enrollment, not
        // the epoch window.
        node.set_local_membership_epoch(1);
        node
    }

    #[cfg(unix)] // only the unix-only GossipTransport test below binds a loopback addr
    fn loopback_bind() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    #[test]
    fn consume_registers_peer_and_persists_ledger() {
        let secret = [0xa5u8; ENROLLMENT_SECRET_LEN];
        let mut ledger = ConsumedTokenLedger::new();
        let dir = TempDir::new().expect("tempdir");
        let ledger_path = dir.path().join("enrollment.ledger");
        let (_, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut gossip_node = make_gossip_node(0xb1);
        let enrollee_key = SigningKey::from_bytes(&[0xc2u8; 32]);
        let enrollee_pubkey = enrollee_key.verifying_key();
        let push_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)), 51821);

        let outcome = consume_and_register_peer_with_now(
            &encoded,
            &secret,
            &mut ledger,
            Some(&ledger_path),
            enrollee_pubkey,
            push_addr,
            &mut gossip_node,
            PushAddressPolicy::Strict,
            1_700_000_300,
        )
        .expect("consume succeeds");
        assert_eq!(outcome.enrollee_push_addr, push_addr);
        assert_eq!(outcome.enrollee_node_id, enrollee_pubkey.to_bytes());
        assert!(ledger.was_consumed(&outcome.token_id));
        assert!(gossip_node.peers.contains_key(&outcome.enrollee_node_id));
        // Ledger file must exist and round-trip the entry.
        let reloaded = crate::enrollment_token::load_ledger(&ledger_path).expect("reload");
        assert!(reloaded.was_consumed(&outcome.token_id));
    }

    #[test]
    fn consume_refuses_loopback_push_address_under_strict_policy() {
        let secret = [0xa6u8; ENROLLMENT_SECRET_LEN];
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut gossip_node = make_gossip_node(0xb2);
        let enrollee_pubkey = SigningKey::from_bytes(&[0xc3u8; 32]).verifying_key();
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 51821);

        let err = consume_and_register_peer_with_now(
            &encoded,
            &secret,
            &mut ledger,
            None,
            enrollee_pubkey,
            loopback,
            &mut gossip_node,
            PushAddressPolicy::Strict,
            1_700_000_300,
        )
        .expect_err("loopback push address must reject under Strict policy");
        assert!(matches!(err, ConsumeError::UnreachablePushAddress(_)));
        // Important: the token MUST NOT have been consumed.
        assert_eq!(
            ledger.consumed_count(),
            0,
            "rejected push-address must leave the token intact"
        );
    }

    #[test]
    fn replay_after_consume_returns_already_consumed() {
        let secret = [0xa7u8; ENROLLMENT_SECRET_LEN];
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut gossip_node = make_gossip_node(0xb3);
        let enrollee_pubkey = SigningKey::from_bytes(&[0xc4u8; 32]).verifying_key();
        let push_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 51821);

        consume_and_register_peer_with_now(
            &encoded,
            &secret,
            &mut ledger,
            None,
            enrollee_pubkey,
            push_addr,
            &mut gossip_node,
            PushAddressPolicy::Strict,
            1_700_000_300,
        )
        .expect("first consume succeeds");
        let err = consume_and_register_peer_with_now(
            &encoded,
            &secret,
            &mut ledger,
            None,
            enrollee_pubkey,
            push_addr,
            &mut gossip_node,
            PushAddressPolicy::Strict,
            1_700_000_350,
        )
        .expect_err("replay must fail");
        match err {
            ConsumeError::Token(EnrollmentTokenError::AlreadyConsumed) => {}
            other => panic!("expected AlreadyConsumed, got {other:?}"),
        }
    }

    #[test]
    fn tampered_token_does_not_register_peer() {
        let issuer = [0xa8u8; ENROLLMENT_SECRET_LEN];
        let attacker = [0xb9u8; ENROLLMENT_SECRET_LEN];
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) = mint_token_with_clock(&issuer, 600, 1_700_000_000).expect("mint");
        let mut gossip_node = make_gossip_node(0xb4);
        let enrollee_pubkey = SigningKey::from_bytes(&[0xc5u8; 32]).verifying_key();
        let push_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6)), 51821);
        let err = consume_and_register_peer_with_now(
            &encoded,
            &attacker,
            &mut ledger,
            None,
            enrollee_pubkey,
            push_addr,
            &mut gossip_node,
            PushAddressPolicy::Strict,
            1_700_000_300,
        )
        .expect_err("wrong secret must reject");
        assert!(matches!(
            err,
            ConsumeError::Token(EnrollmentTokenError::TagMismatch)
        ));
        assert!(
            gossip_node.peers.is_empty(),
            "tampered token must NOT register peer"
        );
    }

    #[cfg(unix)] // builds the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn after_consume_a_minted_bundle_reaches_the_enrollee() {
        // End-to-end smoke test that mirrors what the D2.7 integration
        // test exercises at the test-binary layer: after consume the
        // existing peer's next mint must reach the enrollee.
        let secret = [0xaau8; ENROLLMENT_SECRET_LEN];
        let mut ledger = ConsumedTokenLedger::new();
        let (_, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut existing = make_gossip_node(0xbb);
        let mut enrollee = make_gossip_node(0xcc);
        let existing_transport =
            GossipTransport::bind(loopback_bind()).expect("existing transport");
        let enrollee_transport =
            GossipTransport::bind(loopback_bind()).expect("enrollee transport");
        let enrollee_addr = enrollee_transport.local_addr().expect("enrollee addr");
        // The enrollee must already know the existing peer's
        // verifying key (out-of-band trust bootstrap).
        let existing_pubkey = SigningKey::from_bytes(&[0xbbu8; 32]).verifying_key();
        let existing_id = existing.local_node_id;
        let enrollee_pubkey = SigningKey::from_bytes(&[0xccu8; 32]).verifying_key();
        let existing_addr = existing_transport.local_addr().expect("existing addr");
        enrollee.register_peer(existing_id, existing_pubkey, existing_addr);

        consume_and_register_peer_with_now(
            &encoded,
            &secret,
            &mut ledger,
            None,
            enrollee_pubkey,
            enrollee_addr,
            &mut existing,
            // Loopback addresses are allowed only in tests — the
            // production CLI / IPC handler hard-codes `Strict`.
            PushAddressPolicy::AllowLoopback,
            1_700_000_100,
        )
        .expect("consume succeeds");

        // Existing peer mints a bundle; it should reach the
        // enrollee because consume_and_register_peer_with_now just
        // put the enrollee in `existing.peers`.
        let mut candidates = crate::dataplane_candidates::CandidateSet::default();
        candidates
            .v4_host
            .push(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        existing
            .maybe_mint_and_broadcast(
                std::time::Instant::now(),
                1_700_000_100,
                candidates,
                &existing_transport,
            )
            .expect("mint ok")
            .expect("emit");
        // Drain on the enrollee with a generous timeout. Real test
        // budget is in the dedicated two-peer integration test.
        let received = enrollee_transport
            .recv_bundle(std::time::Duration::from_secs(2))
            .expect("recv ok")
            .expect("at least one datagram");
        let outcome = enrollee
            .ingest_inbound_bundle(
                Some(received.0),
                received.1,
                &enrollee_transport,
                1_700_000_100,
            )
            .expect("enrollee accepts");
        assert_eq!(outcome.source_node_id, existing_id);
    }

    // ---- 1013: store-aware consume (journal S1 + revocation set S2) ----

    struct StoresFixture {
        dir: TempDir,
        journal_path: std::path::PathBuf,
        ledger_path: std::path::PathBuf,
    }

    fn stores_fixture(tag: u8) -> StoresFixture {
        let dir = TempDir::new().expect("tempdir");
        let journal_path = crate::enrollment_token_journal::journal_path_for_ledger(
            &dir.path().join(format!("enrollment.ledger.{tag}")),
        );
        let ledger_path = dir.path().join(format!("enrollment.ledger.{tag}"));
        StoresFixture {
            dir,
            journal_path,
            ledger_path,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn consume_with_stores(
        encoded: &str,
        secret: &[u8; ENROLLMENT_SECRET_LEN],
        ledger: &mut ConsumedTokenLedger,
        ledger_path: Option<&std::path::Path>,
        journal_path: &std::path::Path,
        journal: &mut EnrollmentTokenJournal,
        revocation: Option<&crate::enrollment_revocation::EnrollmentTokenRevocationSet>,
        now: u64,
    ) -> Result<ConsumeOutcome, ConsumeError> {
        let mut gossip_node = make_gossip_node(0xb1);
        let enrollee_key = SigningKey::from_bytes(&[0xc2u8; 32]);
        let enrollee_pubkey = enrollee_key.verifying_key();
        let push_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)), 51821);
        consume_and_register_peer_with_stores(
            encoded,
            secret,
            ledger,
            ledger_path,
            journal_path,
            journal,
            revocation,
            enrollee_pubkey,
            push_addr,
            &mut gossip_node,
            PushAddressPolicy::Strict,
            now,
        )
    }

    #[test]
    fn tag_bad_token_with_a_used_prefix_is_refused_without_a_journal_consult() {
        // Review fix F2a: the journal witness is consulted ONLY for
        // tag-verified tokens. A tag-bad token carrying an id whose
        // 8-hex prefix was already consumed must fail as a generic
        // TagMismatch at verify — NOT as AlreadyConsumed from the
        // journal — and must leave the journal untouched.
        let secret = [0x14u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(4);
        let (token, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut journal = EnrollmentTokenJournal::new();
        let mut ledger = ConsumedTokenLedger::new();
        consume_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            None,
            1_700_000_300,
        )
        .expect("first consume accepted");
        let journal_bytes_before = std::fs::read(&fx.journal_path).expect("read journal");
        assert_eq!(
            journal.witness_for_token(&token.token_id),
            EnrollmentJournalWitness::Used
        );

        // Same id, garbage tag: decode succeeds, tag verify must fail
        // FIRST and the journal must never be consulted.
        let forged = EnrollmentToken {
            token_id: token.token_id,
            issued_at_unix: token.issued_at_unix,
            expires_at_unix: token.expires_at_unix,
            tag: [0x77; crate::enrollment_token::TOKEN_TAG_LEN],
        };
        let forged_encoded = crate::enrollment_token::encode_token(&forged);
        let err = consume_with_stores(
            &forged_encoded,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            None,
            1_700_000_350,
        )
        .expect_err("tag-bad token must refuse");
        match err {
            ConsumeError::Token(EnrollmentTokenError::TagMismatch) => {}
            other => panic!("expected TagMismatch, got {other:?}"),
        }
        let journal_bytes_after = std::fs::read(&fx.journal_path).expect("read journal");
        assert_eq!(
            journal_bytes_before, journal_bytes_after,
            "tag-bad attempt must not consult or mutate the journal"
        );
    }

    #[test]
    fn sibling_prefix_token_is_accepted_after_its_prefix_neighbour_was_used() {
        // Review fix F2b: witness matching is keyed on the id digest,
        // so a token whose id only shares the 8-hex display prefix
        // with an already-consumed token must still be accepted.
        let secret = [0x15u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(5);
        let (token_a, encoded_a) =
            mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint a");
        let mut sibling_id = token_a.token_id;
        sibling_id[4] ^= 0x01; // same first four bytes -> same 8-hex prefix
        assert_eq!(
            crate::enrollment_token_journal::token_id_prefix_hex(&token_a.token_id),
            crate::enrollment_token_journal::token_id_prefix_hex(&sibling_id)
        );
        let token_b = crate::enrollment_token::mint_token_with_fixed_id_for_tests(
            &secret,
            sibling_id,
            1_700_000_000,
            1_700_000_600,
        );
        let encoded_b = crate::enrollment_token::encode_token(&token_b);
        let mut journal = EnrollmentTokenJournal::new();
        let mut ledger = ConsumedTokenLedger::new();
        consume_with_stores(
            &encoded_a,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            None,
            1_700_000_300,
        )
        .expect("first consume accepted");
        assert_eq!(
            journal.witness_for_token(&token_a.token_id),
            EnrollmentJournalWitness::Used
        );
        assert_eq!(
            journal.witness_for_token(&sibling_id),
            EnrollmentJournalWitness::Unused
        );
        consume_with_stores(
            &encoded_b,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            None,
            1_700_000_350,
        )
        .expect("sibling-prefix token must be accepted");
        assert_eq!(
            journal.witness_for_token(&sibling_id),
            EnrollmentJournalWitness::Used
        );
    }

    #[test]
    fn accepted_consume_writes_exactly_one_used_event_with_exact_fields() {
        let secret = [0x11u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(1);
        let (token, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut journal = EnrollmentTokenJournal::new();
        let mut ledger = ConsumedTokenLedger::new();
        // Mint record first (as the daemon's mint path would; lane B
        // wires it — this test only pins the consume-side event).
        journal
            .append_mint_record(
                &fx.journal_path,
                &crate::enrollment_token_journal::EnrollmentMintRecord::new(
                    &token.token_id,
                    "operator",
                    1_700_000_000,
                    1_700_000_600,
                    crate::enrollment_token_journal::EnrollmentMintOrigin::DaemonIpc,
                ),
            )
            .expect("mint append");
        let outcome = consume_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            None,
            1_700_000_300,
        )
        .expect("accepted consume");
        assert_eq!(outcome.token_id, token.token_id);
        // exactly ONE used transition with the exact fields
        let transitions: Vec<&crate::enrollment_token_journal::EnrollmentTransitionRecord> =
            journal
                .records()
                .iter()
                .filter_map(|record| match record {
                    crate::enrollment_token_journal::EnrollmentJournalRecord::Transition(t) => {
                        Some(t)
                    }
                    _ => None,
                })
                .collect();
        assert_eq!(transitions.len(), 1, "exactly one transition");
        let used = transitions[0];
        assert_eq!(
            used.token_id_prefix_hex,
            crate::enrollment_token_journal::token_id_prefix_hex(&token.token_id)
        );
        assert!(matches!(
            used.to_state,
            crate::enrollment_token_journal::EnrollmentTokenState::Used
        ));
        assert_eq!(used.event_at_unix, 1_700_000_300);
        assert!(used.deterministic_at_unix.is_none());
        assert_eq!(
            used.outcome_class,
            Some(crate::enrollment_token_journal::EnrollmentOutcomeClass::Accepted)
        );
    }

    #[test]
    fn journal_append_fault_refuses_with_zero_durable_mutation() {
        let secret = [0x12u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(2);
        let (_, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut journal = EnrollmentTokenJournal::new();
        let mut ledger = ConsumedTokenLedger::new();
        // journal_path is a DIRECTORY: every append rename fails
        std::fs::create_dir_all(&fx.journal_path).expect("mk journal dir fault");
        let err = consume_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            None,
            1_700_000_300,
        )
        .expect_err("journal append fault must refuse");
        assert!(matches!(err, ConsumeError::JournalWriteFailed(_)), "{err}");
        assert!(
            !fx.ledger_path.exists(),
            "ledger must not be written when the audit-first append fails"
        );
    }

    #[test]
    fn ledger_fault_after_append_burns_token_and_replay_refused() {
        let secret = [0x13u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(3);
        let (_, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut journal = EnrollmentTokenJournal::new();
        let mut ledger = ConsumedTokenLedger::new();
        // ledger_path is a DIRECTORY: the ledger write fails AFTER the
        // journal already carries the used transition.
        std::fs::create_dir_all(&fx.ledger_path).expect("mk ledger dir fault");
        let err = consume_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            None,
            1_700_000_300,
        )
        .expect_err("ledger fault must refuse");
        assert!(matches!(err, ConsumeError::LedgerWriteFailed(_)), "{err}");
        assert_eq!(
            journal.witness_for_token(&decode_token(&encoded).expect("decode").token_id),
            EnrollmentJournalWitness::Used,
            "the token is burned: the journal proves used"
        );
        // Replay (fresh in-memory state, reloaded journal) must refuse.
        let reloaded = EnrollmentTokenJournal::load(&fx.journal_path).expect("reload");
        let mut fresh_ledger = ConsumedTokenLedger::new();
        let err2 = consume_with_stores(
            &encoded,
            &secret,
            &mut fresh_ledger,
            None,
            &fx.journal_path,
            &mut { reloaded },
            None,
            1_700_000_400,
        )
        .expect_err("replay must refuse");
        assert!(
            matches!(
                err2,
                ConsumeError::Token(EnrollmentTokenError::AlreadyConsumed)
            ),
            "{err2}"
        );
        assert_eq!(fresh_ledger.consumed_count(), 0, "no second consumption");
    }

    #[test]
    fn replays_and_garbage_leave_the_journal_byte_identical() {
        let secret = [0x14u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(4);
        let (_, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut journal = EnrollmentTokenJournal::new();
        let mut ledger = ConsumedTokenLedger::new();
        consume_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            None,
            1_700_000_300,
        )
        .expect("accepted consume");
        let before = std::fs::read(&fx.journal_path).expect("read journal");
        let entries_before = journal.entry_count();
        // 10,000 replays of the consumed token: refuse via the witness,
        // write NOTHING (bounded-event rule).
        for _ in 0..10_000u32 {
            let err = consume_with_stores(
                &encoded,
                &secret,
                &mut ledger,
                Some(&fx.ledger_path),
                &fx.journal_path,
                &mut journal,
                None,
                1_700_000_400,
            )
            .expect_err("replay must refuse");
            assert!(matches!(
                err,
                ConsumeError::Token(EnrollmentTokenError::AlreadyConsumed)
            ));
        }
        // 10,000 garbage tokens: never authenticated, never an event.
        for index in 0..10_000u32 {
            let garbage = format!("garbage-{index}-not-even-base64!!!");
            let err = consume_with_stores(
                &garbage,
                &secret,
                &mut ledger,
                Some(&fx.ledger_path),
                &fx.journal_path,
                &mut journal,
                None,
                1_700_000_400,
            )
            .expect_err("garbage must refuse");
            assert!(matches!(err, ConsumeError::Token(_)), "{err}");
        }
        let after = std::fs::read(&fx.journal_path).expect("read journal");
        assert_eq!(before, after, "journal must stay byte-identical");
        assert_eq!(journal.entry_count(), entries_before);
    }

    #[test]
    fn crash_window_journal_revoked_but_set_missing_refuses_with_one_event() {
        let secret = [0x15u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(5);
        let (token, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut journal = EnrollmentTokenJournal::new();
        let mut ledger = ConsumedTokenLedger::new();
        // Crash window: a revoke reached S1 (journal) but S2 was never
        // written (empty set on reload).
        let marker = crate::enrollment_token_journal::EnrollmentTransitionRecord::revoked(
            &token.token_id,
            1_700_000_050,
        );
        journal
            .append_transition(&fx.journal_path, &marker)
            .expect("revoke append");
        let empty_set = crate::enrollment_revocation::EnrollmentTokenRevocationSet::new();
        let err = consume_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            Some(&empty_set),
            1_700_000_300,
        )
        .expect_err("journal-revoked must refuse even without the set");
        assert!(
            matches!(err, ConsumeError::Token(EnrollmentTokenError::Revoked)),
            "{err}"
        );
        // exactly one bounded revoked-class rejection event (the
        // to_state==Created marker; the setup revoke is a real
        // transition and does not count)
        let rejected_markers = journal
            .records()
            .iter()
            .filter(|record| matches!(
                record,
                crate::enrollment_token_journal::EnrollmentJournalRecord::Transition(t)
                    if t.to_state == crate::enrollment_token_journal::EnrollmentTokenState::Created
                        && t.outcome_class
                            == Some(crate::enrollment_token_journal::EnrollmentOutcomeClass::Revoked)
            ))
            .count();
        assert_eq!(rejected_markers, 1, "one bounded revoked event");
        let after_first = std::fs::read(&fx.journal_path).expect("read");
        // replay: still refuses, NO second event
        let err2 = consume_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            Some(&empty_set),
            1_700_000_400,
        )
        .expect_err("replay must still refuse");
        assert!(matches!(
            err2,
            ConsumeError::Token(EnrollmentTokenError::Revoked)
        ));
        let after_second = std::fs::read(&fx.journal_path).expect("read");
        assert_eq!(after_first, after_second, "bounded: no second event");
    }

    #[test]
    fn revoke_then_consume_is_refused_via_the_set() {
        let secret = [0x16u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(6);
        let (token, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut journal = EnrollmentTokenJournal::new();
        let mut ledger = ConsumedTokenLedger::new();
        let mut set = crate::enrollment_revocation::EnrollmentTokenRevocationSet::new();
        set.add_revocation(&token.token_id, 1_700_000_100, Some(1_700_000_600));
        let err = consume_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            Some(&set),
            1_700_000_300,
        )
        .expect_err("revoked token must refuse");
        assert!(matches!(
            err,
            ConsumeError::Token(EnrollmentTokenError::Revoked)
        ));
        assert_eq!(ledger.consumed_count(), 0, "refusal must not consume");
    }

    #[test]
    fn corrupt_revocation_file_refuses_consume_at_load() {
        // The handler loads S2 BEFORE the ledger; a corrupt file refuses
        // the whole consume (fail closed), which the daemon surfaces as
        // an internal fault. Prove the load refuses here.
        let dir = TempDir::new().expect("tempdir");
        let path = crate::enrollment_token_journal::revocation_path_for_ledger(
            &dir.path().join("enrollment.ledger"),
        );
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&path, "version=1\nbogus=1\n").expect("write corrupt");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let err = crate::enrollment_revocation::load_revocation_set(&path)
            .expect_err("corrupt S2 must refuse");
        assert!(format!("{err}").contains("unknown key"), "{err}");
    }

    #[test]
    fn push_scope_rejection_is_bounded_to_one_event_and_garbage_writes_none() {
        let secret = [0x17u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(7);
        let (token, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut journal = EnrollmentTokenJournal::new();
        let mut ledger = ConsumedTokenLedger::new();
        let prefix = crate::enrollment_token_journal::token_id_prefix_hex(&token.token_id);
        let class = crate::enrollment_token_journal::EnrollmentOutcomeClass::PushScopeRejected;
        let mut gossip_node = make_gossip_node(0xb1);
        let enrollee_key = SigningKey::from_bytes(&[0xc2u8; 32]);
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        // 1st attempt: loopback + Strict => refuse + one bounded event
        let err = consume_and_register_peer_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            None,
            &fx.journal_path,
            &mut journal,
            None,
            enrollee_key.verifying_key(),
            loopback,
            &mut gossip_node,
            PushAddressPolicy::Strict,
            1_700_000_300,
        )
        .expect_err("loopback must refuse");
        assert!(matches!(err, ConsumeError::UnreachablePushAddress(_)));
        assert!(journal.has_rejected_event(&prefix, class), "one event");
        let before = std::fs::read(&fx.journal_path).expect("read");
        // 2nd attempt: refused again, NO second event
        let _ = consume_and_register_peer_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            None,
            &fx.journal_path,
            &mut journal,
            None,
            enrollee_key.verifying_key(),
            loopback,
            &mut gossip_node,
            PushAddressPolicy::Strict,
            1_700_000_400,
        );
        let after = std::fs::read(&fx.journal_path).expect("read");
        assert_eq!(before, after, "bounded to one event");
        // garbage token + loopback: NOT authenticated => NO event at all
        let journal2_path = fx.dir.path().join("j2-wire");
        let mut journal2 = EnrollmentTokenJournal::new();
        let garbage = "totally-garbage!!!";
        let _ = consume_and_register_peer_with_stores(
            garbage,
            &secret,
            &mut ledger,
            None,
            &journal2_path,
            &mut journal2,
            None,
            enrollee_key.verifying_key(),
            loopback,
            &mut gossip_node,
            PushAddressPolicy::Strict,
            1_700_000_500,
        )
        .expect_err("garbage must refuse");
        assert!(
            !journal2.has_rejected_event("deadbeefdeadbeef", class),
            "unauthenticated rejection writes no event"
        );
        assert_eq!(journal2.entry_count(), 0);
    }

    #[test]
    fn expired_sweep_appends_transitions_then_expiry_refuses() {
        let secret = [0x18u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(8);
        let (token, encoded) = mint_token_with_clock(&secret, 600, 1_700_000_000).expect("mint");
        let mut journal = EnrollmentTokenJournal::new();
        let mut ledger = ConsumedTokenLedger::new();
        journal
            .append_mint_record(
                &fx.journal_path,
                &crate::enrollment_token_journal::EnrollmentMintRecord::new(
                    &token.token_id,
                    "operator",
                    1_700_000_000,
                    1_700_000_600,
                    crate::enrollment_token_journal::EnrollmentMintOrigin::DaemonIpc,
                ),
            )
            .expect("mint append");
        let err = consume_with_stores(
            &encoded,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            None,
            1_700_001_000,
        )
        .expect_err("expired token must refuse");
        assert!(
            matches!(
                err,
                ConsumeError::Token(EnrollmentTokenError::Expired { .. })
            ),
            "{err}"
        );
        // sweep recorded the expired transition (idempotent: a second
        // sweep appends nothing)
        let swept = journal
            .sweep_expired(&fx.journal_path, 1_700_001_100)
            .expect("second sweep");
        assert!(swept.is_empty(), "sweep must be idempotent");
        let transitions = journal
            .records()
            .iter()
            .filter(|record| {
                matches!(
                    record,
                    crate::enrollment_token_journal::EnrollmentJournalRecord::Transition(_)
                )
            })
            .count();
        assert_eq!(transitions, 1, "exactly the expired transition");
    }

    #[test]
    fn error_map_output_set_is_exactly_three_fixed_strings() {
        use crate::enrollment_consume::enrollment_consume_error_message;
        let set = [
            enrollment_consume_error_message(&ConsumeError::Token(
                EnrollmentTokenError::TagMismatch,
            )),
            enrollment_consume_error_message(&ConsumeError::Token(EnrollmentTokenError::Revoked)),
            enrollment_consume_error_message(&ConsumeError::LedgerWriteFailed(
                EnrollmentSpoolError::Corrupt("x"),
            )),
            enrollment_consume_error_message(&ConsumeError::JournalWriteFailed(
                EnrollmentSpoolError::Corrupt("x"),
            )),
            enrollment_consume_error_message(&ConsumeError::UnreachablePushAddress("x".to_owned())),
        ];
        for message in &set {
            assert!(
                [
                    "enrollment token rejected",
                    "enrollment ledger persistence failed",
                    "enrollment push address scope rejected",
                ]
                .contains(message),
                "unexpected mapping: {message}"
            );
        }
        // JournalWriteFailed must NOT introduce a fourth IPC string.
        assert_eq!(
            enrollment_consume_error_message(&ConsumeError::JournalWriteFailed(
                EnrollmentSpoolError::Corrupt("x")
            )),
            "enrollment ledger persistence failed"
        );
    }

    // ---- Lifecycle review F4: pin the daemon consult gate and the
    // production rejection dedupe keying. ----

    #[test]
    fn unauthenticated_token_matching_a_revoked_journal_digest_stays_generic_and_event_free() {
        // AMENDMENTS 1: an UNAUTHENTICATED token (structurally decodable,
        // tag-bad) whose id digest matches a REVOKED journal entry must
        // produce NO journal event and the SAME generic refusal as any other
        // unauthenticated token — never a journal-derived Revoked refusal,
        // never a bounded rejection marker.
        use crate::enrollment_token::{encode_token, mint_token_with_fixed_id_for_tests};
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let secret = [0x37u8; ENROLLMENT_SECRET_LEN];
        let fx = stores_fixture(101);
        let now = 1_700_000_000u64;
        let mut token_id = [0x11u8; 16];
        token_id[15] = 0xab;
        let token = mint_token_with_fixed_id_for_tests(&secret, token_id, now - 600, now + 3600);
        let encoded = encode_token(&token);
        // The journal holds a revoked transition for exactly this id.
        let mut journal = EnrollmentTokenJournal::new();
        journal
            .append_transition(
                &fx.journal_path,
                &crate::enrollment_token_journal::EnrollmentTransitionRecord::revoked(
                    &token.token_id,
                    now,
                ),
            )
            .expect("journal the revoke");
        let entries_before = journal.entry_count();
        // Flip the last (HMAC tag) byte: structurally decodable, but the tag
        // check must fail.
        let mut raw = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .expect("minted token must decode");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tag_bad = URL_SAFE_NO_PAD.encode(&raw);

        let mut ledger = ConsumedTokenLedger::new();
        let err = consume_with_stores(
            &tag_bad,
            &secret,
            &mut ledger,
            Some(&fx.ledger_path),
            &fx.journal_path,
            &mut journal,
            None,
            now,
        )
        .expect_err("an unauthenticated token must be refused");
        // Same generic IPC surface as an unknown token, and the refusal is
        // the tag mismatch, not a journal-derived revocation.
        assert_eq!(
            enrollment_consume_error_message(&err),
            "enrollment token rejected"
        );
        assert!(
            matches!(err, ConsumeError::Token(EnrollmentTokenError::TagMismatch)),
            "the refusal must come from the tag check, got: {err:?}"
        );
        // AMENDMENTS 1: no journal event for an unauthenticated token.
        assert_eq!(
            journal.entry_count(),
            entries_before,
            "an unauthenticated token must not write any journal event"
        );
    }

    #[test]
    fn bounded_rejection_for_one_id_does_not_dedupe_a_prefix_sibling() {
        // The production rejection dedupe (`has_rejected_event_for_token`)
        // is keyed on the full id digest, never the 8-hex display prefix:
        // two ids that share the display prefix but differ later must each
        // get their own bounded rejection marker.
        let fx = stores_fixture(102);
        let now = 1_700_000_500u64;
        // Share the first 4 bytes (the 8-hex display prefix); differ later.
        let mut id_a = [0u8; 16];
        let mut id_b = [0u8; 16];
        id_a[..5].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x01]);
        id_b[..5].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x02]);
        assert_ne!(id_a, id_b);

        let mut journal = EnrollmentTokenJournal::new();
        assert!(!journal.has_rejected_event_for_token(&id_a, EnrollmentOutcomeClass::Revoked));
        record_bounded_rejection(
            &mut journal,
            &fx.journal_path,
            &id_a,
            now,
            EnrollmentOutcomeClass::Revoked,
        )
        .expect("the first rejection must be recorded");
        assert_eq!(journal.entry_count(), 1, "exactly one rejection marker");

        // A sibling id sharing only the display prefix must NOT inherit the
        // marker: its rejection is recorded too.
        assert!(
            !journal.has_rejected_event_for_token(&id_b, EnrollmentOutcomeClass::Revoked),
            "a prefix sibling must not be deduped by another id's marker"
        );
        record_bounded_rejection(
            &mut journal,
            &fx.journal_path,
            &id_b,
            now,
            EnrollmentOutcomeClass::Revoked,
        )
        .expect("the sibling rejection must be recorded");
        assert_eq!(
            journal.entry_count(),
            2,
            "both ids must carry their own rejection marker"
        );

        // The original id still dedupes its own marker.
        assert!(journal.has_rejected_event_for_token(&id_a, EnrollmentOutcomeClass::Revoked));
    }
}
