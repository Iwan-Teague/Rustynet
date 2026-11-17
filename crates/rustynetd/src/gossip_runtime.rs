#![forbid(unsafe_code)]
// AQ-08 step 3b: deny the panic-family lints in this module's non-test
// code. The crate-wide Cargo.toml [lints] table replaces this at the end
// of AQ-08 step 3.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

//! D2.5 — Gossip runtime: mint, accept, epidemic re-broadcast.
//!
//! [`GossipNode`] is the single piece of state that turns the
//! cryptographic primitives in `peer_gossip` and the UDP transport
//! in `gossip_transport` into a working epidemic-gossip layer. The
//! daemon owns one per process; the three-peer mesh integration test
//! owns three.
//!
//! Responsibilities:
//!
//! * Hold the local Ed25519 signing key, the per-source replay
//!   watermark, and the local sequence counter.
//! * Mint a fresh bundle when the local [`CandidateSet`] changes OR
//!   when the re-mint timer elapses (whichever is sooner).
//! * Push the freshly minted bundle to every known peer via the
//!   transport.
//! * On every inbound bundle: run the full `accept_bundle` check
//!   (signature + freshness + monotonic sequence) and, on accept,
//!   apply the bundle's endpoints to the local peer-endpoint cache
//!   and re-push to every OTHER known peer (epidemic gossip).
//! * Persist `gossip_sequence` and the highest-accepted-sequence-
//!   per-source ledger to a watermark file on every state mutation,
//!   so a daemon restart cannot silently rewind the local sequence
//!   (replay window) or forget what it has already accepted from a
//!   peer (anti-rewind on the consume side).
//!
//! Security framing:
//!
//! * Fail-closed on watermark persistence: if the spool write fails,
//!   we refuse to advance the in-memory state. A subsequent
//!   `maybe_mint_and_broadcast` will retry; the daemon never proceeds
//!   on a non-durable mint, because that would let an attacker who
//!   could trigger a watermark-write failure roll the next-mint
//!   sequence back to a value they have already seen.
//! * Source authentication is per-bundle Ed25519 — the transport
//!   itself is the WireGuard tunnel, but we DO NOT trust the
//!   transport: a compromised intermediate peer in the epidemic re-
//!   push graph cannot forge a bundle for a different source.
//! * Anti-loop is via `seen_gossip_sequences` (the correctness
//!   layer) plus a "don't push back to the immediate sender" hint
//!   (a cosmetic optimisation, not a security control).
//! * Logging is fixed-vocabulary: we emit `gossip_accept` /
//!   `gossip_reject_<variant>` markers with an 8-byte hex prefix of
//!   the source node id. The full candidate list is NEVER written to
//!   shared logs — it is PII per the privacy retention policy.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use rustynet_control::membership::{MembershipNode, MembershipNodeStatus, MembershipState};
use rustynet_control::roles::RoleCapability;

use crate::dataplane_candidates::CandidateSet;
use crate::gossip_transport::{GossipTransport, RUSTYNET_GOSSIP_PORT, TransportError};
use crate::peer_gossip::{
    DEFAULT_FRESHNESS_WINDOW_SECS, GossipBundle, GossipError, MAX_GOSSIP_DATAGRAM_BYTES,
    SeenSequenceState, accept_bundle_with_now, deserialise_bundle, mint_bundle_with_timestamp,
};

/// Default interval between unconditional re-mints. A mint is also
/// triggered immediately when the local CandidateSet changes; this
/// timer is the "I'm still alive and my candidates haven't changed"
/// heartbeat so a peer that joined the mesh after our last mint
/// still receives our latest endpoint set within a bounded window.
pub const GOSSIP_REMINT_INTERVAL_SECS: u64 = 30;

const GOSSIP_WATERMARK_WIRE_VERSION: u8 = 1;

/// Maximum accepted size of an on-disk gossip watermark spool. The spool is
/// `version` + `local_sequence` + one `seen` entry (~86 bytes) per gossip
/// source; 256 KiB allows several thousand sources while bounding the work an
/// attacker (or a corrupt/oversized file) can force on load. Mirrors the
/// `MAX_ROTATION_LEDGER_BYTES` cap on the key-rotation ledger.
const MAX_GOSSIP_WATERMARK_BYTES: usize = 256 * 1024;

/// Errors surfaced by [`GossipNode`] state transitions. Distinct
/// from `GossipError` so callers can distinguish "the local spool
/// failed" from "the bundle was rejected".
#[derive(Debug)]
pub enum GossipNodeError {
    /// Watermark spool I/O failed. Carries a sanitised message —
    /// we DO NOT include the file path so a daemon-log audit
    /// cannot reveal the daemon's state directory layout to a
    /// reader who shouldn't have it.
    WatermarkIo(String),
    /// Watermark file is corrupt or carries an unknown wire version.
    /// Fail-closed: the daemon refuses to advance the sequence
    /// counter from a torn read.
    WatermarkCorrupt(&'static str),
    /// Bundle-level rejection (signature, replay, freshness,
    /// scope). Typed pass-through so the caller can record a
    /// per-variant counter.
    Bundle(GossipError),
    /// Transport-level failure (oversized datagram, socket I/O).
    Transport(TransportError),
    /// I2: the node has no verified membership epoch yet
    /// (`set_local_membership_epoch` has never been called from a
    /// verified snapshot). Minting would stamp an invented epoch and
    /// accepting would have no reference point for the skew window, so
    /// both refuse — the fail-closed default for missing trust state.
    /// Unreachable in the production daemon: the transport is only
    /// attached at a signed-state commit seam, which stamps the epoch
    /// in the same call (`sync_gossip_data_plane`).
    MembershipEpochUnknown,
}

impl std::fmt::Display for GossipNodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GossipNodeError::WatermarkIo(msg) => write!(f, "gossip watermark i/o: {msg}"),
            GossipNodeError::WatermarkCorrupt(reason) => {
                write!(f, "gossip watermark corrupt: {reason}")
            }
            GossipNodeError::Bundle(err) => write!(f, "gossip bundle rejected: {err}"),
            GossipNodeError::Transport(err) => write!(f, "gossip transport: {err}"),
            GossipNodeError::MembershipEpochUnknown => write!(
                f,
                "gossip refused: local verified membership epoch is unknown (fail closed)"
            ),
        }
    }
}

impl std::error::Error for GossipNodeError {}

/// On-disk shape of the gossip watermark spool. Versioned so a
/// future schema change can be additive without breaking older
/// daemons (older daemons would refuse to load a higher version —
/// that is the desired fail-closed behaviour).
#[derive(Debug, Clone, Default)]
pub struct GossipWatermark {
    pub local_sequence: u64,
    pub seen: SeenSequenceState,
}

/// Per-peer routing entry. The push address is the peer's
/// `RUSTYNET_GOSSIP_PORT` socket on its mesh IP; the verifying key
/// authenticates inbound bundles signed by that peer.
#[derive(Debug, Clone)]
pub struct GossipPeer {
    pub verifying_key: VerifyingKey,
    pub push_addr: SocketAddr,
}

/// Signed membership-derived anchor view used by gossip scheduling
/// and LAN port-mapping authority election. Kept tiny so tests and
/// daemon integration can reason over the same deterministic rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorRuntimeView {
    pub anchor_gossip_seed_peer_ids: Vec<[u8; 32]>,
    pub port_mapping_authority_node_id: Option<String>,
}

/// Runtime state for one gossip participant.
/// I3 — per-origin accept budget. A verified member that floods gossip is
/// bounded here, so a single compromised member cannot drive the epidemic
/// re-push (every accepted bundle is forwarded to every known peer) or the
/// probe path, which emits up to `MAX_PAIRS * SIMULTANEOUS_OPEN_ROUNDS`
/// packets per peer per cycle.
///
/// Deliberately generous relative to the mint cadence
/// (`GOSSIP_REMINT_INTERVAL_SECS` = 30 s): a healthy peer re-mints twice a
/// minute, so 12 accepts per window leaves ~6x headroom for legitimate
/// bursts (endpoint-change re-publication, epidemic duplicates arriving by
/// several paths) while still bounding a flood by two orders of magnitude.
pub const GOSSIP_PER_ORIGIN_ACCEPTS_PER_WINDOW: u32 = 12;
/// Sliding window for [`GOSSIP_PER_ORIGIN_ACCEPTS_PER_WINDOW`].
pub const GOSSIP_PER_ORIGIN_WINDOW_SECS: u64 = 60;

// A sequence fast-forward bound was built here and REMOVED before landing.
// It rejected a bundle whose sequence advanced more than N past the last
// accepted one, to stop a member jumping to u64::MAX and stranding its own
// anti-replay ledger. Two reasons it was a net negative:
//
//   * The harm it prevented is self-inflicted and unreachable by an attacker.
//     `source_node_id` IS the verifying key and the signature is checked
//     first, so no one can fast-forward a victim's sequence — only their own.
//   * It created a REAL lockout for honest peers. `highest_accepted` advances
//     only on accept, so once a returning peer's sequence is past the bound,
//     every later bundle is further past it: a permanent, self-reinforcing
//     refusal of a legitimate member that had merely been away.
//
// Flooding — the actual concern in the plan's I3 wording — is bounded by the
// per-origin budget above, which does not have this failure mode.

/// Per-origin accept accounting for [`GOSSIP_PER_ORIGIN_ACCEPTS_PER_WINDOW`].
#[derive(Debug, Clone, Default)]
struct OriginRate {
    window_start_unix: u64,
    accepts_in_window: u32,
}

pub struct GossipNode {
    pub local_node_id: [u8; 32],
    signing_key: SigningKey,
    pub peers: HashMap<[u8; 32], GossipPeer>,
    /// QH-36: which gossip key id each MEMBERSHIP node currently owns.
    /// Registration through [`Self::register_member_peer`] REPLACES a
    /// node's previous key entry instead of accumulating alongside it —
    /// before this index existed, `MembershipOperation::RotateNodeKey`
    /// left the rotated-away key registered (routable AND verifying) for
    /// the daemon's whole process lifetime, a revocation gap. Plain
    /// [`Self::register_peer`] (no membership identity in hand) stays
    /// additive on purpose: enrollment can register a peer before its
    /// membership entry commits, and pruning on absence would break that
    /// onboarding window.
    peer_id_by_member_node: HashMap<String, [u8; 32]>,
    /// Signed membership says these peers carry
    /// `anchor.gossip_seed`. Re-broadcast schedules send to them
    /// first, sorted by peer id, then to all other peers sorted by
    /// peer id. A spoofed transport sender cannot influence this:
    /// only already-verified membership state updates the set.
    pub anchor_gossip_seed_peer_ids: HashSet<[u8; 32]>,
    /// GM-1 / RSA-0034: peers currently Revoked/Quarantined in signed
    /// membership. Checked on every inbound bundle, defense-in-depth
    /// alongside the dataplane ACL revocation check (DD-03/RSA-0007) — a
    /// revoked node must not be able to re-advertise itself via gossip and
    /// be re-admitted into `applied_endpoints`. Populated the same way as
    /// `anchor_gossip_seed_peer_ids`: derived from verified membership
    /// state via `set_revoked_peer_ids`, never from the wire.
    pub revoked_peer_ids: HashSet<[u8; 32]>,
    /// Last endpoints accepted from each remote source. Nothing here ever
    /// expires an entry. Readers: the netcheck status line, the
    /// revoked-readmit audit, the integration test, and (with peer
    /// rendezvous on) the puncher, which goes through
    /// `accepted_endpoints_for_member` so that it also gets the bundle's
    /// signed timestamp and judges freshness itself at the time of use.
    pub applied_endpoints: HashMap<[u8; 32], Vec<SocketAddr>>,
    /// The signed timestamp of the bundle each `applied_endpoints` entry
    /// came from.
    applied_bundle_timestamp_unix: HashMap<[u8; 32], u64>,
    /// I2: the local node's VERIFIED membership epoch — stamped into
    /// every minted bundle (covered by the signature) and the reference
    /// point for the inbound epoch-skew window. `None` until the first
    /// verified membership snapshot commits
    /// (`set_local_membership_epoch`, driven from
    /// `sync_gossip_data_plane` exactly like `set_revoked_peer_ids`);
    /// while `None`, mint and inbound accept both fail closed with
    /// [`GossipNodeError::MembershipEpochUnknown`]. Private so the
    /// monotonic setter is the ONLY mutation path — never populated
    /// from the wire.
    local_membership_epoch: Option<u64>,
    pub gossip_sequence: u64,
    pub seen_gossip_sequences: SeenSequenceState,
    /// I3 per-origin accept budget; keyed on the VERIFIED source id.
    origin_rates: HashMap<[u8; 32], OriginRate>,
    pub last_minted_bundle: Option<GossipBundle>,
    pub next_gossip_mint_at: Option<Instant>,
    pub remint_interval: Duration,
    pub watermark_path: Option<PathBuf>,
    /// Counters for rejected inbound bundles, keyed by the GossipError
    /// variant's static name (so we never persist or log PII).
    pub rejected_counts: HashMap<&'static str, u64>,
    /// Counters for accepted inbound bundles and locally minted
    /// bundles. Used by the integration test to assert progress.
    pub accepted_count: u64,
    pub minted_count: u64,
    /// Outbound pushes that failed LOCALLY, across BOTH push paths: the
    /// mint broadcast and the epidemic re-push. `minted_count` is bumped
    /// before the broadcast loop and unconditionally of push success,
    /// so without this a node whose every push fails still reports a
    /// healthy, rising mint count. Counting only the mint loop would
    /// leave that gap open on exactly the nodes where it matters most:
    /// on an epidemic relay, re-push is the dominant outbound path.
    ///
    /// "Locally" is load-bearing and bounds what this can prove.
    /// `push_bundle` wraps `UdpSocket::send_to`, where `Ok` means the
    /// datagram was handed to the kernel, NOT that it arrived. So this
    /// counts what the host can detect by itself — address-family
    /// mismatch, `EPERM` from the killswitch, no route — and a peer that
    /// is simply down or dropping packets in flight still pushes
    /// "successfully". A zero here means no local send error, not
    /// confirmed delivery, and it is not separable from "nothing was
    /// pushed at all"; read it alongside `minted_count`.
    pub push_failed_count: u64,
}

impl GossipNode {
    /// Build a node from a signing key plus an optional watermark
    /// spool path. When a path is provided and the file exists, the
    /// sequence counter and per-source ledger are loaded from it;
    /// otherwise both start at zero.
    pub fn new(
        signing_key: SigningKey,
        watermark_path: Option<PathBuf>,
    ) -> Result<Self, GossipNodeError> {
        let local_node_id = signing_key.verifying_key().to_bytes();
        let mut node = Self {
            local_node_id,
            signing_key,
            peers: HashMap::new(),
            peer_id_by_member_node: HashMap::new(),
            anchor_gossip_seed_peer_ids: HashSet::new(),
            revoked_peer_ids: HashSet::new(),
            applied_endpoints: HashMap::new(),
            applied_bundle_timestamp_unix: HashMap::new(),
            local_membership_epoch: None,
            gossip_sequence: 0,
            seen_gossip_sequences: SeenSequenceState::new(),
            origin_rates: HashMap::new(),
            last_minted_bundle: None,
            next_gossip_mint_at: None,
            remint_interval: Duration::from_secs(GOSSIP_REMINT_INTERVAL_SECS),
            watermark_path: watermark_path.clone(),
            rejected_counts: HashMap::new(),
            accepted_count: 0,
            minted_count: 0,
            push_failed_count: 0,
        };
        if let Some(path) = watermark_path.as_deref()
            && path.exists()
        {
            let loaded = load_gossip_watermark(path)?;
            node.gossip_sequence = loaded.local_sequence;
            node.seen_gossip_sequences = loaded.seen;
        }
        Ok(node)
    }

    /// Register or update a peer's routing/verification entry.
    ///
    /// Additive by design — see [`Self::register_member_peer`] for the
    /// membership-identity-aware variant that replaces a rotated key.
    pub fn register_peer(
        &mut self,
        peer_node_id: [u8; 32],
        verifying_key: VerifyingKey,
        push_addr: SocketAddr,
    ) {
        self.peers.insert(
            peer_node_id,
            GossipPeer {
                verifying_key,
                push_addr,
            },
        );
    }

    /// QH-36: register a peer ATTRIBUTED to a membership node, replacing
    /// that node's previous key entry when the key rotated. Without the
    /// replacement, `RotateNodeKey` left the old key registered — still
    /// routable and still verifying inbound bundles — until the daemon
    /// restarted, while revocation later removed only the new key.
    pub fn register_member_peer(
        &mut self,
        member_node_id: &str,
        peer_node_id: [u8; 32],
        verifying_key: VerifyingKey,
        push_addr: SocketAddr,
    ) {
        if let Some(previous) = self
            .peer_id_by_member_node
            .insert(member_node_id.to_owned(), peer_node_id)
            && previous != peer_node_id
        {
            // The rotated-away key must lose BOTH its routing entry and
            // its inbound-verification standing in the same tick the new
            // key registers. The seen-sequence ledger is retained, exactly
            // as in unregister_peer: it is the anti-replay watermark.
            self.peers.remove(&previous);
        }
        self.register_peer(peer_node_id, verifying_key, push_addr);
    }

    /// FIS-0003 phase 1: remove a peer's routing/verification state (the
    /// re-push destination and verifying key). The seen-sequence ledger is
    /// DELIBERATELY retained — it is the anti-replay watermark, and pruning
    /// it on revocation would let a later Restore replay the peer's old
    /// bundles. (Deviation from the FIS-0003 sketch's "prune seen
    /// sequences", chosen per the strictest-secure-default rule.)
    pub fn unregister_peer(&mut self, peer_node_id: &[u8; 32]) -> bool {
        // Keep the member-attribution index consistent: a revoked peer's
        // membership slot must not keep claiming the removed key, or a
        // later register_member_peer for that node would "replace" an
        // entry that no longer exists while a re-registration of the OLD
        // key (e.g. a replayed additive registration) would slip back in
        // unindexed.
        self.peer_id_by_member_node
            .retain(|_, id| id != peer_node_id);
        self.peers.remove(peer_node_id).is_some()
    }

    /// Replace the anchor-seed set from verified membership state.
    /// Unknown peer ids are harmless; the rebroadcast scheduler
    /// intersects this set with `self.peers`.
    pub fn set_anchor_gossip_seed_peer_ids(
        &mut self,
        peer_ids: impl IntoIterator<Item = [u8; 32]>,
    ) {
        self.anchor_gossip_seed_peer_ids = peer_ids.into_iter().collect();
    }

    /// Replace the revoked-peer set from verified membership state (GM-1 /
    /// RSA-0034). Unknown peer ids are harmless; `ingest_inbound_bundle`
    /// only consults this set for bundles whose source is already a known
    /// peer (an unknown source is rejected earlier, by `accept_bundle`).
    pub fn set_revoked_peer_ids(&mut self, peer_ids: impl IntoIterator<Item = [u8; 32]>) {
        self.revoked_peer_ids = peer_ids.into_iter().collect();
    }

    /// I2: record the local VERIFIED membership epoch. Driven from the
    /// signed-state commit seams (`sync_gossip_data_plane`) with
    /// `MembershipState.epoch` — the same provenance rule as
    /// `set_revoked_peer_ids`: verified membership only, never the wire.
    ///
    /// Never regresses: the membership verifier already rejects epoch
    /// rollback on the snapshot itself (`MembershipReplayIndicator`),
    /// so a lower value here can only be caller error — keep the higher
    /// epoch and log, rather than silently widening the accept window
    /// backwards (which would re-admit bundles the previous epoch had
    /// already aged out).
    pub fn set_local_membership_epoch(&mut self, epoch: u64) {
        match self.local_membership_epoch {
            Some(current) if epoch < current => {
                log::warn!(
                    "gossip_membership_epoch_regression_ignored current={current} presented={epoch}"
                );
            }
            _ => self.local_membership_epoch = Some(epoch),
        }
    }

    /// Read-only view of the verified membership epoch (None until the
    /// first verified snapshot commits).
    pub fn local_membership_epoch(&self) -> Option<u64> {
        self.local_membership_epoch
    }

    /// Snapshot of all currently-registered peers' verifying keys
    /// keyed by node id. Used by `accept_bundle` to find the
    /// verifying key for an incoming bundle's claimed source.
    pub fn known_peer_keys(&self) -> HashMap<[u8; 32], VerifyingKey> {
        let mut out = HashMap::with_capacity(self.peers.len());
        for (id, peer) in &self.peers {
            out.insert(*id, peer.verifying_key);
        }
        out
    }

    /// Mint a fresh bundle if either:
    ///
    /// * the supplied `candidates` differ from the last minted
    ///   bundle's candidate set, or
    /// * the [`GOSSIP_REMINT_INTERVAL_SECS`] heartbeat timer has
    ///   elapsed since the last mint.
    ///
    /// On mint, the new sequence is persisted to the watermark spool
    /// BEFORE the bundle is broadcast. A persistence failure aborts
    /// the mint (fail-closed): the in-memory sequence is rolled back
    /// and the function returns `Err(WatermarkIo)`.
    pub fn maybe_mint_and_broadcast(
        &mut self,
        now: Instant,
        now_unix: u64,
        candidates: CandidateSet,
        transport: &GossipTransport,
    ) -> Result<Option<GossipBundle>, GossipNodeError> {
        let candidates_changed = self
            .last_minted_bundle
            .as_ref()
            .is_none_or(|b| b.candidates != candidates);
        let timer_elapsed = self
            .next_gossip_mint_at
            .is_none_or(|deadline| now >= deadline);
        if !candidates_changed && !timer_elapsed {
            return Ok(None);
        }
        // I2 fail-closed: minting requires the VERIFIED membership epoch
        // (it is bound into the signed bundle). No epoch, no mint —
        // stamping an invented value would let peers accept a bundle
        // whose epoch claim nothing verified. Unreachable in the daemon
        // (the transport attaches only after a verified membership
        // commit, which stamps the epoch first), so this is the
        // library-misuse belt.
        let Some(epoch) = self.local_membership_epoch else {
            return Err(GossipNodeError::MembershipEpochUnknown);
        };
        let next_sequence =
            self.gossip_sequence
                .checked_add(1)
                .ok_or(GossipNodeError::WatermarkCorrupt(
                    "local gossip sequence overflowed u64::MAX",
                ))?;
        let bundle = mint_bundle_with_timestamp(
            &self.signing_key,
            next_sequence,
            now_unix,
            epoch,
            candidates,
        )
        .map_err(GossipNodeError::Bundle)?;
        // Persist BEFORE updating in-memory state so a torn write
        // can't leave the daemon claiming a sequence it never
        // committed to disk.
        let proposed = GossipWatermark {
            local_sequence: next_sequence,
            seen: self.seen_gossip_sequences.clone(),
        };
        self.persist_watermark(&proposed)?;
        self.gossip_sequence = next_sequence;
        self.last_minted_bundle = Some(bundle.clone());
        self.next_gossip_mint_at = Some(now + self.remint_interval);
        self.minted_count = self.minted_count.saturating_add(1);
        // Broadcast to every registered peer. We collect errors
        // rather than failing the whole mint on the first one — a
        // single peer's transport failure shouldn't suppress
        // delivery to the rest of the mesh.
        for peer_id in self.ordered_peer_ids_for_rebroadcast(None, None) {
            // Copy the address out so the immutable `self.peers` borrow
            // ends before the failure arm bumps `push_failed_count`.
            let Some(push_addr) = self.peers.get(&peer_id).map(|peer| peer.push_addr) else {
                continue;
            };
            if let Err(err) = transport.push_bundle(push_addr, &bundle) {
                self.push_failed_count = self.push_failed_count.saturating_add(1);
                log::warn!(
                    "gossip_push_failed source={} target={:?} reason={}",
                    short_id(&self.local_node_id),
                    push_addr,
                    transport_error_kind(&err)
                );
            }
        }
        log::info!(
            "gossip_mint source={} seq={} peers={}",
            short_id(&self.local_node_id),
            next_sequence,
            self.peers.len()
        );
        Ok(Some(bundle))
    }

    /// Process one inbound datagram already received off the wire.
    /// Validates the wire form, runs the full `accept_bundle` check,
    /// applies the bundle, and re-pushes to every OTHER known peer.
    pub fn ingest_wire_bundle(
        &mut self,
        sender: Option<SocketAddr>,
        wire_bytes: &[u8],
        transport: &GossipTransport,
        now_unix: u64,
    ) -> Result<GossipIngestSummary, GossipNodeError> {
        if wire_bytes.len() > MAX_GOSSIP_DATAGRAM_BYTES {
            self.bump_reject_counter("oversized");
            return Err(GossipNodeError::Bundle(GossipError::WireMalformed(
                "datagram exceeds MAX_GOSSIP_DATAGRAM_BYTES",
            )));
        }
        let bundle = match deserialise_bundle(wire_bytes) {
            Ok(b) => b,
            Err(err) => {
                self.bump_reject_counter(error_kind(&err));
                log::warn!(
                    "gossip_reject_{} source=unknown sender={:?}",
                    error_kind(&err),
                    sender
                );
                return Err(GossipNodeError::Bundle(err));
            }
        };
        self.ingest_inbound_bundle(sender, bundle, transport, now_unix)
    }

    /// Same as [`Self::ingest_wire_bundle`] but the bundle has
    /// already been parsed (used by the integration test which
    /// drives the wire format directly).
    pub fn ingest_inbound_bundle(
        &mut self,
        sender: Option<SocketAddr>,
        bundle: GossipBundle,
        transport: &GossipTransport,
        now_unix: u64,
    ) -> Result<GossipIngestSummary, GossipNodeError> {
        let (summary, sender_id) =
            self.validate_and_apply_inbound_bundle(sender, bundle, now_unix)?;
        // Epidemic re-push: forward to every known peer except the
        // immediate sender (anti-loop hint) and the originator
        // itself (it already has the bundle by definition).
        for peer_id in
            self.ordered_peer_ids_for_rebroadcast(Some(summary.source_node_id), sender_id)
        {
            // Copy the address out so the immutable `self.peers` borrow
            // ends before the failure arm bumps `push_failed_count`.
            let Some(push_addr) = self.peers.get(&peer_id).map(|peer| peer.push_addr) else {
                continue;
            };
            if let Err(err) = transport.push_bundle(push_addr, &summary.bundle) {
                self.push_failed_count = self.push_failed_count.saturating_add(1);
                log::warn!(
                    "gossip_repush_failed source={} via={} target={:?} reason={}",
                    short_id(&summary.source_node_id),
                    short_id(&self.local_node_id),
                    push_addr,
                    transport_error_kind(&err)
                );
            }
        }
        Ok(summary.into_public())
    }

    /// Drive the full inbound verification + state-mutation path without
    /// epidemic re-push. This is only for local self-audits that must run on
    /// platforms where the UDP gossip transport is not implemented yet.
    pub(crate) fn ingest_inbound_bundle_without_rebroadcast_for_local_audit(
        &mut self,
        sender: Option<SocketAddr>,
        bundle: GossipBundle,
        now_unix: u64,
    ) -> Result<GossipIngestSummary, GossipNodeError> {
        let (summary, _) = self.validate_and_apply_inbound_bundle(sender, bundle, now_unix)?;
        Ok(summary.into_public())
    }

    fn validate_and_apply_inbound_bundle(
        &mut self,
        sender: Option<SocketAddr>,
        bundle: GossipBundle,
        now_unix: u64,
    ) -> Result<(InternalGossipIngestSummary, Option<[u8; 32]>), GossipNodeError> {
        // Drop a bundle that claims our own node id — we should
        // never accept our own gossip as if it came from another
        // peer. Fail closed.
        if bundle.source_node_id == self.local_node_id {
            self.bump_reject_counter("self_origin");
            return Err(GossipNodeError::Bundle(GossipError::UnknownSource));
        }
        // I2 fail-closed: without a VERIFIED membership epoch there is
        // no reference point for the epoch-skew window, so no inbound
        // bundle can be accepted at all. Unreachable in the daemon —
        // bundles only arrive once the transport is attached, which
        // happens strictly after the first verified membership commit
        // stamps the epoch (`sync_gossip_data_plane`).
        let Some(local_epoch) = self.local_membership_epoch else {
            self.bump_reject_counter("membership_epoch_unknown");
            log::warn!(
                "gossip_reject_membership_epoch_unknown source={} sender={:?}",
                short_id(&bundle.source_node_id),
                sender
            );
            return Err(GossipNodeError::MembershipEpochUnknown);
        };
        let known_peers = self.known_peer_keys();
        let mut probe_seen = self.seen_gossip_sequences.clone();
        if let Err(err) = accept_bundle_with_now(
            &bundle,
            &known_peers,
            &mut probe_seen,
            DEFAULT_FRESHNESS_WINDOW_SECS,
            local_epoch,
            now_unix,
        ) {
            let kind = error_kind(&err);
            self.bump_reject_counter(kind);
            log::warn!(
                "gossip_reject_{kind} source={} sender={:?}",
                short_id(&bundle.source_node_id),
                sender
            );
            return Err(GossipNodeError::Bundle(err));
        }
        // GM-1 / RSA-0034: signature/freshness/sequence all passed, but a
        // node currently Revoked/Quarantined in signed membership must
        // still be refused — defense-in-depth alongside the dataplane ACL
        // revocation check (DD-03/RSA-0007). Checked AFTER signature
        // verification (a forged bundle is rejected on its own merits
        // first) and BEFORE any state mutation (no watermark advance, no
        // endpoint admission, no re-push) so a revoked node gets zero
        // observable effect from presenting a bundle.
        if self.revoked_peer_ids.contains(&bundle.source_node_id) {
            self.bump_reject_counter("revoked_source");
            log::warn!(
                "gossip_reject_revoked_source source={} sender={:?}",
                short_id(&bundle.source_node_id),
                sender
            );
            return Err(GossipNodeError::Bundle(GossipError::RevokedSource));
        }
        // I3 — per-origin accept budget. Keyed on the VERIFIED source id and
        // applied AFTER signature verification on purpose: keying on an
        // unverified id would let an attacker forge a legitimate peer's id to
        // exhaust that peer's budget, turning the limiter itself into a denial
        // of service against honest gossip. Applied BEFORE any mutation, so a
        // throttled bundle advances no watermark, admits no endpoint and is
        // never re-pushed.
        if !self.consume_origin_budget(bundle.source_node_id, now_unix) {
            self.bump_reject_counter("origin_rate_limited");
            log::warn!(
                "gossip_reject_origin_rate_limited source={} sender={:?} budget={}/{}s",
                short_id(&bundle.source_node_id),
                sender,
                GOSSIP_PER_ORIGIN_ACCEPTS_PER_WINDOW,
                GOSSIP_PER_ORIGIN_WINDOW_SECS
            );
            return Err(GossipNodeError::Bundle(GossipError::WireMalformed(
                "per-origin gossip accept budget exceeded",
            )));
        }
        // accept_bundle_with_now passed against a clone of the
        // seen-state; commit it to the real ledger only after the
        // watermark spool write succeeds.
        let proposed = GossipWatermark {
            local_sequence: self.gossip_sequence,
            seen: probe_seen.clone(),
        };
        self.persist_watermark(&proposed)?;
        self.seen_gossip_sequences = probe_seen;
        let endpoints = crate::peer_gossip::flatten_endpoints(&bundle);
        self.applied_endpoints
            .insert(bundle.source_node_id, endpoints.clone());
        self.applied_bundle_timestamp_unix
            .insert(bundle.source_node_id, bundle.timestamp_unix);
        self.accepted_count = self.accepted_count.saturating_add(1);
        log::info!(
            "gossip_accept source={} seq={} candidates={}",
            short_id(&bundle.source_node_id),
            bundle.sequence,
            endpoints.len()
        );
        let sender_id: Option<[u8; 32]> = sender.and_then(|s| self.peer_id_for_addr(s));
        Ok((
            InternalGossipIngestSummary {
                source_node_id: bundle.source_node_id,
                sequence: bundle.sequence,
                applied_endpoints: endpoints,
                bundle,
            },
            sender_id,
        ))
    }

    /// The newest accepted endpoints of the member `member_node_id`, the
    /// signed timestamp of the bundle they came from, and whether the member
    /// is in the revoked set now. `None` when the member has no registered
    /// gossip identity, or nothing was accepted from it, or the timestamp of
    /// what was accepted is not known.
    pub fn accepted_endpoints_for_member(
        &self,
        member_node_id: &str,
    ) -> Option<(&[SocketAddr], u64, bool)> {
        let peer_id = self.peer_id_by_member_node.get(member_node_id)?;
        Some((
            self.applied_endpoints.get(peer_id)?.as_slice(),
            *self.applied_bundle_timestamp_unix.get(peer_id)?,
            self.revoked_peer_ids.contains(peer_id),
        ))
    }

    /// For tests of the readers: the gossip identity registered for a member.
    #[cfg(test)]
    pub fn member_peer_id_for_test(&self, member_node_id: &str) -> Option<[u8; 32]> {
        self.peer_id_by_member_node.get(member_node_id).copied()
    }

    /// For tests of the readers: place endpoints as if a bundle signed at
    /// `bundle_timestamp_unix` had been accepted from a registered member.
    #[cfg(test)]
    pub fn set_accepted_endpoints_for_test(
        &mut self,
        member_node_id: &str,
        endpoints: Vec<SocketAddr>,
        bundle_timestamp_unix: u64,
    ) -> bool {
        let Some(peer_id) = self.peer_id_by_member_node.get(member_node_id).copied() else {
            return false;
        };
        self.applied_endpoints.insert(peer_id, endpoints);
        self.applied_bundle_timestamp_unix
            .insert(peer_id, bundle_timestamp_unix);
        true
    }

    fn peer_id_for_addr(&self, addr: SocketAddr) -> Option<[u8; 32]> {
        for (id, peer) in &self.peers {
            if peer.push_addr == addr {
                return Some(*id);
            }
        }
        None
    }

    fn ordered_peer_ids_for_rebroadcast(
        &self,
        origin: Option<[u8; 32]>,
        sender: Option<[u8; 32]>,
    ) -> Vec<[u8; 32]> {
        let mut anchor = Vec::new();
        let mut ordinary = Vec::new();
        for peer_id in self.peers.keys().copied() {
            if Some(peer_id) == origin || Some(peer_id) == sender {
                continue;
            }
            // FIS-0003 phase 1: a revoked peer gets zero outbound gossip —
            // the inbound arm (GM-1/RSA-0034) already rejects its bundles;
            // this closes the re-push direction so revocation fully
            // excludes it from the epidemic.
            if self.revoked_peer_ids.contains(&peer_id) {
                continue;
            }
            if self.anchor_gossip_seed_peer_ids.contains(&peer_id) {
                anchor.push(peer_id);
            } else {
                ordinary.push(peer_id);
            }
        }
        anchor.sort_unstable();
        ordinary.sort_unstable();
        anchor.extend(ordinary);
        anchor
    }

    fn persist_watermark(&self, watermark: &GossipWatermark) -> Result<(), GossipNodeError> {
        let Some(path) = self.watermark_path.as_deref() else {
            // No watermark configured — pure in-memory mode (only
            // used by tests). Fail open here is correct because no
            // attacker can roll back a spool that doesn't exist.
            return Ok(());
        };
        write_gossip_watermark(path, watermark)
    }

    /// Consume one unit of `source`'s per-window accept budget.
    /// Returns false when the budget is exhausted.
    ///
    /// A plain sliding window rather than a token bucket: the mint cadence is
    /// fixed and low, so the extra state a bucket needs buys nothing here, and
    /// a window is far easier to reason about when reviewing whether a
    /// throttled peer can be starved.
    fn consume_origin_budget(&mut self, source: [u8; 32], now_unix: u64) -> bool {
        let entry = self.origin_rates.entry(source).or_default();
        // Reset on window roll. `saturating_sub` also covers a backwards
        // clock: `now < window_start` yields 0, which is inside the window,
        // so a clock step cannot silently widen the budget.
        if now_unix.saturating_sub(entry.window_start_unix) >= GOSSIP_PER_ORIGIN_WINDOW_SECS {
            entry.window_start_unix = now_unix;
            entry.accepts_in_window = 0;
        }
        if entry.accepts_in_window >= GOSSIP_PER_ORIGIN_ACCEPTS_PER_WINDOW {
            return false;
        }
        entry.accepts_in_window = entry.accepts_in_window.saturating_add(1);
        true
    }

    fn bump_reject_counter(&mut self, kind: &'static str) {
        *self.rejected_counts.entry(kind).or_insert(0) += 1;
    }
}

pub fn anchor_runtime_view_from_membership(state: &MembershipState) -> AnchorRuntimeView {
    AnchorRuntimeView {
        anchor_gossip_seed_peer_ids: anchor_gossip_seed_peer_ids_from_membership(state),
        port_mapping_authority_node_id: select_port_mapping_authority_node_id(&state.nodes),
    }
}

pub fn anchor_gossip_seed_peer_ids_from_membership(state: &MembershipState) -> Vec<[u8; 32]> {
    let mut ids = state
        .nodes
        .iter()
        .filter(|node| node.status == MembershipNodeStatus::Active)
        .filter(|node| {
            node.capabilities
                .contains(&RoleCapability::AnchorGossipSeed)
        })
        .filter_map(|node| decode_hex32(node.node_pubkey_hex.as_str()))
        .collect::<Vec<_>>();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// GM-1 / RSA-0034: raw pubkeys of every node currently Revoked or
/// Quarantined in signed membership, for [`GossipNode::set_revoked_peer_ids`].
/// Mirrors [`anchor_gossip_seed_peer_ids_from_membership`]'s shape exactly.
pub fn revoked_peer_ids_from_membership(state: &MembershipState) -> Vec<[u8; 32]> {
    let mut ids = state
        .nodes
        .iter()
        .filter(|node| {
            matches!(
                node.status,
                MembershipNodeStatus::Revoked | MembershipNodeStatus::Quarantined
            )
        })
        .filter_map(|node| decode_hex32(node.node_pubkey_hex.as_str()))
        .collect::<Vec<_>>();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// I1c/I1d — one desired gossip peer registration, derived from VERIFIED
/// membership plus the verified assignment bundle's overlay address map.
/// Consumed by `DaemonRuntime::sync_gossip_data_plane` via
/// [`GossipNode::register_peer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipPeerRegistration {
    /// The MEMBERSHIP node this key belongs to (QH-36: drives the
    /// replace-on-rotation semantics in `register_member_peer`).
    pub member_node_id: String,
    pub peer_node_id: [u8; 32],
    pub verifying_key: VerifyingKey,
    pub push_addr: SocketAddr,
}

/// I1c/I1d — compute the gossip peer registrations for the current
/// verified membership snapshot.
///
/// Trust and addressing rules (all fail-closed by OMISSION — an entry that
/// cannot be derived from verified state is skipped, never guessed):
///
/// * Only `Active` members are candidates; Revoked/Quarantined/unknown
///   entries never produce a registration (they are additionally rejected
///   inbound via the revoked set, GM-1/RSA-0034).
/// * The peer id AND the verifying key are the member's 32-byte
///   `node_pubkey_hex` from signed membership. That value is the contract:
///   membership publishes each node's GOSSIP verifying key (the
///   `derive_gossip_signing_key` sub-key, I1a), exactly as the D2.7
///   enrollment flow registers the enrollee-presented key. An entry whose
///   pubkey is not a canonical Ed25519 point is skipped.
/// * The push address is the peer's OVERLAY (tunnel) address from the
///   verified assignment bundle's `allowed_ips` host CIDRs, on
///   [`RUSTYNET_GOSSIP_PORT`] — gossip rides the encrypted mesh. A member
///   with no overlay address in the current bundle is skipped this tick
///   (never a raw-Internet fallback: a public address would not traverse
///   NAT and must never be invented from unsigned inputs).
/// * The local node never registers itself (matched by membership node id
///   AND by gossip node id, so a membership entry claiming our key is
///   also excluded).
///
/// Output is sorted by peer id and deduplicated on it (first occurrence
/// wins) so the registration pass is deterministic even against a
/// pathological snapshot carrying the same pubkey twice.
pub fn gossip_peer_registrations_from_membership(
    state: &MembershipState,
    overlay_addr_of: &BTreeMap<String, IpAddr>,
    local_membership_node_id: &str,
    local_gossip_node_id: &[u8; 32],
) -> Vec<GossipPeerRegistration> {
    let mut out = Vec::new();
    for member in &state.nodes {
        if member.status != MembershipNodeStatus::Active {
            continue;
        }
        if member.node_id == local_membership_node_id {
            continue;
        }
        let Some(peer_node_id) = decode_hex32(member.node_pubkey_hex.as_str()) else {
            continue;
        };
        if &peer_node_id == local_gossip_node_id {
            continue;
        }
        let Ok(verifying_key) = VerifyingKey::from_bytes(&peer_node_id) else {
            continue;
        };
        let Some(overlay_addr) = overlay_addr_of.get(member.node_id.as_str()) else {
            continue;
        };
        out.push(GossipPeerRegistration {
            member_node_id: member.node_id.clone(),
            peer_node_id,
            verifying_key,
            push_addr: SocketAddr::new(*overlay_addr, RUSTYNET_GOSSIP_PORT),
        });
    }
    out.sort_unstable_by_key(|registration| registration.peer_node_id);
    out.dedup_by(|a, b| a.peer_node_id == b.peer_node_id);
    out
}

/// Pin-then-Seniority: pinned nodes (via `AnchorPortMappingPinned`) sort
/// first; among pinned or among unpinned nodes, longest membership
/// (`joined_at_unix` ascending) wins, node_id as final deterministic
/// tie-break. Pure function over the signed membership snapshot only —
/// every node evaluates it independently against the same state and
/// gets the same answer, with zero coordination. Pin fallback is not a
/// separate branch: a pinned node that fails the eligibility filters
/// (revoked, quarantined, capability stripped) simply drops out of the
/// `min_by_key` scan, landing on the same seniority winner every other
/// node would compute.
pub fn select_port_mapping_authority_node_id(nodes: &[MembershipNode]) -> Option<String> {
    nodes
        .iter()
        .filter(|node| node.status == MembershipNodeStatus::Active)
        .filter(|node| {
            node.capabilities
                .contains(&RoleCapability::AnchorPortMappingAuthoritative)
        })
        .min_by_key(|node| {
            let pinned = node
                .capabilities
                .contains(&RoleCapability::AnchorPortMappingPinned);
            (!pinned, node.joined_at_unix, node.node_id.as_str())
        })
        .map(|node| node.node_id.clone())
}

/// One-shot result of an accepted inbound bundle. Returned by
/// [`GossipNode::ingest_inbound_bundle`] so the caller can update
/// any downstream caches (e.g. the connect path's per-peer endpoint
/// cache).
#[derive(Debug, Clone)]
pub struct GossipIngestSummary {
    pub source_node_id: [u8; 32],
    pub sequence: u64,
    pub applied_endpoints: Vec<SocketAddr>,
}

struct InternalGossipIngestSummary {
    source_node_id: [u8; 32],
    sequence: u64,
    applied_endpoints: Vec<SocketAddr>,
    bundle: GossipBundle,
}

impl InternalGossipIngestSummary {
    fn into_public(self) -> GossipIngestSummary {
        GossipIngestSummary {
            source_node_id: self.source_node_id,
            sequence: self.sequence,
            applied_endpoints: self.applied_endpoints,
        }
    }
}

/// Every reject kind that can appear as a key in `rejected_counts`.
///
/// Sizing this by grepping `GossipError` yields 12 and misses four:
/// `oversized`, `self_origin`, `membership_epoch_unknown` and
/// `origin_rate_limited` are ad-hoc literals at their `bump_reject_counter`
/// call sites rather than enum variants — and the last of those is the
/// per-origin accept limiter, the one counter the status surface exists to
/// expose. (`revoked_source` is also passed as a literal at one site but is
/// already one of the 12, so it is not a seventeenth.)
///
/// `every_error_kind_is_listed_in_the_published_vocabulary`, together with
/// the exhaustive mirror beside it, ties this to `error_kind`: adding a
/// `GossipError` variant fails the build in the mirror, and satisfying the
/// mirror requires naming the new kind, which the test then requires to be
/// present here. It does NOT catch a brand-new ad-hoc literal added at a
/// new `bump_reject_counter` call site; that residual gap is recorded in
/// the status-surface plan's §6.
///
/// Note this is a vocabulary, not a report: `gossip_reject_reasons`
/// renders only kinds that have actually fired, so an operator still
/// cannot distinguish "this kind has never happened" from "this kind does
/// not exist" without consulting this list.
pub const ALL_GOSSIP_REJECT_KINDS: [&str; 16] = [
    "unknown_source",
    "revoked_source",
    "signature_invalid",
    "timestamp_outside_window",
    "sequence_not_monotonic",
    "epoch_outside_window",
    "too_many_candidates",
    "unreachable_candidate",
    "timestamp_unavailable",
    "wire_version_mismatch",
    "wire_truncated",
    "wire_malformed",
    "oversized",
    "self_origin",
    "membership_epoch_unknown",
    "origin_rate_limited",
];

/// Map a `GossipError` to a short, fixed-vocabulary string. Used as
/// the counter key in `rejected_counts` and as the log tag. NEVER
/// includes user data.
pub fn error_kind(err: &GossipError) -> &'static str {
    match err {
        GossipError::UnknownSource => "unknown_source",
        GossipError::RevokedSource => "revoked_source",
        GossipError::SignatureInvalid => "signature_invalid",
        GossipError::TimestampOutsideWindow { .. } => "timestamp_outside_window",
        GossipError::SequenceNotMonotonic { .. } => "sequence_not_monotonic",
        GossipError::EpochOutsideWindow { .. } => "epoch_outside_window",
        GossipError::TooManyCandidates { .. } => "too_many_candidates",
        GossipError::UnreachableCandidate { .. } => "unreachable_candidate",
        GossipError::TimestampUnavailable => "timestamp_unavailable",
        GossipError::WireVersionMismatch { .. } => "wire_version_mismatch",
        GossipError::WireTruncated { .. } => "wire_truncated",
        GossipError::WireMalformed(_) => "wire_malformed",
    }
}

fn transport_error_kind(err: &TransportError) -> &'static str {
    match err {
        TransportError::Oversized { .. } => "oversized",
        TransportError::InvalidBundle(_) => "invalid_bundle",
        TransportError::Io(_) => "io",
        TransportError::Unsupported(_) => "unsupported",
    }
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    // Append lowercase hex without a per-byte `format!` allocation.
    for &byte in bytes {
        // Nibble arithmetic instead of a table index: a u8's high nibble is
        // 0..=15 by construction and its low nibble 0..=15, so no index can
        // fall outside the hex alphabet. Same output bytes as HEX_LOWER[n].
        let (hi, lo) = (byte >> 4, byte & 0x0f);
        let hi_char = if hi < 10 { b'0' + hi } else { b'a' + (hi - 10) };
        let lo_char = if lo < 10 { b'0' + lo } else { b'a' + (lo - 10) };
        out.push(hi_char as char);
        out.push(lo_char as char);
    }
}

/// 8-byte hex prefix of a node id, suitable for shared logs. Same
/// shape as the existing log markers in `daemon.rs` for trust /
/// traversal / membership events.
fn short_id(id: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    push_hex(&mut out, &id[..8]);
    out
}

pub(crate) fn decode_hex32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    // The `len() != 64` gate above makes chunks(2) yield exactly 32 chunks,
    // so the zip covers every slot without an index.
    for (chunk, slot) in value.as_bytes().chunks(2).zip(out.iter_mut()) {
        let hex = std::str::from_utf8(chunk).ok()?;
        *slot = u8::from_str_radix(hex, 16).ok()?;
    }
    Some(out)
}

/// Read a gossip watermark file. Returns `Ok(default)` if the file
/// is absent. Returns `Err(WatermarkCorrupt)` on any structural
/// mismatch.
/// Read a watermark file, refusing to buffer more than
/// [`MAX_GOSSIP_WATERMARK_BYTES`] before any structural parse. A corrupt or
/// hostile daemon that managed to write a huge file at the spool path must not
/// be able to exhaust memory on load (anti-DoS, fail-closed). Mirrors
/// `key_rotation::read_bounded`.
fn read_gossip_watermark_bounded(path: &Path) -> Result<String, GossipNodeError> {
    use std::io::Read;
    let file = fs::File::open(path).map_err(|err| GossipNodeError::WatermarkIo(err.to_string()))?;
    let mut buf = String::new();
    file.take(MAX_GOSSIP_WATERMARK_BYTES as u64 + 1)
        .read_to_string(&mut buf)
        .map_err(|err| GossipNodeError::WatermarkIo(err.to_string()))?;
    if buf.len() > MAX_GOSSIP_WATERMARK_BYTES {
        return Err(GossipNodeError::WatermarkCorrupt(
            "watermark file exceeds maximum size",
        ));
    }
    Ok(buf)
}

pub fn load_gossip_watermark(path: &Path) -> Result<GossipWatermark, GossipNodeError> {
    let content = read_gossip_watermark_bounded(path)?;
    let mut version: Option<u8> = None;
    let mut local_sequence: Option<u64> = None;
    let mut seen = SeenSequenceState::new();
    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(GossipNodeError::WatermarkCorrupt(
                "watermark line missing key/value separator",
            ));
        };
        match key {
            "version" => {
                version = value
                    .parse::<u8>()
                    .ok()
                    .or(Some(0))
                    .filter(|_| value.chars().all(|c| c.is_ascii_digit()));
            }
            "local_sequence" => {
                local_sequence = value.parse::<u64>().ok();
                if local_sequence.is_none() {
                    return Err(GossipNodeError::WatermarkCorrupt(
                        "watermark local_sequence is not a u64",
                    ));
                }
            }
            "seen" => {
                // seen=<hex32>:<u64>,<hex32>:<u64>,...
                if value.is_empty() {
                    continue;
                }
                for entry in value.split(',') {
                    let Some((id_hex, seq_str)) = entry.split_once(':') else {
                        return Err(GossipNodeError::WatermarkCorrupt(
                            "watermark seen entry missing colon",
                        ));
                    };
                    if id_hex.len() != 64 {
                        return Err(GossipNodeError::WatermarkCorrupt(
                            "watermark seen entry id is not 64 hex chars",
                        ));
                    }
                    let mut id = [0u8; 32];
                    // The `len() != 64` gate above makes chunks(2) yield
                    // exactly 32 chunks, so the zip covers every slot.
                    for (chunk, slot) in id_hex.as_bytes().chunks(2).zip(id.iter_mut()) {
                        let hex = std::str::from_utf8(chunk).map_err(|_| {
                            GossipNodeError::WatermarkCorrupt(
                                "watermark seen entry id is not ASCII hex",
                            )
                        })?;
                        *slot = u8::from_str_radix(hex, 16).map_err(|_| {
                            GossipNodeError::WatermarkCorrupt(
                                "watermark seen entry id is not valid hex",
                            )
                        })?;
                    }
                    let seq = seq_str.parse::<u64>().map_err(|_| {
                        GossipNodeError::WatermarkCorrupt(
                            "watermark seen entry sequence is not a u64",
                        )
                    })?;
                    seen.record(id, seq);
                }
            }
            _ => {
                return Err(GossipNodeError::WatermarkCorrupt(
                    "watermark file contains unknown key",
                ));
            }
        }
    }
    if version != Some(GOSSIP_WATERMARK_WIRE_VERSION) {
        return Err(GossipNodeError::WatermarkCorrupt(
            "watermark file version mismatch",
        ));
    }
    Ok(GossipWatermark {
        local_sequence: local_sequence.ok_or(GossipNodeError::WatermarkCorrupt(
            "watermark missing local_sequence",
        ))?,
        seen,
    })
}

/// Atomically write a gossip watermark file. Uses the existing
/// daemon convention: write to a temp file in the same directory,
/// `sync_all`, then `rename`. This is the same pattern as
/// `persist_membership_watermark` (daemon.rs:9593).
pub fn write_gossip_watermark(
    path: &Path,
    watermark: &GossipWatermark,
) -> Result<(), GossipNodeError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| GossipNodeError::WatermarkIo(err.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Best-effort tightening of the parent directory's
            // permissions. The existing membership watermark spool
            // uses the same 0o700 lock; we mirror that. A failure
            // here would indicate the parent is owned by a different
            // uid (e.g. the membership-watermark already locked it)
            // which is fine — we don't need to re-tighten in that
            // case.
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let mut payload = String::new();
    payload.push_str(&format!("version={GOSSIP_WATERMARK_WIRE_VERSION}\n"));
    payload.push_str(&format!("local_sequence={}\n", watermark.local_sequence));
    payload.push_str("seen=");
    let mut entries: Vec<([u8; 32], u64)> = Vec::new();
    // SeenSequenceState exposes source_count() and highest_accepted
    // but not an iterator. Use the public API to extract entries by
    // looking up every known sequence the test may have planted —
    // but in production we need an iterator. Provide a lightweight
    // dump via a temporary fold over the public surface.
    //
    // The `SeenSequenceState` is currently a thin wrapper over
    // `HashMap<[u8;32], u64>` in `peer_gossip.rs`. We add a public
    // iterator on the next change; for now use `as_pairs_for_spool`
    // (a tiny helper added to `peer_gossip.rs` alongside the wire
    // format work). If the helper is missing the watermark spool
    // simply writes an empty `seen=` line which preserves
    // correctness: an empty ledger is the "no bundles seen yet"
    // initial state, which is the worst case for the daemon
    // restart (we'd accept any sequence ≥ 1 from each peer, which
    // is still safe because we have the freshness window).
    for (id, seq) in watermark.seen.iter_pairs_for_spool() {
        entries.push((*id, *seq));
    }
    entries.sort_by_key(|(id, _)| *id);
    let mut first = true;
    for (id, seq) in entries {
        if !first {
            payload.push(',');
        }
        first = false;
        push_hex(&mut payload, &id);
        payload.push(':');
        payload.push_str(&seq.to_string());
    }
    payload.push('\n');
    let temp_path = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut temp = options
        .open(&temp_path)
        .map_err(|err| GossipNodeError::WatermarkIo(err.to_string()))?;
    if let Err(err) = temp.write_all(payload.as_bytes()) {
        let _ = fs::remove_file(&temp_path);
        return Err(GossipNodeError::WatermarkIo(err.to_string()));
    }
    if let Err(err) = temp.sync_all() {
        let _ = fs::remove_file(&temp_path);
        return Err(GossipNodeError::WatermarkIo(err.to_string()));
    }
    drop(temp);
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(GossipNodeError::WatermarkIo(err.to_string()));
    }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let parent_dir =
            fs::File::open(parent).map_err(|err| GossipNodeError::WatermarkIo(err.to_string()))?;
        parent_dir
            .sync_all()
            .map_err(|err| GossipNodeError::WatermarkIo(err.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    // These imports are used only by the `#[cfg(unix)]` transport-backed tests
    // below (the gossip transport is unix-only in this slice — Track Beta), so
    // gate them to match, or they are unused on Windows under `-D warnings`.
    #[cfg(unix)]
    use crate::dataplane_candidates::CandidateSet;
    #[cfg(unix)]
    use crate::gossip_transport::GossipTransport;
    #[cfg(unix)]
    use crate::peer_gossip::mint_bundle_with_timestamp;
    use ed25519_dalek::SigningKey;
    use rustynet_control::membership::{
        MEMBERSHIP_SCHEMA_VERSION, MembershipApprover, MembershipApproverRole,
        MembershipApproverStatus,
    };
    #[cfg(unix)]
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;

    #[cfg(unix)]
    fn loopback_bind() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    /// Membership epoch used by these tests (mirrors the peer_gossip
    /// test const). `make_node` stamps it so mint/ingest work; tests
    /// that pin the missing-epoch fail-closed path construct their
    /// node directly instead.
    const TEST_EPOCH: u64 = 7;

    fn make_node(byte: u8, watermark_dir: &Path) -> GossipNode {
        let signing_key = SigningKey::from_bytes(&[byte; 32]);
        let path = watermark_dir.join(format!("gossip-{byte}.watermark"));
        let mut node = GossipNode::new(signing_key, Some(path)).expect("node ctor");
        node.set_local_membership_epoch(TEST_EPOCH);
        node
    }

    fn peer_key(byte: u8) -> (SigningKey, [u8; 32], VerifyingKey) {
        let key = SigningKey::from_bytes(&[byte; 32]);
        let verifying = key.verifying_key();
        (key.clone(), verifying.to_bytes(), verifying)
    }

    fn any_addr(port: u16) -> SocketAddr {
        SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            port,
        )
    }

    // ── QH-36: member-attributed registration replaces a rotated key ────────

    #[test]
    fn member_key_rotation_evicts_the_old_key_entry() {
        // Before register_member_peer existed, RotateNodeKey left the
        // rotated-away key registered (routable AND verifying inbound)
        // for the daemon's process lifetime — revocation later removed
        // only the NEW key. Pin: registering node-x's new key removes
        // node-x's old key in the same call.
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(1, dir.path());
        let (_w_key, w_id, w_verifying) = peer_key(0x22);
        let (_g_key, g_id, g_verifying) = peer_key(0x33);

        node.register_member_peer("node-x", w_id, w_verifying, any_addr(1001));
        assert!(node.peers.contains_key(&w_id));

        node.register_member_peer("node-x", g_id, g_verifying, any_addr(1002));
        assert!(
            !node.peers.contains_key(&w_id),
            "the rotated-away key must lose its registration in the same tick"
        );
        assert!(node.peers.contains_key(&g_id));
    }

    #[test]
    fn member_registration_does_not_touch_other_members_keys() {
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(1, dir.path());
        let (_ka, a_id, a_verifying) = peer_key(0x44);
        let (_kb, b_id, b_verifying) = peer_key(0x55);

        node.register_member_peer("node-a", a_id, a_verifying, any_addr(1001));
        node.register_member_peer("node-b", b_id, b_verifying, any_addr(1002));
        assert!(node.peers.contains_key(&a_id));
        assert!(node.peers.contains_key(&b_id));

        // Re-registering node-a with the SAME key is idempotent and must
        // not disturb anyone.
        node.register_member_peer("node-a", a_id, a_verifying, any_addr(1003));
        assert!(node.peers.contains_key(&a_id));
        assert!(node.peers.contains_key(&b_id));
    }

    #[test]
    fn plain_register_peer_stays_additive_for_pre_membership_enrollment() {
        // Enrollment can register a peer BEFORE its membership entry
        // commits; the identity-less path must stay additive so that
        // onboarding window keeps working (the deliberate behaviour the
        // QH-36 ledger warned a naive prune would regress).
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(1, dir.path());
        let (_ka, a_id, a_verifying) = peer_key(0x66);
        let (_kb, b_id, b_verifying) = peer_key(0x77);

        node.register_peer(a_id, a_verifying, any_addr(1001));
        node.register_peer(b_id, b_verifying, any_addr(1002));
        assert!(node.peers.contains_key(&a_id) && node.peers.contains_key(&b_id));
    }

    #[test]
    fn unregister_clears_the_member_attribution_index() {
        // After revocation removes a key, the membership slot must not
        // keep claiming it: a later register_member_peer for the same
        // node must land cleanly, and re-registering the OLD key through
        // the member path must evict it again rather than slip back in
        // unindexed.
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(1, dir.path());
        let (_kw, w_id, w_verifying) = peer_key(0x88);
        let (_kg, g_id, g_verifying) = peer_key(0x99);

        node.register_member_peer("node-x", w_id, w_verifying, any_addr(1001));
        assert!(node.unregister_peer(&w_id));

        node.register_member_peer("node-x", g_id, g_verifying, any_addr(1002));
        assert!(node.peers.contains_key(&g_id));

        // The stale key tries to come back attributed to the same node:
        // it replaces g (last verified writer wins), never coexists.
        node.register_member_peer("node-x", w_id, w_verifying, any_addr(1003));
        assert!(node.peers.contains_key(&w_id));
        assert!(
            !node.peers.contains_key(&g_id),
            "one membership node must never hold two live key entries"
        );
    }

    fn hex32(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn membership_node(
        node_id: &str,
        pubkey_byte: u8,
        capabilities: Vec<RoleCapability>,
    ) -> MembershipNode {
        MembershipNode {
            node_id: node_id.to_owned(),
            node_pubkey_hex: hex32(pubkey_byte),
            owner: "owner".to_owned(),
            status: MembershipNodeStatus::Active,
            roles: vec!["tag:servers".to_owned()],
            capabilities,
            joined_at_unix: 100,
            updated_at_unix: 100,
        }
    }

    fn membership_state(nodes: Vec<MembershipNode>) -> MembershipState {
        MembershipState {
            schema_version: MEMBERSHIP_SCHEMA_VERSION,
            network_id: "net-1".to_owned(),
            epoch: 1,
            nodes,
            approver_set: vec![MembershipApprover {
                approver_id: "owner-1".to_owned(),
                approver_pubkey_hex: hex32(0xee),
                role: MembershipApproverRole::Owner,
                status: MembershipApproverStatus::Active,
                created_at_unix: 100,
            }],
            quorum_threshold: 1,
            metadata_hash: None,
            tombstones: Vec::new(),
        }
    }

    #[test]
    fn fresh_node_starts_with_zero_sequence_and_empty_state() {
        let dir = TempDir::new().expect("tempdir");
        let node = make_node(1, dir.path());
        assert_eq!(node.gossip_sequence, 0);
        assert_eq!(node.seen_gossip_sequences.source_count(), 0);
        assert!(node.last_minted_bundle.is_none());
        assert_eq!(node.accepted_count, 0);
        assert_eq!(node.minted_count, 0);
        assert_eq!(node.push_failed_count, 0);
    }

    /// Compile-time exhaustiveness guard for the test below.
    ///
    /// `all_variants` there is hand-maintained, so on its own it would go
    /// stale silently: adding a `GossipError` variant forces a new arm in
    /// `error_kind` (that match is exhaustive) but nothing would force the
    /// test array or `ALL_GOSSIP_REJECT_KINDS` to grow, and the test would
    /// keep passing while the new kind stayed invisible on the status
    /// surface. This match makes that a BUILD failure right here, next to
    /// the list that needs updating.
    ///
    /// It returns the kind rather than `()` on purpose. An or-pattern
    /// guard would only force the guard itself to be updated: a new
    /// variant could be appended to the pattern and both the build and
    /// this test would go green with the vocabulary still stale — one
    /// indirection short of the guarantee. Returning the kind means a new
    /// variant forces a new arm carrying its kind STRING, which the test
    /// then requires to be present in `ALL_GOSSIP_REJECT_KINDS`, and
    /// cross-checks against `error_kind` so this mirror cannot drift from
    /// the production mapper either.
    fn kind_via_exhaustive_mirror(err: &GossipError) -> &'static str {
        match err {
            GossipError::UnknownSource => "unknown_source",
            GossipError::RevokedSource => "revoked_source",
            GossipError::SignatureInvalid => "signature_invalid",
            GossipError::TimestampOutsideWindow { .. } => "timestamp_outside_window",
            GossipError::SequenceNotMonotonic { .. } => "sequence_not_monotonic",
            GossipError::EpochOutsideWindow { .. } => "epoch_outside_window",
            GossipError::TooManyCandidates { .. } => "too_many_candidates",
            GossipError::UnreachableCandidate { .. } => "unreachable_candidate",
            GossipError::TimestampUnavailable => "timestamp_unavailable",
            GossipError::WireVersionMismatch { .. } => "wire_version_mismatch",
            GossipError::WireTruncated { .. } => "wire_truncated",
            GossipError::WireMalformed(_) => "wire_malformed",
        }
    }

    /// Ties `ALL_GOSSIP_REJECT_KINDS` to the code rather than to a second
    /// hardcoded list, so a future reject reason cannot be silently
    /// invisible on the status surface.
    ///
    /// Honest about its limits: the enum half is guarded at compile time
    /// by `assert_all_gossip_error_variants_are_accounted_for` above. The
    /// four ad-hoc literals bumped at call sites have no such guard — a
    /// brand-new literal added at a new call site would still escape both
    /// this test and the vocabulary. That residual gap is recorded in the
    /// status-surface plan's §6.
    #[test]
    fn every_error_kind_is_listed_in_the_published_vocabulary() {
        let all_variants = [
            GossipError::UnknownSource,
            GossipError::RevokedSource,
            GossipError::SignatureInvalid,
            GossipError::TimestampOutsideWindow { drift_secs: 1 },
            GossipError::SequenceNotMonotonic {
                last_seen: 2,
                presented: 1,
            },
            GossipError::EpochOutsideWindow {
                local_epoch: 5,
                presented_epoch: 1,
            },
            GossipError::TooManyCandidates {
                presented: 9,
                max: 8,
            },
            GossipError::UnreachableCandidate {
                addr: "127.0.0.1:1".to_owned(),
            },
            GossipError::TimestampUnavailable,
            GossipError::WireVersionMismatch {
                expected: 1,
                presented: 2,
            },
            GossipError::WireTruncated {
                needed: 4,
                available: 1,
            },
            GossipError::WireMalformed("reason"),
        ];

        // Pinned so the array cannot silently shrink while the
        // compile-time guard above still passes.
        assert_eq!(
            all_variants.len(),
            12,
            "every GossipError variant must be sampled here"
        );

        let mut enum_kinds = Vec::new();
        for variant in &all_variants {
            let kind = error_kind(variant);
            assert_eq!(
                kind,
                kind_via_exhaustive_mirror(variant),
                "the exhaustive mirror disagrees with the production error_kind mapper"
            );
            assert!(
                ALL_GOSSIP_REJECT_KINDS.contains(&kind),
                "error_kind produced {kind:?}, which is missing from ALL_GOSSIP_REJECT_KINDS"
            );
            enum_kinds.push(kind);
        }
        enum_kinds.sort_unstable();
        enum_kinds.dedup();
        assert_eq!(
            enum_kinds.len(),
            12,
            "each variant must map to its own kind; a duplicate would hide one variant \
             behind another's counter"
        );

        // The four kinds that are ad-hoc literals at their call sites and
        // so are invisible to the exhaustive match above.
        for literal in [
            "oversized",
            "self_origin",
            "membership_epoch_unknown",
            "origin_rate_limited",
        ] {
            assert!(
                ALL_GOSSIP_REJECT_KINDS.contains(&literal),
                "{literal} is bumped at a call site but is not published"
            );
        }

        let mut unique = ALL_GOSSIP_REJECT_KINDS.to_vec();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            ALL_GOSSIP_REJECT_KINDS.len(),
            "vocabulary must not contain duplicates"
        );
    }

    /// Both outbound push paths must feed the same counter. `minted_count`
    /// is bumped before the broadcast loop and regardless of push success,
    /// so without this a node whose every push fails still reports a
    /// healthy rising mint count — and counting only the mint loop would
    /// leave epidemic relays blind, where re-push is the dominant path.
    ///
    /// The failure is forced by address family mismatch: an IPv4-bound
    /// socket cannot `send_to` an IPv6 peer, so no network is involved.
    #[cfg(unix)]
    #[test]
    fn push_failures_are_counted_on_the_mint_path() {
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(1, dir.path());
        let transport = GossipTransport::bind(loopback_bind()).expect("transport");
        node.set_local_membership_epoch(1);
        node.register_peer(
            [77u8; 32],
            SigningKey::from_bytes(&[78u8; 32]).verifying_key(),
            "[::1]:40099".parse().expect("v6 peer addr"),
        );

        assert_eq!(node.push_failed_count, 0);
        let mut candidates = CandidateSet::default();
        candidates
            .v4_host
            .push(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));

        node.maybe_mint_and_broadcast(Instant::now(), 1_700_000_000, candidates, &transport)
            .expect("mint succeeds even when delivery fails");

        assert_eq!(
            node.minted_count, 1,
            "the mint itself succeeded: signed and watermark-committed"
        );
        assert_eq!(
            node.push_failed_count, 1,
            "a failed delivery must be counted separately from the mint"
        );
    }

    /// The epidemic re-push is the SECOND outbound path, and on a node
    /// acting as a relay it is the dominant one. Counting only the mint
    /// broadcast would leave "every outbound push fails" invisible on
    /// exactly the nodes where it matters most.
    #[cfg(unix)]
    #[test]
    fn push_failures_are_counted_on_the_repush_path() {
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(5, dir.path());
        let transport = GossipTransport::bind(loopback_bind()).expect("transport");

        // The bundle's origin, registered so the bundle is accepted.
        let sender_key = SigningKey::from_bytes(&[8u8; 32]);
        let sender_id = sender_key.verifying_key().to_bytes();
        node.register_peer(sender_id, sender_key.verifying_key(), loopback_bind());

        // A THIRD peer, which the accepted bundle is re-pushed to. Its
        // address is IPv6 while the transport socket is IPv4-bound, so the
        // send fails deterministically without any network.
        let other_key = SigningKey::from_bytes(&[9u8; 32]);
        node.register_peer(
            other_key.verifying_key().to_bytes(),
            other_key.verifying_key(),
            "[::1]:40099".parse().expect("v6 peer addr"),
        );

        let bundle = mint_bundle_with_timestamp(
            &sender_key,
            1,
            1_700_000_000,
            TEST_EPOCH,
            CandidateSet::default(),
        )
        .unwrap();

        assert_eq!(node.push_failed_count, 0);
        node.ingest_inbound_bundle(None, bundle, &transport, 1_700_000_000)
            .expect("a known peer's bundle must be accepted");

        assert_eq!(
            node.accepted_count, 1,
            "precondition: the bundle was accepted, so re-push ran"
        );
        assert_eq!(
            node.push_failed_count, 1,
            "a failed epidemic re-push must be counted too"
        );
        assert_eq!(
            node.minted_count, 0,
            "re-push is not a mint; the counters must stay independent"
        );
    }

    #[test]
    fn watermark_round_trips_local_sequence_and_seen_ledger() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("g.watermark");
        let mut state = SeenSequenceState::new();
        state.record([0xaau8; 32], 7);
        state.record([0xbbu8; 32], 13);
        let watermark = GossipWatermark {
            local_sequence: 99,
            seen: state,
        };
        write_gossip_watermark(&path, &watermark).expect("write ok");
        let loaded = load_gossip_watermark(&path).expect("load ok");
        assert_eq!(loaded.local_sequence, 99);
        assert_eq!(loaded.seen.highest_accepted(&[0xaau8; 32]), Some(7));
        assert_eq!(loaded.seen.highest_accepted(&[0xbbu8; 32]), Some(13));
    }

    #[test]
    fn load_rejects_wrong_version() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("g.watermark");
        fs::write(&path, b"version=99\nlocal_sequence=0\nseen=\n").expect("write");
        let err = load_gossip_watermark(&path).expect_err("must reject");
        assert!(matches!(err, GossipNodeError::WatermarkCorrupt(_)));
    }

    fn load_watermark_str(body: &str) -> Result<GossipWatermark, GossipNodeError> {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("g.watermark");
        fs::write(&path, body.as_bytes()).expect("write");
        load_gossip_watermark(&path)
    }

    fn assert_watermark_corrupt(body: &str, needle: &str) {
        match load_watermark_str(body) {
            Err(GossipNodeError::WatermarkCorrupt(reason)) => assert!(
                reason.contains(needle),
                "expected corrupt reason containing {needle:?}, got {reason:?}"
            ),
            other => panic!("expected WatermarkCorrupt({needle:?}), got {other:?}"),
        }
    }

    #[test]
    fn load_rejects_oversized_watermark_before_parsing() {
        // A multi-MiB file at the spool path must fail closed on size, not be
        // buffered whole. The body need not be structurally valid — the size
        // gate precedes the parse.
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("g.watermark");
        let body = vec![b'x'; MAX_GOSSIP_WATERMARK_BYTES + 1];
        fs::write(&path, &body).expect("write oversized");
        let err = load_gossip_watermark(&path).expect_err("oversized must fail closed");
        assert!(
            matches!(err, GossipNodeError::WatermarkCorrupt(reason) if reason.contains("exceeds maximum size")),
            "expected size-cap rejection, got {err:?}"
        );
    }

    #[test]
    fn load_accepts_watermark_at_size_cap_boundary() {
        // Exactly at the cap must still load (off-by-one guard on the bound).
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("g.watermark");
        let mut body = String::from("version=1\nlocal_sequence=0\nseen=\n");
        // Pad with blank lines (skipped by the parser) up to exactly the cap.
        while body.len() < MAX_GOSSIP_WATERMARK_BYTES {
            body.push('\n');
        }
        assert_eq!(body.len(), MAX_GOSSIP_WATERMARK_BYTES);
        fs::write(&path, body.as_bytes()).expect("write at cap");
        load_gossip_watermark(&path).expect("watermark exactly at the cap must load");
    }

    #[test]
    fn load_rejects_line_missing_separator() {
        assert_watermark_corrupt("version=1\nlocal_sequence", "missing key/value separator");
    }

    #[test]
    fn load_rejects_unknown_key() {
        assert_watermark_corrupt("version=1\nlocal_sequence=0\nrogue=1\n", "unknown key");
    }

    #[test]
    fn load_rejects_non_numeric_local_sequence() {
        assert_watermark_corrupt(
            "version=1\nlocal_sequence=abc\n",
            "local_sequence is not a u64",
        );
    }

    #[test]
    fn load_rejects_missing_local_sequence() {
        assert_watermark_corrupt("version=1\nseen=\n", "missing local_sequence");
    }

    #[test]
    fn load_rejects_seen_entry_without_colon() {
        assert_watermark_corrupt(
            "version=1\nlocal_sequence=0\nseen=deadbeef\n",
            "seen entry missing colon",
        );
    }

    #[test]
    fn load_rejects_seen_id_wrong_length() {
        assert_watermark_corrupt(
            "version=1\nlocal_sequence=0\nseen=ab:5\n",
            "id is not 64 hex chars",
        );
    }

    #[test]
    fn load_rejects_seen_id_non_hex() {
        // 64 ASCII chars that are not valid hex digits.
        let body = format!("version=1\nlocal_sequence=0\nseen={}:5\n", "z".repeat(64));
        assert_watermark_corrupt(&body, "id is not valid hex");
    }

    #[test]
    fn load_rejects_seen_sequence_non_numeric() {
        let body = format!(
            "version=1\nlocal_sequence=0\nseen={}:notanumber\n",
            hex32(0xab)
        );
        assert_watermark_corrupt(&body, "sequence is not a u64");
    }

    #[cfg(unix)] // uses the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn mint_does_not_advance_sequence_when_watermark_persist_fails() {
        // Anti-rewind invariant: the watermark is persisted BEFORE the
        // in-memory sequence advances, so a failed spool write must leave the
        // sequence untouched — never half-advance into a value the daemon
        // didn't commit to disk (which an attacker who could induce a write
        // failure would exploit to replay an already-seen sequence).
        let dir = TempDir::new().expect("tempdir");
        // Point the watermark's parent at a regular FILE, so `create_dir_all`
        // on the spool's parent fails — a deterministic persist failure.
        let blocker = dir.path().join("not-a-dir");
        fs::write(&blocker, b"regular file").expect("write blocker file");
        let mut node = make_node(2, &blocker);
        assert_eq!(node.gossip_sequence, 0);

        let transport = GossipTransport::bind(loopback_bind()).expect("transport");
        let mut candidates = CandidateSet::default();
        candidates
            .v4_host
            .push(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));

        let result =
            node.maybe_mint_and_broadcast(Instant::now(), 1_700_000_000, candidates, &transport);
        assert!(
            matches!(result, Err(GossipNodeError::WatermarkIo(_))),
            "persist failure must surface as WatermarkIo, got {result:?}"
        );

        // The sequence and mint bookkeeping must be exactly as before the
        // failed attempt — no skip, no phantom mint.
        assert_eq!(node.gossip_sequence, 0, "sequence must not advance");
        assert!(
            node.last_minted_bundle.is_none(),
            "no bundle should be recorded on a failed persist"
        );
        assert_eq!(node.minted_count, 0, "mint count must not advance");
    }

    #[cfg(unix)] // uses the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn watermark_io_error_does_not_leak_state_dir_path() {
        // Privacy/secret-log mandate: a watermark spool i/o failure must not
        // embed the daemon's state-dir layout in its message (the error may be
        // surfaced to shared logs). Use a uniquely-named directory so any leak
        // is unambiguous.
        let dir = TempDir::new().expect("tempdir");
        let secret_marker = "rustynet-secret-statedir-marker";
        let blocker = dir.path().join(secret_marker);
        fs::write(&blocker, b"regular file").expect("write blocker file");
        let mut node = make_node(2, &blocker);

        let transport = GossipTransport::bind(loopback_bind()).expect("transport");
        let mut candidates = CandidateSet::default();
        candidates
            .v4_host
            .push(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));

        let err = node
            .maybe_mint_and_broadcast(Instant::now(), 1_700_000_000, candidates, &transport)
            .expect_err("persist must fail");
        let rendered = err.to_string();
        assert!(
            !rendered.contains(secret_marker),
            "watermark i/o error must not embed the state-dir path, got: {rendered}"
        );
    }

    #[cfg(unix)] // uses the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn maybe_mint_emits_when_candidates_change_and_persists_sequence() {
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(2, dir.path());
        let transport = GossipTransport::bind(loopback_bind()).expect("transport");
        let mut candidates = CandidateSet::default();
        candidates
            .v4_host
            .push(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
        let bundle = node
            .maybe_mint_and_broadcast(
                Instant::now(),
                1_700_000_000,
                candidates.clone(),
                &transport,
            )
            .expect("mint ok")
            .expect("first mint must emit");
        assert_eq!(bundle.sequence, 1);
        assert_eq!(node.gossip_sequence, 1);
        // Second call with identical candidates and before the
        // heartbeat must NOT mint again.
        let res = node
            .maybe_mint_and_broadcast(Instant::now(), 1_700_000_000, candidates, &transport)
            .expect("second mint ok");
        assert!(res.is_none(), "duplicate mint must be suppressed");
    }

    #[cfg(unix)] // uses the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn rebroadcast_orders_anchor_seed_peers_first() {
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(4, dir.path());
        let local = GossipTransport::bind(loopback_bind()).expect("transport");
        let mut ids = Vec::new();
        for byte in [9u8, 3, 7] {
            let key = SigningKey::from_bytes(&[byte; 32]);
            let peer_id = key.verifying_key().to_bytes();
            ids.push((byte, peer_id));
            node.register_peer(
                peer_id,
                key.verifying_key(),
                local.local_addr().expect("addr"),
            );
        }
        let id3 = ids.iter().find(|(byte, _)| *byte == 3).unwrap().1;
        let id7 = ids.iter().find(|(byte, _)| *byte == 7).unwrap().1;
        let id9 = ids.iter().find(|(byte, _)| *byte == 9).unwrap().1;
        let mut anchor_ids = vec![id3, id7];
        anchor_ids.sort_unstable();
        node.set_anchor_gossip_seed_peer_ids(anchor_ids.iter().copied());
        let mut expected = anchor_ids;
        expected.push(id9);

        let ordered = node.ordered_peer_ids_for_rebroadcast(None, None);
        assert_eq!(ordered, expected);

        let excluding_sender = node.ordered_peer_ids_for_rebroadcast(None, Some(id3));
        assert_eq!(excluding_sender, vec![id7, id9]);
    }

    #[cfg(unix)]
    #[test]
    fn rebroadcast_excludes_revoked_peers_and_unregister_keeps_replay_ledger() {
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(4, dir.path());
        let local = GossipTransport::bind(loopback_bind()).expect("transport");
        let mut ids = Vec::new();
        for byte in [5u8, 6] {
            let key = SigningKey::from_bytes(&[byte; 32]);
            let peer_id = key.verifying_key().to_bytes();
            ids.push(peer_id);
            node.register_peer(
                peer_id,
                key.verifying_key(),
                local.local_addr().expect("addr"),
            );
        }
        let (peer_a, peer_b) = (ids[0], ids[1]);

        // FIS-0003 phase 1: revocation removes a peer from the OUTBOUND
        // re-push schedule (the inbound arm is GM-1/RSA-0034).
        node.set_revoked_peer_ids([peer_a]);
        let ordered = node.ordered_peer_ids_for_rebroadcast(None, None);
        assert!(!ordered.contains(&peer_a), "revoked peer gets zero gossip");
        assert!(ordered.contains(&peer_b));

        // unregister_peer removes routing state but the anti-replay
        // ledger survives: a later Restore must not enable replay of the
        // peer's old sequences.
        node.seen_gossip_sequences.record(peer_a, 41);
        assert!(node.unregister_peer(&peer_a));
        assert!(!node.unregister_peer(&peer_a), "second remove is a no-op");
        assert!(
            node.ordered_peer_ids_for_rebroadcast(None, None)
                .iter()
                .all(|peer_id| *peer_id != peer_a)
        );
        assert_eq!(
            node.seen_gossip_sequences.highest_accepted(&peer_a),
            Some(41),
            "replay watermark must survive unregistration"
        );
    }

    #[test]
    fn anchor_runtime_view_uses_signed_capabilities_and_lex_min_authority() {
        let state = membership_state(vec![
            membership_node(
                "node-z",
                0x11,
                vec![RoleCapability::AnchorPortMappingAuthoritative],
            ),
            membership_node(
                "node-a",
                0x22,
                vec![
                    RoleCapability::AnchorGossipSeed,
                    RoleCapability::AnchorPortMappingAuthoritative,
                ],
            ),
            membership_node("node-m", 0x33, vec![RoleCapability::AnchorGossipSeed]),
        ]);
        let view = anchor_runtime_view_from_membership(&state);
        assert_eq!(
            view.port_mapping_authority_node_id,
            Some("node-a".to_owned())
        );
        assert_eq!(
            view.anchor_gossip_seed_peer_ids,
            vec![[0x22u8; 32], [0x33u8; 32]]
        );
    }

    #[test]
    fn authority_seniority_beats_lex_min() {
        // node-z is lexically LARGER than node-a but joined first: seniority
        // must win over the old lex-min behavior.
        let older_larger_id = MembershipNode {
            joined_at_unix: 50,
            ..membership_node(
                "node-z",
                0x11,
                vec![RoleCapability::AnchorPortMappingAuthoritative],
            )
        };
        let younger_smaller_id = MembershipNode {
            joined_at_unix: 200,
            ..membership_node(
                "node-a",
                0x22,
                vec![RoleCapability::AnchorPortMappingAuthoritative],
            )
        };
        let winner = select_port_mapping_authority_node_id(&[older_larger_id, younger_smaller_id]);
        assert_eq!(winner, Some("node-z".to_owned()));
    }

    #[test]
    fn authority_seniority_tie_breaks_on_node_id() {
        let same_age_a = MembershipNode {
            joined_at_unix: 100,
            ..membership_node(
                "node-a",
                0x11,
                vec![RoleCapability::AnchorPortMappingAuthoritative],
            )
        };
        let same_age_z = MembershipNode {
            joined_at_unix: 100,
            ..membership_node(
                "node-z",
                0x22,
                vec![RoleCapability::AnchorPortMappingAuthoritative],
            )
        };
        let winner = select_port_mapping_authority_node_id(&[same_age_z, same_age_a]);
        assert_eq!(winner, Some("node-a".to_owned()));
    }

    #[test]
    fn authority_pin_overrides_seniority() {
        // node-a is both senior AND lexically smaller; node-z is pinned.
        // The pin must win over both.
        let senior_unpinned = MembershipNode {
            joined_at_unix: 10,
            ..membership_node(
                "node-a",
                0x11,
                vec![RoleCapability::AnchorPortMappingAuthoritative],
            )
        };
        let junior_pinned = MembershipNode {
            joined_at_unix: 500,
            ..membership_node(
                "node-z",
                0x22,
                vec![
                    RoleCapability::AnchorPortMappingAuthoritative,
                    RoleCapability::AnchorPortMappingPinned,
                ],
            )
        };
        let winner = select_port_mapping_authority_node_id(&[senior_unpinned, junior_pinned]);
        assert_eq!(winner, Some("node-z".to_owned()));
    }

    #[test]
    fn authority_pin_on_inactive_node_falls_back_to_seniority() {
        let mut pinned_but_revoked = MembershipNode {
            joined_at_unix: 500,
            ..membership_node(
                "node-z",
                0x11,
                vec![
                    RoleCapability::AnchorPortMappingAuthoritative,
                    RoleCapability::AnchorPortMappingPinned,
                ],
            )
        };
        pinned_but_revoked.status = MembershipNodeStatus::Revoked;
        let senior_eligible = MembershipNode {
            joined_at_unix: 10,
            ..membership_node(
                "node-a",
                0x22,
                vec![RoleCapability::AnchorPortMappingAuthoritative],
            )
        };
        let winner = select_port_mapping_authority_node_id(&[pinned_but_revoked, senior_eligible]);
        assert_eq!(winner, Some("node-a".to_owned()));
    }

    #[test]
    fn authority_multi_pin_resolves_by_seniority_then_id() {
        let pinned_junior = MembershipNode {
            joined_at_unix: 500,
            ..membership_node(
                "node-z",
                0x11,
                vec![
                    RoleCapability::AnchorPortMappingAuthoritative,
                    RoleCapability::AnchorPortMappingPinned,
                ],
            )
        };
        let pinned_senior = MembershipNode {
            joined_at_unix: 50,
            ..membership_node(
                "node-b",
                0x22,
                vec![
                    RoleCapability::AnchorPortMappingAuthoritative,
                    RoleCapability::AnchorPortMappingPinned,
                ],
            )
        };
        let winner = select_port_mapping_authority_node_id(&[pinned_junior, pinned_senior]);
        assert_eq!(winner, Some("node-b".to_owned()));
    }

    #[test]
    fn authority_empty_or_no_eligible_input_yields_none() {
        assert_eq!(select_port_mapping_authority_node_id(&[]), None);

        let ineligible = membership_node("node-a", 0x11, vec![RoleCapability::AnchorGossipSeed]);
        assert_eq!(select_port_mapping_authority_node_id(&[ineligible]), None);
    }

    #[cfg(unix)] // uses the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn ingest_rejects_self_origin_bundle() {
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(3, dir.path());
        let key = SigningKey::from_bytes(&[3u8; 32]); // same as node
        let bundle =
            mint_bundle_with_timestamp(&key, 1, 1_700_000_000, TEST_EPOCH, CandidateSet::default())
                .unwrap();
        let transport = GossipTransport::bind(loopback_bind()).expect("transport");
        let err = node
            .ingest_inbound_bundle(None, bundle, &transport, 1_700_000_000)
            .expect_err("must reject self-origin");
        assert!(matches!(
            err,
            GossipNodeError::Bundle(GossipError::UnknownSource)
        ));
        assert_eq!(node.rejected_counts.get("self_origin"), Some(&1));
    }

    #[test]
    fn revoked_peer_ids_from_membership_filters_by_status() {
        let state = membership_state(vec![
            membership_node("node-active", 0x11, vec![RoleCapability::Anchor]),
            {
                let mut n = membership_node("node-revoked", 0x22, vec![RoleCapability::Anchor]);
                n.status = MembershipNodeStatus::Revoked;
                n
            },
            {
                let mut n = membership_node("node-quarantined", 0x33, vec![RoleCapability::Anchor]);
                n.status = MembershipNodeStatus::Quarantined;
                n
            },
        ]);
        let revoked = revoked_peer_ids_from_membership(&state);
        assert_eq!(revoked, vec![[0x22u8; 32], [0x33u8; 32]]);
    }

    /// Membership fixture whose pubkey is a REAL Ed25519 verifying key
    /// (derived from a seed byte), as the I1c registration path requires —
    /// an arbitrary repeated-byte pattern is not guaranteed to decode as a
    /// canonical curve point.
    fn membership_node_with_real_key(node_id: &str, seed_byte: u8) -> (MembershipNode, [u8; 32]) {
        let verifying = SigningKey::from_bytes(&[seed_byte; 32]).verifying_key();
        let key_bytes = verifying.to_bytes();
        let mut hex = String::with_capacity(64);
        for byte in key_bytes {
            hex.push_str(&format!("{byte:02x}"));
        }
        let mut node = membership_node(node_id, 0, vec![RoleCapability::Client]);
        node.node_pubkey_hex = hex;
        (node, key_bytes)
    }

    fn overlay_map(entries: &[(&str, &str)]) -> BTreeMap<String, IpAddr> {
        entries
            .iter()
            .map(|(node_id, ip)| {
                (
                    (*node_id).to_owned(),
                    ip.parse::<IpAddr>().expect("test ip parses"),
                )
            })
            .collect()
    }

    /// I1c: an Active member with a canonical Ed25519 membership pubkey and
    /// a verified overlay address becomes exactly one registration — peer
    /// id and verifying key are both the membership pubkey, and the push
    /// address is the overlay address on the gossip port. Inactive members
    /// and non-decodable pubkeys are omitted (fail closed), never guessed.
    #[test]
    fn gossip_peer_registrations_map_active_members_only() {
        let (peer_a, key_a) = membership_node_with_real_key("node-a", 0x11);
        let (mut peer_revoked, key_revoked) = membership_node_with_real_key("node-revoked", 0x22);
        peer_revoked.status = MembershipNodeStatus::Revoked;
        // Not valid hex at all: must be omitted, not guessed.
        let mut peer_bad_key = membership_node("node-bad-key", 0x33, vec![RoleCapability::Client]);
        peer_bad_key.node_pubkey_hex = "not-hex".to_owned();
        let state = membership_state(vec![peer_a, peer_revoked, peer_bad_key]);

        let overlay = overlay_map(&[
            ("node-a", "100.64.0.10"),
            ("node-revoked", "100.64.0.11"),
            ("node-bad-key", "100.64.0.12"),
        ]);
        let regs = gossip_peer_registrations_from_membership(
            &state,
            &overlay,
            "node-local",
            &[0xfeu8; 32],
        );
        assert_eq!(
            regs.len(),
            1,
            "only the active well-formed member registers"
        );
        assert_eq!(regs[0].peer_node_id, key_a);
        assert_eq!(regs[0].verifying_key.to_bytes(), key_a);
        assert_eq!(
            regs[0].push_addr,
            SocketAddr::new("100.64.0.10".parse().expect("ip"), RUSTYNET_GOSSIP_PORT),
            "push address must be the overlay address on the fixed gossip port"
        );
        assert!(
            !regs.iter().any(|reg| reg.peer_node_id == key_revoked),
            "a revoked member must never be registered"
        );
    }

    /// I1c: the local node never registers itself — matched by membership
    /// node id AND by gossip node id, so a snapshot entry that claims our
    /// key under another name is excluded too.
    #[test]
    fn gossip_peer_registrations_never_register_self() {
        let (self_entry, self_key) = membership_node_with_real_key("node-local", 0x44);
        let (imposter, _imposter_key) = {
            // Different node id, same pubkey as the local gossip identity.
            let (mut node, key) = membership_node_with_real_key("node-imposter", 0x44);
            node.node_id = "node-imposter".to_owned();
            (node, key)
        };
        let state = membership_state(vec![self_entry, imposter]);
        let overlay = overlay_map(&[
            ("node-local", "100.64.0.20"),
            ("node-imposter", "100.64.0.21"),
        ]);
        let regs =
            gossip_peer_registrations_from_membership(&state, &overlay, "node-local", &self_key);
        assert!(
            regs.is_empty(),
            "neither our own entry nor an entry claiming our gossip key may register"
        );
    }

    /// I1c: a pathological snapshot carrying the same pubkey under two
    /// node ids collapses deterministically to one registration.
    #[test]
    fn gossip_peer_registrations_dedup_duplicate_pubkeys_deterministically() {
        let (first, shared_key) = membership_node_with_real_key("node-one", 0x55);
        let (mut second, _) = membership_node_with_real_key("node-two", 0x55);
        second.node_id = "node-two".to_owned();
        let state = membership_state(vec![first, second]);
        let overlay = overlay_map(&[("node-one", "100.64.0.30"), ("node-two", "100.64.0.31")]);
        let regs = gossip_peer_registrations_from_membership(
            &state,
            &overlay,
            "node-local",
            &[0xfeu8; 32],
        );
        assert_eq!(
            regs.len(),
            1,
            "duplicate pubkeys must collapse to one entry"
        );
        assert_eq!(regs[0].peer_node_id, shared_key);
    }

    /// I1d — the addressing choice. A member whose overlay (tunnel)
    /// address is not proven by the verified assignment bundle is omitted
    /// THIS tick: gossip rides the encrypted mesh, so no other address
    /// source (a raw-Internet endpoint, a guess, a stale value) may ever
    /// be substituted. The member re-registers the first tick a verified
    /// bundle carries its overlay address.
    #[test]
    fn gossip_peer_registrations_skip_members_without_overlay_address() {
        let (peer_with_addr, key_with_addr) = membership_node_with_real_key("node-known", 0x66);
        let (peer_without_addr, key_without_addr) =
            membership_node_with_real_key("node-unknown", 0x77);
        let state = membership_state(vec![peer_with_addr, peer_without_addr]);
        // Only node-known has a verified overlay address.
        let overlay = overlay_map(&[("node-known", "100.64.0.50")]);
        let regs = gossip_peer_registrations_from_membership(
            &state,
            &overlay,
            "node-local",
            &[0xfeu8; 32],
        );
        assert_eq!(
            regs.len(),
            1,
            "the member without a verified overlay address must be omitted, not guessed"
        );
        assert_eq!(regs[0].peer_node_id, key_with_addr);
        assert!(
            !regs.iter().any(|reg| reg.peer_node_id == key_without_addr),
            "no registration may exist without a verified overlay push address"
        );
    }

    /// I1d — cold-start bootstrap ordering. Before any verified assignment
    /// bundle exists (a node that has no tunnel yet), the overlay map is
    /// empty and NOTHING registers: initial signed state still flows over
    /// the existing control-plane/enrollment path, and the anchor/relay
    /// seed set only becomes reachable once verified overlay addresses
    /// exist. Gossip must never invent a pre-tunnel path.
    #[test]
    fn gossip_peer_registrations_empty_overlay_map_registers_nothing() {
        let (peer_a, _) = membership_node_with_real_key("node-a", 0x66);
        let (peer_b, _) = membership_node_with_real_key("node-b", 0x77);
        let state = membership_state(vec![peer_a, peer_b]);
        let regs = gossip_peer_registrations_from_membership(
            &state,
            &BTreeMap::new(),
            "node-local",
            &[0xfeu8; 32],
        );
        assert!(
            regs.is_empty(),
            "cold start with no verified assignment bundle must register no gossip peers"
        );
    }

    #[cfg(unix)] // uses the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn ingest_rejects_revoked_source_bundle() {
        // GM-1 / RSA-0034: a bundle that passes signature/freshness/sequence
        // must still be rejected if signed membership marks the source
        // Revoked — defense-in-depth alongside the dataplane ACL revocation
        // check (DD-03/RSA-0007).
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(4, dir.path());
        let sender_key = SigningKey::from_bytes(&[7u8; 32]);
        let sender_id = sender_key.verifying_key().to_bytes();
        node.register_peer(sender_id, sender_key.verifying_key(), loopback_bind());
        node.set_revoked_peer_ids([sender_id]);
        let bundle = mint_bundle_with_timestamp(
            &sender_key,
            1,
            1_700_000_000,
            TEST_EPOCH,
            CandidateSet::default(),
        )
        .unwrap();
        let transport = GossipTransport::bind(loopback_bind()).expect("transport");
        let err = node
            .ingest_inbound_bundle(None, bundle, &transport, 1_700_000_000)
            .expect_err("must reject revoked source");
        assert!(matches!(
            err,
            GossipNodeError::Bundle(GossipError::RevokedSource)
        ));
        assert_eq!(node.rejected_counts.get("revoked_source"), Some(&1));
        assert!(
            !node.applied_endpoints.contains_key(&sender_id),
            "a revoked source's endpoints must never be admitted"
        );
    }

    #[cfg(unix)] // uses the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn ingest_rate_limits_a_flooding_origin_with_no_side_effect() {
        // I3 per-origin budget. Every bundle here is individually VALID —
        // correctly signed, fresh, in-epoch, monotonic sequence — so only the
        // budget can stop them. That is the point: the limiter bounds a
        // compromised MEMBER, not a forger.
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(4, dir.path());
        let sender_key = SigningKey::from_bytes(&[9u8; 32]);
        let sender_id = sender_key.verifying_key().to_bytes();
        node.register_peer(sender_id, sender_key.verifying_key(), loopback_bind());
        let transport = GossipTransport::bind(loopback_bind()).expect("transport");

        let mut accepted = 0u32;
        for seq in 1..=(GOSSIP_PER_ORIGIN_ACCEPTS_PER_WINDOW + 5) {
            let bundle = mint_bundle_with_timestamp(
                &sender_key,
                u64::from(seq),
                1_700_000_000,
                TEST_EPOCH,
                CandidateSet::default(),
            )
            .unwrap();
            if node
                .ingest_inbound_bundle(None, bundle, &transport, 1_700_000_000)
                .is_ok()
            {
                accepted += 1;
            }
        }
        assert_eq!(
            accepted, GOSSIP_PER_ORIGIN_ACCEPTS_PER_WINDOW,
            "exactly the budget must be accepted, no more"
        );
        assert_eq!(
            node.rejected_counts.get("origin_rate_limited"),
            Some(&5),
            "every over-budget bundle must be counted as throttled"
        );
        // The property that matters: a throttled bundle has NO effect. The
        // accept counter must equal the budget, not the offered count.
        assert_eq!(
            node.accepted_count,
            u64::from(GOSSIP_PER_ORIGIN_ACCEPTS_PER_WINDOW)
        );

        // Budget refreshes on window roll — a throttled peer is bounded, never
        // permanently starved.
        let bundle = mint_bundle_with_timestamp(
            &sender_key,
            9_000,
            1_700_000_000 + GOSSIP_PER_ORIGIN_WINDOW_SECS,
            TEST_EPOCH,
            CandidateSet::default(),
        )
        .unwrap();
        assert!(
            node.ingest_inbound_bundle(
                None,
                bundle,
                &transport,
                1_700_000_000 + GOSSIP_PER_ORIGIN_WINDOW_SECS
            )
            .is_ok(),
            "the budget must refresh on window roll, not starve the peer forever"
        );
    }

    #[cfg(unix)] // uses the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn ingest_accepts_active_source_not_vacuously_revoked() {
        // Anti-vacuous: an otherwise-identical bundle from a NON-revoked
        // known peer must still be accepted — proves the check above isn't
        // "always reject" and doesn't regress the ordinary accept path.
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(5, dir.path());
        let sender_key = SigningKey::from_bytes(&[8u8; 32]);
        let sender_id = sender_key.verifying_key().to_bytes();
        node.register_peer(sender_id, sender_key.verifying_key(), loopback_bind());
        let bundle = mint_bundle_with_timestamp(
            &sender_key,
            1,
            1_700_000_000,
            TEST_EPOCH,
            CandidateSet::default(),
        )
        .unwrap();
        let transport = GossipTransport::bind(loopback_bind()).expect("transport");
        node.ingest_inbound_bundle(None, bundle, &transport, 1_700_000_000)
            .expect("a non-revoked known peer's bundle must be accepted");
        assert!(node.applied_endpoints.contains_key(&sender_id));
        // The accepted bundle's signed timestamp is kept for a reader that
        // judges freshness at the time of use, and the revoked set is read
        // at that time too.
        node.register_member_peer(
            "member-sender",
            sender_id,
            sender_key.verifying_key(),
            loopback_bind(),
        );
        let no_endpoints: &[SocketAddr] = &[];
        assert_eq!(
            node.accepted_endpoints_for_member("member-sender"),
            Some((no_endpoints, 1_700_000_000, false))
        );
        node.revoked_peer_ids.insert(sender_id);
        assert_eq!(
            node.accepted_endpoints_for_member("member-sender"),
            Some((no_endpoints, 1_700_000_000, true))
        );
        assert_eq!(node.accepted_endpoints_for_member("member-unknown"), None);
    }

    #[test]
    fn local_membership_epoch_setter_never_regresses() {
        // I2 defense-in-depth: the membership verifier already rejects
        // epoch rollback on the snapshot; the setter refuses regression
        // too, so a caller bug can never widen the accept window
        // backwards.
        let node_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut node = GossipNode::new(node_key, None).expect("node ctor");
        assert_eq!(node.local_membership_epoch(), None);
        node.set_local_membership_epoch(5);
        assert_eq!(node.local_membership_epoch(), Some(5));
        node.set_local_membership_epoch(3);
        assert_eq!(
            node.local_membership_epoch(),
            Some(5),
            "regression attempt must be ignored"
        );
        node.set_local_membership_epoch(5);
        assert_eq!(node.local_membership_epoch(), Some(5), "equal is a no-op");
        node.set_local_membership_epoch(9);
        assert_eq!(node.local_membership_epoch(), Some(9), "advance applies");
    }

    #[cfg(unix)] // uses the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn mint_refuses_without_membership_epoch() {
        // I2 fail-closed: a node with no verified membership epoch must
        // refuse to mint (the epoch is a signed field of every bundle)
        // and must not advance any mint bookkeeping.
        let dir = TempDir::new().expect("tempdir");
        let signing_key = SigningKey::from_bytes(&[10u8; 32]);
        let path = dir.path().join("gossip-no-epoch.watermark");
        let mut node = GossipNode::new(signing_key, Some(path)).expect("node ctor");
        let transport = GossipTransport::bind(loopback_bind()).expect("transport");
        let mut candidates = CandidateSet::default();
        candidates
            .v4_host
            .push(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
        let err = node
            .maybe_mint_and_broadcast(Instant::now(), 1_700_000_000, candidates, &transport)
            .expect_err("mint without a verified membership epoch must fail closed");
        assert!(matches!(err, GossipNodeError::MembershipEpochUnknown));
        assert_eq!(node.gossip_sequence, 0, "sequence must not advance");
        assert!(node.last_minted_bundle.is_none(), "no bundle recorded");
        assert_eq!(node.minted_count, 0, "mint count must not advance");
    }

    #[cfg(unix)] // uses the unix-only GossipTransport (Track Beta: windows path queued)
    #[test]
    fn minted_bundle_carries_local_membership_epoch() {
        let dir = TempDir::new().expect("tempdir");
        let mut node = make_node(11, dir.path());
        let transport = GossipTransport::bind(loopback_bind()).expect("transport");
        let mut candidates = CandidateSet::default();
        candidates
            .v4_host
            .push(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11)));
        let bundle = node
            .maybe_mint_and_broadcast(Instant::now(), 1_700_000_000, candidates, &transport)
            .expect("mint ok")
            .expect("first mint emits");
        assert_eq!(
            bundle.epoch, TEST_EPOCH,
            "minted bundle must carry the node's verified membership epoch"
        );
    }

    #[test]
    fn ingest_refuses_without_membership_epoch() {
        // I2 fail-closed on the inbound side: with no verified epoch
        // there is no reference point for the skew window, so nothing
        // is accepted. Uses the rebroadcast-free local-audit path so
        // the pin runs on every platform (no transport needed).
        let receiver_key = SigningKey::from_bytes(&[12u8; 32]);
        let mut node = GossipNode::new(receiver_key, None).expect("node ctor");
        let sender_key = SigningKey::from_bytes(&[13u8; 32]);
        let sender_id = sender_key.verifying_key().to_bytes();
        node.register_peer(
            sender_id,
            sender_key.verifying_key(),
            SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1),
        );
        let bundle = mint_bundle_with_timestamp(
            &sender_key,
            1,
            1_700_000_000,
            TEST_EPOCH,
            CandidateSet::default(),
        )
        .expect("mint");
        let err = node
            .ingest_inbound_bundle_without_rebroadcast_for_local_audit(None, bundle, 1_700_000_000)
            .expect_err("ingest without a verified membership epoch must fail closed");
        assert!(matches!(err, GossipNodeError::MembershipEpochUnknown));
        assert_eq!(
            node.rejected_counts.get("membership_epoch_unknown"),
            Some(&1)
        );
        assert!(
            !node.applied_endpoints.contains_key(&sender_id),
            "no endpoints may be admitted without a verified epoch"
        );
    }

    #[test]
    fn ingest_rejects_epoch_outside_window_through_node_path() {
        // I2 end-to-end through GossipNode: a validly-signed bundle
        // whose epoch is beyond the forward tolerance is rejected, the
        // epoch_outside_window counter increments, and no state is
        // admitted. Uses the rebroadcast-free local-audit path so the
        // pin runs on every platform.
        let receiver_key = SigningKey::from_bytes(&[14u8; 32]);
        let mut node = GossipNode::new(receiver_key, None).expect("node ctor");
        node.set_local_membership_epoch(TEST_EPOCH);
        let sender_key = SigningKey::from_bytes(&[15u8; 32]);
        let sender_id = sender_key.verifying_key().to_bytes();
        node.register_peer(
            sender_id,
            sender_key.verifying_key(),
            SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1),
        );
        let bundle = mint_bundle_with_timestamp(
            &sender_key,
            1,
            1_700_000_000,
            TEST_EPOCH + crate::peer_gossip::GOSSIP_EPOCH_FUTURE_TOLERANCE + 1,
            CandidateSet::default(),
        )
        .expect("mint");
        let err = node
            .ingest_inbound_bundle_without_rebroadcast_for_local_audit(None, bundle, 1_700_000_000)
            .expect_err("wildly-future epoch must be rejected");
        assert!(matches!(
            err,
            GossipNodeError::Bundle(GossipError::EpochOutsideWindow { .. })
        ));
        assert_eq!(node.rejected_counts.get("epoch_outside_window"), Some(&1));
        assert!(
            !node.applied_endpoints.contains_key(&sender_id),
            "an out-of-window bundle's endpoints must never be admitted"
        );
    }
}
