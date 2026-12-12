# Runtime Logical Efficiency Review — 2026-12-12

**Status:** REVIEW + IMPLEMENTATION PLAN. Items marked ACCEPTED-FOR-REVIEW go to an independent
adversarial review (§6) before any code lands; only approved items are implemented, one commit
each, on `eff/rustynet-efficiency-20261212`.

**Scope:** `projects/rustynet` on suite branch `development` at `0e2c00509` (2026-12-11, the
workhorse checkout). Narrow on purpose: the two per-packet hot paths (the relay frame forward and
the userspace-shared WireGuard engine), plus a look at the control-plane verify/apply paths to
record what was checked and rejected. Not a whole-codebase audit.

**Question (owner brief):** where does the code derive a fact it already holds — A implies B, B
implies C, so the B step can go — without weakening any security property? Redundant checks or
lookups that an earlier step on the same path already guarantees, repeated allocation in hot
paths, equivalent work done twice.

**Short answer:** The hot paths have already had several careful perf passes (allocation-free
rate-limit lookup, zero-copy relay forward, scratch-buffer reuse, split-borrow inbound dispatch).
What is left is small and per-packet: three heap allocations per data packet in the engine that
exist only to carry a peer id across a function boundary, two map lookups that re-establish a
fact the line above established, and one duplicate clock read per relayed frame. Six items are
proposed; every one removes work, none removes a check. Eight candidates are rejected, most of
them because the "redundant" step is deliberate defence in depth.

Related docs: `CodebaseEfficiencyAndModularityReview_2026-11-27.md` (code size and modularity, no
runtime change), `EfficiencyAndAdvancedTechniqueOpportunityCatalog_2026-07-19.md` and
`FableEfficiencyImplementationPlans_2026-07-19.md` (broader research catalog). This review does
not repeat their items. Performance budget: `SecurityMinimumBar.md` §5 item 5 (throughput
overhead vs baseline WireGuard ≤ 15%).

## 1. Method

1. Survey: `rmap hubs` per crate, `rmap callers`/`show --body` on the per-packet entry points
   (`RelayTransport::forward_packet`, `UserspaceEngine::inject_plaintext_packet`,
   `UserspaceEngine::process_inbound_ciphertext`), a grep census of `verify_*`/`validate_*`/
   `parse_*`/`decode_*` call sites and of hashing/canonical-serialisation calls in `rustynetd`,
   `rustynet-control`, `rustynet-policy`, `rustynet-dns-zone`, `rustynet-relay`.
2. Every premise below was confirmed by reading the cited lines on `0e2c00509`.
3. Rule applied to each candidate: the step is removable only if (a) the fact it establishes is
   already established on every path that reaches it, (b) nothing between the two points can
   falsify it (concurrency, error paths, untrusted input, FFI/unsafe, trait objects, serde), and
   (c) it is not a security control in its own right (defence in depth, trust-boundary bound,
   constant time, zeroization, authn/authz, audit event, fail-closed path, documented
   requirement). A step that fails (c) is REJECTED even when it is logically redundant.
4. Measurement: the crates' own criterion benches (`rustynet-relay/benches/relay_forward.rs`,
   `rustynet-backend-wireguard/benches/dataplane_engine.rs`), before/after on the workhorse.
   Where a bench does not reach the code (handshake telemetry lives in the runtime, not the
   engine bench) the gain is marked *estimated*.

Concurrency note for all engine items: `UserspaceEngine` and `HandshakeTelemetry` are owned by the
single runtime worker thread and reached only through `&mut self`; there is no interior
mutability, no `unsafe` (`unsafe_code = "forbid"` workspace-wide) and no trait object on these
paths. For the relay items: `RelayTransport` is reached only through `&mut self` under the
`lock_transport` mutex guard, and no method in `forward_packet` awaits or re-enters.

## 2. ACCEPTED-FOR-REVIEW

### EFF-1 — Handshake telemetry: look up before cloning the key

- **Location:** `crates/rustynet-backend-wireguard/src/userspace_shared/handshake.rs:15-23`
  (`HandshakeTelemetry::record_authenticated_handshake`).
- **Now:** `latest_handshakes_by_node.entry(node_id.clone()).or_insert(unix_secs)`, then keep the
  max. `BTreeMap::entry` takes the key by value, so every call allocates a `String` copy of the
  peer id, and the copy is dropped again whenever the entry already exists — which is every call
  after a peer's first handshake. It is called once per data packet in both directions
  (`userspace_shared/runtime.rs:956,1007`, `userspace_shared_macos/runtime.rs:1014,1078`), because
  the engine reports the peer's authenticated-handshake time on every packet.
- **Logic:** the owned key is needed only when the entry is absent. `get_mut(node_id)` through
  `Borrow` answers "is it present" without an owned key. Present ⇒ update in place (same max
  rule); absent ⇒ insert the owned key (same value as `or_insert`). The two branches compute
  exactly what `entry().or_insert()` + max computed: on insert the stored value is `unix_secs`
  either way (the max of `unix_secs` with itself); on update the stored value becomes
  `max(old, unix_secs)`. Nothing runs between the lookup and the write (single `&mut self`).
- **Change:** two-phase borrowed lookup, the same idiom `rustynet-relay/src/rate_limit.rs:28-49`
  already uses (and documents) for the per-frame relay bucket.
- **Gain:** removes one heap allocation + free per data packet per direction. *Estimated*
  20–40 ns per packet (glibc malloc/free of a short string); not reached by the engine bench.
- **Security analysis:** touches mesh-status handshake freshness telemetry (what
  `peer_latest_handshake_unix` reports). The stored value is identical for every input sequence,
  including the monotonic "never move backwards" rule, so freshness reporting and any decision
  built on it are unchanged. No check is removed. Pinned by a new unit test covering first insert,
  older value ignored, newer value advances, peers independent.

### EFF-2 — Outbound packet: borrow the selected peer id instead of cloning it

- **Location:** `crates/rustynet-backend-wireguard/src/userspace_shared/engine.rs:1017-1072`
  (`inject_plaintext_packet`), `:1319-1327` (`select_peer_for_destination`).
- **Now:** `select_peer_for_destination` returns `source_owner(..).cloned()` — an owned `NodeId`
  (a `String`) per outbound packet — which is then used only as a key for `peer_states.get_mut`
  and as an argument by reference.
- **Logic:** the clone exists because `select_peer_for_destination` borrows all of `self`, which
  would conflict with the later `&mut self.peer_states`. `source_owner_table` and `peer_states`
  are disjoint fields; the function already destructures `self` into field borrows two lines
  later. Calling `source_owner(source_owner_table, dst_addr)` on the destructured field yields a
  `&NodeId` that can live alongside `&mut peer_states`. Same table, same longest-prefix rule, same
  result: `select_peer_for_destination` is itself a one-line delegate to `source_owner`. The
  inbound path (`process_inbound_ciphertext`, `:932-997`) already uses exactly this split-borrow
  pattern for the same reason, so this aligns the two directions.
- **Change:** destructure first, call `source_owner(&*source_owner_table, dst_addr)`, keep the
  existing "selected peer state missing" fail-closed guard (`:1048-1052`) verbatim.
  `select_peer_for_destination` keeps its body (a delegate to `source_owner`) and becomes
  `#[cfg(test)]`, because its remaining callers are the routing tests at `engine.rs:1966-2050`.
- **Gain:** one `String` allocation + free per outbound packet; measured by
  `engine_encrypt_outbound_1400b` / `engine_forward_one_1400b` (§5).
- **Security analysis:** touches cryptokey routing (which peer a plaintext packet is encrypted
  to; M26 longest-prefix rule). The lookup is the same function on the same table, so the chosen
  peer is identical; `outbound_peer_selection_prefers_longest_prefix_over_exit_default_route`
  (`engine.rs:1921`) and `inbound_exit_peer_cannot_spoof_mesh_or_own_address` (`:6048`) keep
  pinning the rule. The missing-state guard is kept even though the premise "every
  `source_owner_table` entry has live `peer_states`" makes it unreachable — it is the
  no-panic/fail-closed guard of AQ-08 step 4 and costs one lookup that is needed anyway. A new
  test pins that premise (every table entry has a live peer state after configure/remove) so a
  future mutator that breaks the lockstep fails loudly.

### EFF-3 — Per-packet handshake report: return a borrowed peer id

- **Location:** `engine.rs:905` (`process_inbound_ciphertext`), `:1022`
  (`inject_plaintext_packet`), `:1486-1489` (`drive_inbound_result`), `:1522-1525`
  (`drive_outbound_result`); callers `userspace_shared/runtime.rs:948-957,1000-1008`,
  `userspace_shared_macos/runtime.rs:1006-1014,1071-1078`, `bench_support.rs`.
- **Now:** both per-packet entry points return `Option<(NodeId, u64)>`, built with
  `node_id.clone()` whenever the tunnel has an authenticated handshake — i.e. on every steady-state
  packet — only so the caller can pass `&node_id` to `record_authenticated_handshake` and drop it.
- **Logic:** the caller needs the id only for the duration of one call on a disjoint field
  (`handshake_telemetry`), while `engine` is still borrowed. The id already lives in the engine
  (`receiver_index`/`endpoint_index` on inbound, `source_owner_table` on outbound after EFF-2). A
  `&'a NodeId` tied to the `&'a mut self` borrow carries the same value with no copy; the borrow
  checker proves the engine is not mutated while the reference is alive.
- **Change:** `drive_inbound_result`/`drive_outbound_result` return `Option<u64>` (the observed
  handshake time); the two per-packet entry points return `Option<(&NodeId, u64)>`;
  `initiate_handshake` and `update_peer_timers` (control-rate paths) keep their owned return types
  by cloning at their own boundary, so their callers do not change. Runtime callers pass the
  reference straight through.
- **Gain:** one `String` allocation + free per data packet per direction. Together with EFF-1 and
  EFF-2: outbound goes from 3 per-packet allocations for the peer id to 0, inbound from 2 to 0.
  Measured (bench reaches the engine return path) in §5.
- **Security analysis:** pure data-flow change; the handshake time is computed by the same
  `authenticated_handshake_unix` on the same tunnel, and the peer id is the same object the
  dispatch already authenticated. No check moves or disappears. The returned `Option` is still
  `None` exactly when it was `None` before. Existing tests that compare the returned pair are
  updated to compare the borrowed id.

### EFF-4 — Relay forward: one session lookup for the decide/spend/commit phase

- **Location:** `crates/rustynet-relay/src/transport.rs:1828-1869`
  (`RelayTransport::forward_packet`).
- **Now:** `self.sessions.get(&session_id)` (line 1828) to check presence and expiry, then — after
  the immutable borrow ends — `self.sessions.get_mut(&session_id).ok_or(SessionNotFound)?`
  (line 1840) to run the RLY-09 decide/spend/commit phase. Two SipHash lookups of the same 16-byte
  key per frame.
- **Logic:** premise A: line 1828 returned `Some` and the expiry check did not return. Between
  1828 and 1840 the only code is the expiry branch, which returns. `self` is `&mut`, so no other
  thread or call can remove the entry (the transport is only reachable under the mutex guard). A ⇒
  B: the `get_mut` at 1840 always finds the entry; the `.ok_or` arm is dead (the source comment
  says so). One `get_mut` up front serves both: check expiry on it, and on expiry drop the borrow
  and call `remove_session` exactly as now (non-lexical lifetimes allow this, the reference is not
  used after the call).
- **Change:** single `get_mut` at the top; the expired branch, `classify_source_tuple`, the rate
  limiter call, and the bind commit stay in the same order with the same returns. The later
  cached-peer resolution and the defensive peer-session lookup are unchanged (see REJ-2, REJ-3).
- **Gain:** one hash lookup per relayed frame out of five. Measured by
  `relay_forward_packet_1400b` (§5).
- **Security analysis:** touches RLY-09 ordering (decide → spend rate budget → commit bind),
  RLY-15 (clock failure fails closed — line 1824, untouched and still first), session expiry
  enforcement and source-tuple authorisation. All keep their position and outcome: the missing
  session still returns `SessionNotFound`, the expired session is still removed and returns
  `SessionExpired`, the unauthorised tuple still errors before any rate budget is spent, and a
  rate-limited packet still leaves the bind unclaimed. Pinned by the existing
  `rly09_rate_limited_first_packet_does_not_bind_session`,
  `rly09_wrong_ip_first_packet_spends_no_rate_budget_and_does_not_bind`,
  `test_wrong_source_tuple_rejected_after_binding`,
  `test_expired_session_forwarding_is_rejected_and_cleaned_up`,
  `forward_packet_rejects_at_exact_expiry_second`, plus a new test that an unknown session id
  still returns `SessionNotFound` and leaves the session map and rate buckets untouched.

### EFF-5 — Relay forward: one monotonic clock read per frame

- **Location:** `transport.rs:1868` and `:1930` (`session.last_packet_at = Instant::now()`,
  `peer_session.last_packet_at = Instant::now()`).
- **Now:** two `Instant::now()` reads per forwarded frame, nanoseconds apart, both recording "this
  frame was forwarded at".
- **Logic:** both writes timestamp the same event. Reading the clock once and storing the value
  in both sessions records that event once. Monotonic `Instant`, so the shared value is ≤ the
  value the second read would have produced: the peer's activity stamp can only be *earlier* by
  the few nanoseconds between the reads, never later. Idle eviction
  (`cleanup_idle_sessions`, seconds-granularity timeouts) therefore can only evict a peer
  session nanoseconds *sooner*, never keep one alive longer.
- **Change:** `let now = Instant::now();` once (at the first write), reused at the second.
- **Gain:** one vDSO clock read per frame (~20 ns). Measured with EFF-4 in §5.
- **Security analysis:** touches idle-session eviction (resource-exhaustion control). The change
  is conservative in the only direction it moves (eviction never later). The RLY-15 wall clock
  (`now_unix_checked`, used for expiry) is a different clock and is not touched. A new test pins
  that after a successful forward both sessions carry the same activity stamp and that the stamp
  is not earlier than an `Instant` taken before the call.

### EFF-6 — Inbound packet: one peer-state lookup instead of `contains_key` + `get_mut`

- **Location:** `engine.rs:968-997` (`process_inbound_ciphertext` dispatch).
- **Now:** on the receiver-index hit (every data packet), `peer_states.contains_key(node_id)`
  (line 971) and then `peer_states.get_mut(node_id)` (line 995) — two `BTreeMap` searches with
  `String` comparisons for the same key, nothing in between that mutates `peer_states`.
- **Logic:** `contains_key(k)` true ⇒ `get_mut(k)` is `Some` (no intervening mutation, single
  `&mut self`). Doing the `get_mut` in the match arm yields the same three outcomes: hit and live
  → proceed with that peer state; hit and gone → count `receiver_index_divergence_drops` and drop
  (never re-attributed through the endpoint match); miss → endpoint fallback, then `get_mut` (the
  fallback keeps its own lookup and its `Ok(None)` guard).
- **Change:** restructure the dispatch so each arm produces `(&NodeId, &mut PeerEngineState)`
  directly. The divergence branch and its counter stay exactly as they are.
- **Gain:** one `BTreeMap` search per inbound data packet. Measured by
  `engine_forward_one_1400b`, `engine_forward_one_1400b_peers64` (§5).
- **Security analysis:** touches receiver-index demux and the divergence fail-closed drop
  (ReceiverIndexDemuxInversePlan). The divergence case is still detected, still counted, still
  dropped, still never re-attributed; the fallback still fails closed. Pinned by the existing
  `receiver_index_dispatch_never_panics_on_divergence` (`engine.rs:3587`) and the inbound spoofing
  tests; a new assertion checks the divergence counter increments by exactly one per divergent
  datagram and that no plaintext is written.

## 3. REJECTED (logically redundant or tempting, kept on purpose)

- **REJ-1 — `selector_matches` empty-rule guard** (`rustynet-policy/src/lib.rs:1497`). The
  `rule_value.is_empty()` half is provably redundant today (the source comment says so: equality
  matching already rejects an empty rule except when the candidate is also empty, which the
  candidate half covers). Kept: default-deny defence in depth (POL-03) that states the invariant
  locally in case matching ever gains glob/prefix semantics. Documented design choice.
- **REJ-2 — relay "unreachable" peer-session guard** (`transport.rs:1918-1922`). The peer id was
  validated on both resolution paths, so the `None` arm cannot fire. Kept: it is a silent-drop
  fail-closed guard on the packet path and the lookup it guards is needed anyway (zero cost).
- **REJ-3 — fusing the cached-pair validation lookups with `HashMap::get_disjoint_mut`**
  (`transport.rs:1876-1918`). Would save two more lookups per frame, but `get_disjoint_mut`
  panics on equal keys; a session whose cached pair id equals its own id (corrupt or adversarial
  state) would panic the relay. Rejected: introduces a panic on the packet path (AQ-08).
- **REJ-4 — `apply_signed_update` re-validating `state`** (`rustynet-control/src/membership.rs:1317`).
  Callers usually pass a state that came from a validated snapshot. Kept: verify-before-apply on
  trust state (§10.5) and fail closed on invalid trust state; the input is not guaranteed
  validated on every caller path, and it is control-rate work.
- **REJ-5 — caching verified trust/membership/traversal artefacts across daemon ticks**
  (`rustynetd/src/daemon.rs` `load_trust_evidence`, `load_verified_trust`). Re-reading and
  re-verifying each time looks redundant when the file is unchanged. Rejected: freshness,
  rollback and tamper detection depend on re-verification; a cache keyed on file metadata opens a
  TOCTOU window and a stale-state path. Fail-closed on stale state is a §3 requirement.
- **REJ-6 — `preview_next_state` and `apply_signed_update` both reducing the operation**
  (`membership.rs:1188,1345`). Not redundant: the proposer previews to compute the root it signs,
  the applier re-derives to verify the signed root (RSA-0009). Two parties, two trust positions.
- **REJ-7 — dropping the per-packet `authenticated_handshake_unix` recomputation** (reading
  `Tunn::stats()` and the wall clock on every packet, `engine.rs:1652-1660`). The value only
  changes when a handshake completes, but the computed seconds can shift by one across packets
  (rounding of `now - age`), and caching it means deciding when to invalidate. Handshake
  freshness feeds mesh-status liveness; not worth a semantic change for ~30 ns.
- **REJ-8 — removing the outbound "selected peer state missing" guard** (`engine.rs:1048-1052`).
  Unreachable while the lockstep invariant holds (EFF-2 pins it), but it is the AQ-08 no-panic
  fail-closed guard and the lookup is needed anyway. Kept.

Considered and dropped as not worth a change (negligible gain or no hot path):
`sha256_digest(self.local_node_id)` recomputed per peer per traversal sync
(`daemon.rs:9107`, one short hash per peer per sync tick); per-evaluation selector parsing in
`rustynet-policy` (`parse_selector`, control-rate policy evaluation); the `verify_*`/`validate_*`
census found no function in `rustynetd` that verifies the same input twice (the only function with
two verify calls, `traversal.rs` `validate_signed_coordination_record`, checks a signature and a
nonce — different facts); no function in scope serialises the same value twice.

## 4. Implementation rules for the accepted items

- One item per commit, prefix `perf:`; each commit carries the test named in its item.
- No change to any error variant, log/audit event, counter, or return of a failure path.
- Gates for touched crates (`rustynet-relay`, `rustynet-backend-wireguard`): `cargo fmt --all --
  --check`, `cargo clippy -p <crate> --all-targets --all-features --locked -- -D warnings`,
  `cargo test -p <crate> --all-targets --all-features --locked`, before and after.

## 5. Measurements

Workhorse (x86_64, Rust 1.88.0, criterion benches of the two crates). The box was shared and
loaded (load average 13 to 17 on 16 cores, other agents compiling), so single runs are noisy:
the untouched control bench `engine_has_endpoint_miss_peers64` moved between 5.5 and 8.2 ns
across rounds with no code change. The fair comparison is three interleaved rounds of base
(`development` `0e2c00509`) and branch binaries, run back to back (median per round):

| Bench | base r1 / r2 / r3 | branch r1 / r2 / r3 | Reading |
| --- | --- | --- | --- |
| `relay_forward_packet_1400b` | 286 / 293 / 235 ns | 261 / 188 / 234 ns | never slower; mean 271 → 228 ns (about −16%, noisy) |
| `engine_encrypt_outbound_1400b` | 3.24 / 2.58 / 2.78 µs | 2.79 / 2.40 / 2.74 µs | faster in every round (−1.5% to −14%) |
| `engine_forward_one_1400b` | 7.17 / 4.77 / 5.54 µs | 5.03 / 5.16 / 5.50 µs | within noise |
| `engine_has_endpoint_miss_peers64` (control, untouched) | 8.20 / 5.69 / 7.62 ns | 8.15 / 5.55 / 6.02 ns | noise floor |

Verdict, as the design review asked: no regression, and the removed work is removed by
construction (per steady-state data packet: outbound 3 → 0 peer-id allocations, inbound 2 → 0,
one `BTreeMap` search less inbound; per relayed frame one session hash lookup and one clock read
less). The engine benches do not reach the runtime's handshake telemetry (EFF-1), so its share is
estimated, not measured. A quiet-box rerun is needed for publishable per-item numbers.

Tests: before (`development`) and after (branch head), both crates, `--all-targets
--all-features --locked`: every test that passed before passes after; the branch adds 5 tests
(751 vs 746 passing names). Each commit was gated on its own (clippy `-D warnings` + tests of
both crates). fmt clean.

## 6. Independent review and outcome

- Design review (fresh reviewer, no shared context):
  `RuntimeLogicalEfficiencyReview_2026-12-12_IndependentReview.md`. Verdicts: EFF-1 APPROVE,
  EFF-2 APPROVE-WITH-CHANGES, EFF-3 APPROVE-WITH-CHANGES, EFF-4 APPROVE-WITH-CHANGES, EFF-5
  APPROVE, EFF-6 APPROVE; no REJ item wrongly rejected. All required changes were applied (real
  outbound routing test; source-owner-table consistency checker; unknown-session test; RLY-15
  order pin; borrow comment).
- Final-diff review (second fresh reviewer, against this doc and the design review):
  `RuntimeLogicalEfficiencyReview_2026-12-12_FinalDiffReview.md`. Verdicts on the first commit
  series: EFF-1, EFF-4, EFF-5 APPROVE; EFF-6 and EFF-2/3 APPROVE-WITH-CHANGES (an intermediate
  commit did not compile on its own; the outbound returned id was not asserted; the consistency
  checker did not pin table order). All three were fixed in the landed series: the EFF-6 commit
  is self-contained (each commit's clippy and tests were re-run on its own), the PSK round-trip
  test asserts the outbound id, and the checker compares against a fresh sorted rebuild.
- Commits (branch `eff/rustynet-efficiency-20261212`): EFF-1, EFF-6, EFF-2+EFF-3 (one commit:
  they change the same return value), EFF-4, EFF-5, then this doc.

## 7. Phase-1 provenance check (which copy is latest)

Method: the Mac suite repo was bundled (all local branches, excluding `main` ancestry) and
fetched into a throwaway clone on the workhorse next to a clone of the box checkout; heads were
compared with `merge-base`/`rev-list` counts, `git cherry`, content diffs of
`projects/rustynet`, and per-commit blob comparison. Nothing was written into either original
repository.

| | Box `/srv/rustysuite/rustysuite` | Mac `~/Desktop/rustysuite` |
| --- | --- | --- |
| `development` head | `0e2c00509` (2026-12-11) | `7aa31585f` (2026-11-27) |
| Relation | descendant of the Mac head (+144 commits) | ancestor (merge-base = Mac head, +0) |
| `git cherry` box..Mac | empty | empty |
| Mac-only commits touching `projects/rustynet` on `development` | 0 | 0 |
| Checked-out branch | `development` | `wt/submodule-migration` (`087ea06ba`, 2026-11-30) |
| Dirty tree in `projects/rustynet` | none | one untracked file, `TODO.md.bak` |
| Stashes | none | none |

Verdict: the box holds the latest `development`; nothing on the Mac's `development` is missing
from it. Mac-only topic branches that carry rustynet commits found on no box branch (all older
than the box head, none on `development` on either side; listed for the owner, not merged):

| Mac branch | Commits not on any box branch (rustynet) | Note |
| --- | --- | --- |
| `work/x68-identity-invariant-2026-11-02` | 12 | X68 identity invariant (index, strict Ed25519 gossip key, torsion-key rejection, `membership audit-identities`); box TODO lists X68 as PARTIAL, content absent on box |
| `lab/x39-integration-2026-11-02`, `work/lab-harness-fixes-2026-11-02` | 9 (6 shared) | live_anchor scratch ledger, negative_control_wire_forgery fixes, 24h assignment TTL pins |
| `work/guest-apt-idle-2026-11-02` | 2 | bootstrap apt-idle / cloud-init settle |
| `integration/glm-landing-2026-11-03b` | 2 | macOS release-manifest seam; cross-network soak allowance removal |

Every other Mac branch's rustynet commits are either present on some box branch (same commit
id) or patch-equivalent to box `development` (`git cherry`), e.g. `records/hub-workhorse-2026-12-06`,
`wt/submodule-migration`, the October worktree branches and the 2026-11-02 `work/*` branches not
listed above.
