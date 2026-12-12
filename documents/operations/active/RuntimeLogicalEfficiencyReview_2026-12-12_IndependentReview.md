# Independent Review — RuntimeLogicalEfficiencyReview_2026-12-12

**Status:** REVIEWED against `development` @ `0e2c00509` (read-only checkout; no build, no cargo, code read by hand). All six items pass the "no check removed" test. Three need small changes before landing, all about tests or about stating limits. No REJ item was rejected wrongly.

Paths below are relative to `projects/rustynet/crates/`. "engine.rs" means `rustynet-backend-wireguard/src/userspace_shared/engine.rs`. "transport.rs" means `rustynet-relay/src/transport.rs`.

## EFF-1 — Handshake telemetry: look up before cloning the key

**Verdict:** APPROVE

- **Premise holds.**
  - `userspace_shared/handshake.rs:15-23` calls `entry(node_id.clone())` on every call.
  - It runs on every steady-state packet: `userspace_shared/runtime.rs:956,1007` and `userspace_shared_macos/runtime.rs:1014,1078`. `authenticated_handshake_unix` (engine.rs:1652-1660) is `Some` once a session exists.
  - The macOS runtime uses the same type (`userspace_shared_macos/runtime.rs:31`), so one change covers both platforms.
- **Behaviour-identical.**
  - The map is `BTreeMap<NodeId,u64>`, and `NodeId` derives `Ord` (`rustynet-backend-api/src/lib.rs:17-18`). So `get_mut(&NodeId)` finds exactly the slot `entry` would.
  - On insert the stored value is `unix_secs`. On update it is `max(old, new)`. Same results as today.
  - There is no error path, no counter and no log.
- **Security:** none affected. The "never moves backwards" rule for freshness telemetry is kept.
- **Tests.** The doc misses that a test already exists. `macos_userspace_shared_can_reuse_shared_handshake_telemetry` (`userspace_shared_macos/mod.rs:2631-2643`) pins first insert, older ignored, newer advances, and clear. Its module is `cfg(not(target_os="android"))` (lib.rs:10), so it also runs on Linux CI. The proposed new test in `handshake.rs` adds the "peers independent" case. That is fine and not strictly required.
- **Performance:** credible but small. It removes one malloc/free per packet per direction (on macOS malloc costs more than the doc's glibc figure). The bench does not reach this code, so the gain is honestly labelled *estimated*.

## EFF-2 — Outbound packet: borrow the selected peer id instead of cloning it

**Verdict:** APPROVE-WITH-CHANGES

- **Premise holds.**
  - `select_peer_for_destination` (engine.rs:1319-1327) is `source_owner(&self.source_owner_table, dst).cloned()`.
  - `inject_plaintext_packet` (engine.rs:1028-1072) uses the owned id only as `&node_id`.
- **It compiles.**
  - Destructuring `self` gives `source_owner_table: &mut Vec<..>`. `source_owner(&*source_owner_table, dst)` yields a `&NodeId` that lives alongside `peer_states: &mut BTreeMap`, because they are disjoint fields.
  - The same `source_owner_table` is then passed again as `&[..]` to `drive_outbound_result`. That is shared + shared, so it is legal.
- **Ordering is unchanged.**
  - The `Tunn::dst_address` check, then selection, then the "no configured peer" `invalid_input` error, then the missing-state `internal` error. Same error variants and same messages.
  - `handle_single_tunn_result` compares `source_owner(..) != Some(node_id)` by value (`Option<&NodeId>: PartialEq`), so a borrowed id gives the same M26 result.
- **Lockstep premise verified.**
  - `source_owner_table` is written only by `rebuild_source_owner_table` (engine.rs:863-877).
  - That function runs at the end of both `peer_states` mutators: `configure_peer` (engine.rs:666 insert → 688 rebuild, with no fallible step between them) and `remove_peer` (engine.rs:832 → 848).
  - There are no other `peer_states` writers (grep: only engine.rs:666 and 832). Keeping the guard at engine.rs:1047-1052 is correct (AQ-08, CLAUDE.md §10.1/§10.2).
- **Problem (test coverage moves off the production path).**
  - After the change, the production outbound path no longer calls `select_peer_for_destination`.
  - Every M26 outbound-routing test calls that wrapper, not `inject_plaintext_packet`: engine.rs:1966-1977, 2050-2057, 5986, 6121, 6321.
  - Once the wrapper becomes `#[cfg(test)]`, those tests pin a test-only function. Today the wrapper is a one-line delegate, but nothing stops it and the production call from drifting apart.
  - CLAUDE.md §4 asks for "an enforcement point in code" plus a verification method. The verification would no longer touch the enforcement point.
- **Required changes:**
  1. Add a test that drives the **production** `inject_plaintext_packet` with the existing exit (`0.0.0.0/0` + own `/32`) and mesh peer (`/32`) fixture, for example from `outbound_peer_selection_prefers_longest_prefix_over_exit_default_route`. Then assert which peer endpoint the produced ciphertext went to:
     - the mesh `/32` goes to the mesh peer's endpoint;
     - the exit's own address and `8.8.8.8` go to the exit's endpoint.
     - Before the handshake, the sink records the handshake-init destination, which is enough.
  2. Make the lockstep test assert, after a sequence of configure / reconfigure-with-changed-allowed-ips / remove steps:
     - every `source_owner_table` entry names a key that exists in `peer_states`;
     - the table equals a fresh rebuild.

     The best home for this is next to `verify_receiver_index_consistent` (engine.rs:1246-1270), as a `cfg(any(test, debug_assertions))` check called at the same mutator boundaries. A future mutator then fails every debug test run, not only one named test.
  3. Gate new tests with `#[cfg(not(target_os = "android"))]` like the neighbouring tests.
- **Performance:** one malloc/free per outbound packet. Credible.

## EFF-3 — Per-packet handshake report: return a borrowed peer id

**Verdict:** APPROVE-WITH-CHANGES

- **Premise holds.** `drive_inbound_result` (engine.rs:1486-1489) and `drive_outbound_result` (engine.rs:1522-1525) both do `node_id.clone()` whenever `authenticated_handshake_unix` is `Some`. That is every steady-state packet.
- **It compiles.**
  - *Inbound:* the `&NodeId` comes from `receiver_index` or `endpoint_index`, which are destructured `&'a mut` fields. A shared reborrow for `'a` is legal because neither index is used after the lookup in `process_inbound_ciphertext` (engine.rs:968-1015). Nothing in the call writes either index: their only writers are `set_tunnel_index`/`clear_tunnel_index`/`link_endpoint`/`unlink_endpoint`, which are reached only from configure / remove / `update_peer_endpoint`.
  - *Outbound:* the id comes from `source_owner_table` (after EFF-2).
  - *Callers:* all six per-packet and test callers use the result right away, on the disjoint field `handshake_telemetry`, with `engine` still borrowed. Checked at `userspace_shared/runtime.rs:948-957, 1000-1008, 1099-1103` and `userspace_shared_macos/runtime.rs:1006-1015, 1071-1079, 1163-1167`.
  - `?` and `continue` on the error arm carry no borrow, so NLL accepts them. Since `BackendError` holds no lifetime, there is no conditional-return-of-borrow case.
  - `initiate_handshake` (engine.rs:710-742) gets its `node_id` from the caller, and `update_peer_timers` (engine.rs:764-803) owns `node_id` in its loop. Both can keep their owned return types: map `Option<u64>` back into `(node_id.clone(), t)`, or `(node_id, t)` with a move in the timer loop.
- **Behaviour-identical.** `None` ⇔ `None`, same value, same id. No check moves.
- **Required changes:**
  1. Update the `drive_*_result` unit tests that compare `outcome` (engine.rs:4244, 4416, 4433, 4484, 4531, 4548, 4605, 4687) to the new `Option<u64>` shape. Keep **at least one** test that still asserts the **id** returned by `process_inbound_ciphertext` and `inject_plaintext_packet` is the expected peer, not only `is_some()`.
     - Today the runtime attribution of handshake freshness to the right peer depends on that id.
     - With a borrow, a later refactor that reads the id from the wrong map (for example the endpoint fallback instead of the receiver-index hit) would otherwise pass silently.
  2. `bench_support.rs:251-335` ignores the return value, so no change is needed there. Make sure it still compiles under `--features test-harness`; it is part of the gate run (`--all-features`).
- **Performance:** one malloc/free per packet per direction. Credible.
  - With EFF-1 and EFF-2 the counts are right: outbound 3 → 0 (select, drive, telemetry entry) and inbound 2 → 0.
  - Expect about 50–120 ns out of roughly 1–3 µs per 1400 B engine round trip, so a few percent at most in `engine_forward_one_1400b`. That may sit inside criterion noise. §5 should treat "no regression, allocations gone" as passing, not demand a visible speed-up.

## EFF-4 — Relay forward: one session lookup for the decide/spend/commit phase

**Verdict:** APPROVE-WITH-CHANGES

- **Premise holds.**
  - transport.rs:1828 `get` and transport.rs:1840-1843 `get_mut` look up the same key back to back. The only code between them is the expiry branch, which returns.
  - The forward path is called only via `RelayTransport::forward_packet(&mut self, ..)`. The production caller is `rustynet-relay/src/main.rs:1515`, under `lock_transport` (main.rs:599).
  - The `.ok_or(SessionNotFound)` at transport.rs:1843 is dead code.
- **It compiles.**
  - `let Some(session) = self.sessions.get_mut(&id) else { return Err(SessionNotFound) };`, then `if session.expires_at_unix <= now_unix { self.remove_session(id); return Err(SessionExpired); }`. `session` is dead inside that branch and is not returned, so NLL accepts the `&mut self` call.
  - `self.rate_limiter.check_packet(&session.node_id, ..)` already borrows a disjoint field while `session` is live (transport.rs:1853-1856). That is unchanged.
  - `classify_source_tuple` takes `&RelaySession` (transport.rs:2259-2262), so the `&mut` auto-reborrows.
- **Ordering preserved.** In order:
  1. size drop
  2. RLY-15 clock (`now_unix_checked`, transport.rs:1824) stays first
  3. not-found → `SessionNotFound`
  4. expired → `remove_session` + `SessionExpired`
  5. RLY-09 decide (`classify_source_tuple`, before any spend)
  6. rate spend
  7. bind commit
  8. activity stamp

  Same variants. `remove_session` (transport.rs:2053-2058) is the same call.
- **Source-pin check.** The test `no_consumer_substitutes_a_value_for_an_unavailable_clock` (transport.rs:5206+) scans every production line that mentions `now_unix` for `unwrap_or` / `.or(` / `map_or(` / `= match`.
  - The expiry line `session.expires_at_unix <= now_unix` is unchanged and safe.
  - The implementer must not fold the lookup and the expiry comparison into one line with `.or(` or `= match`. The pin would fail; correctly, but loudly.
- **Tests.**
  - The five named tests exist: transport.rs:4025, 4077, 4105, 4383, 5376.
  - **No test anywhere references `RelayForwardError::SessionNotFound`.** grep shows only production lines 1774, 1829, 1843, 1878, 1891. So the proposed new unknown-session test is **mandatory**, not optional.
- **Required changes:**
  1. Land the unknown-session test **in the same commit**. It must assert:
     - `Err(SessionNotFound)` for an unknown id;
     - session count unchanged;
     - no rate bucket created. Add a `cfg(test)` bucket-count read on `RateLimiter` if none exists.
  2. Add a test that pins RLY-15 still dominates: with the clock unavailable, an unknown session still returns `SessionExpired`, not `SessionNotFound`.
     - If the failing clock branch cannot be driven, say so in the commit message. The existing source pin covers the shape.
  3. Keep a short comment at the single `get_mut` explaining that the expiry branch drops the borrow before `remove_session`, so nobody "fixes" it back into two lookups.
- **Performance:** one std SipHash-1-3 lookup on a 16-byte key, about 15–25 ns per frame. On the fast path this is 1 of 5 session-map lookups (1828, 1840, 1877, 1882, 1918); the rate-limiter bucket lookup is separate. Credible and measurable by `relay_forward_packet_1400b` (`benches/relay_forward.rs:89`).

## EFF-5 — Relay forward: one monotonic clock read per frame

**Verdict:** APPROVE

- **Premise holds.** transport.rs:1868 and transport.rs:1930 are both `Instant::now()` within one `&mut self` call. Both stamp "this frame was forwarded".
- **Behaviour.** This is not bit-identical, but the doc says so and the direction is correct.
  - The peer stamp can only be nanoseconds earlier. Idle eviction (`cleanup_idle_sessions`, transport.rs:1944+, timeouts in seconds) can only happen nanoseconds sooner, never later.
  - Monotonicity holds even in the adversarial self-paired case (`peer_sid == session_id`, see REJ-3). The second write stores the same value.
  - `now` must be read at the first write (after the rate-limit check, transport.rs:1868), as proposed. Do **not** hoist it above the limiter: dropped or rate-limited frames would then pay for the clock read, and there is no reason to.
- **Security:**
  - RLY-15 uses the wall clock (`now_unix_checked`), which is untouched.
  - The source pin counts `SystemTime::now()` only, and `Instant` is a different clock. Name the binding something without `now_unix` in it (for example `forwarded_at`) so the pin's line scan cannot catch it.
- **Tests:** the proposed test (both stamps equal and ≥ an `Instant` taken before the call) is adequate. `touch_session_updates_last_packet_at` (transport.rs:5066) shows the field is readable in tests.
- **Performance:** one vDSO / `mach_absolute_time` read, about 20 ns. Credible.

## EFF-6 — Inbound packet: one peer-state lookup instead of `contains_key` + `get_mut`

**Verdict:** APPROVE

- **Premise holds.** engine.rs:971 `contains_key(node_id)`, then engine.rs:995 `get_mut(node_id)`. Nothing between them writes `peer_states`.
- **It compiles.** Each match arm borrows `peer_states` mutably once and yields `(&NodeId, &mut PeerEngineState)`:
  - hit: `match peer_states.get_mut(id) { Some(ps) => (id, ps), None => { divergence += 1; return Ok(None) } }`
  - miss: `endpoint_index_lookup` → `get_mut` → `Ok(None)` on failure

  The disjoint-field destructure at engine.rs:937-950 already allows this.
- **Behaviour.**
  - All three outcomes are identical, including "divergence is never re-attributed through the endpoint match".
  - The counter increments exactly once per divergent datagram.
  - The fallback's silent `Ok(None)` is kept.
  - The `cfg(test)` ingress recorder (engine.rs:952-965) runs before dispatch and is unaffected.
- **Tests.** `receiver_index_dispatch_never_panics_on_divergence` (engine.rs:3586-3651) already asserts the counter goes 1 then 2 for two datagrams, including from the live peer's own endpoint, and checks the outcome is `None`.
  - The proposed new assertion "no plaintext written" adds value: check the sink's plaintext count and `recorded_tunnel_plaintext_packets` are unchanged.
  - Add one positive assertion to the same test or a sibling: after the ghost entry is removed or reset, a valid data packet on the live index still decrypts. This proves the hit arm still reaches `get_mut`.
- **Performance:** one `BTreeMap` search with `String` comparisons per inbound packet. Tens of ns, more with 64 peers (log₂64 ≈ 6 string compares). Credible.

## Rejected items — spot check

- **REJ-1** (policy `lib.rs:1497`): correct. The source comment itself records the redundancy and why it is deliberate (POL-03, default-deny).
- **REJ-2** (transport.rs:1916-1922): correct. It is a free guard on a lookup that is needed anyway.
- **REJ-3**: correct. `HashMap::get_disjoint_mut` panics on duplicate keys, and a self-paired session is reachable as corrupt or adversarial state. That would be a packet-path panic (AQ-08).
- **REJ-4** (`membership.rs:1317` `state.validate()?`): correct. Verify before apply (§10.5), and it runs at control rate.
- **REJ-5**: correct. Freshness and rollback rely on re-verification, and a metadata cache would add a TOCTOU window (§3 fail closed).
- **REJ-6** and **REJ-7**: correct as reasoned. REJ-7 would change the semantics of the rounding of the reported handshake time.
- **REJ-8**: correct. It is kept, and EFF-2 required change 2 strengthens its premise.
- **Accepted items:** none should have been rejected. EFF-5 is the only one that is not bit-identical, and its drift is conservative and below what anything can observe.
- **Possible follow-up the doc does not list:** the `self.sessions.get(&session_id)` at transport.rs:1876 is a third lookup of the same key. It cannot reuse the `&mut` from EFF-4, because the cached-pair check needs two shared borrows of the map at once. Not worth restructuring, so not proposed.

## Overall

All six items remove work without removing or reordering any control:

- RLY-09 decide → spend → commit and RLY-15 clock-first are preserved.
- AQ-08 no-panic guards are kept.
- The M26 longest-prefix rule and the receiver-index divergence drop are unchanged.

Every borrow argument checks out under NLL. The required changes are about making sure tests still exercise the production enforcement points once the code shape changes:

- EFF-2: add a production-path routing test and a lockstep checker.
- EFF-3: keep an id-correctness assertion.
- EFF-4: the missing `SessionNotFound` test is mandatory (no such test exists today), plus a test that RLY-15 still wins.

The performance claims are credible in direction and size, but small: tens of ns per packet against µs-scale crypto and syscalls. §5 should accept "no regression, allocations/lookups removed" rather than expect large bench deltas.

VERDICT: EFF-1 APPROVE; EFF-2 APPROVE-WITH-CHANGES; EFF-3 APPROVE-WITH-CHANGES; EFF-4 APPROVE-WITH-CHANGES; EFF-5 APPROVE; EFF-6 APPROVE. No REJ item was rejected wrongly, and no accepted item should be rejected.
