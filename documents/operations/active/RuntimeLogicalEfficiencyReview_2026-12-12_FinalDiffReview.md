# Final Diff Review — RuntimeLogicalEfficiencyReview_2026-12-12

**Scope:** `eff-series.patch` (5 commits) against base `0e2c00509`, read by hand (no build, no cargo).
`P:<n>` = line in `eff-series.patch`. `engine.rs` = `crates/rustynet-backend-wireguard/src/userspace_shared/engine.rs`
(base line numbers), `transport.rs` = `crates/rustynet-relay/src/transport.rs`.

Summary: every commit is behaviour-identical to its approved item (EFF-5 drifts in the approved,
conservative direction). No check, error variant, error message, counter, fail-closed path or
RLY-09/RLY-15 ordering is removed or changed. Three things need fixing: commit 2 does not compile
on its own, commit 3 is missing one EFF-3 test assertion and its doc comment says the test checks
something it does not, and the EFF-2 lockstep checker is weaker than the required "equals a fresh
rebuild".

## Commit 1 — dd23a2365 — EFF-1 handshake telemetry borrowed lookup

**Verdict:** APPROVE

- `handshake.rs` P:51-58: `get_mut(node_id)` → in-place `max`; absent → `insert(node_id.clone(), unix_secs)`.
  Same stored value as `entry().or_insert()` + max for every input sequence. No error path, counter or log.
- Test P:74-107 covers first insert, older ignored, equal unchanged, newer advances, per-peer
  independence, clear then re-insert. It would fail if the max rule were lost (99 after 100) or if
  `insert` overwrote unconditionally.
- Self-contained; compiles alone.

## Commit 2 — 7c5fb64a2 — EFF-6 one peer-state lookup per inbound datagram

**Verdict:** APPROVE-WITH-CHANGES

- Logic correct (P:164-206). Hit+live → `(id, state)`. Hit+gone → `receiver_index_divergence_drops += 1`,
  `Ok(None)`, with no endpoint re-attribution. Miss → endpoint fallback with its own `Ok(None)` guards.
  These are the same three outcomes as base engine.rs:969-994. The divergence comment is kept word for word.
- **Bisect break (required fix):** P:211-212 change base engine.rs:1002 `drive_inbound_result(` to
  `let observed_unix = drive_inbound_result(`, but the closing `)` at engine.rs:1014 (tail expression,
  no `;`) is only changed in commit 3 (P:344-349). At commit 2 the function body ends in
  `let … = …(…)` with no `;`, which is a parse error, and the fn no longer returns its `Result`.
  The commit does not compile on its own. Fix: leave `drive_inbound_result(` unchanged in commit 2
  and move the `let observed_unix =` edit into commit 3.
- Test P:220-226 adds `sink.events.is_empty()` to `receiver_index_dispatch_never_panics_on_divergence`.
  The real regression pin is still the counter assertions (1, then 2), which this test already had.
- Not done (recommended, non-blocking): the independent review's positive assertion (a valid data
  packet on the live index still decrypts) and the `recorded_tunnel_plaintext_packets` unchanged
  check. Existing data-path tests that decrypt through the hit arm (engine.rs ~5471, ~5590) cover
  the positive case implicitly.

## Commit 3 — 1ddffb4a5 — EFF-2 + EFF-3 borrowed peer id on the data path

**Verdict:** APPROVE-WITH-CHANGES

- **Behaviour.** Outbound order (P:359-398) is unchanged:
  1. `dst_address` → `invalid_input`
  2. `source_owner` on the same table → the same `invalid_input` message
  3. `get_mut` → the same `internal("selected peer state missing …")` guard (REJ-8 kept).

  `select_peer_for_destination` was `source_owner(&self.source_owner_table, dst).cloned()`, so the
  borrowed `&NodeId` is the very element that was cloned before. The inbound id is the same
  `receiver_index`/`endpoint_index` reference that was cloned inside `drive_inbound_result`.
  `initiate_handshake` (P:290-300) and `update_peer_timers` (P:309-318) keep their owned return values.
  The `None`⇔`None` rule holds. No path exists where the borrowed id can differ from the old cloned
  value: nothing on these paths writes either index or the table while the borrow is alive.
- **Runtime callers** (P:698-750): Linux and macOS change identically (`&node_id` → `node_id`), and
  the base destructures `engine`/`handshake_telemetry` as disjoint fields in both
  (`userspace_shared_macos/runtime.rs:990-1014,1060-1079,1150-1167`). The macOS cfg paths were not
  compiled on macOS, but their shape is identical to the Linux paths that were compiled. Low risk.
- **Required change A (EFF-3 review item 1 only half applied).** The id-asserting tests that were
  kept (P:641, 650, 659, 668, 677, 686) are all `process_inbound_ciphertext`. No test asserts the
  id that `inject_plaintext_packet` returns: base callers engine.rs:2804, 4954, 5082, 5384 ignore
  it. The new test also asserts only `observed == None` (P:601), yet its doc comment (P:527-528)
  says it checks "that the returned peer id is the borrowed id of that same peer". Fix:
  - in a post-handshake outbound call (for example the PSK round trip at engine.rs:2804 or the
    `send_frame` helper at engine.rs:5384), assert `Some((id, _))` with `id == &expected_peer`;
  - correct the doc comment.
- **Required change B (EFF-2 review item 2 partly applied).** `verify_source_owner_table_consistent`
  (P:434-456) checks three things: every owner is live, every network is one of that owner's
  allowed ips, and the total count matches. It does **not** check "table equals a fresh rebuild",
  which the review required. In particular it does not check the sort order, and the sort order
  is the M26 longest-prefix enforcement (first match wins). A mutator that appends without
  re-sorting would pass, and so would one that duplicates one entry of a peer while dropping
  another of the same peer. Fix: build the expected table exactly as `rebuild_source_owner_table`
  does (engine.rs:863-877) and `assert_eq!` it with `self.source_owner_table`. That also covers
  the current checks.
- **Checker false-fire analysis (sound).** Rebuild pushes every allowed ip with no dedupe, so none
  of these states false-fires:
  - duplicate ips within one peer: the count matches and `contains` holds;
  - the same network on two peers;
  - a peer with zero allowed ips;
  - `configure_peer` replacing a peer: it runs after `insert` + rebuild (engine.rs:666-688);
  - `remove_peer` of an absent peer: the table is untouched and still consistent;
  - the divergence test: it injects a ghost into `receiver_index` only, not `peer_states`.

  The checker runs in debug non-test builds too, which is the same contract as
  `verify_receiver_index_consistent`.
- **Test strength.**
  - The real-path routing test (P:529-632) is a good pin. `aaa-exit` sorts before `zzz-peer`, so a
    "first in `peer_states` order" regression would send the mesh `/32` to the exit and fail.
  - Nit: the IPv6 negative case asserts only `is_err()`; asserting the `invalid_input` message
    would tell "no owner" apart from "unparseable".
  - The review's explicit configure / reconfigure-with-changed-ips / remove sequence test was not
    added. The checker does run at every mutator in all existing tests, including the
    random-mutation fuzz at engine.rs:3700. With change B applied, that is acceptable.
- **Hygiene.** Combining EFF-2 and EFF-3 in one commit deviates from "one item per commit" (doc §4).
  The reason is given in the message (P:254-256) and is acceptable. The commit compiles on top of a
  fixed commit 2.

## Commit 4 — 6cc1f2895 — EFF-4 single session lookup in `forward_packet`

**Verdict:** APPROVE

- P:791-813: one `get_mut` and the dead `.ok_or(SessionNotFound)` second lookup is gone. The order
  is unchanged:
  1. size drop
  2. RLY-15 `now_unix_checked` (transport.rs:1824)
  3. `SessionNotFound`
  4. expiry → `remove_session` + `SessionExpired`
  5. `classify_source_tuple`
  6. rate spend
  7. bind commit
  8. stamp

  The variants are the same. The comment explaining the borrow is in place (P:792-798). The
  expiry comparison stays on its own line, so the `no_consumer_substitutes…` pin is unaffected.
- The new test P:826-873 pins `SessionNotFound`, an unchanged session count, an unchanged bucket
  count (`RateLimiter::bucket_count` is already `cfg(test)` at rate_limit.rs:70-73), and untouched
  bind and activity. This is mandatory review item 1 and it is done.
- The RLY-15-first test P:882-898 is a source-order pin, and its doc says why (the failing branch
  needs a pre-1970 clock). That meets review item 2.

## Commit 5 — d7dfe097a — EFF-5 one `Instant` read per forwarded frame

**Verdict:** APPROVE

- P:941-960: `frame_seen_at` is read at the old first-read point, after the rate limiter and bind
  commit, and reused for the peer stamp. It is not hoisted above the limiter, and the name avoids
  `now_unix`. The RLY-15 wall clock is untouched. Every early return before the assignment leaves
  the function, so definite initialisation holds.
- Test P:972-1007 checks that the two stamps are equal and fall within `[before, after]`. A
  regression to two reads fails reliably on Linux. On macOS the coarser `mach_absolute_time` tick
  could rarely mask it, but the test never fails falsely.

## Overall

- Security: nothing weakened. AQ-08 guards (outbound missing-state, inbound fallback `Ok(None)`,
  REJ-2 peer-session guard) are kept. The divergence count-and-drop is intact. RLY-09 and RLY-15
  ordering is preserved. Every error variant and message is unchanged.
- Required before landing:
  1. Commit 2: move the `let observed_unix =` edit (P:211-212) to commit 3 so commit 2 compiles alone.
  2. Commit 3: add an assertion on the id returned by `inject_plaintext_packet` after a handshake,
     and fix the doc comment at P:527-528 that claims the new test checks it.
  3. Commit 3: make `verify_source_owner_table_consistent` assert equality with a fresh sorted
     rebuild, so the M26 order is covered.
- Nits:
  - Co-Authored-By trailers read `Claude Opus` with no version; the repo's history uses versioned
    names.
  - The `rebuild_source_owner_table` doc (engine.rs:858) still describes
    `select_peer_for_destination` as a scanner (it was already stale before this patch).

VERDICT: APPROVE-WITH-CHANGES — commit 1 APPROVE; commit 2 APPROVE-WITH-CHANGES (bisect break);
commit 3 APPROVE-WITH-CHANGES (outbound id assertion, checker = fresh rebuild); commit 4 APPROVE;
commit 5 APPROVE.
