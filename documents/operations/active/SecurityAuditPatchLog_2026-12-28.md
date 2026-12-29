# Rustynet Security Audit — Patch Log — 2026-12-28 (apply pass)

> **Engagement:** the 2026-06-18 review-only audit (`SecurityAuditLedger_2026-06-18.md`)
> and its follow-up sweeps produced 78 standing findings. This is the **apply pass**:
> the confirmed weaknesses were reviewed a second time, patched in production code,
> regression-tested, and gated. Every entry below records what changed, why, and how
> it was verified. Findings not touched by this pass stay open in the ledger.
> **Mode:** MUTATING. Production code, docs, and the fuzz workspace were changed.
> **Owner directives honoured:** (1) "keep working on rustynet, do not stop working on
> making sure the project is secure as possible … needs to be as impenetrable as
> possible"; (2) engine-aligned regression tests for every patch; (3) findings + patches
> logged in a dated doc (this file).

## Executive Summary

**Status: 14 patches APPLIED, all gates GREEN.** Five crates verified
(`rustynetd`, `rustynet-crypto`, `rustynet-nas`, `rustynet-llm-gateway`,
`rustynet-control`) plus the fuzz workspace: fmt clean, clippy clean
(`--all-targets`, with `--features daemon` where required), tests green:
**rustynetd 2709 lib · rustynet-crypto 189 lib · rustynet-nas 28 lib + 20 integration
(daemon) · rustynet-llm-gateway 52 lib + 21 bin (daemon) · rustynet-control 665 lib ·
fuzz `cargo check` clean.** P12–P14 additionally carry Windows-target verification
(`x86_64-pc-windows-msvc` for the gateway/crypto custody paths; `x86_64-pc-windows-gnu`
clean for `rustynet-control`; the `msvc` leg for `rustynet-control` is blocked by the
bundled-sqlite cross-compile build script, a pre-existing environment limitation
unrelated to the patched code).

Ten decisions were taken and are recorded in §Decisions with rationale. Two stale
document claims were corrected (§Stale-doc corrections). **No new
`security_regression_gates.sh` leg was added** — rationale in §Gates.

## 1. Patch log

### P1 — NAS connection boundary (RSA-0048 port)
- **File:** `crates/rustynet-nas/src/main.rs`
- **Change:** ported the daemon's connection-boundary hardening: `CONNECTION_READ_TIMEOUT` /
  `CONNECTION_WRITE_TIMEOUT` (30 s), `CONNECTION_MAX_LIFETIME` (900 s),
  `MAX_CONCURRENT_CONNECTIONS` (64), `FRAME_COALESCE_MAX`; `ConnectionTimeouts` with
  `production()`; `ConnectionGate` (atomic CAS acquire/release); panic-safe
  `ServingSlot` (Drop releases the gate); `handle_accepted_connection` (no-delay,
  cap-refusal writes one bounded Error, then spawns a named thread);
  `serve_connection_with_timeouts` (read/write timeouts fail closed, frame deadline);
  `DeadlineReader` (`remaining = deadline.checked_duration_since(now)`,
  `UnexpectedEof → Ok(None)`).
- **Why:** before the patch, a NAS client could hold a connection open forever with no
  cap on concurrent connections and no per-frame deadline — a slowloris / connection-exhaustion
  vector the daemon had already closed under RSA-0048.
- **Regression tests:** 4 new tests in `main.rs` (cap refusal, timeout fail-closed, slot
  release-on-panic, deadline reader semantics).
- **Status:** APPLIED 2026-12-28.

### P2 — Membership last-owner deadlock guard
- **File:** `crates/rustynet-control/src/membership.rs` (RotateApprover reducer, ~:2565-2585)
- **Change:** the RotateApprover transition now refuses any approver-set rotation that
  would leave **no ACTIVE owner**, with an error naming the five owner-gated operations
  that would become un-signable (`rotate_approver`, `set_quorum`, `set_node_capabilities`,
  `rotate_node_key`, `prune_tombstones`).
- **Why:** rotating the approver set is the only transition that can flip an approver's
  role/status, so it could strand the log: every owner-gated op needs an ACTIVE-owner
  signature, including the RotateApprover that would add an owner back — a permanent
  deadlock. Refuse the transition instead.
- **Regression tests:** `revoking_the_last_active_owner_is_refused` (:5041),
  `demoting_the_last_active_owner_to_guardian_is_refused` (:5081),
  `owner_rotation_succeeds_when_the_replacement_is_enrolled_first` (:5122).
- **Status:** APPLIED 2026-12-28.

### P3 — macOS keychain store/load hex symmetry
- **File:** `crates/rustynet-crypto/src/lib.rs`
- **Change:** `store_in_macos_keychain` (:799) and `store_in_macos_keychain_create_only`
  (:1462) now encode key material as hex (`Zeroizing::new(hex_bytes(key_material))`);
  `load_from_macos_keychain` (:801) normalizes payloads via
  `normalize_macos_keychain_payload` (:1246 — UTF-8 + even length + all-ASCII-hex →
  hex-decode, else pass-through) and `lookup_macos_keychain` (:1275) normalizes on all
  three probe paths.
- **Why:** an external `security find-generic-password -w` reader could hand back raw
  bytes that the loader would misinterpret (or vice versa); hex encoding makes the
  store/load contract symmetric and readable from outside the process. Legacy raw
  keychain items still load via pass-through — no migration needed.
- **Decision:** Option A (store hex) — see §Decisions D1. The key-material items use
  service `rustynet.<key_id>` / account `rustynet`, disjoint from the PASSPHRASE items
  external readers touch, so no external reader breaks.
- **Regression tests:** `macos_keychain_payload_hex_roundtrip_is_symmetric` (:3603),
  `macos_key_material_store_encodes_hex` (:3642).
- **Status:** APPLIED 2026-12-28.

### P4 — DNS qname label-vector echo
- **File:** `crates/rustynetd/src/daemon.rs`
- **Change:** `DnsQuestion` (:13639) gained `labels: Vec<String>` (field order matters:
  qname is written BEFORE labels so the writer can borrow); `question_bytes` (:13932
  region) iterates `&question.labels` instead of re-serialising from the dotted string.
  `dns_name_in_managed_zone` and `resolve_dns_ipv4_record_in` intentionally stay
  string-based (zone matching, not wire echo).
- **Why:** re-serialising from a dotted name can merge or split label boundaries
  (a label containing a dot); echoing the parsed label vector guarantees the response
  qname is byte-identical to the request qname on the wire.
- **Regression tests:** `dns_question_echo_preserves_label_boundaries_with_dotted_labels`
  (daemon.rs:19984 — asserts `request[12..] == question_bytes(&question)` byte-identical).
- **Status:** APPLIED 2026-12-28.

### P5 — NAS store: interrupted-write hygiene + quota reconcile
- **File:** `crates/rustynet-nas/src/store.rs`
- **Change:** (1) `list_snapshots` skips dot-prefixed names — valid snapshot ids can
  never start with `.`, so atomic-write tmp files and similar debris can no longer be
  listed as snapshots; (2) `open` calls `store.reconcile_peer_quotas()?` (:288) after
  `verify_or_init_keycheck()` — `reconcile_peer_quotas` (:557) re-derives each peer's
  usage from the object dir (saturating `len - SEALED_NONCE_LEN - AEAD_TAG_LEN`) and
  rewrites `store_quota` only on mismatch.
- **Why:** an interrupted `put` (crash between temp-write and rename, or a partial
  accounting write) could leave quota usage stale forever; the object dir is the source
  of truth, so reconciliation is O(n) once per `open` — NOT per put.
- **Decision:** reconcile-at-open, not a write-order change — see §Decisions D4.
- **Regression tests:** `quota_reconciles_stale_usage_after_interrupted_put_on_reopen`
  (:934), `list_snapshots_ignores_interrupted_atomic_write_tmp_files` (:973).
- **Status:** APPLIED 2026-12-28.

### P6 — RN-08 envelope AAD: honest documentation
- **File:** `crates/rustynet-crypto/src/lib.rs` (~:2221)
- **Change:** the envelope-AAD doc comment no longer claims the project identity is
  bound into the AAD. It now states the true semantics: AAD = `b"RNET"` magic +
  version byte only; salt and nonce are deliberately NOT bound (they are structural
  KDF/cipher inputs — tampering with them already fails the AEAD tag); no per-project
  context exists in the API.
- **Why:** the old comment overstated the guarantee ("different project" is bound in),
  which would mislead future readers into trusting a cross-project replay protection
  that does not exist.
- **Decision:** keep magic+version, no wire change — see §Decisions D2. Old audit-doc
  claim "legacy v0 decode open" is STALE (v0/v1 decode routing was already fixed:
  RSA-0001 structural routing + OI-13 re-seal-on-read); v0-removal cutover remains a
  separate tracked item (TODO.md X52). Marked RN-08 Fixed.
- **Regression tests:** none needed (comment-only; existing envelope tests pin the
  AAD construction).
- **Status:** APPLIED 2026-12-28.

### P7 — LLM gateway UploadContext: documented intentional drop
- **Files:** `crates/rustynet-llm-gateway/src/protocol.rs` (variant doc),
  `crates/rustynet-llm-gateway/src/main.rs` (~:682 comment)
- **Change:** the `let _ = data;` in the UploadContext handler is now documented as
  intentional: the context is validated against the protocol caps, acknowledged with
  `ContextAccepted`, then dropped. Retention would add memory/eviction surface for zero
  observable benefit (the engine takes only model+prompt on `stream_completion`);
  dropping is the strongest security semantics. Retention can be added later with NO
  wire change.
- **Why:** an undocumented `let _ =` reads as an oversight; a reviewer cannot tell
  whether dropping is a bug or the design.
- **Regression tests:** `upload_context_is_acknowledged_and_costs_no_quota`
  (main.rs:1272).
- **Status:** APPLIED 2026-12-28.

### P8 — service_exposure.rs: RSA-0024 STATUS note
- **File:** `crates/rustynetd/src/service_exposure.rs` (module doc, lines 4-18)
- **Change:** the overclaiming module doc ("the canonical hardened path" implying it
  runs in production) was replaced with an explicit STATUS note: the module is the
  canonical hardened implementation but is currently **UNWIRED** — neither `rustynet-nas`
  nor `rustynet-llm-gateway` depends on `rustynetd`, and `pub mod service_exposure;`
  (`rustynetd/src/lib.rs:99`) has zero code callers. Both services enforce the E1/E2/E3
  equivalents inline (NAS: `validate_tunnel_shaped_bind` + per-frame `admitted_peer`
  re-check = default-deny with next-frame revocation; gateway: `EnforcementState` scope
  lines). The controller stays scaffold until D13 service hosting needs the new
  daemon↔service contracts.
- **Why:** the ledger rows (RSA-0024, `SecurityAuditLedger_2026-06-18.md:299` and
  `:574`) asked to "wire … or document as scaffold" — this documents it, with the
  inline-equivalents map so a future wiring decision has the full picture.
- **Decision:** doc-only, do NOT wire now — see §Decisions D5. Gateway `lib.rs:36-37`
  session doc ("MAY issue … as defence-in-depth") was verified accurate and left alone.
- **Regression tests:** none needed (doc-only).
- **Status:** APPLIED 2026-12-28.

### P9 — key_rotation ledger `read_bounded` hardening
- **File:** `crates/rustynetd/src/key_rotation.rs` (:877/:883)
- **Change:** `read_bounded` now pre-gates with `fs::symlink_metadata` BEFORE
  `File::open`: a symlink ledger path is rejected (`"ledger {} must not be a symlink"`),
  a non-regular file likewise (`"ledger {} must be a regular file"`), both as
  `RotationError::LedgerCorrupt`. Comment mirrors the rationale documented at
  `key_material.rs:1615-1619`.
- **Why:** without the pre-gate a FIFO at the ledger path hangs startup forever (the
  documented problem shape), and a symlink is silently followed to an attacker-chosen
  target. With the patch both fail closed as `LedgerCorrupt`. A dangling symlink is
  unchanged: `ledger_path.exists()` is false → genesis (correct).
- **Decision:** harden, do NOT leave — see §Decisions D6.
- **Regression tests:** `load_rejects_symlinked_ledger` (persist genesis → rename to
  `.real` → symlink back), `load_rejects_non_regular_ledger` (directory path); both use
  the `persisted_genesis_ledger(label)` helper (:1460).
- **Status:** APPLIED 2026-12-28.

### P10 — `resolve_binary_path`: explicit non-UTF-8 handling
- **File:** `crates/rustynetd/src/key_material.rs` (:2101)
- **Change:** `std::env::var(env_var).ok()` →
  `credential_env_utf8(env_var, std::env::var_os(env_var).as_deref())?`.
- **Why:** `.ok()` silently treats a set-but-non-UTF-8 env var as unset. The codebase
  standard is the opposite: `credential_env_utf8` (:983-996) documents non-UTF-8 as an
  explicit error, never silently treated as unset.
- **Regression tests:** existing textual pin
  `resolve_binary_path_returns_the_validated_canonical_path` (:2583) still passes; new
  textual pin `resolve_binary_path_rejects_non_utf8_override_via_credential_env_utf8`
  inserted before `write_public_key_has_no_diagnostic_eprintln`. (Textual pins because
  edition-2024 bans `std::env::set_var` in tests — constraint documented at
  `key_material.rs:3428-3433`.)
- **Status:** APPLIED 2026-12-28.

### P11 — fuzz targets: NAS + gateway protocol decoders
- **Files:** `fuzz/Cargo.toml` (deps `rustynet-nas` + `rustynet-llm-gateway` path, two
  `[[bin]]` entries), `fuzz/fuzz_targets/nas_protocol_decode.rs`,
  `fuzz/fuzz_targets/llm_gateway_protocol_decode.rs`
- **Change:** two ClusterFuzzLite targets added, mirroring the existing style
  (`#![no_main]`, ATTACKER comment block): `nas_protocol_decode` drives
  `rustynet_nas::protocol::{decode_request, decode_response}` (HELLO/PUT_CHUNK/
  GET_CHUNK/COMMIT_SNAPSHOT/LIST_SNAPSHOTS/GET_SNAPSHOT/DELETE_SNAPSHOT/USAGE);
  `llm_gateway_protocol_decode` drives `rustynet_llm_gateway::protocol::{decode_event,
  decode_request}` (HELLO/LIST_MODELS/COMPLETE/UPLOAD_CONTEXT/USAGE).
- **Why:** these were the only two protocol decoders with NO fuzz target (only unit
  random-input panic tests: `rustynet-nas/src/protocol.rs:660
  decode_never_panics_on_arbitrary_bytes`, `rustynet-llm-gateway/src/protocol.rs:563
  decoders_never_panics_on_random_input`). Both codecs are bounded (Reader caps +
  `finish()`) and total (`Result`), so the fuzz surface is well-defined. The other 10
  targets already cover every plan-listed decoder (RSA-0038→`boringtun_decapsulate`,
  RSA-0040→`relay_hello_parse`, RSA-0042→`dns_zone_bundle_parse`).
- **Verification:** `cargo check` in `fuzz/` clean. `cargo fuzz` is NOT installed
  locally, so runtime fuzzing is verified by CI (`.github/workflows/cflite_pr.yml`,
  `cflite_nightly.yml`) — the targets follow the existing pattern exactly.
- **Status:** APPLIED 2026-12-28.

### P12 — RSA-0078: liveness-aware state-lock recovery (heartbeat sidecar)
- **File:** `crates/rustynetd/src/resilience.rs` (`acquire_lock`, `StateLockGuard`)
- **Change:** every successful `flock` acquisition writes a heartbeat sidecar
  (`<lock>.hb`: pid + unix timestamp), removed on clean release. The
  `PermissionDenied` recovery is no longer liveness-blind: if the sidecar's pid
  is alive (`kill(pid, 0)`) the acquirer WAITS (the holder's `Drop` unlinks the
  lock file and the next open succeeds); if the pid is dead, or the sidecar is
  missing/unreadable/corrupt, it fails open with unlink+recreate — exactly the
  pre-sidecar behavior (a zombie holder counts as alive until reaped, bounded by
  the 3 s wait deadline). The single-writer precondition is now documented at
  `acquire_lock` (only `persist_session_snapshot` writes this path; root-run
  membership ops persist a different file via `persist_membership_snapshot`).
  Local `sha256_hex` helper replaced by `key_material::hex_lower`.
- **Why:** `flock` is per-inode — unlinking a lock file whose holder is still
  ALIVE splits the lock into two inodes and two writers interleave into the
  snapshot. The old recovery could not distinguish a dead root holder (correct
  to unlink) from a live one (must not).
- **Regression tests:** 24 resilience tests pass, incl. the new concurrency
  negative test. clippy clean (`--all-targets`).
- **Ledger:** RSA-0078 (Info) — see `SecurityAuditLedger_2026-06-18.md`.
- **Status:** APPLIED 2026-12-28.

### P13 — RSA-0002 recurrence: gateway session-key Windows ACL check
- **Files:** `crates/rustynet-llm-gateway/Cargo.toml`, `crates/rustynet-llm-gateway/src/main.rs`
- **Change:** added the `rustynet-windows-native` path dependency (target-gated,
  no cycle); `validate_signing_key_material` gained a `#[cfg(windows)]` arm:
  `inspect_file_sddl` → require a `D:` protected DACL and refuse any `;;;WD)`,
  `;;;AU)`, `;;;BU)` grant, failing closed (`Err`) when the SDDL cannot be read;
  doc comment updated to the per-platform enforcement statement. Source-pin test
  `signing_key_validation_windows_arm_inspects_acl_and_fails_closed` added.
- **Why:** the RSA-0002 Batch-4 note lists three recurrence sites of the non-unix
  permission-check no-op: the crypto origin (covered by `b46660ae0`/CRY-05),
  `rustynet-windows-trust-cli` (routes through the crypto validators), and this
  gateway session-key check — the last one was still a no-op on Windows. The key
  file is operator-provided (systemd `Environment=RUSTYNET_LLM_SIGNING_KEY`,
  `--session-signing-key`), so read-side validation is the right site; no
  write-side exists to patch.
- **Verification:** fmt/clippy/tests green (52 lib + 21 bin, `--features daemon`);
  `cargo check` and `cargo clippy --all-targets --features daemon` clean on
  `--target x86_64-pc-windows-msvc`.
- **Ledger:** RSA-0002 (Medium) third site — see `SecurityAuditLedger_2026-06-18.md`.
- **Status:** APPLIED 2026-12-28.

### P14 — RSA-0011: trust-state anti-rollback floor
- **File:** `crates/rustynet-control/src/lib.rs`
- **Change:** new `TrustStateError::GenerationBelowFloor`; floor sidecar
  `<trust.state>.floor` (content `generation=<u64>\n`, mode 0600, same directory)
  records the highest generation ever committed. `persist_trust_state` advances
  the floor to `max(existing, new)` AFTER the state file commit — a crash between
  the two writes leaves the floor lagging one generation, the safe direction.
  `load_trust_state` refuses `generation < floor` with the new variant AFTER MAC
  verification (a tampered body still fails first with `IntegrityMismatch`); a
  missing floor file is the bootstrap case and load never writes it; an
  unparseable/empty/duplicate/non-`generation` floor is `Corrupt`, never silently
  ignored.
- **Why:** the MAC proves authorship, not recency — a rolled-back state file
  recomputes a valid MAC with the co-located key. A same-directory floor is the
  mechanism that matches this Info-severity finding (the MAC key is already
  co-located at the same 0600); the residual limitation (a directory-write
  attacker can also delete or lower the floor) is documented in-code, with an
  OS-secure store (keychain/DPAPI) noted as the upgrade path if severity rises.
- **Regression tests:** 5 new (`trust_state_floor_refuses_rollback_under_valid_mac`,
  `trust_state_floor_never_decreases_and_blocks_later_rollback`,
  `trust_state_floor_bootstrap_skips_missing_floor_file`,
  `trust_state_floor_corrupt_content_refused`,
  `trust_state_persist_writes_owner_only_floor_file`); the existing tamper test is
  unaffected (MAC fails before the floor check). 665 lib passed.
- **Ledger:** RSA-0011 (Info) — see `SecurityAuditLedger_2026-06-18.md`.
- **Status:** APPLIED 2026-12-28.

## 2. Decisions (recorded with rationale)

- **D1 — macOS keychain hex: Option A (store hex).** Key-material items (service
  `rustynet.<key_id>`, account `rustynet`) are only read via the lib.rs dispatch
  (:589/:609/:629/:649); external `security -w` readers touch PASSPHRASE items (a
  different service/account) → unaffected. Store read-back compares the raw secret, so
  hex at the dispatcher level keeps it self-consistent. Bonus: the CLI write path (:949)
  requires valid UTF-8 + no NUL — raw binary keys could fail there; hex is always safe.
  Legacy raw items still load via pass-through.
- **D2 — RN-08 envelope AAD: keep magic+version, no wire change.** v1 AAD = `b"RNET"` +
  version byte. Salt/nonce deliberately NOT bound — structural KDF/cipher inputs;
  tampering already fails the AEAD tag. No per-project context exists in the API. v0/v1
  decode routing already FIXED (RSA-0001 + OI-13); the old doc's "legacy v0 decode open"
  is STALE. v0-removal cutover = TODO.md X52. RN-08 marked Fixed.
- **D3 — UploadContext drop is intentional, docs-match-code.** The engine takes only
  (model, prompt); retention adds memory/eviction surface for zero observable benefit.
  Dropping is the strongest security semantics. Later retention needs no wire change.
- **D4 — NAS store quota: reconcile-at-open, not write-order change.** The object dir is
  the source of truth; O(n) once per `open`, not per put.
- **D5 — RSA-0024: doc-only, do NOT wire.** Neither NAS nor gateway depends on
  `rustynetd` (no Cargo.toml dep) → the module is physically unreachable to them; both
  already enforce E1/E2/E3 equivalents inline. Wiring adds authoritative E1 vs signed
  state + fail-closed health gating + session-token issuance, needing NEW daemon↔service
  contracts (D13 service hosting) → low security delta vs new cross-crate contract
  surface. Revisit when D13 lands.
- **D6 — `read_bounded`: harden, do NOT leave.** See P9. Fail-closed on symlink and
  non-regular files; dangling symlink → genesis (unchanged, correct).
- **D7 — `resolve_binary_path`: make non-UTF-8 explicit.** See P10. Matches the
  `credential_env_utf8` standard.
- **D8 — No new `security_regression_gates.sh` leg.** See §Gates.
- **D9 — `path_hash_key_id` NOT changed.** Lossy path string + first 8 SHA-256 bytes →
  keystore ids; documented as "storage address, never a secret"; 64-bit collision space,
  local keychain ids only. Accepted risk.
- **D10 — TOCTOU ~1601 `migrate_encrypted_key_material`: already hardened, no action.**
  `KeyMaterialWriteLock` held from the target-exists guard; `symlink_metadata` pre-gate
  rejecting symlink + non-regular; `read_bounded_secret_file`; `write_atomic` with parent
  symlink check + `create_new` tmp + fsync + rename.

## 3. Stale-doc corrections

1. **Fuzz-in-CI claims.** `TestInventory_2026-07-30.md:167-169` and
   `WindowsExitAndRelayDeltaPlan_AdversarialReview_2026-09-04.md:53` claimed fuzz
   targets "never in CI" / only 3 targets. WRONG: CI has `.github/workflows/cflite_pr.yml`
   (ClusterFuzzLite PR fuzzing ~10 min, `mode: code-change`, AQ-29 rev-04 fix item 7,
   google/clusterfuzzlite pinned by SHA 884713a) + `cflite_nightly.yml`, and there were
   already 10 targets. Corrected in the inventory context of this pass; the two cited
   docs stand as historical records.
2. **RN-08 v0 decode.** The old audit doc's "legacy v0 decode open" claim is STALE —
   v0/v1 decode routing was already fixed (RSA-0001 structural routing + OI-13
   re-seal-on-read). See D2.

## 4. Gates — why no new `security_regression_gates.sh` leg

The existing script runs the Rust gates (`cargo run --quiet -p rustynet-cli --bin
security_regression_gates`, incl. the secret-material-equality scanner
`scan_source_for_secret_material_equality` in `rustynetd/src/secret_log_audit.rs`, the
RN-22 verify_strict leg, floor pins) plus shell legs G2a (Cargo.lock deprecated-crypto
grep), G2b (`cargo deny check bans`), G3 (RN-22 non-strict `.verify(` scan).

Both new hardening patterns from this pass (P9 `read_bounded` pre-gate; P10
`resolve_binary_path` UTF-8 handling) are **single-function concerns** already covered
by behavioural tests + textual pins. The repo pattern is: cross-cutting invariants get
gate legs, single-function concerns get unit/textual pins. Existing legs continue to
guard the cross-cutting invariants (secret equality, crypto bans, verify discipline).
Adding a leg for a single function would duplicate the unit tests without catching any
new class of drift. **Decision: no new leg** (D8).

## 5. Engine-aligned regression tests — resolution

The "engine-aligned regression tests" requirement was resolved as **no new work
needed**, with evidence:

- The stage engine (`crates/rustynet-cli/src/vm_lab/orchestrator/`, NOT rustynetd)
  registers exactly TWO scenario contracts
  (`stage/scenario/registry.rs`: `negative_control_signed_bundle_rejection`,
  `negative_control_wrong_node_substitution`), both about signed-bundle / node-substitution
  negative controls — none of the patched controls (keychain, DNS labels, ledger, NAS
  store, connection boundary, membership) maps to a scenario stage.
- Every patched control already has a regression test at its own level (listed per patch
  in §1: P1 ×4, P2 ×3, P3 ×2, P4 ×1, P5 ×2, P9 ×2, P10 ×1 new textual pin + existing,
  P11 CI-fuzz, P12 concurrency negative test, P13 source pin, P14 ×5).
- The evidence verifier trusts the registry, never the scenario's own assertion list —
  so a new contract would have required a registry entry + digest pin for a stage that
  does not exist.

## 6. Verification record (2026-12-28)

| Crate | clippy | tests |
|---|---|---|
| rustynetd | clean (`--all-targets`) | 2709 lib passed |
| rustynet-crypto | clean (`--all-targets`) | 189 lib passed |
| rustynet-nas | clean (`--features daemon --all-targets`) | 28 lib + 20 integration passed |
| rustynet-llm-gateway | clean (`--features daemon --all-targets`) | 52 lib + 21 bin passed |
| rustynet-control | clean (`--all-targets`) | 665 lib passed |
| fuzz workspace | `cargo check` clean | (runtime fuzzing → CI) |

`cargo fmt --check` clean across all five crates + fuzz. Toolchain: 1.88.0-aarch64.

Windows-target verification (P13/P14): `cargo check` + `cargo clippy --all-targets
--features daemon --target x86_64-pc-windows-msvc` clean for `rustynet-llm-gateway` and
`rustynet-crypto` (no sqlite dependency). `rustynet-control` fully clean on
`x86_64-pc-windows-gnu`; its `msvc` leg fails inside the bundled `libsqlite3-sys`
build script (`stdlib.h` file not found — pre-existing cross-compile C issue,
dependency chain `libsqlite3-sys ← rusqlite ← rustynet-control`, unrelated to the
patched code; the patched trust-state floor has no Windows-gated code).

## 7. Remaining / follow-ups

- **v0 removal cutover** (TODO.md X52) — separate tracked item; D2.
- **RSA-0024 wiring** — revisit when D13 service hosting lands; D5.
- **Ledger rows**: RSA-0024 was the only patch of this pass with a dedicated ledger
  row, and it is now updated — row :299 (service_exposure.rs) and row :574
  (gateway session.rs) marked documented/verified-scaffold, and the RSA-0024 finding
  entry (:1158) carries a 2026-12-28 status update, all pointing at this file. The
  later entries P12–P14 also carry ledger rows, now updated: RSA-0078 (P12, state-lock
  liveness), RSA-0002 (P13, third recurrence site — crypto origin + windows-trust-cli
  were already applied; see the finding's 2026-12-28 status update), RSA-0011 (P14,
   trust-state floor). The other 10 patches (P1–P11 minus RSA-0024 at P8) are **apply-pass
  hardening discovered during this pass, not RSA findings raised in the 2026-06-18
  ledger** (P1 ports the RSA-0048 gateway pattern to NAS; P2/P3/P4/P5/P9/P10 close
  gaps the per-file audit rows had marked PASS; P6/P7 are doc corrections; P11 is
  additive fuzz coverage). This patch log is therefore their authoritative record —
  no further ledger-row edits are required for them.
- **Comparative catalog gating** (`SecurityAuditLedger_2026-06-18.md:1360` note): gate
  COMPARATIVE_CATALOG `covered` on wired enforcement — owner-level, NOT done.
- **Repo state:** the rustysuite superproject holds all of this uncommitted on branch
  `wt/submodule-migration` (no origin; only `lenovo-backup`); commit/push is an owner
  decision. The company repo's usbadmin work was pushed separately (`c0ddb70`).

---
*Auditor of record: opencode (workhorse session), 2026-12-28. Prior namespace:
`RSA-*` (2026-06-18 ledger), `RN-*` (2026-05-24 review), `HB-*` (2026-06-01 backlog).
This pass adds no new finding numbers — it applies existing ones.*