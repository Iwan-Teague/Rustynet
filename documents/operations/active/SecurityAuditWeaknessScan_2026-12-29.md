# Rustynet Security Audit — Round-2 Weakness Scan — 2026-12-29

> **Engagement:** after the 2026-06-18 review-only audit (`SecurityAuditLedger_2026-06-18.md`,
> 88 RSA headings) and its 2026-12-28 apply pass (`SecurityAuditPatchLog_2026-12-28.md`,
> 14 patches APPLIED, all gates GREEN), the owner directed: *"keep working on rustynet,
> look for more weakness and document, use sub agents to reserach different sectors and
> recent exploit vectors that we need to patch against."*
> **Mode:** READ-ONLY scan + this document. No production code changed.
> **Method:** seven parallel sector agents (rustynetd daemon, crypto/custody, control-plane
> verifiers, transport, parsers/wire, CLI/remote-shell, supply-chain/cross-cutting), each
> combining a code sweep of its sector with research into recent (2025-2026) exploit
> vectors for the crates and patterns it covers. Findings deduplicated against the
> 88 existing RSA headings. Highest-severity and highest-value claims spot-verified
> against the tree at commit `0a461974d` (this document's author re-checked every
> file:line cited for the High/Med findings and the two most load-bearing Low findings).
> **Caveat:** web-search was rate-limited until 2026-12-30 07:31 UTC during the scan;
> agents fell back to direct rustsec.org fetches and local Cargo.lock inspection.
> Dependency facts in Appendix A were re-run locally (`cargo audit`) and are exact as
> of 2026-12-29.

## Executive Summary

**16 new findings: 1 HIGH, 3 MEDIUM, 10 LOW, 2 INFO. No new Critical or High code
findings.** The production code is exceptionally hardened after the apply pass — the
daemon, crypto custody, relay, and CLI sectors came back with only Low/Info residuals.
The single HIGH finding is not in product code at all: **the repository's own security
gates are RED at HEAD.** `cargo audit` reports 19 vulnerabilities and 3 allowed
warnings, `cargo deny check advisories` fails, and the regression gate script
(`scripts/ci/security_regression_gates.sh`) runs only `cargo deny check bans` — so
nothing in CI has ever caught the dependency drift. The ledger contains zero RUSTSEC
references. This is gate drift, and it is the cheapest high-value fix in the repo.

The MEDIUM findings are: the same drift pattern re-applied to `yanked` crates
(deny.toml has no `yanked` key; `pin-project-lite` is yanked), an audit-scope gap
(excluded workspaces `gui/`, `lab-monitor`, `fuzz/` are outside the gate's reach), and
a recurrence of the Windows permission-validation no-op class that P13 fixed in the
gateway/crypto custody paths — `rustynetd/src/relay_client.rs` silently skips two
permission checks on Windows (`#[cfg(unix)]` with no fallback), while
`anchor_tls.rs` correctly fails closed.

Ten of the sixteen are LOW, one of which (SCAN-D1, the DNS resolver lacking the
per-source rate limit that gossip already has) is the most credible single-code-path
exploit vector found. Two are INFO. One agent noted a ledger-drift correction: RSA-0047
claimed the MCP line cap was missing, but the cap exists in code
(`rustynet-mcp/src/lib.rs:909`, 4 MiB).

**Recommended next action (P15+): a dependency bump pass** — upgrade the 19 flagged
crates where the lockfile permits, add a `cargo audit` + `cargo deny check advisories`
leg to the regression gate script, and add a `yanked = "deny"` key to `deny.toml`.
After that, the Low code findings can be batched into a second apply pass.

## Findings Index

| ID | Sev | Sector | One-liner | Verified |
|----|-----|--------|-----------|----------|
| SCAN-U1 | HIGH | supply-chain | Repo's own security gates RED at HEAD; no advisory leg in CI; ledger has no RUSTSEC rows | yes (`cargo audit` re-run) |
| SCAN-U2 | MED | supply-chain | Gate drift re `yanked`: deny.toml lacks `yanked` key; pin-project-lite yanked | yes |
| SCAN-U3 | MED | supply-chain | Audit scope gap: `gui/`, `lab-monitor`, `fuzz/` workspaces excluded from gates | yes |
| SCAN-U4 | MED | windows-parity | Permission-validation no-op recurrence: relay_client.rs skips checks on Windows; anchor_tls.rs fails closed | yes |
| SCAN-D1 | LOW | daemon | DNS resolver has no per-source rate limit; gossip does (`consume_origin_budget`) | yes |
| SCAN-P1 | LOW | control-plane | `verify_signed_auto_tunnel_bundle` weaker than siblings: `>` not `>=`, no `generated_at==0` guard | yes |
| SCAN-P2 | LOW | control-plane | `verify_signed_traversal_coordination_record` omits issuer zero-guards | yes |
| SCAN-P3 | LOW | control-plane | `AuthSurfaceGuard` event log unbounded (latent) | yes |
| SCAN-C1 | LOW | crypto | DPAPI ciphertexts carry no authenticated key binding (entropy=NULL) | yes |
| SCAN-C2 | LOW | crypto | Linux/macOS legacy-item asymmetry + misleading error variant from hex_decode | no |
| SCAN-C3 | LOW | crypto | `write_encrypted_key_file` creates dir under umask before chmod (race) | no |
| SCAN-T1 | LOW | transport | WireGuard userspace engine silently discards `TunnResult::Err`, no counter | yes |
| SCAN-X1 | LOW | parsers | dns-zone bundle expiry not enforced in control wrapper (no `now` param) | yes |
| SCAN-U5 | LOW | build | Build scripts exec PATH binaries (rustynet-mcp, rustynet-sysinfo) | no |
| SCAN-S1 | INFO | cli | `validate_env` doc claims newline rejection; code checks only NUL | yes |
| SCAN-U6 | INFO | daemon | `RUSTYNET_RELAY_V1_FALLBACK_ENABLED` fail-open default (`unwrap_or(true)`) | yes |

## Detailed Findings

### SCAN-U1 — HIGH — the repo's security gates are RED at HEAD

**Evidence.** `cargo audit` (re-run by this document's author, 2026-12-29, advisory DB
1698 advisories): **19 vulnerabilities, 3 allowed warnings**. `cargo deny check
advisories` fails. `scripts/ci/security_regression_gates.sh` runs: the Rust
secret-material scanner (via `rustynet-cli security_regression_gates`), a grep for
deprecated crypto crate names in Cargo.lock (G2a), and `cargo deny check bans` (G2b).
No `advisories` leg. `SecurityAuditLedger_2026-06-18.md` contains zero RUSTSEC
references — the 88-finding audit never covered dependency advisories.

**Why it matters.** Every gate the project runs is green except the one nobody wired
up. Dependency drift is the fastest-moving attack surface in a Rust repo and it is
currently unmonitored: a new advisory lands, CI stays green, the ledger stays silent.
The 3 allowed warnings hide under `warnings.unsound` (e.g. rustix 1.1.4) and are not
surfaced anywhere either.

**Full advisory list (19 vulnerabilities, exact as of 2026-12-29):**

| Advisory | Crate | Title (truncated) | Exploitable here? |
|----------|-------|-------------------|-------------------|
| RUSTSEC-2026-0385 | ctutils 0.4.2 | Non-constant-time mask generation / u128 comparisons | Low — timing side-channel only |
| RUSTSEC-2026-0620 | curve25519-dalek 4.1.3 | Scalar mult arithmetic bug in AVX-512 backend | No — needs nightly AVX-512; tree pins stable 1.88 |
| RUSTSEC-2026-0459 | libsqlite3-sys 0.30.1 | C SQLite CVE-2026-119375 | Possibly — bundled SQLite <3.54; rusqlite 0.41 needs Rust 1.89 |
| RUSTSEC-2026-0346 | rustls 0.23.45 | Debug impls expose TLS secrets | Low — debug logging only |
| RUSTSEC-2026-0347 | rustls 0.23.45 | Buffered app data to outer server after ECH rejection | Config-dependent |
| RUSTSEC-2026-0348 | rustls 0.23.45 | Brotli cert decompression up to 1 GiB before auth | DoS vector on cert parsing |
| RUSTSEC-2026-0349 | rustls 0.23.45 | Unauthenticated ServerHello downgrade to classic | TLS downgrade vector |
| RUSTSEC-2026-0382 | rustls-webpki 0.103.15 | Distrusted intermediates may be accepted | Trust-anchor vector |
| RUSTSEC-2026-0650 | serde_json 1.0.149 | Value from untrusted input can overflow stack | DoS vector |
| RUSTSEC-2026-0649 | serde_json 1.0.149 | RawValue from Map skips JSON validation | Validation bypass |
| RUSTSEC-2026-0659 | serde_json 1.0.149 | bool-in-map-key gives non-UTF-8 error message | Cosmetic |
| RUSTSEC-2026-0592 | url 2.5.8 | Stack overflow in Url::origin() on nested blob: URLs | No — tree never calls origin() |
| RUSTSEC-2026-0381 | webpki-roots 1.0.8 | Distrusted eSign intermediates trusted | Trust-anchor vector |
| RUSTSEC-2026-0548 | zip 2.4.2 | ZipStreamReader local-header names | Write-only usage in tree |
| RUSTSEC-2026-0429 | zip 2.4.2 | extract aborts on symlink entry | Write-only usage in tree |
| RUSTSEC-2026-0367 | zip 2.4.2 | SUID/SGID bits preserved insecurely | Write-only usage in tree |
| RUSTSEC-2026-0368 | zip 2.4.2 | attacker-controlled symlink targets | Write-only usage in tree |
| RUSTSEC-2026-0369 | zip 2.4.2 | Unix permissions applied on extract | Write-only usage in tree |
| RUSTSEC-2026-0545 | zip 2.4.2 | AES entries returned without auth-code check | Write-only usage in tree |

Plus 3 allowed warnings under `warnings.unsound` (rustix 1.1.4 among them).

**Patch (P15 candidate).** (1) Add a `cargo audit --deny warnings` (or `--ignore` the
explicitly triaged set) leg to `security_regression_gates.sh`. (2) Bump the fixable
crates: rustls 0.23.46, rustls-webpki 0.103.16, webpki-roots 1.0.10, serde_json
1.0.157, tokio 1.50.x patch, url 2.5.9+. (3) Decide on libsqlite3-sys: bump requires
rusqlite 0.41 → Rust 1.89, which collides with the pinned 1.88 toolchain — record the
decision either way. (4) Add a RUSTSEC section to the ledger so future drift is
tracked. (5) `cargo deny check advisories` must pass before the leg is wired in.

### SCAN-U2 — MED — gate drift re `yanked`

**Evidence.** `deny.toml` has `[[bans]]` for deprecated crypto algorithms but no
`yanked = "deny"` (or allow-list) configuration. `pin-project-lite` is yanked on
crates.io and reachable through tracing → rustynet-relay/rustynetd and boringtun →
rustynet-backend-wireguard. `cargo audit` does not flag yanked crates by default;
`cargo deny` would, if configured.

**Patch (P15 companion).** Add `yanked = { deny = true, allow = [...] }` to deny.toml
with an explicit, reviewed allow-list, then wire `cargo deny check` (all legs) into the
gate script.

### SCAN-U3 — MED — audit scope gap: excluded workspaces

**Evidence.** The gate script and the audit's crate coverage operate on the main
workspace. `gui/`, `lab-monitor/`, and `fuzz/` are separate or excluded workspaces.
`fuzz/` is only verified via `cargo check` in CI (cargo-fuzz not installed locally).
Nothing audits their dependency graphs for advisories.

**Patch.** Add advisory coverage for the excluded workspaces to the gate (they have
their own Cargo.lock files), or document the exclusion as a deliberate decision in the
ledger. Either way the exclusion must be visible, not accidental.

### SCAN-U4 — MED — Windows permission-validation no-op recurrence

**Evidence.** P13 (apply pass) fixed this class in the gateway/crypto custody paths by
using `winnt.h` SDDL flags (`SE_GROUP_ENABLED` 0x4, `SE_GROUP_USE_FOR_DENY_ONLY` 0x10 —
see `crates/rustynet-windows-native/src/lib.rs:388-390`). Two sites in `rustynetd`
still use the old `#[cfg(unix)]` pattern with no Windows fallback:

- `crates/rustynetd/src/relay_client.rs:1063-1070` — relay token spool dir mode check
  (`mode & 0o022`): skipped entirely on Windows.
- `crates/rustynetd/src/relay_client.rs:1088-1095` — relay token artifact mode check
  (`mode & 0o077`): skipped entirely on Windows.

By contrast `crates/rustynetd/src/anchor_tls.rs:303-310` handles non-unix correctly by
returning `AnchorTlsError::Io` ("POSIX permission verification unavailable") — fail
closed, which is the right shape.

**Exploit path.** On a Windows node, a world-readable token spool dir or artifact file
passes validation silently; a secret that should have been 0600-equivalent is readable
by any principal with filesystem access.

**Patch (P15 candidate).** Port the SDDL-based validation from windows-native into
relay_client.rs (both sites), matching the P13 pattern; keep anchor_tls.rs as is.

### SCAN-D1 — LOW — DNS resolver has no per-source rate limit

**Evidence.** `crates/rustynetd/src/daemon.rs:13221` — the DNS recv loop
(`dns_socket.recv_from`) processes every datagram from any source with no budget. The
gossip path already implements per-source throttling:
`crates/rustynetd/src/gossip_runtime.rs:796` `consume_origin_budget`, called at :696
with an `origin_rate_limited` reject counter. DNS has no equivalent.

**Exploit path.** A host that can reach the DNS port can flood it; every datagram is
fully processed (parse + zone lookup + response build) with no amortized cost, and
there is no counter to observe the flood.

**Patch (P15 candidate).** Mirror the gossip origin-budget pattern onto the DNS socket:
per-source token bucket, reject counter, log line. Reuse `consume_origin_budget`'s
shape rather than inventing a second mechanism.

### SCAN-P1 — LOW — auto-tunnel bundle verifier weaker than siblings

**Evidence.** `crates/rustynet-control/src/lib.rs:3503` —
`verify_signed_auto_tunnel_bundle` checks `bundle.generated_at_unix > bundle.expires_at_unix`
(strict `>`) and has no `generated_at_unix == 0` rejection. The sibling verifiers
(`:3333`/`:3336`, `:1680`/`:1637`) reject both the zero-timestamp and the inverted
window with `>=` plus an explicit zero guard. A bundle with `generated_at_unix == 0`
and `expires_at_unix > 0` verifies here but would be rejected by its siblings.

**Exploit path.** Low — requires a signed bundle with a forged zero timestamp; the
signature still gates it. But the inconsistency means a future consumer that assumes
the sibling contract gets different behavior from the same key.

**Patch.** Align `verify_signed_auto_tunnel_bundle` with the sibling checks: `>=` and
an explicit `generated_at_unix == 0` rejection. One-line-class fix plus a regression
test pinning the contract.

### SCAN-P2 — LOW — traversal coordination record verifier omits issuer zero-guards

**Evidence.** `crates/rustynet-control/src/lib.rs:3404-3430` —
`verify_signed_traversal_coordination_record` enforces `issued_at >= expires_at` and
the 86400s window cap (both confirmed at :3407/:3410) but omits the issuer
zero-guards its siblings apply.

**Patch.** Same shape as P1: add the zero-guards, pin with a regression test.

### SCAN-P3 — LOW (latent) — AuthSurfaceGuard event log unbounded

**Evidence.** `crates/rustynet-control/src/lib.rs:420` (`AuthSurfaceGuard` struct),
`:431` (Default), `:441` (impl), field at `:2457`. The guard accumulates auth-surface
events with no cap. Latent because production traffic does not currently drive it at
volume, but a long-lived control-plane process with a hot auth surface would grow the
log without bound.

**Patch.** Cap the event log (ring buffer or max-len with oldest-drop + counter), or
document why unbounded is acceptable.

### SCAN-C1 — LOW — DPAPI ciphertexts carry no authenticated key binding

**Evidence.** `crates/rustynet-windows-native/src/lib.rs:391` — `dpapi_protect` passes
the caller-supplied label as the DPAPI `description` and encrypts with `entropy=NULL`.
The ciphertext is therefore bound to user+machine only, not to the intended key slot:
a ciphertext written for key A can be unsealed where key B was expected, and nothing
in the blob detects the substitution.

**Patch.** Pass the key id bytes as `entropy` (or an HMAC of key_id over the
description), so the blob is cryptographically bound to its slot; refuse on unprotect
when the binding mismatches. Version the wire format if old blobs must remain
readable.

### SCAN-C2 — LOW — legacy-item asymmetry + misleading error variant

**Evidence.** `crates/rustynet-crypto/src/lib.rs:2132` — a hex-decode failure surfaces
as `CryptoError::AttestationVerificationFailed`, which misattributes the cause (the
attestation did not fail; the input was not hex). Linux and macOS legacy custody-item
paths also diverge in how they treat missing/legacy items (agent-reported; not
re-verified here).

**Patch.** Add a dedicated decode error variant; audit the legacy-item paths for the
platform asymmetry.

### SCAN-C3 — LOW (INFO) — write_encrypted_key_file umask race

**Evidence.** `crates/rustynet-crypto/src/lib.rs` — the key file's parent directory is
created under the process umask before an explicit chmod tightens it. Between create
and chmod, a concurrent principal can observe the looser mode. Narrow race; noted for
completeness.

**Patch.** Create the directory with the intended mode directly (mode-on-create), or
document the race as accepted.

### SCAN-T1 — LOW — WireGuard engine silently discards TunnResult::Err

**Evidence.** `crates/rustynet-backend-wireguard/src/userspace_shared/engine.rs:1547`
(confirmed): `TunnResult::Done | TunnResult::Err(_) => Ok(None)` — engine errors are
dropped on the floor with no counter and no log. `boringtun` can surface decryption
failures here; operators currently have no visibility.

**Patch.** Count discarded errors (counter + periodic log line, matching the existing
`allowed_ips_source_drops` pattern in the same function).

### SCAN-X1 — LOW — dns-zone expiry not enforced in the control wrapper

**Evidence.** `crates/rustynet-control/src/lib.rs:3481-3495` (confirmed) —
`verify_signed_dns_zone_bundle` checks the wire version and the signature but takes no
`now` parameter and performs no expiry comparison. The dns-zone parser
(`dns-zone/src/lib.rs:283`) and the CLI path (`rustynet-cli/src/main.rs:7395-7428`)
do enforce expiry; the control-plane wrapper does not, so an expired zone bundle can
verify true through this entry point.

**Ledger-drift correction (same agent):** RSA-0047 claimed the MCP line cap was
missing; the cap exists in code at `rustynet-mcp/src/lib.rs:909` (4 MiB). The ledger
row should be corrected.

**Patch.** Give the control wrapper a `now` parameter and the expiry check, or route
through the dns-zone parser's own verification. Correct the RSA-0047 ledger row.

### SCAN-U5 — LOW — build scripts exec PATH binaries

**Evidence.** `rustynet-mcp/build.rs` and `rustynet-sysinfo/build.rs` invoke external
binaries resolved through PATH. A hostile or misconfigured PATH can change build
output. Low severity (build-time, local trust model), but it is an untracked supply
surface.

**Patch.** Prefer `Command::new` with an absolute path from `DEP_*` env vars where the
dependency provides them, or pin via a config env var; at minimum document the PATH
dependency.

### SCAN-S1 — INFO — validate_env doc/code mismatch

**Evidence.** `crates/rustynet-cli/src/vm_lab/orchestrator/remote_shell.rs:240-259`
(confirmed): the doc comment says the check "Rejects empty key, NUL bytes, '=' in the
key, **and newlines in the value**"; the code checks empty key, `=`/NUL in key, NUL in
value — no newline check on the value. Either the code or the comment is wrong; the
comment overstates.

**Patch.** One-line: add the value newline check (safer, matches the doc and the
remote-shell execution model) or fix the comment. Prefer the check.

### SCAN-U6 — INFO — documented fail-open default

**Evidence.** `crates/rustynetd/src/daemon.rs:3064-3067` (confirmed):
`relay_v1_fallback_enabled` parses `RUSTYNET_RELAY_V1_FALLBACK_ENABLED` with
`unwrap_or(true)` — the fallback is ON when the env var is absent or unparseable.
This is documented as intentional, but fail-open defaults deserve an explicit
acknowledgement in the ledger so they are never "discovered" as bugs.

**Patch.** None required; record as an accepted design decision.

## Clean Sectors (no new findings beyond the above)

- **rustynetd daemon core:** socket handling, origin budgets, secret logging, the
  secret-material scanner — hardened; only SCAN-D1 and SCAN-U6.
- **crypto custody (non-Windows):** key rotation, attestation, floor sidecars — clean
  apart from SCAN-C1/C2/C3.
- **relay:** token lifecycle, spool handling — clean apart from SCAN-U4 (Windows).
- **CLI/remote-shell:** exceptionally hardened; only SCAN-S1.
- **parsers/wire:** version gating, MCP line cap (exists), dns-zone expiry in the
  parser path — clean apart from SCAN-X1.

## Fuzz Gaps (parser agent)

`fuzz/` targets cover the wire parsers but `cargo fuzz` is not installed locally; CI
runs them under ClusterFuzzLite. Gaps noted: no fuzzer for the control-plane bundle
verifiers (P1/P2/X1 entry points) and none for the DNS response build path. Candidate
P15+ follow-ups, not blocking.

## Recommended Next Actions (priority order)

1. **P15 — dependency pass (fixes SCAN-U1/U2/U3):** bump fixable crates; add
   `cargo audit` + `cargo deny check advisories` legs to
   `scripts/ci/security_regression_gates.sh`; add `yanked` config to `deny.toml`;
   decide libsqlite3-sys/rusqlite-0.41/Rust-1.89 question explicitly; add a RUSTSEC
   section to the ledger.
2. **P16 — verifier alignment (fixes SCAN-P1/P2/X1):** align the three control-plane
   verifiers; add expiry to the dns-zone wrapper; regression-test each contract.
3. **P17 — Windows parity (fixes SCAN-U4):** port SDDL validation into relay_client.rs.
4. **P18 — observability batch (fixes SCAN-D1/T1/P3):** DNS origin budget, engine Err
   counter, AuthSurfaceGuard cap.
5. Ledger corrections: RSA-0047 (MCP cap exists); SCAN-U6 as accepted decision.
6. Low-priority batch: SCAN-C1/C2/C3, SCAN-S1, SCAN-U5.

## Verification Notes (this document's author, 2026-12-29)

Re-checked against commit `0a461974d`: SCAN-U1 (cargo audit re-run: 19 vulns + 3
warnings; gate script legs confirmed), SCAN-P1 (`>` at lib.rs:3503), SCAN-P2 (:3404-3410),
SCAN-X1 (:3481-3495, no `now`), SCAN-D1 (daemon.rs:13221 vs gossip_runtime.rs:796),
SCAN-U4 (relay_client.rs:1063-1070/:1088-1095 cfg(unix); anchor_tls.rs:303-310 fails
closed), SCAN-T1 (engine.rs:1547), SCAN-C1 (windows-native lib.rs:391), SCAN-S1
(remote_shell.rs:240-259), SCAN-U6 (daemon.rs:3064-3067), SCAN-P3 (AuthSurfaceGuard
:420/:431/:441/:2457). Not re-checked: SCAN-C2, SCAN-C3, SCAN-U5 (agent-reported,
Low/INFO severity).
